"""Offline initial-batch preparation from the existing screened inventory."""

import csv
import json
from datetime import datetime, timedelta
from hashlib import sha256
from pathlib import Path

import certifi

from website_modernization.evaluation_collection import (
    CollectionPlan,
    collect,
    require_retention_policy_acceptance,
)
from website_modernization.evaluation_replay import policy_pins
from website_modernization.models.dns import RecordType, query_plan
from website_modernization.models.web import web_hosts
from website_modernization.network.policy import MAX_ALIASES, checked_hostname
from website_modernization.pilot import implementation_sha256

from .reference import VERSION
from .storage import digest, mkdir, now, read, write

RETENTION_FIELDS = ("retention_days", "retention_review_days")
# PR #15 merge anchors the accepted source. The activation commit pins the installed runtime.
REVISION = "5b2202d3f8b2871e59a9ef62c8835697ee5e9c7d"
ACCEPTED_IMPLEMENTATION = "4e12221b7c66b3659322cebe39a8e066e40aee991ffd4e5137d8fc20d33ed831"
ACCEPTED_POLICY = "9790e9f34d8bfc51960f414f2ec2d8b6db5df2e1a7e04f44f14e56c07172ab0d"
REPO = Path(__file__).resolve().parents[2]
PRIVATE = REPO / "evaluations/private"
PROCEDURE = REPO / "docs/evaluation/m08-guided-procedure.md"
PWA = REPO / "docs/specifications/public-website-assessment-policy.md"
MAX_FACT_GAP = 20 * 60
ALIAS_TYPES = (RecordType.A, RecordType.AAAA, RecordType.CNAME)


def check_root(root):
    if root.parent != PRIVATE or root.is_symlink() or PRIVATE.is_symlink():
        raise ValueError("use a new or existing batch directly beneath evaluations/private")


def current_pins():
    return dict(
        implementation=implementation_sha256(),
        policy=policy_pins(),
        revision=REVISION,
        guided={
            p.name: sha256(p.read_bytes()).hexdigest()
            for p in sorted(Path(__file__).parent.glob("*.py"))
        },
        entry=sha256((REPO / "evaluations/guided_evaluation.py").read_bytes()).hexdigest(),
        procedure=sha256(PROCEDURE.read_bytes()).hexdigest(),
        pwa=sha256(PWA.read_bytes()).hexdigest(),
        trust=sha256(Path(certifi.where()).read_bytes()).hexdigest(),
        lock=sha256((REPO / "uv.lock").read_bytes()).hexdigest(),
    )


def require_guided_acceptance():
    require_retention_policy_acceptance()
    if implementation_sha256() != ACCEPTED_IMPLEMENTATION or policy_pins() != ACCEPTED_POLICY:
        raise ValueError("use the accepted, locked M08-B-03 installation")


def native_questions(host, domain, hosts):
    return set(query_plan(host, domain)) | {
        (name + ".", kind) for name in hosts for kind in (RecordType.A, RecordType.AAAA)
    }


def alias_questions(aliases, questions):
    if not isinstance(aliases, list) or len(aliases) > MAX_ALIASES:
        raise ValueError("use a bounded list of DNS-only aliases per case")
    names = {name for name, _ in questions}
    aliases_seen = set()
    for alias in aliases:
        if not isinstance(alias, str) or checked_hostname(alias) == "rdap.dns.pl":
            raise ValueError("DNS-only alias must be an eligible canonical hostname")
        name = alias + "."
        if name in names or name in aliases_seen:
            raise ValueError("DNS-only aliases must be distinct from planned DNS names")
        aliases_seen.add(name)
    return {(name, kind) for name in aliases_seen for kind in ALIAS_TYPES}


def prepare(
    root, inventory_path, *, resolver, retention, starts, ends, review_days=365, dns_aliases=None
):
    check_root(root)
    pins = current_pins()
    if retention is not None and not 1 <= retention <= 90:
        raise ValueError("choose a fixed retention period of one to ninety days")
    if not 1 <= review_days <= 365:
        raise ValueError("choose a retention review interval of one to 365 days")
    if not starts < ends or ends <= now() or ends - starts > timedelta(hours=24):
        raise ValueError("choose an unexpired UTC window of at most 24 hours")
    with inventory_path.open(encoding="utf-8-sig", newline="") as stream:
        rows = sorted(csv.DictReader(stream), key=lambda row: row["case_id"])
    if len(rows) != 54 or len({row["case_id"] for row in rows}) != 54:
        raise ValueError("expected the screened inventory of 54 cases")
    dns_aliases = {} if dns_aliases is None else dns_aliases
    if not isinstance(dns_aliases, dict) or dns_aliases.keys() - {
        row["case_id"] for row in rows[:3]
    }:
        raise ValueError("DNS-only aliases must name cases in the proposed batch")
    plans = []
    for row in rows[:3]:
        case = row["case_id"]
        if (
            row["development_overlap"]
            != "no domain overlap in checked local historical inventories"
        ):
            raise ValueError("development exclusion requires review")
        if not case.isascii() or not case.replace("-", "").isalnum() or len(case) > 40:
            raise ValueError("invalid screened case identifier")
        host, domain = row["normalized_hostname"], row["registrable_domain"]
        hosts = web_hosts(host, domain)
        questions = native_questions(host, domain, hosts)
        aliases = dns_aliases.get(case, [])
        extra_questions = alias_questions(aliases, questions)
        plans.append((row, hosts, questions, aliases, extra_questions))
    if not PRIVATE.exists():
        PRIVATE.mkdir(mode=0o700)
    root.mkdir(mode=0o700)
    for folder in ("control", "reference", "wma", "scoring"):
        mkdir(root / folder)
    cases = {}
    for row, hosts, questions, aliases, extra_questions in plans:
        case, host = row["case_id"], row["normalized_hostname"]
        control = root / "control" / case
        for parent in (control, root / "reference" / case, root / "wma" / case):
            mkdir(parent)
        ledger, intake = control / "ledger", root / "wma" / case / "intake"
        mkdir(ledger)
        mkdir(intake)
        common = dict(
            case_id=case,
            resolver=dict(address=resolver, port=53, source="operator_configured"),
            hosts=hosts,
            questions=sorted(questions),
            starts_at=starts.isoformat(),
            expires_at=ends.isoformat(),
            retention_days=retention,
            retention_review_days=review_days if retention is None else None,
        )
        proposal = dict(
            common,
            questions=sorted(questions | extra_questions),
            schema_version="1.1",
            purpose="m08-public-evaluation",
            market="PL",
            revision=REVISION,
            implementation_sha256=pins["implementation"],
            evaluation_policy_pins=pins["policy"],
            purpose_ref="D02-D03-guided-initial",
            terms_ref=f"rights-{case}",
            reference_ref=f"reference-{case}",
            websites=[host],
            protocols="http_and_https",
            output=str(intake),
            approval_ledger=str(ledger),
            seconds=600,
            connections=24,
            transactions=120,
            application_response_bytes=24 * 1024**2,
        )
        plan = CollectionPlan.model_validate_json(json.dumps(proposal))
        plan_bytes = write(control / "wma-plan.json", plan.model_dump(mode="json"))
        collect(control / "wma-plan.json")
        reference = write(
            control / "reference-plan.json",
            dict(
                common,
                dns_only_aliases=sorted(aliases),
                initial_hostname=host,
                seconds=300,
                connections=8,
                transactions=40,
                application_response_bytes=8 * 1024**2,
                redirect_hops=3,
                instrument=VERSION,
            ),
        )
        info = ledger.stat()
        cases[case] = dict(
            ledger=[info.st_dev, info.st_ino],
            recruitment=row["public_search_result_url"],
            source_query=row["source_query"],
            search_date=row["search_date"],
            historical_screen=row["development_overlap"],
            wma=plan_bytes,
            reference=reference,
        )
    write(
        root / "control/scope.json",
        dict(
            cases=cases,
            pins=pins,
            cohort="initial-three",
            maximum_fact_gap=MAX_FACT_GAP,
            matching="same root origin and peer; exact HTML for adjudicated labels",
        ),
    )


def checked_plan(root, case, lane, entry):
    raw = read(root / "control" / case / f"{lane}-plan.json")
    if digest(raw) != entry[lane]:
        raise ValueError("prepared plan changed")
    return json.loads(raw)


def checked_scope(root, expected=None):
    check_root(root)
    raw = read(root / "control/scope.json")
    if expected is not None and digest(raw) != expected:
        raise ValueError("approved scope changed")
    scope = json.loads(raw)
    if len(scope["cases"]) != 3 or scope["pins"] != current_pins():
        raise ValueError("prepared scope or reviewed implementation changed")
    for case, entry in scope["cases"].items():
        control = root / "control" / case
        reference = checked_plan(root, case, "reference", entry)
        wma = checked_plan(root, case, "wma", entry)
        if any(reference.get(field) != wma.get(field) for field in RETENTION_FIELDS):
            raise ValueError("reference and WMA retention obligations differ")
        wma_questions = set(map(tuple, wma["questions"]))
        # Collection preflight verifies the native registrable domain of the SOA owner.
        collect(control / "wma-plan.json")
        (domain,) = (name.removesuffix(".") for name, kind in wma_questions if kind == "SOA")
        questions = native_questions(wma["websites"][0], domain, wma["hosts"])
        extra_questions = alias_questions(reference.get("dns_only_aliases", []), questions)
        if (
            reference["hosts"] != wma["hosts"]
            or reference["initial_hostname"] != wma["websites"][0]
            or set(map(tuple, reference["questions"])) != questions
            or wma_questions != questions | extra_questions
        ):
            raise ValueError("reference and WMA web or DNS scope differs")
        info = (control / "ledger").lstat()
        if [info.st_dev, info.st_ino] != entry["ledger"]:
            raise ValueError("prepared approval ledger identity changed")
    return scope


def window(plan):
    return tuple(datetime.fromisoformat(plan[key]) for key in ("starts_at", "expires_at"))
