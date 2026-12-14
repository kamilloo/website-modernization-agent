"""Focused independent M08 correction regressions under the socket guard."""

import json
import runpy
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

import pytest
from discovery_cases import HOST, OFFLINE, page
from test_discovery import source
from test_m08 import plan_document
from web_smoke import Boundary, Clock, Resolver, Wire, certificate_fixture

from website_modernization.discovery import workflow
from website_modernization.evaluation import Label, Prediction, score
from website_modernization.evaluation_replay import (
    DiscoveryRun,
    _capture_prediction,
    _run_prediction,
    assess_verified,
    policy_pins,
)
from website_modernization.models.http import HTTPRequest
from website_modernization.models.technology import TechnologyRequest
from website_modernization.network import resolver, transport
from website_modernization.network.budget import Budget
from website_modernization.network.http import HEADER_LIMIT, WIRE_LIMIT, ResponseReader
from website_modernization.network.pilot import PilotStop, active
from website_modernization.pilot import Plan, Session
from website_modernization.tools.http_checker import HTTPChecker
from website_modernization.tools.technology_detector import TechnologyDetector


def dump(path, payload):
    raw = json.dumps(payload).encode()
    path.write_bytes(raw)
    path.chmod(0o600)
    return {"name": path.name, "bytes": len(raw), "sha256": sha256(raw).hexdigest()}


@pytest.fixture
def capture(tmp_path, monkeypatch):
    ca, trusted, _ = certificate_fixture(tmp_path, hostname=HOST)
    html = b'<meta name="generator" content="WordPress 6.7.1">'
    with Boundary([Wire(page(html)), Wire(page(status=204), context=trusted)], ca):
        result = HTTPChecker(Resolver()).execute(
            HTTPRequest(target=HOST, resolver={"address": "9.9.9.9"}, allow_network=True)
        )
    from website_modernization import evaluation_replay

    hop = result.data.probes[1].hops[0]
    monkeypatch.setattr(
        evaluation_replay,
        "trust_bundle",
        lambda: (ca, hop.trust_store_version, hop.trust_store_sha256),
    )
    t06 = TechnologyDetector().execute(TechnologyRequest(source=result))
    assert t06.data.findings
    return result.model_dump_json().encode(), t06.model_dump_json().encode()


@pytest.mark.parametrize("kind", ["original", "source", "evidence", "artifact", "version"])
def test_cr001_original_capture_provenance(capture, kind):
    raw, original = capture
    result = json.loads(original)
    if kind == "original":
        prediction, provenance = _capture_prediction(raw, original)
        assert prediction.referenced == prediction.decisive > 0
        assert prediction.input_sha256 == sha256(raw).hexdigest()
        assert "T06:analyzed_capture" in prediction.completed
        assert provenance["result_execution_id"] == result["execution_id"]
        return
    if kind == "source":
        result["data"]["input_execution_id"] = str(uuid4())
        for item in result["evidence"]:
            if "input_execution_id" in item["details"]:
                item["details"]["input_execution_id"] = result["data"]["input_execution_id"]
    elif kind == "evidence":
        result["data"]["findings"][0]["evidence_id"] = str(uuid4())
    elif kind == "artifact":
        result["data"]["artifacts"][0]["sha256"] = "a" * 64
        for item in result["evidence"]:
            if "artifact_sha256" in item["details"]:
                item["details"]["artifact_sha256"] = "a" * 64
    else:
        result["tool_version"] = "9.0.0"
    with pytest.raises(ValueError):
        _capture_prediction(raw, json.dumps(result).encode())


def test_cr001_cr002_verified_dataset_counts(tmp_path, capture):
    tmp_path.chmod(0o700)
    raw, original = capture
    http_ref = dump(tmp_path / "capture", json.loads(raw))
    result_ref = dump(tmp_path / "result", json.loads(original))
    label_ref = dump(
        tmp_path / "label",
        {
            "reference": "fixture",
            "rationale": "Synthetic provenance-only test.",
            "facts": {},
            "eligible": ["T06:analyzed_capture"],
            "unobservable": [],
            "technology": ["wordpress"],
            "technology_unobservable": [],
            "qualification": None,
        },
    )
    plan = plan_document()
    manifest = dump(
        tmp_path / "manifest.json",
        {
            "dataset": "M08-D02",
            "version": "fixture",
            "frozen_at": plan["expires_at"],
            "reviewer": "fixture",
            "policy_pins": policy_pins(),
            "regression_input_hashes": ["a" * 64],
            "regression_families": ["regression"],
            "cases": [
                {
                    "case_id": "one",
                    "stratum": "fixture",
                    "source_family": "fixture",
                    "rights_ref": "fixture",
                    "captured_at": plan["starts_at"],
                    "input": http_ref,
                    "label": label_ref,
                }
            ],
        },
    )
    sources = dump(
        tmp_path / "verified-sources.json",
        {
            "manifest_sha256": manifest["sha256"],
            "cases": {"one": {"kind": "capture", "result": result_ref}},
        },
    )
    verdict = assess_verified(tmp_path, manifest["sha256"], sources["sha256"])
    assert verdict["prediction_mode"] == "verified_artifacts"
    assert verdict["denominators"]["evaluable_cases"] == 1
    assert verdict["minimum_met"] is False
    assert verdict["facts_micro"]["coverage"] == 1
    assert verdict["technology_micro"]["tp"] == 1
    assert verdict["provenance"]["one"]["result_sha256"] == result_ref["sha256"]
    with pytest.raises(ValueError, match="source index integrity"):
        assess_verified(tmp_path, manifest["sha256"], "b" * 64)
    (tmp_path / "result").write_bytes(b"tamper")
    with pytest.raises(ValueError, match="artifact integrity"):
        assess_verified(tmp_path, manifest["sha256"], sources["sha256"])


def test_cr001_replay_provenance_and_tamper(tmp_path):
    seed = source(tmp_path, [HOST])
    root = tmp_path / "out"
    batch = workflow.discover(seed, root, OFFLINE)
    audit = batch.audits[0]
    run = root / str(batch.run_id)
    entry = DiscoveryRun(
        kind="discovery",
        run_id=batch.run_id,
        audit_id=audit.identity,
        manifest_sha256=sha256((run / "run.json").read_bytes()).hexdigest(),
    )
    prediction, provenance = _run_prediction(root, seed.read_bytes(), entry, lambda _: None)
    assert prediction.qualification == "INSUFFICIENT_DATA"
    assert prediction.unknown > 0 and provenance["tools"][0]["tool_id"] == "T01"
    with pytest.raises(ValueError, match="input or run identity"):
        _run_prediction(root, b"wrong seed", entry, lambda _: None)
    missing = entry.model_copy(update={"audit_id": uuid4()})
    with pytest.raises(ValueError, match="does not exist"):
        _run_prediction(root, seed.read_bytes(), missing, lambda _: None)
    next((run / "tools").glob("*.json")).write_bytes(b"tampered")
    with pytest.raises(ValueError, match="integrity"):
        _run_prediction(root, seed.read_bytes(), entry, lambda _: None)


def test_cr002_unresolved_and_missing_denominators():
    label = Label(
        reference="fixture",
        rationale="Synthetic",
        facts={"T01:valid": True},
        unobservable=frozenset(),
        eligible=frozenset({"T01:valid"}),
        technology=frozenset(),
        technology_unobservable=frozenset(),
        qualification="CANDIDATE",
    )
    prediction = Prediction(
        input_sha256="b" * 64,
        facts={"T01:valid": True},
        completed=frozenset({"T01:valid"}),
        technology=frozenset(),
        qualification="CANDIDATE",
        decisive=0,
        referenced=0,
        unknown=0,
    )
    report = score(
        "M08-D03",
        {
            "matched": (label, prediction),
            "missing": (label, None),
            "unresolved": (label.model_copy(update={"qualification": None}), prediction),
        },
    )
    counts = report["denominators"]
    assert (counts["selected_cases"], counts["adjudicated_cases"], counts["unresolved_labels"]) == (
        3,
        2,
        1,
    )
    assert (
        counts["evaluable_cases"],
        counts["missing_predictions"],
        counts["qualification_comparable"],
    ) == (1, 1, 1)
    assert counts["adjudicated_outcomes"] == 1
    assert report["qualification_agreement"] == 0.5
    assert report["facts_micro"]["accuracy"] == 2 / 3


def clocked(**kwargs):
    plan = Plan.model_validate_json(json.dumps(plan_document(**kwargs)))
    clock = Clock()
    utc = [plan.expires_at - timedelta(seconds=3)]
    events = []
    return (
        Session(plan, Budget.start(120, clock), lambda: utc[0], clock.advance, events.append),
        utc,
        events,
    )


def test_cr003_application_reservations_are_separate_from_tls():
    pilot, _, _ = clocked(application_response_bytes=HEADER_LIMIT + WIRE_LIMIT + 65537)
    pilot.http("https", HOST, b"/")
    pilot.connect("8.8.8.8", 443, pilot.deadline)
    pilot.dns(f"{HOST}.", "A", pilot.plan.resolver, pilot.deadline, True)
    assert pilot.reserved_application_bytes == pilot.plan.application_response_bytes
    with pytest.raises(PilotStop, match="byte_budget"):
        pilot.dns(f"{HOST}.", "A", pilot.plan.resolver, pilot.deadline, False)


@pytest.mark.parametrize("operation", ["dns", "dns_tcp", "http", "tcp", "tls"])
def test_cr004_socket_timeout_and_expiry(operation, monkeypatch, tmp_path):
    pilot, utc, _ = clocked()
    timeouts = []

    class Slow:
        family = 2

        def settimeout(self, value):
            timeouts.append(value)

        def expire(self):
            utc[0] += timedelta(seconds=4)

        def recv(self, _):
            self.expire()
            return b"discard"

        def recvfrom(self, _):
            self.expire()
            return b"discard", ("9.9.9.9", 53)

        def connect(self, _):
            self.expire()

        def close(self):
            pass

    io = Slow()
    token = active.set(pilot)
    try:
        with pytest.raises(PilotStop, match="outside_approval_window"):
            if operation == "dns":
                resolver._DeadlineSocket(io, pilot.deadline).recvfrom(65535)
            elif operation == "dns_tcp":
                resolver._DeadlineSocket(io, pilot.deadline).recv(2)
            elif operation == "http":
                ResponseReader(pilot.deadline).read(io, 100)
            elif operation == "tcp":
                monkeypatch.setattr(transport.socket, "socket", lambda *_: io)
                transport._dial("8.8.8.8", 443, pilot.deadline)
            else:
                ca, trusted, _ = certificate_fixture(tmp_path, hostname=HOST)
                from web_smoke import Bio

                def handshake(self):
                    io.expire()

                monkeypatch.setattr(Bio, "do_handshake", handshake)
                with Boundary(
                    [Wire(connect_error=ConnectionRefusedError()), Wire(context=trusted)], ca
                ):
                    HTTPChecker(Resolver(), clock=pilot.deadline.clock).execute(
                        HTTPRequest(target=HOST, resolver=pilot.plan.resolver, allow_network=True)
                    )
    finally:
        active.reset(token)
    if operation != "tls":
        assert timeouts and all(0 < value <= 3 for value in timeouts)


def test_cr004_clock_changes_and_pacing():
    pilot, utc, _ = clocked()
    assert pilot.remaining() == 3
    utc[0] += timedelta(seconds=2)
    assert pilot.remaining() == 1
    utc[0] -= timedelta(seconds=1)
    assert pilot.remaining() == 1

    def wait(seconds):
        pilot.deadline.clock.advance(seconds)
        utc[0] = pilot.plan.expires_at

    pilot.wait = wait
    with pytest.raises(PilotStop, match="outside_approval_window"):
        pilot.pace(0.5, pilot.deadline)


def test_cr006_compare_rules_and_hash_failure():
    path = Path(__file__).parents[2] / "evaluations" / "compare_m08_sources.py"
    utility = runpy.run_path(str(path))
    rules = {"pl", "*.ck", "!www.ck", "*.bd", "in"}
    assert utility["registrable"]("tenant.www.ck", rules) == "www.ck"
    assert utility["registrable"]("tenant.foo.ck", rules) == "tenant.foo.ck"
    assert utility["registrable"]("tenant.bank.in", rules) == "bank.in"
    assert utility["registrable"]("tenant.bank.in", rules | {"bank.in"}) == "tenant.bank.in"
    with pytest.raises(ValueError, match="recorded maintenance source"):
        utility["compare"](b"corrupt", b"", b"", b"", b"")


def test_cr005_private_dns_and_web_provenance(tmp_path, monkeypatch):
    from website_modernization.models.dns import DNSRecord, QueryStatus, RecordType, TXTData
    from website_modernization.pilot import _observe
    from website_modernization.tools import dns_checker, http_checker, tls_checker

    pilot, utc, journal = clocked()
    utc[0] -= timedelta(seconds=30)
    query = resolver.Question(uuid4(), "example.pl.", RecordType.TXT)
    reply = query.outcome(
        pilot.plan.resolver,
        QueryStatus.ANSWER,
        utc[0],
        0,
        rcode=0,
        observed_at=utc[0],
        terminal=query.qname,
        records=(
            DNSRecord(
                owner=query.qname,
                rrtype=query.qtype,
                query_id=query.query_id,
                ttl=30,
                observed_at=utc[0],
                payload=TXTData(segments_base64=("c2VjcmV0",), text="secret"),
            ),
        ),
    )
    pilot.dns_observation(reply)
    (confidential,) = journal
    assert confidential["records"][0]["value"] is None
    assert confidential["records"][0]["unknown_for_comparison"] == ["value"]

    ca, trusted, _ = certificate_fixture(tmp_path, hostname=HOST)
    synthetic = Resolver()
    for module in (dns_checker, http_checker, tls_checker):
        monkeypatch.setattr(module, "DnspythonResolver", lambda: synthetic)
    token = active.set(pilot)
    try:
        html = b'<meta name="generator" content="WordPress 6.7.1">'
        with Boundary(
            [Wire(page(html)), Wire(page(status=204), context=trusted), Wire(context=trusted)], ca
        ):
            _observe(pilot, HOST)
    finally:
        active.reset(token)
    observations = {item["tool"]: item for item in journal if "tool" in item}
    tls = observations["T04"]["probes"][0]["attempts"][0]
    http = observations["T03"]
    t06 = observations["T06"]
    assert tls["verified"] and tls["peer"]["query_ids"]
    assert http["probes"][0]["hops"][0]["peer"]["resolution_id"]
    assert t06["source_execution_id"] == http["execution_id"]
    assert t06["findings"][0]["evidence_id"] in {entry["evidence_id"] for entry in t06["evidence"]}
    assert "secret" not in json.dumps(journal)
    assert "bytes_base64" not in json.dumps(journal)
    assert "certificate_subject" not in json.dumps(journal)
