"""Compare pinned BAT-003 A/B offline from one private historical artifact tree."""

import argparse
import json
import os
import runpy
import subprocess
import sys
import tarfile
from collections import Counter
from contextlib import contextmanager
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from re import fullmatch
from tempfile import TemporaryDirectory, TemporaryFile
from time import perf_counter
from uuid import UUID, uuid4, uuid5

import website_modernization
from website_modernization.discovery.contracts import (
    BATCH_CAP,
    DISCOVERY_SCHEMA,
    OUTCOMES,
    RUN_CAP,
    ArtifactRef,
    BatchReport,
    RunSettings,
)
from website_modernization.discovery.observations import checked_result, validate_rule_evidence
from website_modernization.discovery.qualification import RULES_SHA256, evaluate, load_rules
from website_modernization.discovery.replay import validate_run
from website_modernization.discovery.store import Store, directory
from website_modernization.discovery.workflow import configuration
from website_modernization.models._json import strict_json
from website_modernization.network import registry
from website_modernization.supply.manual_importer import ImportFailure, read_input

BASE = "c0d4de71a9ecdcc1ba306c538ee14ce2a4382d05"
OLD_RULES = "f99e01a0deda02d7ff98316c69ea4075f67e12eab3cd61aaf2e8a76d3b32349e"
EXPECTED = dict.fromkeys(OUTCOMES, 0)
EXPECTED.update(CANDIDATE=5, REQUIRES_REVIEW=8, NOT_QUALIFIED=2, INSUFFICIENT_DATA=15)
ROOT = Path(__file__).resolve().parents[1]
GUARD = Path("tests/offline/sitecustomize.py")
RECEIPT_CAP = 1024
CHECKOUT_PATHS = ("src", "evaluations/compare_ed002.py", str(GUARD))
BOOTSTRAP = (
    "import runpy, sys; "
    "root, script, *args = sys.argv[1:]; "
    "sys.path.insert(0, root + '/src'); "
    "runpy.run_path(root + '/tests/offline/sitecustomize.py'); "
    "sys.argv = [script, *args]; runpy.run_path(script, run_name='__main__')"
)


def git(*args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(ROOT), *args], stderr=subprocess.DEVNULL
    )


def comparison_revision(*extra_paths):
    if Path(
        website_modernization.__file__
    ).resolve().parent != ROOT / "src/website_modernization" or git(
        "status", "--porcelain", "--untracked-files=all", "--", *CHECKOUT_PATHS, *extra_paths
    ):
        raise ValueError("Comparison requires committed sources from the current checkout.")
    if extra_paths:
        try:
            git("ls-files", "--error-unmatch", "--", *extra_paths)
        except subprocess.CalledProcessError:
            raise ValueError(
                "Comparison requires committed sources from the current checkout."
            ) from None
    return git("rev-parse", "HEAD").decode("ascii").strip()


@contextmanager
def historical_source(revision=BASE, paths=("src", str(GUARD))):
    with TemporaryDirectory(prefix="bat003-reader-") as directory_name, TemporaryFile() as archive:
        subprocess.run(
            ["git", "--no-replace-objects", "-C", str(ROOT), "archive", revision, *paths],
            stdout=archive,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=30,
        )
        archive.seek(0)
        with tarfile.open(fileobj=archive) as source:
            source.extractall(directory_name, filter="data")
        yield Path(directory_name)


def historical_replay(run, expected_sha256):
    """Run only in the historical interpreter."""
    began = perf_counter()
    if (DISCOVERY_SCHEMA, RULES_SHA256) != ("1.2", OLD_RULES):
        raise ValueError("Stage A requires the pinned historical reader.")
    with Store.open(run) as store:
        manifest = store.load_manifest(expected_sha256=expected_sha256)
        if manifest.batch is None or run.name != str(manifest.run_id):
            raise ValueError("Expected the complete historical run.")
        batch = BatchReport.model_validate_json(store.read(manifest.batch))
        if (
            len(batch.audits) > 30
            or batch.registry_request_count != 0
            or batch.registry_reserved_transactions != 0
        ):
            raise ValueError("Historical run is outside the comparison scope.")
        validate_run(store, manifest, manifest.batch)
    return {
        "source_manifest_sha256": expected_sha256,
        "replay_seconds": perf_counter() - began,
    }


def read_receipt(stream, manifest_sha256):
    raw = stream.read(RECEIPT_CAP + 1)
    if len(raw) > RECEIPT_CAP or not raw.endswith(b"\n") or raw.count(b"\n") != 1:
        raise ValueError("Historical replay receipt is missing, truncated or oversized.")
    receipt = strict_json(raw, max_nodes=5, max_string=128)
    if (
        receipt.keys() != {"source_manifest_sha256", "replay_seconds"}
        or receipt["source_manifest_sha256"] != manifest_sha256
        or type(receipt["replay_seconds"]) not in {int, float}
        or not 0 <= receipt["replay_seconds"] <= 120
    ):
        raise ValueError("Historical replay receipt does not identify this source.")
    return receipt


def verify_historical(run, manifest_sha256):
    # Only a small receipt crosses the process boundary. Source records stay in the
    # original Store. The child has no operator-supplied code or receipt input.
    with historical_source() as source, TemporaryFile() as receipt:
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "-c",
                BOOTSTRAP,
                str(source),
                str(Path(__file__)),
                "--historical-run",
                str(run),
                "--verify-manifest",
                manifest_sha256,
            ],
            stdout=receipt,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=120,
        )
        receipt.seek(0)
        return read_receipt(receipt, manifest_sha256)


class HistoricalRecords:
    """Read the exact bytes that the historical reader validated, within Store limits."""

    def __init__(self, store, manifest_bytes):
        self.store = store
        self.bytes = len(manifest_bytes)

    def read_bytes(self, reference, kind):
        if reference["schema_version"] != "1.2" or reference["kind"] != kind:
            raise ValueError("Unexpected historical artifact reference.")
        # Adapt only the reference used to address Store.read. The original
        # records and their serialized version pins remain intact.
        ref = ArtifactRef.model_validate_json(
            json.dumps(dict(reference, schema_version=DISCOVERY_SCHEMA))
        )
        self.bytes += ref.bytes
        if self.bytes > RUN_CAP:
            raise ValueError("Historical source exceeds the aggregate run limit.")
        return self.store.read(ref)

    def read(self, reference, kind):
        return strict_json(
            self.read_bytes(reference, kind), max_nodes=500_000, max_string=3 * 1024**2
        )


@contextmanager
def private_ledger(path):
    with directory(path.parent) as parent:
        temporary = ".bat003-" + uuid4().hex
        descriptor = os.open(
            temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as ledger:
                yield ledger
                ledger.flush()
                os.fsync(ledger.fileno())
            os.link(
                temporary, path.name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False
            )
        finally:
            os.unlink(temporary, dir_fd=parent)


def opportunity_facts(rule):
    return {
        (
            row["scope"],
            row["reason"],
            row["opportunity"],
            tuple(
                tuple(sorted((key, value) for key, value in ref.items() if key != "schema_version"))
                for ref in row["evidence"]
            ),
        )
        for row in rule["scoped"]
        if row["state"] == "matched" and row["opportunity"]
    }


def preserve_matches(old, derived):
    for before, after in zip(old["rules"], derived["rules"], strict=True):
        if not opportunity_facts(before) <= opportunity_facts(after):
            raise ValueError("A historical opportunity or its evidence changed.")


def compare(run, input_path, ledger_path, source_revision):
    config_input = read_input(input_path)
    with Store.open(run) as store:
        raw = store._read(store.fd, "run.json", BATCH_CAP)
        manifest_sha256 = sha256(raw).hexdigest()
        manifest = strict_json(raw, max_nodes=10_000, max_string=4096)
        receipt = verify_historical(run, manifest_sha256)
        began = perf_counter()
        old_config = manifest["config"]
        rules = load_rules()
        if (
            manifest["schema_version"] != "1.2"
            or old_config["schema_version"] != "1.2"
            or old_config["rules_version"] != "1.1"
            or old_config["rules_sha256"] != OLD_RULES
            or (DISCOVERY_SCHEMA, rules.version) != ("1.3", "1.2")
        ):
            raise ValueError("Unexpected comparison policy pins.")
        settings_payload = dict(old_config["settings"], schema_version=DISCOVERY_SCHEMA)
        settings = RunSettings.model_validate_json(json.dumps(settings_payload))
        config = configuration(config_input, settings, registry.load_manifest())
        new_config = config.model_dump(mode="json")
        changed = {
            "schema_version",
            "rules_version",
            "rules_sha256",
            "config_sha256",
            "settings",
            "environment",
        }
        if any(old_config[key] != new_config[key] for key in old_config.keys() - changed):
            raise ValueError("Comparison requires identical input and unchanged observation pins.")
        records = HistoricalRecords(store, raw)
        batch = records.read(manifest["batch"], "batch")
        expected_count = sum(EXPECTED.values())
        if (
            not 0 < expected_count <= 30
            or len(batch["audits"]) != expected_count
            or batch["input_records"] != expected_count
            or batch["unique_valid"] != expected_count
            or batch["outcomes"] != EXPECTED
            or len(batch["candidates"]) != EXPECTED["CANDIDATE"]
            or batch["dispositions"].get("reused_audit", 0) != 0
        ):
            raise ValueError("Historical run does not reconcile with the BAT-002 acceptance.")
        derived_run = uuid5(
            UUID(manifest["run_id"]), f"BAT-003/ED-002/{manifest_sha256}/{RULES_SHA256}"
        )
        with private_ledger(ledger_path) as ledger:
            context = {
                "source_manifest": manifest,
                "source_manifest_sha256": manifest_sha256,
                "historical_reader": BASE,
                "comparison_revision": source_revision,
                "comparison_config": new_config,
                "derived_run_id": str(derived_run),
            }
            print(json.dumps(context), file=ledger)
            aggregate = predict(records, batch, config, rules, derived_run, ledger)
        return {
            **aggregate,
            "stage_a_seconds": receipt["replay_seconds"],
            "stage_b_seconds": perf_counter() - began,
        }


def predict(records, batch, config, rules, derived_run, ledger):
    qualification_refs = {ref["identity"]: ref for ref in batch["qualifications"]}
    transitions, rule_changes, review_changes, missing_changes = (Counter() for _ in range(4))
    artifacts, canonical = Counter(), Counter()
    seen = set()
    for audit_ref in batch["audits"]:
        audit = records.read(audit_ref, "audits")
        identifier = UUID(audit["audit_id"])
        if identifier in seen or audit["processing_issues"]:
            raise ValueError("Unexpected or unsupported source audit.")
        seen.add(identifier)
        qualification_ref = qualification_refs[str(identifier)]
        if audit["qualification"] != qualification_ref:
            raise ValueError("Historical qualification membership does not reconcile.")
        old = records.read(qualification_ref, "qualifications")
        results = {
            slot["tool_id"]: checked_result(
                slot["tool_id"], records.read_bytes(slot["artifact"], "tools")
            )
            for slot in audit["slots"]
            if slot["artifact"]
        }
        revised = evaluate(
            derived_run,
            uuid5(derived_run, str(identifier)),
            config,
            datetime.fromisoformat(old["evaluated_at"]),
            "valid",
            audit["hostname"],
            audit["registrable_domain"],
            results,
            rules,
            audit["slots"][4]["reason"],
        )
        validate_rule_evidence(revised, results)
        new = revised.model_dump(mode="json")
        preserve_matches(old, new)
        transitions[old["status"], new["status"]] += 1
        for before, after in zip(old["rules"], new["rules"], strict=True):
            rule_changes[before["rule_id"], before["state"], after["state"]] += 1
            for label, ruleset in (("A", before), ("B", after)):
                for row in ruleset["scoped"]:
                    if row["review"]:
                        review_changes[label, row["reason"]] += 1
                    for reason in row["missing"]:
                        missing_changes[label, reason] += 1
        t06 = results.get("T06")
        if t06 and t06.data:
            artifacts.update(assessment.state for assessment in t06.data.artifacts)
        if any(
            row["reason"] == "verified_canonical_https_redirect"
            for row in new["rules"][2]["scoped"]
        ):
            t03, t04 = results["T03"], results["T04"]
            coverage = (
                "complete"
                if t03.data.inventory_complete and t04.data.inventory_complete
                else "partial"
            )
            canonical[coverage, old["status"], new["status"]] += 1
        print(
            json.dumps(
                {
                    "local_case_id": str(uuid5(derived_run, f"case/{identifier}")),
                    "original_audit_ref": audit_ref,
                    "original_qualification_ref": qualification_ref,
                    "original_audit": audit,
                    "original_qualification": old,
                    "derived_qualification": new,
                    "status_transition": [old["status"], new["status"]],
                    "adjudication": "pending_independent_review",
                    "reviewer": None,
                }
            ),
            file=ledger,
        )

    old_counts = {
        outcome: sum(transitions[outcome, new] for new in OUTCOMES) for outcome in OUTCOMES
    }
    if old_counts != EXPECTED:
        raise ValueError("Stage B did not account for the complete original denominator.")
    return {
        "transitions": {old: {new: transitions[old, new] for new in OUTCOMES} for old in OUTCOMES},
        "rule_states": sorted((*key, count) for key, count in rule_changes.items()),
        "review_reasons": sorted((*key, count) for key, count in review_changes.items()),
        "missing_reasons": sorted((*key, count) for key, count in missing_changes.items()),
        "canonical": sorted((*key, count) for key, count in canonical.items()),
        "t06_artifact_states": dict(artifacts),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--historical-run", type=Path, required=True)
    parser.add_argument("--source-input", type=Path)
    parser.add_argument("--ledger", type=Path)
    parser.add_argument("--verify-manifest", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        if args.verify_manifest and fullmatch(r"[a-f0-9]{64}", args.verify_manifest):
            result = historical_replay(args.historical_run, args.verify_manifest)
        elif args.source_input and args.ledger and args.verify_manifest is None:
            runpy.run_path(str(ROOT / GUARD))
            result = compare(
                args.historical_run, args.source_input, args.ledger, comparison_revision()
            )
        else:
            parser.error("Provide the original source input and a new private ledger path.")
    except (
        ValueError,
        KeyError,
        TypeError,
        OSError,
        ImportFailure,
        subprocess.SubprocessError,
    ) as err:
        # Keep artifact identities and data out of CLI diagnostics.
        sys.exit(f"BAT-003 comparison failed ({type(err).__name__}).")
    print(json.dumps(result, indent=None if args.verify_manifest else 2))


if __name__ == "__main__":
    main()
