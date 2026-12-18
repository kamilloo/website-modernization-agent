"""Run BAT-003 A/B offline with the separately pinned historical and current readers."""

import argparse
import json
import os
import sys
from base64 import b64decode, b64encode
from collections import Counter
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from time import perf_counter
from uuid import UUID, uuid5

import sitecustomize  # noqa: F401  # Use tests/offline on PYTHONPATH in both processes.

from website_modernization.discovery.contracts import (
    DISCOVERY_SCHEMA,
    OUTCOMES,
    AuditReport,
    BatchReport,
)
from website_modernization.discovery.observations import checked_result, validate_rule_evidence
from website_modernization.discovery.qualification import RULES_SHA256, evaluate, load_rules
from website_modernization.discovery.replay import validate_run
from website_modernization.discovery.store import Store

BASE = "c0d4de71a9ecdcc1ba306c538ee14ce2a4382d05"
OLD_RULES = "f99e01a0deda02d7ff98316c69ea4075f67e12eab3cd61aaf2e8a76d3b32349e"
EXPECTED = dict(zip(OUTCOMES, (0,) * len(OUTCOMES), strict=True))
EXPECTED.update(CANDIDATE=5, REQUIRES_REVIEW=8, NOT_QUALIFIED=2, INSUFFICIENT_DATA=15)


def emit(run, stream):
    began = perf_counter()
    if (DISCOVERY_SCHEMA, RULES_SHA256) != ("1.2", OLD_RULES):
        raise ValueError("Stage A requires the pinned historical reader.")
    with Store.open(run) as store:
        manifest = store.load_manifest()
        if manifest.batch is None or run.name != str(manifest.run_id):
            raise ValueError("Expected the complete historical run.")
        decisions = validate_run(store, manifest, manifest.batch)
        batch = BatchReport.model_validate_json(store.read(manifest.batch))
        if (
            batch.input_records != 30
            or batch.unique_valid != 30
            or batch.outcomes != EXPECTED
            or len(batch.candidates) != 5
            or batch.registry_request_count != 0
            or batch.registry_reserved_transactions != 0
            or batch.dispositions.get("reused_audit", 0) != 0
        ):
            raise ValueError("Historical run does not reconcile with the BAT-002 acceptance.")
        print(
            json.dumps(
                {
                    "source_reader": BASE,
                    "manifest": manifest.model_dump(mode="json"),
                    "replay_seconds": perf_counter() - began,
                }
            ),
            file=stream,
        )
        for ref in batch.audits:
            audit = AuditReport.model_validate_json(store.read(ref))
            if audit.processing_issues:
                raise ValueError("BAT-003 does not compare incomplete publication recovery.")
            tools = {
                slot.tool_id: b64encode(store.read(slot.artifact)).decode("ascii")
                for slot in audit.slots
                if slot.artifact
            }
            print(
                json.dumps(
                    {
                        "audit": audit.model_dump(mode="json"),
                        "qualification": decisions[audit.audit_id].model_dump(mode="json"),
                        "tools": tools,
                    }
                ),
                file=stream,
            )


def opportunity_facts(rule):
    return {
        (
            row["scope"],
            row["reason"],
            row["opportunity"],
            tuple(
                tuple((key, value) for key, value in ref.items() if key != "schema_version")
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


def compare(stream, input_path, ledger, source_revision):
    from website_modernization.discovery.contracts import RunSettings
    from website_modernization.discovery.workflow import configuration
    from website_modernization.network import registry

    began = perf_counter()
    source = json.loads(next(stream))
    manifest = source["manifest"]
    old_config = manifest["config"]
    if (
        source["source_reader"] != BASE
        or manifest["schema_version"] != "1.2"
        or old_config["rules_version"] != "1.1"
        or old_config["rules_sha256"] != OLD_RULES
        or (DISCOVERY_SCHEMA, load_rules().version) != ("1.3", "1.2")
    ):
        raise ValueError("Unexpected comparison policy pins.")
    # Construct a distinct configuration from the matching source input and settings.
    raw_input = input_path.read_bytes()
    settings_payload = {
        key: value for key, value in old_config["settings"].items() if key != "schema_version"
    }
    settings = RunSettings.model_validate_json(json.dumps(settings_payload))
    config = configuration(raw_input, settings, registry.load_manifest())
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

    transitions, rule_changes, review_changes, missing_changes = (Counter() for _ in range(4))
    artifacts, canonical = Counter(), Counter()
    seen = set()
    derived_run = uuid5(UUID(manifest["run_id"]), f"BAT-003/ED-002/{RULES_SHA256}")
    context = {
        "source_manifest": manifest,
        "historical_reader": BASE,
        "comparison_revision": source_revision,
        "comparison_config": new_config,
        "derived_run_id": str(derived_run),
    }
    print(json.dumps(context), file=ledger)
    rules = load_rules()
    for line in stream:
        item = json.loads(line)
        audit, old = item["audit"], item["qualification"]
        identifier = UUID(audit["audit_id"])
        if (
            identifier in seen
            or len(seen) == 30
            or (old["run_id"], old["audit_id"], old["config_sha256"], old["rules_sha256"])
            != (manifest["run_id"], audit["audit_id"], old_config["config_sha256"], OLD_RULES)
        ):
            raise ValueError("Unexpected source audit provenance.")
        seen.add(identifier)
        results = {}
        for slot in audit["slots"]:
            if ref := slot["artifact"]:
                tool = slot["tool_id"]
                raw = b64decode(item["tools"][tool], validate=True)
                if (len(raw), sha256(raw).hexdigest()) != (ref["bytes"], ref["sha256"]):
                    raise ValueError("Original tool artifact integrity mismatch.")
                result = checked_result(tool, raw)
                if str(result.execution_id) != ref["identity"]:
                    raise ValueError("Original tool execution reference mismatch.")
                results[tool] = result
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
        "stage_a_seconds": source["replay_seconds"],
        "stage_b_seconds": perf_counter() - began,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--historical-run", type=Path)
    parser.add_argument("--source-input", type=Path)
    parser.add_argument("--ledger", type=Path)
    parser.add_argument("--revision")
    args = parser.parse_args()
    if args.historical_run:
        emit(args.historical_run, sys.stdout)
    elif args.source_input and args.ledger and args.revision:
        descriptor = os.open(args.ledger, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as ledger:
            aggregate = compare(sys.stdin, args.source_input, ledger, args.revision)
        print(json.dumps(aggregate, indent=2))
    else:
        parser.error("Provide the historical run or the source input, private ledger and revision.")


if __name__ == "__main__":
    main()
