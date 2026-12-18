"""Rescan the private BAT-003 cohort under ED-003, using a pinned ED-002 comparison."""

import argparse
import json
import os
import runpy
import subprocess
import sys
from collections import Counter
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile
from time import perf_counter
from uuid import UUID, uuid5

from compare_ed002 import (
    BASE,
    GUARD,
    ROOT,
    HistoricalRecords,
    comparison_revision,
    git,
    historical_source,
    preserve_matches,
    private_ledger,
)

from website_modernization.discovery.contracts import (
    BATCH_CAP,
    DISCOVERY_SCHEMA,
    OUTCOMES,
    REPORT_CAP,
    TOOL_VERSIONS,
    RunSettings,
)
from website_modernization.discovery.observations import checked_result, validate_rule_evidence
from website_modernization.discovery.qualification import evaluate, load_rules
from website_modernization.discovery.store import Store
from website_modernization.discovery.workflow import configuration
from website_modernization.models._json import strict_json
from website_modernization.models.technology import HTTPArtifactSource, TechnologyRequest
from website_modernization.network import registry
from website_modernization.supply.manual_importer import ImportFailure, read_input
from website_modernization.tools.technology_detector import TechnologyDetector

ED002 = "0c456096414a9394751601600404429aaac85695"
B_COUNTS = dict(zip(OUTCOMES, (5, 8, 7, 10, 0), strict=True))
CASE_COUNT = 30
B_ROW_CAP = 4 * REPORT_CAP
B_WORKER = """
import json, runpy, sys
from pathlib import Path
root, run, seeds, ledger, revision = sys.argv[1:]
sys.path[:0] = [root + "/src", root + "/evaluations"]
runpy.run_path(root + "/tests/offline/sitecustomize.py")
from compare_ed002 import compare
print(json.dumps(compare(Path(run), Path(seeds), Path(ledger), revision)))
"""


class SourceRecords(HistoricalRecords):
    def read_old_technology(self, ref):
        if ref["tool_id"] != "T06" or ref["tool_version"] != "0.1.0":
            raise ValueError("Unexpected Stage A technology reference.")
        # Stage B already verified the historical envelope. Adapt only the
        # internal Store locator; the original ref and bytes stay pinned to 0.1.0.
        raw = self.read_bytes(dict(ref, tool_version=TOOL_VERSIONS["T06"]), "tools")
        result = strict_json(raw, max_nodes=500_000, max_string=3 * 1024**2)
        if (
            result["tool_name"],
            result["tool_version"],
            result["schema_version"],
            result["execution_id"],
        ) != ("T06", "0.1.0", "1.0", ref["identity"]):
            raise ValueError("Unexpected historical technology envelope.")
        return result


def read_stage_b_row(stream):
    raw = stream.readline(B_ROW_CAP + 1)
    if len(raw) > B_ROW_CAP or not raw.endswith(b"\n"):
        raise ValueError("Missing or oversized Stage B record.")
    return strict_json(raw, max_nodes=500_000, max_string=3 * 1024**2)


def stage_b(run, source_input, ledger):
    git_dir = git("rev-parse", "--path-format=absolute", "--git-common-dir").decode().strip()
    paths = ("src", str(GUARD), "evaluations/compare_ed002.py")
    with historical_source(ED002, paths) as source, TemporaryFile() as output:
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "-c",
                B_WORKER,
                str(source),
                str(run),
                str(source_input),
                str(ledger),
                ED002,
            ],
            env=dict(os.environ, GIT_DIR=git_dir),
            stdout=output,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=180,
        )
        output.seek(0)
        raw = output.read(REPORT_CAP + 1)
        if len(raw) > REPORT_CAP:
            raise ValueError("Oversized Stage B summary.")
        summary = strict_json(raw, max_nodes=10_000, max_string=4096)
    if {
        outcome: sum(row[outcome] for row in summary["transitions"].values())
        for outcome in OUTCOMES
    } != B_COUNTS:
        raise ValueError("Stage B differs from the accepted comparison.")
    return summary


def finding_facts(data):
    return {
        (item["technology_id"], item["origin"]): (
            item["confidence"],
            tuple(item["versions"]),
            tuple(item["signature_ids"]),
        )
        for key in ("findings", "feature_signals")
        for item in data[key]
    }


def marker_facts(result, stable_artifacts):
    return {
        (
            item["subject"],
            item["details"]["artifact_id"],
            item["details"]["signature_id"],
            item["details"]["version"],
            item["details"]["tag_ordinal"],
        )
        for item in result["evidence"]
        if item["attribute"] == "technology.marker"
        and item["details"]["artifact_id"] in stable_artifacts
    }


def review_facts(qualification):
    return {
        (rule["rule_id"], row["scope"], row["origin"], row["reason"])
        for rule in qualification["rules"]
        for row in rule["scoped"]
        if row["review"]
    }


def rescan(results, old_technology):
    t03 = results.get("T03")
    if t03 is None or t03.data is None or not t03.data.artifacts:
        if old_technology and old_technology["data"] and old_technology["data"]["artifacts"]:
            raise ValueError("Historical assessments lack their original T03 capture.")
        return None
    if not isinstance(t03, HTTPArtifactSource) or not old_technology:
        raise ValueError("Expected historical technology and capture linkage.")
    result = TechnologyDetector().execute(TechnologyRequest(source=t03))
    checked = checked_result("T06", result.model_dump_json().encode())
    if (
        checked != result
        or result.data is None
        or result.data.input_execution_id != t03.execution_id
    ):
        raise ValueError("Derived technology result is incomplete or inconsistent.")
    results["T06"] = result
    return result.model_dump(mode="json")


def compare_artifacts(old, new, transitions, reasons, markers):
    if old is None or new is None:
        return
    before, after = old["data"], new["data"]
    if before is None:
        raise ValueError("Historical technology data is missing.")
    original = {item["artifact_id"]: item for item in before["artifacts"]}
    rescanned = {item["artifact_id"]: item for item in after["artifacts"]}
    if original.keys() != rescanned.keys():
        raise ValueError("Rescan did not account for every original artifact.")
    for identifier, item in original.items():
        revised = rescanned[identifier]
        keys = ("probe_id", "hop_id", "origin", "sha256", "observed_at", "truncated")
        if any(item[key] != revised[key] for key in keys):
            raise ValueError("Rescan changed source artifact attribution.")
        transitions[item["state"], revised["state"]] += 1
        reasons[
            item["reason"] or "none", revised["resource_guard"] or revised["reason"] or "none"
        ] += 1
    stable = {key for key, item in original.items() if item["state"] == "analyzed"}
    if marker_facts(old, stable) != marker_facts(new, stable):
        raise ValueError("A previously analyzed artifact changed marker evidence.")
    old_markers = {fact[:-1] for fact in marker_facts(old, original)}
    new_markers = {fact[:-1] for fact in marker_facts(new, original)}
    if not old_markers <= new_markers:
        raise ValueError("A historical technology marker was lost.")
    old_facts, new_facts = finding_facts(before), finding_facts(after)
    for technology, _ in new_facts.keys() - old_facts.keys():
        markers["new", technology] += 1
    for technology, _ in (
        key for key in old_facts.keys() & new_facts.keys() if old_facts[key] != new_facts[key]
    ):
        markers["updated", technology] += 1
    if old_facts.keys() - new_facts.keys():
        raise ValueError("A historical technology finding was lost.")


def predict(records, manifest, batch, config, derived_run, stream, ledger):
    transitions, artifacts, reasons, markers, rule_states, reviews, missing, diagnostics = (
        Counter() for _ in range(8)
    )
    rules = load_rules()
    for ref in batch["audits"]:
        row = read_stage_b_row(stream)
        audit = records.read(ref, "audits")
        if row["original_audit_ref"] != ref or row["original_audit"] != audit:
            raise ValueError("Stage B audit does not match the manifest reference.")
        before = row["derived_qualification"]
        identifier = UUID(audit["audit_id"])
        old = None
        results = {}
        for slot in audit["slots"]:
            tool, artifact = slot["tool_id"], slot["artifact"]
            if artifact is None:
                continue
            if tool == "T06":
                old = records.read_old_technology(artifact)
            else:
                results[tool] = checked_result(tool, records.read_bytes(artifact, "tools"))
        revised_technology = rescan(results, old)
        compare_artifacts(old, revised_technology, artifacts, reasons, markers)
        if revised_technology:
            for assessment in revised_technology["data"]["artifacts"]:
                for key in ("recovered_style_blocks", "oversized_values_omitted"):
                    diagnostics[key, assessment["state"]] += assessment[key]
        decision = evaluate(
            derived_run,
            uuid5(derived_run, str(identifier)),
            config,
            # Use the original audit decision time for qualification.
            datetime.fromisoformat(audit["finished_at"]),
            "valid",
            audit["hostname"],
            audit["registrable_domain"],
            results,
            rules,
            audit["slots"][4]["reason"],
        )
        validate_rule_evidence(decision, results)
        after = decision.model_dump(mode="json")
        preserve_matches(before, after)
        if not review_facts(before) <= review_facts(after):
            raise ValueError("A supported Stage B review signal was lost.")
        transitions[before["status"], after["status"]] += 1
        for left, right in zip(before["rules"], after["rules"], strict=True):
            rule_states[left["rule_id"], left["state"], right["state"]] += 1
            for side, rule in (("B", left), ("C", right)):
                for scope in rule["scoped"]:
                    if scope["review"]:
                        reviews[side, scope["reason"]] += 1
                    for reason in scope["missing"]:
                        missing[side, reason] += 1
        print(
            json.dumps(
                {
                    "local_case_id": row["local_case_id"],
                    "source_manifest_sha256": manifest["source_manifest_sha256"],
                    "original_audit_ref": ref,
                    "original_qualification_ref": row["original_qualification_ref"],
                    "original_tool_refs": [
                        slot["artifact"] for slot in audit["slots"] if slot["artifact"]
                    ],
                    "stage_b": before,
                    "stage_c": after,
                    "status_transition": [before["status"], after["status"]],
                    "new_review_reasons": sorted(
                        reason for *_, reason in review_facts(after) - review_facts(before)
                    ),
                    "stage_c_technology": revised_technology,
                    "adjudication": "pending_independent_review",
                }
            ),
            file=ledger,
        )
    if stream.read(1):
        raise ValueError("Unexpected additional Stage B records.")
    if {state: sum(transitions[state, end] for end in OUTCOMES) for state in OUTCOMES} != B_COUNTS:
        raise ValueError("Incomplete Stage B denominator.")
    return {
        "transitions": {old: {new: transitions[old, new] for new in OUTCOMES} for old in OUTCOMES},
        "artifact_transitions": sorted((*key, count) for key, count in artifacts.items()),
        "artifact_reasons": [(*key, count) for key, count in sorted(reasons.items())],
        "finding_changes": sorted((*key, count) for key, count in markers.items()),
        "recovery_diagnostics": sorted(
            (*key, count) for key, count in diagnostics.items() if count
        ),
        "rule_states": sorted((*key, count) for key, count in rule_states.items()),
        "review_reasons": sorted((*key, count) for key, count in reviews.items()),
        "missing_reasons": sorted((*key, count) for key, count in missing.items()),
    }


def compare(run, input_path, ledger_path, revision):
    if ledger_path.resolve().is_relative_to(run.resolve()):
        raise ValueError("The derived ledger must be outside the original run.")
    raw_input = read_input(input_path)
    with Store.open(run) as store, TemporaryDirectory(prefix="bat003-stage-b-") as space:
        raw = store._read(store.fd, "run.json", BATCH_CAP)
        digest = sha256(raw).hexdigest()
        manifest = strict_json(raw, max_nodes=10_000, max_string=4096)
        b_path = Path(space) / "stage-b.jsonl"
        baseline = stage_b(run, input_path, b_path)
        began = perf_counter()
        records = SourceRecords(store, raw)
        batch = records.read(manifest["batch"], "batch")
        with b_path.open("rb") as stream:
            stage_b_header = read_stage_b_row(stream)
            b_config = stage_b_header["comparison_config"]
            if (
                stage_b_header["historical_reader"] != BASE
                or stage_b_header["source_manifest_sha256"] != digest
                or stage_b_header["source_manifest"] != manifest
                or stage_b_header["comparison_revision"] != ED002
                or (DISCOVERY_SCHEMA, b_config["schema_version"]) != ("1.4", "1.3")
                or len(batch["audits"]) != CASE_COUNT
            ):
                raise ValueError("Stage B provenance differs from the selected source.")
            settings = RunSettings.model_validate_json(
                json.dumps(dict(b_config["settings"], schema_version=DISCOVERY_SCHEMA))
            )
            config = configuration(raw_input, settings, registry.load_manifest())
            c_config = config.model_dump(mode="json")
            changed = {"schema_version", "tool_versions", "config_sha256", "settings"}
            if (
                any(b_config[key] != c_config[key] for key in b_config.keys() - changed)
                or dict(b_config["tool_versions"], T06="0.1.1") != c_config["tool_versions"]
                or b_config["tool_versions"]["T06"] != "0.1.0"
            ):
                raise ValueError("Unexpected Stage C configuration change.")
            derived_run = uuid5(UUID(stage_b_header["derived_run_id"]), c_config["config_sha256"])
            context = {
                **stage_b_header,
                "stage_c_revision": revision,
                "stage_c_config": c_config,
                "stage_c_derived_run_id": str(derived_run),
            }
            with private_ledger(ledger_path) as ledger:
                print(json.dumps(context), file=ledger)
                result = predict(records, context, batch, config, derived_run, stream, ledger)
                if sum(count for _, _, count in result["artifact_transitions"]) != 110:
                    raise ValueError("Incomplete historical artifact denominator.")
    return {
        "stage_a_to_b": baseline,
        "stage_b_to_c": result,
        "stage_c_seconds": perf_counter() - began,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--historical-run", type=Path, required=True)
    parser.add_argument("--source-input", type=Path, required=True)
    parser.add_argument("--ledger", type=Path, required=True)
    args = parser.parse_args()
    runpy.run_path(str(ROOT / GUARD))
    try:
        revision = comparison_revision("evaluations/compare_ed003.py")
        result = compare(args.historical_run, args.source_input, args.ledger, revision)
    except (
        ValueError,
        KeyError,
        TypeError,
        OSError,
        ImportFailure,
        subprocess.SubprocessError,
    ) as err:
        sys.exit(f"BAT-003 Stage C comparison failed ({type(err).__name__}).")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
