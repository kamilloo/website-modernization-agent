"""Generate verified evaluation predictions from private original artifacts."""

import json
from collections.abc import Callable
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field

from .discovery.contracts import DISCOVERY_SCHEMA, TOOL_CAPS, TOOL_VERSIONS, AuditReport, ToolID
from .discovery.observations import Result, checked_result, evidence_reference
from .discovery.qualification import RULES_SHA256
from .discovery.replay import validate_run
from .discovery.store import Store
from .evaluation import (
    MAX_CASES,
    MAX_DATASET,
    MAX_FILE,
    Digest,
    File,
    Key,
    Manifest,
    Model,
    Prediction,
    Scalar,
    _artifact,
    _assess,
    _decode,
    _read,
)
from .models._json import strict_json
from .models.evidence import EvidenceType
from .models.http import HTTPHop
from .models.signatures import SIGNATURE_SHA256
from .models.technology import HTTPArtifactSource, TechnologyRequest, TechnologyToolResult
from .models.tls import TLSAttempt, TLSResult
from .network.policy import CONFIG_VERSION, POLICY_VERSION
from .network.registry import MANIFEST_SHA256
from .network.transport import trust_bundle
from .pilot import implementation_sha256
from .tools._offline_psl import PSL_SHA256
from .tools.technology_detector import TechnologyDetector

type AuditSelection = tuple[AuditReport, dict[ToolID, Result]]


class Capture(Model):
    kind: Literal["capture"]
    result: File


class DiscoveryRun(Model):
    kind: Literal["discovery"]
    run_id: UUID
    audit_id: UUID
    manifest_sha256: Digest


class Sources(Model):
    manifest_sha256: Digest
    cases: Annotated[dict[Key, Capture | DiscoveryRun], Field(max_length=MAX_CASES)]


def policy_pins() -> str:
    pins = {
        "implementation": implementation_sha256(),
        "schema": DISCOVERY_SCHEMA,
        "tools": TOOL_VERSIONS,
        "policy": POLICY_VERSION,
        "config": CONFIG_VERSION,
        "psl": PSL_SHA256,
        "rules": RULES_SHA256,
        "registry": MANIFEST_SHA256,
        "signatures": SIGNATURE_SHA256,
        "trust": trust_bundle()[2],
    }
    return sha256(json.dumps(pins, sort_keys=True).encode()).hexdigest()


def _result(tool: ToolID, raw: bytes) -> Result:
    if len(raw) > TOOL_CAPS[tool]:
        raise ValueError("Evaluation tool artifact exceeds its bound.")
    doc = strict_json(raw, max_nodes=500_000, max_string=3 * 1024 * 1024)
    if not {"tool_name", "tool_version", "schema_version", "execution_id"} <= doc.keys():
        raise ValueError("Missing original tool identity.")
    return checked_result(tool, raw)


def _technology_semantics(result: TechnologyToolResult) -> object:
    data = result.data
    if data is None:
        return None
    return (
        data.model_dump(
            exclude={
                "findings": {"__all__": {"evidence_id", "observation_ids"}},
                "feature_signals": {"__all__": {"evidence_id", "observation_ids"}},
            }
        ),
        sorted(
            json.dumps(
                item.model_dump(mode="json", exclude={"evidence_id", "supporting_evidence_ids"}),
                sort_keys=True,
            )
            for item in result.evidence
        ),
    )


def _validate_trust(results: dict[ToolID, Result]) -> None:
    _, version, digest = trust_bundle()
    for result in results.values():
        data = result.data
        observations: list[HTTPHop | TLSAttempt] = []
        if isinstance(result, HTTPArtifactSource) and result.data is not None:
            observations.extend(hop for probe in result.data.probes for hop in probe.hops)
        elif isinstance(data, TLSResult):
            observations.extend(
                attempt
                for probe in data.probes
                for attempt in (probe.verified_attempt, probe.diagnostic_attempt)
                if attempt is not None
            )
        if any(
            item.trust_store_sha256 is not None
            and (item.trust_store_version, item.trust_store_sha256) != (version, digest)
            for item in observations
        ):
            raise ValueError("Original web result has a different pinned trust bundle.")


def _technology(source: Result, original: Result) -> TechnologyToolResult:
    if not isinstance(source, HTTPArtifactSource) or not isinstance(original, TechnologyToolResult):
        raise ValueError("Expected original T03 and T06 tool artifacts.")
    if (
        source.data is None
        or original.data is None
        or not source.data.artifacts
        or original.data.input_execution_id != source.execution_id
    ):
        raise ValueError("T06 source execution mismatch or unavailable observations.")
    repeated = TechnologyDetector().execute(TechnologyRequest(source=source, timeout=60.0))
    if repeated.status != original.status or _technology_semantics(
        repeated
    ) != _technology_semantics(original):
        raise ValueError("T06 observations do not reproduce from the original capture.")
    return original


def _facts(results: dict[ToolID, Result]) -> tuple[dict[str, Scalar], dict[str, object]]:
    facts: dict[str, Scalar] = {}
    refs: dict[str, object] = {}
    for tool, result in results.items():
        seen: dict[str, int] = {}
        for item in result.evidence:
            attribute = item.attribute
            if (
                len(attribute) > 90
                or not attribute.isascii()
                or not all(char.isalnum() or char in "_.-" for char in attribute)
            ):
                continue
            ordinal = seen.get(attribute, 0) + 1
            seen[attribute] = ordinal
            if item.evidence_type != EvidenceType.UNKNOWN and isinstance(
                item.value, (str, bool, int, float)
            ):
                key = f"{tool}:{attribute}.{ordinal}"
                facts[key] = item.value
                refs[key] = evidence_reference(result.execution_id, item).model_dump(mode="json")
    return facts, refs


def _capture_prediction(raw: bytes, result_raw: bytes) -> tuple[Prediction, dict[str, object]]:
    source = _result("T03", raw)
    _validate_trust({"T03": source})
    original = _technology(source, _result("T06", result_raw))
    assert original.data is not None
    findings = original.data.findings + original.data.feature_signals
    facts, refs = _facts({"T03": source, "T06": original})
    analyzed = any(item.state == "analyzed" for item in original.data.artifacts)
    if analyzed:
        facts["T06:analyzed_capture"] = True
    prediction = Prediction(
        input_sha256=sha256(raw).hexdigest(),
        facts=facts,
        completed=frozenset(facts),
        technology=frozenset(item.technology_id for item in original.data.findings),
        qualification=None,
        decisive=len(findings),
        referenced=len(findings),
        unknown=sum(item.state != "analyzed" for item in original.data.artifacts),
    )
    return prediction, {
        "source_execution_id": str(source.execution_id),
        "source_sha256": prediction.input_sha256,
        "result_execution_id": str(original.execution_id),
        "result_sha256": sha256(result_raw).hexdigest(),
        "versions": {"T03": source.tool_version, "T06": original.tool_version},
        "capture_assessments": [item.model_dump(mode="json") for item in original.data.artifacts],
        "fact_references": refs,
        "finding_references": [
            item.model_dump(
                mode="json", include={"evidence_id", "observation_ids", "technology_id"}
            )
            for item in findings
        ],
    }


def _run_prediction(
    root: Path, raw: bytes, entry: DiscoveryRun, account_bytes: Callable[[int], None]
) -> tuple[Prediction, dict[str, object]]:
    selected: AuditSelection | None = None

    def observe(audit: AuditReport, results: dict[ToolID, Result]) -> None:
        nonlocal selected
        if audit.audit_id == entry.audit_id:
            selected = audit, results

    input_hash = sha256(raw).hexdigest()
    with Store.open(root / str(entry.run_id)) as store:
        manifest = store.load_manifest(entry.manifest_sha256)
        if (
            manifest.run_id != entry.run_id
            or manifest.batch is None
            or manifest.config.input_sha256 != input_hash
            or manifest.config.input_bytes != len(raw)
        ):
            raise ValueError("Discovery replay input or run identity mismatch.")
        decisions = validate_run(
            store, manifest, manifest.batch, observe=observe, account_bytes=account_bytes
        )
    if selected is None or entry.audit_id not in decisions:
        raise ValueError("Evaluation audit does not exist in the validated run.")
    audit, results = selected
    _validate_trust(results)
    technology = results.get("T06")
    if isinstance(technology, TechnologyToolResult) and technology.data is not None:
        source = results.get("T03")
        if source is None:
            raise ValueError("T06 replay source is missing.")
        _technology(source, technology)
    qualification = decisions[entry.audit_id]
    scopes = [scope for rule in qualification.rules for scope in rule.scoped]
    decisive = [
        scope for scope in scopes if scope.review or scope.state in {"matched", "not_matched"}
    ]
    facts, refs = _facts(results)
    prediction = Prediction(
        input_sha256=input_hash,
        facts=facts,
        completed=frozenset(facts),
        technology=frozenset(item.technology_id for item in technology.data.findings)
        if isinstance(technology, TechnologyToolResult) and technology.data is not None
        else frozenset(),
        qualification=qualification.status,
        decisive=len(decisive),
        referenced=sum(bool(scope.evidence) for scope in decisive),
        unknown=sum(scope.state == "unknown" for scope in scopes),
    )
    return prediction, {
        "run_id": str(entry.run_id),
        "audit_id": str(entry.audit_id),
        "run_manifest_sha256": entry.manifest_sha256,
        "run_config_sha256": manifest.config.config_sha256,
        "qualification": audit.qualification.model_dump(mode="json"),
        "tools": [slot.artifact.model_dump(mode="json") for slot in audit.slots if slot.artifact],
        "fact_references": refs,
        "rule_references": [
            ref.model_dump(mode="json") for scope in scopes for ref in scope.evidence
        ],
    }


def assess_verified(
    root: Path, expected_manifest_sha256: str, expected_sources_sha256: str
) -> dict[str, object]:
    """Evaluate validated artifacts; the reviewer separately pins the source index bytes."""
    provenance: dict[str, object] = {}

    def source(fd: int, manifest: Manifest) -> dict[str, Prediction]:
        raw = _read(fd, "verified-sources.json", MAX_FILE)
        if sha256(raw).hexdigest() != expected_sources_sha256:
            raise ValueError("Evaluation source index integrity mismatch.")
        sources = _decode(raw, Sources)
        if (
            sources.manifest_sha256 != expected_manifest_sha256
            or manifest.policy_pins != policy_pins()
        ):
            raise ValueError("Unsupported evaluation policy pins or source index.")
        cases = {case.case_id: case for case in manifest.cases}
        if (
            not sources.cases.keys() <= cases.keys()
            or len(cases) != len(manifest.cases)
            or sum(case.input.bytes + case.label.bytes for case in manifest.cases)
            + sum(
                entry.result.bytes for entry in sources.cases.values() if isinstance(entry, Capture)
            )
            > MAX_DATASET
        ):
            raise ValueError("Evaluation source index membership or storage limit exceeded.")
        consumed = sum(case.input.bytes + case.label.bytes for case in manifest.cases)

        def account_bytes(size: int) -> None:
            nonlocal consumed
            consumed += size
            if consumed > MAX_DATASET:
                raise ValueError("Verified artifact read budget exhausted.")

        predictions = {}
        for case_id, entry in sorted(sources.cases.items()):
            original = _artifact(fd, cases[case_id].input)
            if isinstance(entry, Capture) and manifest.dataset == "M08-D02":
                account_bytes(entry.result.bytes)
                prediction, details = _capture_prediction(
                    original, _artifact(fd, entry.result, limit=TOOL_CAPS["T06"])
                )
            elif isinstance(entry, DiscoveryRun) and manifest.dataset == "M08-D03":
                if cases[case_id].audit_id != entry.audit_id:
                    raise ValueError("Discovery audit selection differs from the frozen case.")
                prediction, details = _run_prediction(root, original, entry, account_bytes)
            else:
                raise ValueError("Evaluation source kind does not match the dataset.")
            provenance[case_id] = details
            predictions[case_id] = prediction
        return predictions

    result = _assess(
        root,
        expected_manifest_sha256,
        source,
        "verified_artifacts",
        per_case_technology_reference=True,
    )
    result.update(
        policy_pins=policy_pins(), sources_sha256=expected_sources_sha256, provenance=provenance
    )
    return result
