"""Offline evaluation of frozen, operator-supplied cases and predictions."""

import os
import stat
from collections import Counter
from collections.abc import Callable
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from .discovery.contracts import OUTCOMES, TOOL_CAPS, Outcome
from .discovery.store import directory
from .models._json import strict_json

type Key = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_-]{1,80}$")]
type Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
type Scalar = str | int | float | bool | None
type Fact = Annotated[str, Field(pattern=r"^T0[1-6]:[a-zA-Z0-9_.-]{1,100}$")]

MAX_CASES = 200
MAX_FILE = 2 * 1024 * 1024
MAX_DATASET = 64 * 1024 * 1024


class Model(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", allow_inf_nan=False)


class File(Model):
    name: Key
    sha256: Digest
    bytes: Annotated[int, Field(gt=0, le=TOOL_CAPS["T03"])]


class Case(Model):
    case_id: Key
    stratum: Key
    source_family: Key
    rights_ref: Key
    captured_at: AwareDatetime
    input: File
    label: File
    audit_id: UUID | None = None


class Manifest(Model):
    dataset: Literal["M08-D02", "M08-D03"]
    version: Key
    frozen_at: AwareDatetime
    reviewer: Key
    policy_pins: Digest
    regression_input_hashes: Annotated[tuple[Digest, ...], Field(min_length=1, max_length=5000)]
    regression_families: Annotated[tuple[Key, ...], Field(min_length=1, max_length=5000)]
    cases: Annotated[tuple[Case, ...], Field(min_length=1, max_length=MAX_CASES)]


class Label(Model):
    reference: Key
    rationale: Annotated[str, Field(min_length=1, max_length=2048)]
    facts: dict[Fact, Scalar]
    unobservable: frozenset[Fact]
    eligible: frozenset[Fact]
    technology: frozenset[Key]
    technology_unobservable: frozenset[Key]
    qualification: Outcome | None
    technology_adjudicated: bool = True
    technology_absent: frozenset[Key] = frozenset()


class Prediction(Model):
    input_sha256: Digest
    facts: dict[Fact, Scalar]
    completed: frozenset[Fact]
    technology: frozenset[Key]
    qualification: Outcome | None
    decisive: Annotated[int, Field(ge=0)]
    referenced: Annotated[int, Field(ge=0)]
    unknown: Annotated[int, Field(ge=0)]


class Predictions(Model):
    manifest_sha256: Digest
    policy_pins: Digest
    cases: dict[Key, Prediction]


def _read(fd: int, name: str, limit: int) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_size > limit
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise ValueError("Expected bounded private evaluation file.")
        raw = stream.read(limit + 1)
    if len(raw) != info.st_size or len(raw) > limit:
        raise ValueError("Evaluation file length changed.")
    return raw


def _decode[M: Model](raw: bytes, model: type[M]) -> M:
    strict_json(raw, max_nodes=100_000, max_string=4096)
    return model.model_validate_json(raw)


def _ratio(count: int, total: int) -> float | None:
    return count / total if total else None


def _assess(
    root: Path,
    expected_manifest_sha256: str,
    source: Callable[[int, Manifest], dict[str, Prediction]],
    mode: str,
    *,
    per_case_technology_reference: bool = False,
) -> dict[str, object]:
    with directory(root) as fd:
        info = os.fstat(fd)
        if stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.geteuid():
            raise ValueError("Evaluation directory must be private.")
        raw = _read(fd, "manifest.json", MAX_FILE)
        if sha256(raw).hexdigest() != expected_manifest_sha256:
            raise ValueError("Independent freeze digest mismatch.")
        manifest = _decode(raw, Manifest)
        predictions = source(fd, manifest)
        case_ids = {case.case_id for case in manifest.cases}
        if not predictions.keys() <= case_ids or len(case_ids) != len(manifest.cases):
            raise ValueError("Prediction provenance or case membership mismatch.")
        minimum = 40 if manifest.dataset == "M08-D02" else 30
        inputs = set(manifest.regression_input_hashes)
        unseen = set(manifest.regression_families)
        total_bytes = sum(case.input.bytes + case.label.bytes for case in manifest.cases)
        if total_bytes > MAX_DATASET:
            raise ValueError("Dataset exceeds aggregate byte bounds.")
        rows = {}
        for case in manifest.cases:
            prediction = predictions.get(case.case_id)
            if (
                case.input.sha256 in inputs
                or case.source_family in unseen
                or case.captured_at > manifest.frozen_at
                or (prediction is not None and case.input.sha256 != prediction.input_sha256)
            ):
                raise ValueError("Case provenance, eligibility or split mismatch.")
            inputs.add(case.input.sha256)
            _artifact(fd, case.input)
            rows[case.case_id] = (
                _decode(_artifact(fd, case.label, limit=MAX_FILE), Label),
                prediction,
            )
    report = score(
        manifest.dataset, rows, per_case_technology_reference=per_case_technology_reference
    )
    report["prediction_mode"] = mode
    report["minimum_evaluable"] = minimum
    counts = report["denominators"]
    assert isinstance(counts, dict)
    report["minimum_met"] = (
        mode == "verified_artifacts"
        and counts["evaluable_cases"] >= minimum
        and (manifest.dataset != "M08-D03" or counts["evaluable_outcomes"] == len(OUTCOMES))
    )
    return report


def _artifact(fd: int, artifact: File, *, limit: int = TOOL_CAPS["T03"]) -> bytes:
    if artifact.bytes > limit:
        raise ValueError("Evaluation artifact exceeds its type limit.")
    raw = _read(fd, artifact.name, artifact.bytes)
    if len(raw) != artifact.bytes or sha256(raw).hexdigest() != artifact.sha256:
        raise ValueError("Evaluation artifact integrity mismatch.")
    return raw


def assess(root: Path, expected_manifest_sha256: str) -> dict[str, object]:
    """Score externally supplied predictions, including unverified evidence summaries."""

    def source(fd: int, manifest: Manifest) -> dict[str, Prediction]:
        predicted = _decode(_read(fd, "predictions.json", MAX_FILE), Predictions)
        if (
            predicted.manifest_sha256 != expected_manifest_sha256
            or predicted.policy_pins != manifest.policy_pins
        ):
            raise ValueError("Prediction provenance or case membership mismatch.")
        return predicted.cases

    return _assess(root, expected_manifest_sha256, source, "external_unverified")


def score(
    dataset: Literal["M08-D02", "M08-D03"],
    rows: dict[str, tuple[Label, Prediction | None]],
    *,
    per_case_technology_reference: bool = False,
) -> dict[str, object]:
    facts: dict[str, Counter[str]] = {}
    technologies: dict[str, Counter[str]] = {}
    confusion = {actual: {expected: 0 for expected in OUTCOMES} for actual in OUTCOMES}
    discrepancies: list[dict[str, object]] = []
    evidence: Counter[str] = Counter()
    denominators: Counter[str] = Counter(
        selected_cases=len(rows),
        adjudicated_cases=0,
        unresolved_labels=0,
        missing_predictions=0,
        unusable_predictions=0,
        evaluable_cases=0,
        qualification_missing_predictions=0,
        qualification_comparable=0,
    )
    expected_counts: Counter[Outcome] = Counter()
    evaluable_outcomes: set[Outcome] = set()
    for case, (label, prediction) in sorted(rows.items()):
        if (
            label.facts.keys() & label.unobservable
            or label.technology & label.technology_unobservable
            or label.technology_absent & (label.technology | label.technology_unobservable)
            or (prediction is not None and prediction.referenced > prediction.decisive)
            or (
                dataset == "M08-D02"
                and (
                    label.qualification is not None
                    or (prediction is not None and prediction.qualification is not None)
                )
            )
        ):
            raise ValueError("Inconsistent adjudication or prediction.")
        selected_prediction = prediction is not None
        if dataset == "M08-D03":
            adjudicated = label.qualification is not None
            evaluable = prediction is not None and prediction.qualification is not None
        else:
            adjudicated = label.technology_adjudicated and (
                not per_case_technology_reference
                or bool(label.technology | label.technology_absent)
            )
            evaluable = prediction is not None and (
                not per_case_technology_reference or "T06:analyzed_capture" in prediction.completed
            )
        denominators["adjudicated_cases"] += adjudicated
        denominators["unresolved_labels"] += not adjudicated
        denominators["missing_predictions"] += not selected_prediction
        denominators["unusable_predictions"] += selected_prediction and not evaluable
        denominators["evaluable_cases"] += adjudicated and evaluable
        if label.qualification is not None:
            expected_counts[label.qualification] += 1
            denominators["qualification_missing_predictions"] += not evaluable
            if not evaluable:
                discrepancies.append(
                    {
                        "case": case,
                        "field": "qualification",
                        "expected": label.qualification,
                        "actual": None,
                        "missing": True,
                    }
                )

        observed_facts = prediction.facts if prediction is not None else {}
        completed = prediction.completed if prediction is not None else frozenset()
        observed_technology = prediction.technology if prediction is not None else frozenset()
        for fact in sorted(label.facts.keys() | label.eligible | label.unobservable):
            tool = facts.setdefault(fact.split(":", 1)[0], Counter())
            tool["eligible"] += fact in label.eligible
            tool["completed"] += fact in label.eligible and fact in completed
            tool["unobservable"] += fact in label.unobservable
            if fact in label.facts:
                tool["comparable"] += 1
                expected = label.facts[fact]
                actual = observed_facts.get(fact)
                if fact in observed_facts and type(actual) is type(expected) and actual == expected:
                    tool["correct"] += 1
                else:
                    discrepancies.append(
                        {
                            "case": case,
                            "field": fact,
                            "expected": expected,
                            "actual": actual,
                            "missing": fact not in observed_facts,
                        }
                    )
        for item in sorted(
            label.technology
            | observed_technology
            | label.technology_unobservable
            | label.technology_absent
        ):
            count = technologies.setdefault(item, Counter())
            if (
                item in label.technology_unobservable
                or not label.technology_adjudicated
                or (
                    per_case_technology_reference
                    and item not in label.technology | label.technology_absent
                )
            ):
                count["unobservable"] += 1
                continue
            expected_technology = item in label.technology
            observed = item in observed_technology
            if not (expected_technology or observed):
                count["tn"] += 1
                continue
            count[
                "tp" if expected_technology and observed else "fn" if expected_technology else "fp"
            ] += 1
            if expected_technology != observed:
                discrepancies.append(
                    {
                        "case": case,
                        "technology": item,
                        "expected": expected_technology,
                        "actual": observed,
                    }
                )
        if (
            label.qualification is not None
            and prediction is not None
            and prediction.qualification is not None
        ):
            evaluable_outcomes.add(label.qualification)
            denominators["qualification_comparable"] += 1
            confusion[label.qualification][prediction.qualification] += 1
            if label.qualification != prediction.qualification:
                discrepancies.append(
                    {
                        "case": case,
                        "field": "qualification",
                        "expected": label.qualification,
                        "actual": prediction.qualification,
                    }
                )
        if prediction is not None:
            evidence.update(
                decisive=prediction.decisive,
                referenced=prediction.referenced,
                unknown=prediction.unknown,
            )
    denominators["adjudicated_outcomes"] = len(expected_counts)
    denominators["evaluable_outcomes"] = len(evaluable_outcomes)
    denominators["comparable_facts"] = sum(count["comparable"] for count in facts.values())
    denominators["eligible_facts"] = sum(count["eligible"] for count in facts.values())
    denominators["completed_facts"] = sum(count["completed"] for count in facts.values())

    def factual(count: Counter[str]) -> dict[str, object]:
        return {
            **count,
            "accuracy": _ratio(count["correct"], count["comparable"]),
            "coverage": _ratio(count["completed"], count["eligible"]),
        }

    def technology(count: Counter[str]) -> dict[str, object]:
        return {
            **count,
            "precision": _ratio(count["tp"], count["tp"] + count["fp"]),
            "recall": _ratio(count["tp"], count["tp"] + count["fn"]),
        }

    def macro(key: Literal["precision", "recall"]) -> float | None:
        numerator = [
            value
            for count in technologies.values()
            if isinstance(value := technology(count)[key], float)
        ]
        return sum(numerator) / len(numerator) if numerator else None

    qualification_metrics = {
        label: {
            "precision": _ratio(
                confusion[label][label], sum(row[label] for row in confusion.values())
            ),
            "recall": _ratio(confusion[label][label], expected_counts[label]),
        }
        for label in OUTCOMES
    }
    for discrepancy in discrepancies:
        discrepancy.update(category=None, severity=None, disposition="pending_review")

    return {
        "dataset": dataset,
        "case_count": len(rows),
        "denominators": dict(denominators),
        "qualification_expected_counts": dict(expected_counts),
        "facts": {tool: factual(count) for tool, count in facts.items()},
        "facts_micro": factual(sum(facts.values(), Counter())),
        "technology": {key: technology(count) for key, count in technologies.items()},
        "technology_micro": technology(sum(technologies.values(), Counter())),
        "technology_macro": {"precision": macro("precision"), "recall": macro("recall")},
        "qualification_expected_by_predicted": confusion,
        "qualification_metrics": qualification_metrics,
        "qualification_agreement": _ratio(
            sum(confusion[label][label] for label in OUTCOMES),
            sum(expected_counts.values()),
        ),
        "evidence": {
            **evidence,
            "completeness": _ratio(evidence["referenced"], evidence["decisive"]),
        },
        "discrepancies": discrepancies,
    }
