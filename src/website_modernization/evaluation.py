"""Offline evaluation of frozen, operator-supplied cases and predictions."""

import os
import stat
from collections import Counter
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from .discovery.contracts import OUTCOMES, Outcome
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
    bytes: Annotated[int, Field(gt=0, le=MAX_FILE)]


class Case(Model):
    case_id: Key
    stratum: Key
    source_family: Key
    rights_ref: Key
    captured_at: AwareDatetime
    input: File
    label: File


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


def assess(root: Path, expected_manifest_sha256: str) -> dict[str, object]:
    """Score pinned predictions. The reviewer supplies the prior freeze digest."""
    with directory(root) as fd:
        info = os.fstat(fd)
        if stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.geteuid():
            raise ValueError("Evaluation directory must be private.")
        raw = _read(fd, "manifest.json", MAX_FILE)
        if sha256(raw).hexdigest() != expected_manifest_sha256:
            raise ValueError("Independent freeze digest mismatch.")
        manifest = _decode(raw, Manifest)
        predicted = _decode(_read(fd, "predictions.json", MAX_FILE), Predictions)
        case_ids = {case.case_id for case in manifest.cases}
        if (
            predicted.manifest_sha256 != expected_manifest_sha256
            or predicted.policy_pins != manifest.policy_pins
            or set(predicted.cases) != case_ids
            or len(case_ids) != len(manifest.cases)
        ):
            raise ValueError("Prediction provenance or case membership mismatch.")
        minimum = 40 if manifest.dataset == "M08-D02" else 30
        if len(case_ids) < minimum:
            raise ValueError("Independent dataset is below the required sample size.")
        inputs = set(manifest.regression_input_hashes)
        unseen = set(manifest.regression_families)
        total_bytes = sum(case.input.bytes + case.label.bytes for case in manifest.cases)
        if total_bytes > MAX_DATASET:
            raise ValueError("Dataset exceeds aggregate byte bounds.")
        rows = {}
        for case in manifest.cases:
            if (
                case.input.sha256 in inputs
                or case.source_family in unseen
                or case.captured_at > manifest.frozen_at
                or case.input.sha256 != predicted.cases[case.case_id].input_sha256
            ):
                raise ValueError("Case provenance, eligibility or split mismatch.")
            inputs.add(case.input.sha256)
            for artifact in (case.input, case.label):
                raw = _read(fd, artifact.name, artifact.bytes)
                if len(raw) != artifact.bytes or sha256(raw).hexdigest() != artifact.sha256:
                    raise ValueError("Evaluation artifact integrity mismatch.")
            rows[case.case_id] = (_decode(raw, Label), predicted.cases[case.case_id])
    return score(manifest.dataset, rows)


def score(
    dataset: Literal["M08-D02", "M08-D03"], rows: dict[str, tuple[Label, Prediction]]
) -> dict[str, object]:
    facts: dict[str, Counter[str]] = {}
    technologies: dict[str, Counter[str]] = {}
    confusion = {actual: {expected: 0 for expected in OUTCOMES} for actual in OUTCOMES}
    discrepancies: list[dict[str, object]] = []
    evidence: Counter[str] = Counter()
    for case, (label, prediction) in sorted(rows.items()):
        if (
            label.facts.keys() & label.unobservable
            or label.technology & label.technology_unobservable
            or prediction.referenced > prediction.decisive
            or (label.qualification is None) != (dataset == "M08-D02")
            or (prediction.qualification is None) != (dataset == "M08-D02")
        ):
            raise ValueError("Inconsistent adjudication or prediction.")
        for fact in sorted(label.facts.keys() | label.eligible | label.unobservable):
            tool = facts.setdefault(fact.split(":", 1)[0], Counter())
            tool["eligible"] += fact in label.eligible
            tool["completed"] += fact in label.eligible and fact in prediction.completed
            tool["unobservable"] += fact in label.unobservable
            if fact in label.facts:
                tool["comparable"] += 1
                expected = label.facts[fact]
                actual = prediction.facts.get(fact)
                if (
                    fact in prediction.facts
                    and type(actual) is type(expected)
                    and actual == expected
                ):
                    tool["correct"] += 1
                else:
                    discrepancies.append(
                        {
                            "case": case,
                            "field": fact,
                            "expected": expected,
                            "actual": actual,
                            "missing": fact not in prediction.facts,
                        }
                    )
        for item in sorted(
            label.technology | prediction.technology | label.technology_unobservable
        ):
            count = technologies.setdefault(item, Counter())
            if item in label.technology_unobservable:
                count["unobservable"] += 1
                continue
            expected_technology = item in label.technology
            observed = item in prediction.technology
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
        if label.qualification is not None and prediction.qualification is not None:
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
        evidence.update(
            decisive=prediction.decisive,
            referenced=prediction.referenced,
            unknown=prediction.unknown,
        )
    if dataset == "M08-D03" and any(not sum(row.values()) for row in confusion.values()):
        raise ValueError("All five expected qualification classes are required.")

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
            "recall": _ratio(confusion[label][label], sum(confusion[label].values())),
        }
        for label in OUTCOMES
    }
    for discrepancy in discrepancies:
        discrepancy.update(category=None, severity=None, disposition="pending_review")

    return {
        "dataset": dataset,
        "case_count": len(rows),
        "facts": {tool: factual(count) for tool, count in facts.items()},
        "facts_micro": factual(sum(facts.values(), Counter())),
        "technology": {key: technology(count) for key, count in technologies.items()},
        "technology_micro": technology(sum(technologies.values(), Counter())),
        "technology_macro": {"precision": macro("precision"), "recall": macro("recall")},
        "qualification_expected_by_predicted": confusion,
        "qualification_metrics": qualification_metrics,
        "qualification_agreement": _ratio(
            sum(confusion[label][label] for label in OUTCOMES),
            sum(sum(row.values()) for row in confusion.values()),
        ),
        "evidence": {
            **evidence,
            "completeness": _ratio(evidence["referenced"], evidence["decisive"]),
        },
        "discrepancies": discrepancies,
    }
