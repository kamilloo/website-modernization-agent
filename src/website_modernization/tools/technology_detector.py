"""Bounded, offline detection from validated T03 captures."""

import os
import stat
from base64 import b64decode
from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import CancelledError
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from html.parser import HTMLParser
from importlib.resources import files
from pathlib import Path
from re import fullmatch
from time import monotonic
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from pydantic import TypeAdapter

from ..models._json import strict_json
from ..models.evidence import Evidence, EvidenceType, VerificationStatus
from ..models.http import MAX_HTTP_OUTPUT, HttpArtifact
from ..models.technology import (
    ArtifactAssessment,
    Category,
    Confidence,
    HTTPArtifactSource,
    RuleID,
    TechnologyFinding,
    TechnologyRequest,
    TechnologyResult,
    Version,
)
from ..models.tool import ToolResult, ToolStatus
from ..models.web import WebModel
from ..network.budget import Budget
from . import _web

SIGNATURE_SHA256 = "56085f3129af52b493d57360ba8989941c44f98398ec8d56c1b5b763bef1e3f5"
type RuleKind = Literal[
    "generator",
    "path",
    "host",
    "attribute",
    "attribute-prefix",
    "version-attribute",
    "extension",
    "tag",
    "script-id",
]
type Rule = tuple[RuleID, RuleID, str, Category, RuleKind, str, Confidence]
type Decoding = Literal["utf-8", "utf-8-bom", "windows-1252", "iso-8859-1", "iso-8859-2"]
type Limitation = Literal[
    "incomplete_source", "incomplete_artifact", "version_conflict", "output_limit"
]
type Reason = Literal[
    "truncated", "empty", "encoding", "resource_limit", "timeout", "analysis_failed"
]
VERSION = TypeAdapter(Version)
LEVELS: dict[Confidence, int] = {"low": 0, "medium": 1, "high": 2}
CHARSETS: dict[str, Decoding] = {
    "utf-8": "utf-8",
    "utf8": "utf-8",
    "windows-1252": "windows-1252",
    "iso-8859-1": "iso-8859-1",
    "iso-8859-2": "iso-8859-2",
}


class Catalogue(WebModel):
    version: Literal["1.0"]
    license: Literal["MIT"]
    provenance: Literal["original-project-rules"]
    rules: tuple[Rule, ...]


def load_catalogue() -> Catalogue:
    with files(__package__).joinpath("technology_signatures.json").open("rb") as stream:
        raw = stream.read(16 * 1024)
    if sha256(raw).hexdigest() != SIGNATURE_SHA256:
        raise ValueError("Signature catalogue integrity check failed.")
    return Catalogue.model_validate(strict_json(raw, max_nodes=1024, max_string=128))


def read_source(path: Path, output: Path | None, budget: Budget) -> HTTPArtifactSource:
    """Open path components without following links and hold the validated file open."""
    absolute = path.absolute()
    parent = os.open(absolute.anchor, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for component in absolute.parts[1:-1]:
            next_parent = os.open(
                component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent
            )
            os.close(parent)
            parent = next_parent
        fd = os.open(absolute.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_HTTP_OUTPUT:
            raise ValueError("Expected bounded regular artifact input.")
        if output is not None:
            try:
                alias = os.path.samestat(info, output.stat())
            except FileNotFoundError:
                alias = output.resolve() == absolute
            if alias:
                raise ValueError("Output aliases the input.")
        budget.require_remaining()
        raw = stream.read(MAX_HTTP_OUTPUT + 1)
    if len(raw) > MAX_HTTP_OUTPUT:
        raise ValueError("Artifact input limit exceeded.")
    payload = strict_json(raw, max_nodes=100_000, max_string=3 * 1024 * 1024)
    if not {"schema_version", "tool_version", "tool_name", "data"} <= payload.keys():
        raise ValueError("Incomplete artifact envelope.")
    budget.require_remaining()
    return HTTPArtifactSource.model_validate(payload)


def _validated_source(source: HTTPArtifactSource, budget: Budget) -> tuple[HttpArtifact, ...]:
    ids = {e.evidence_id for e in source.evidence}
    if len(ids) != len(source.evidence) or any(
        item.evidence_id in item.supporting_evidence_ids
        or not ids.issuperset(item.supporting_evidence_ids)
        for item in source.evidence
    ):
        raise ValueError("Source evidence references are inconsistent.")
    data = source.data
    if data is None:
        if source.target != "[redacted]":
            hostname, _, _ = _web.validated_identity(source.target, budget)
            if source.target != hostname or not any(
                item.code == "inventory_construction_failed" for item in source.errors
            ):
                raise ValueError("Expected HTTP observations.")
        if source.status == ToolStatus.SUCCESS:
            raise ValueError("Expected HTTP observations.")
        return ()
    hostname, domain, _ = _web.validated_identity(source.target, budget)
    if (source.target, hostname, domain) != (data.hostname, data.hostname, data.registrable_domain):
        raise ValueError("HTTP target identity mismatch.")
    final_hops = {probe.hops[-1].hop_id: probe.hops[-1] for probe in data.probes if probe.hops}
    if (
        sum(item.captured_bytes for item in data.artifacts) > 8 * 1024 * 1024
        or (source.status not in {ToolStatus.SUCCESS, ToolStatus.PARTIAL} and data.artifacts)
        or (source.status == ToolStatus.SUCCESS and not data.inventory_complete)
    ):
        raise ValueError("HTTP capture metadata mismatch.")
    artifacts = {str(item.hop_id): item for item in data.artifacts}
    for item in data.artifacts:
        hop = final_hops.get(item.hop_id)
        if (
            hop is None
            or hop.artifact_id != item.artifact_id
            or hop.content_encoding not in {None, "identity"}
        ):
            raise ValueError("Expected an identity-encoded final HTTP capture.")
        content_types = [header.value for header in hop.headers if header.name == "content-type"]
        # T03 keeps only the media type in its sanitized response headers.
        if content_types != [item.content_type] or (
            item.charset is not None and not fullmatch(r"[a-z0-9._-]{1,40}", item.charset)
        ):
            raise ValueError("Invalid recorded HTTP media metadata.")
    for evidence in source.evidence:
        if evidence.attribute != "http.artifact.sha256" or evidence.value is None:
            continue
        hop_id = evidence.details.get("hop_id")
        artifact = artifacts.get(hop_id) if isinstance(hop_id, str) else None
        if (
            artifact is None
            or evidence.value != artifact.sha256
            or evidence.subject != artifact.final_origin
            or evidence.source != "T03"
            or evidence.observed_at != artifact.observed_at
            or evidence.details.get("probe_id") != str(artifact.probe_id)
        ):
            raise ValueError("HTTP artifact evidence does not reconcile.")
    return data.artifacts


@dataclass(frozen=True)
class Match:
    rule: Rule
    ordinal: int
    version: str | None


class ParserLimit(ValueError):
    pass


def _url(value: str, origin: str) -> tuple[str | None, str]:
    if not value or any(ord(char) <= 32 or ord(char) == 127 for char in value) or "\\" in value:
        return None, ""
    try:
        parts = urlsplit(value)
        if parts.scheme not in {"", "http", "https"} or parts.username is not None:
            return None, ""
        # Absolute URLs are used for service host markers. Local paths are eligible
        # only when rooted or explicitly at the captured origin.
        local = (
            not parts.netloc
            and parts.path.startswith("/")
            or f"{parts.scheme}://{parts.netloc}" == origin
        )
        return parts.hostname, parts.path if local else ""
    except ValueError:
        return None, ""


class MarkerParser(HTMLParser):
    def __init__(self, budget: Budget, origin: str, catalogue: Catalogue) -> None:
        super().__init__(convert_charrefs=False)
        self.budget = budget
        self.origin = origin
        self.rules = catalogue.rules
        self.matches: dict[tuple[str, str | None], Match] = {}
        self.ordinal = 0
        self.inert: list[str] = []

    def _event(self) -> None:
        self.budget.require_remaining()
        self.ordinal += 1
        if self.ordinal > 100_000:
            raise ParserLimit

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._event()
        if tag in {"template", "noscript", "textarea", "title", "xmp", "iframe", "plaintext"}:
            if len(self.inert) >= 64:
                raise ParserLimit
            self.inert.append(tag)
            return
        if self.inert:
            return
        if len(attrs) > 128 or any(len(k) > 128 or len(v or "") > 4096 for k, v in attrs):
            raise ParserLimit
        attributes = {key: value or "" for key, value in attrs}
        if len(attributes) != len(attrs):
            return
        generator = (
            attributes.get("content", "").strip().lower()
            if tag == "meta" and attributes.get("name", "").strip().lower() == "generator"
            else ""
        )
        resource = attributes.get("src", "") if tag in {"script", "iframe"} else ""
        if tag == "link" and attributes.get("rel", "").lower() in {"stylesheet", "modulepreload"}:
            resource = attributes.get("href", "")
        host, path = _url(resource, self.origin)
        _, link = _url(attributes.get("href", ""), self.origin) if tag == "a" else (None, "")
        for rule in self.rules:
            version = None
            rule_id, _, _, _, kind, token, _ = rule
            match = False
            if kind == "generator":
                prefix, _, suffix = generator.partition(token)
                match = (
                    bool(generator)
                    and not prefix
                    and (
                        generator == token
                        or bool(suffix and suffix[0] == " " and self._version(suffix[1:]))
                    )
                )
                if match:
                    version = self._version(suffix.strip())
            elif kind == "path":
                match = path.startswith(token)
            elif kind == "host":
                match = host == token
            elif kind == "attribute":
                match = token in attributes
            elif kind == "attribute-prefix":
                match = any(key.startswith(token) and key != token for key in attributes)
            elif kind == "version-attribute":
                version = self._version(attributes.get(token, ""))
                match = version is not None
            elif kind == "extension":
                match = link.lower().endswith(token)
            elif kind == "tag":
                match = tag == token
            elif kind == "script-id":
                match = (
                    tag == "script"
                    and attributes.get("id") == token
                    and (attributes.get("type") == "application/json")
                )
            if match:
                key = (rule_id, version)
                if key not in self.matches:
                    if len(self.matches) == 96:
                        raise ParserLimit
                    self.matches[key] = Match(rule, self.ordinal, version)

    @staticmethod
    def _version(value: str) -> str | None:
        if len(value) <= 27 and fullmatch(r"[0-9]{1,6}(?:\.[0-9]{1,6}){0,3}", value):
            return VERSION.validate_python(value)
        return None

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        self._event()
        if self.inert and tag == self.inert[-1] and tag != "plaintext":
            self.inert.pop()

    def handle_data(self, data: str) -> None:
        self._event()

    def handle_comment(self, data: str) -> None:
        self._event()

    def handle_decl(self, decl: str) -> None:
        self._event()

    def unknown_decl(self, data: str) -> None:
        self._event()

    def handle_entityref(self, name: str) -> None:
        self._event()

    def handle_charref(self, name: str) -> None:
        self._event()

    def handle_pi(self, data: str) -> None:
        self._event()

    def scan(self, text: str, *, complete: bool) -> None:
        for start in range(0, len(text), 4096):
            self.budget.require_remaining()
            # Bound unfinished constructs, including on CPython versions whose
            # incremental parser rescans an unfinished construct.
            if len(self.rawdata) > 8192:
                raise ParserLimit
            self.feed(text[start : start + 4096])
        if len(self.rawdata) > 8192:
            raise ParserLimit
        if complete:
            self.close()
        self.budget.require_remaining()


def _scan(
    artifact: HttpArtifact, budget: Budget, catalogue: Catalogue
) -> tuple[ArtifactAssessment, tuple[Match, ...]]:
    parser = MarkerParser(budget, artifact.final_origin, catalogue)
    decoding: Decoding | None = None
    state: Literal["analyzed", "partial", "skipped", "error"] = "analyzed"
    reason: Reason | None = None
    try:
        budget.require_remaining()
        raw = b64decode(artifact.bytes_base64, validate=True)
        if not raw:
            state, reason = "skipped", "empty"
        else:
            codec = CHARSETS.get(
                artifact.charset.lower() if artifact.charset is not None else "utf-8"
            )
            if raw.startswith(b"\xef\xbb\xbf") and codec == "utf-8":
                text = raw.decode("utf-8-sig")
                decoding = "utf-8-bom"
            elif codec is None or raw.startswith((b"\xfe\xff", b"\xff\xfe")):
                raise UnicodeError
            else:
                text = raw.decode(codec)
                decoding = codec
            parser.scan(text, complete=artifact.complete)
            if artifact.truncated:
                state, reason = "partial", "truncated"
    except CancelledError:
        raise
    except UnicodeError:
        state, reason = "partial", "encoding"
    except ParserLimit:
        state, reason = "partial", "resource_limit"
    except TimeoutError:
        state, reason = "partial", "timeout"
    except Exception:
        state, reason = ("partial" if parser.matches else "error"), "analysis_failed"
    return ArtifactAssessment(
        artifact_id=artifact.artifact_id,
        probe_id=artifact.probe_id,
        hop_id=artifact.hop_id,
        origin=artifact.final_origin,
        sha256=artifact.sha256,
        state=state,
        reason=reason,
        decoding=decoding,
        truncated=artifact.truncated,
    ), tuple(parser.matches.values())


class TechnologyDetector:
    def __init__(self, *, clock: Callable[[], float] = monotonic) -> None:
        self._clock = clock

    def execute(self, request: TechnologyRequest) -> ToolResult[TechnologyResult]:
        return self._run(request, Budget.start(request.timeout, self._clock))

    def execute_file(
        self, path: Path, timeout: float, output: Path | None = None
    ) -> ToolResult[TechnologyResult]:
        budget = Budget.start(timeout, self._clock)
        result = _web.envelope(ToolResult[TechnologyResult], "T06", datetime.now(UTC))
        try:
            source = read_source(path, output, budget)
            return self._run(TechnologyRequest(source=source, timeout=timeout), budget)
        except CancelledError:
            raise
        except TimeoutError as exc:
            _web.rejected(result, exc)
        except Exception:
            result.errors = [_web.error("invalid_artifact_input")]
        return result

    def _run(self, request: TechnologyRequest, budget: Budget) -> ToolResult[TechnologyResult]:
        start = budget.deadline - request.timeout
        result = _web.envelope(ToolResult[TechnologyResult], "T06", datetime.now(UTC))
        # Revalidate typed callers as well. BaseModel construction and model_copy
        # are not trust boundaries.
        try:
            source = HTTPArtifactSource.model_validate(request.source.model_dump(mode="python"))
            artifacts = _validated_source(source, budget)
        except CancelledError:
            raise
        except TimeoutError as exc:
            _web.rejected(result, exc)
            return result
        except Exception:
            result.errors = [_web.error("invalid_artifact_input")]
            return result
        try:
            catalogue = load_catalogue()
            self._analyze(source, artifacts, catalogue, budget, result)
        except CancelledError:
            raise
        except Exception as exc:
            _web.rejected(result, exc)
        result.duration_ms = _web.elapsed(budget, start)
        return result

    def _analyze(
        self,
        source: HTTPArtifactSource,
        artifacts: tuple[HttpArtifact, ...],
        catalogue: Catalogue,
        budget: Budget,
        result: ToolResult[TechnologyResult],
    ) -> None:
        if source.data is None:
            result.status = ToolStatus.SKIPPED
            result.errors = [_web.error("no_eligible_artifacts")]
            return
        result.target = source.data.hostname
        assessments: list[ArtifactAssessment] = []
        groups: dict[tuple[str, str], list[tuple[HttpArtifact, Match]]] = defaultdict(list)
        limitations: list[Limitation] = []
        if source.status != ToolStatus.SUCCESS or source.data.artifacts_omitted:
            limitations.append("incomplete_source")
        for artifact in artifacts:
            assessment, matches = _scan(artifact, budget, catalogue)
            assessments.append(assessment)
            for match in matches:
                groups[artifact.final_origin, match.rule[1]].append((artifact, match))
        if any(a.state in {"partial", "error"} for a in assessments):
            limitations.append("incomplete_artifact")
        findings: list[TechnologyFinding] = []
        features: list[TechnologyFinding] = []
        evidence: list[Evidence] = []
        for (origin, _), matches_by_artifact in sorted(groups.items()):
            if len(matches_by_artifact) > 64 or len(evidence) + len(matches_by_artifact) + 1 > 512:
                if "output_limit" not in limitations:
                    limitations.append("output_limit")
                continue
            versions = tuple(
                sorted(
                    {match.version for _, match in matches_by_artifact if match.version is not None}
                )
            )
            if len(versions) > 16:
                if "output_limit" not in limitations:
                    limitations.append("output_limit")
                continue
            finding, items = _finding(source.execution_id, origin, matches_by_artifact, versions)
            if len(versions) > 1 and "version_conflict" not in limitations:
                limitations.append("version_conflict")
            (features if finding.category == "feature" else findings).append(finding)
            evidence.extend(items)
        analyzed = sum(a.decoding is not None for a in assessments)
        result.data = _web.construct(
            TechnologyResult,
            input_execution_id=source.execution_id,
            hostname=source.data.hostname,
            registrable_domain=source.data.registrable_domain,
            signature_version=catalogue.version,
            signature_sha256=SIGNATURE_SHA256,
            input_status=source.status.value,
            artifacts=assessments,
            findings=findings,
            feature_signals=features,
            analyzed_count=analyzed,
            detection_state="detected" if findings or features else "unknown",
            limitations=limitations,
        )
        result.evidence = evidence
        if (
            not budget.remaining()
            and not evidence
            and not any(a.state == "analyzed" for a in assessments)
        ):
            result.status = ToolStatus.TIMEOUT
        elif any(a.reason == "analysis_failed" for a in assessments) and not (
            evidence or any(a.state == "analyzed" for a in assessments)
        ):
            result.status = ToolStatus.FAILED
        elif not assessments or all(a.state == "skipped" for a in assessments):
            result.status = ToolStatus.SKIPPED
        elif limitations or not budget.remaining():
            result.status = ToolStatus.PARTIAL
        else:
            result.status = ToolStatus.SUCCESS
        if result.status != ToolStatus.SUCCESS:
            result.errors = [
                _web.error(
                    {
                        ToolStatus.TIMEOUT: "execution_timeout",
                        ToolStatus.FAILED: "artifact_analysis_failed",
                        ToolStatus.SKIPPED: "no_eligible_artifacts",
                        ToolStatus.PARTIAL: "incomplete_coverage",
                    }[result.status],
                    retryable=result.status == ToolStatus.TIMEOUT,
                )
            ]


def _finding(
    execution_id: UUID,
    origin: str,
    matches: list[tuple[HttpArtifact, Match]],
    versions: tuple[str, ...],
) -> tuple[TechnologyFinding, list[Evidence]]:
    evidence: list[Evidence] = []
    distinct: dict[UUID, set[str]] = defaultdict(set)
    confidence = max((match.rule[6] for _, match in matches), key=LEVELS.__getitem__)
    for artifact, match in matches:
        rule_id, _, _, _, kind, token, strength = match.rule
        if strength == "medium":
            distinct[artifact.artifact_id].add(rule_id)
        evidence.append(
            Evidence(
                evidence_id=uuid4(),
                subject=origin,
                attribute="technology.marker",
                value=token,
                evidence_type=EvidenceType.OBSERVED,
                source="T06",
                observed_at=artifact.observed_at,
                verification_status=VerificationStatus.UNVERIFIED,
                details={
                    "input_execution_id": str(execution_id),
                    "artifact_id": str(artifact.artifact_id),
                    "artifact_sha256": artifact.sha256,
                    "probe_id": str(artifact.probe_id),
                    "hop_id": str(artifact.hop_id),
                    "signature_id": rule_id,
                    "marker_kind": kind,
                    "tag_ordinal": match.ordinal,
                    "version": match.version,
                },
            )
        )
    if any(len(ids) >= 2 for ids in distinct.values()):
        confidence = "high"
    if len(versions) > 1 and confidence == "high":
        confidence = "medium"
    _, technology_id, name, category, _, _, _ = matches[0][1].rule
    inferred = Evidence(
        evidence_id=uuid4(),
        subject=origin,
        attribute="technology.inference",
        value=technology_id,
        evidence_type=EvidenceType.INFERRED,
        source="T06",
        observed_at=max(artifact.observed_at for artifact, _ in matches),
        verification_status=VerificationStatus.CONFLICTING
        if len(versions) > 1
        else VerificationStatus.UNVERIFIED,
        supporting_evidence_ids=[item.evidence_id for item in evidence],
        details={"confidence": confidence, "versions": list(versions)},
    )
    finding = TechnologyFinding(
        technology_id=technology_id,
        name=name,
        category=category,
        origin=origin,
        confidence=confidence,
        versions=versions,
        version_confidence="high" if len(versions) == 1 else None,
        signature_ids=tuple(sorted({match.rule[0] for _, match in matches})),
        observation_ids=tuple(inferred.supporting_evidence_ids),
        evidence_id=inferred.evidence_id,
    )
    return finding, [*evidence, inferred]
