"""Bounded, offline detection from validated T03 captures."""

import os
import stat
from base64 import b64decode
from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import CancelledError
from dataclasses import dataclass
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from re import fullmatch
from time import monotonic
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from pydantic import JsonValue, TypeAdapter

from ..models._json import strict_json
from ..models.evidence import Evidence, EvidenceType, VerificationStatus
from ..models.http import MAX_HTTP_OUTPUT, HttpArtifact
from ..models.signatures import SIGNATURE_SHA256, Catalogue, Rule, Version, confidence_for
from ..models.signatures import load_catalogue as load_pinned_catalogue
from ..models.technology import (
    MAX_TECHNOLOGY_OUTPUT,
    ArtifactAssessment,
    HTTPArtifactSource,
    TechnologyFinding,
    TechnologyRequest,
    TechnologyResult,
    TechnologyToolResult,
)
from ..models.tool import ToolStatus
from ..network.budget import Budget
from . import _web
from ._html_recovery import (
    ATTRIBUTES,
    BUFFER,
    CHUNK,
    NAME,
    STYLE_END,
    STYLE_START,
    VALUE,
    ParserBoundary,
    ParserLimit,
    oversized_tag,
    style_close,
)

type Decoding = Literal["utf-8", "utf-8-bom", "windows-1252", "iso-8859-1", "iso-8859-2"]
type Limitation = Literal[
    "incomplete_source",
    "incomplete_artifact",
    "version_conflict",
    "output_limit",
    "construction_failed",
]
type Reason = Literal[
    "truncated",
    "empty",
    "encoding",
    "resource_limit",
    "timeout",
    "analysis_failed",
    "oversized_attribute",
    "ambiguous_boundary",
]
VERSION = TypeAdapter(Version)
CHARSETS: dict[str, Decoding] = {
    "utf-8": "utf-8",
    "utf8": "utf-8",
    "windows-1252": "windows-1252",
    "iso-8859-1": "iso-8859-1",
    "iso-8859-2": "iso-8859-2",
}


def load_catalogue() -> Catalogue:
    return load_pinned_catalogue(SIGNATURE_SHA256)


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
    index = {item.evidence_id: item for item in source.evidence}
    if len(index) != len(source.evidence) or any(
        len(set(item.supporting_evidence_ids)) != len(item.supporting_evidence_ids)
        or any(
            identifier not in index or index[identifier].evidence_type != EvidenceType.OBSERVED
            for identifier in item.supporting_evidence_ids
        )
        or (item.evidence_type != EvidenceType.INFERRED and item.supporting_evidence_ids)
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
    _validate_http_evidence(source, artifacts, index)
    return data.artifacts


def _validate_http_evidence(
    source: HTTPArtifactSource,
    artifacts: dict[str, HttpArtifact],
    index: dict[UUID, Evidence],
) -> None:
    data = source.data
    assert data is not None
    hops = {str(hop.hop_id): (probe, hop) for probe in data.probes for hop in probe.hops}
    seen: set[tuple[str, str]] = set()
    for item in source.evidence:
        hop_id = item.details.get("hop_id")
        if not isinstance(hop_id, str) or hop_id not in hops:
            raise ValueError("Unknown T03 evidence hop.")
        probe, hop = hops[hop_id]
        artifact = artifacts.get(hop_id)
        fields: dict[str, JsonValue] = {
            "http.status_code": hop.status_code,
            "http.content_type": hop.content_type,
            "http.tls_verified": hop.tls_verified,
            "http.duration_ms": hop.duration_ms,
            "http.body_outcome": hop.body_outcome,
            "http.redirect_target": hop.redirect_target,
            "http.artifact.sha256": artifact.sha256 if artifact else None,
        }
        attribute = item.attribute
        subject = hop.origin
        inferred = attribute == "http.body_outcome"
        summary = attribute in {"http.redirect_outcome", "http.downgrade"}
        if summary:
            if hop != probe.hops[-1]:
                raise ValueError("T03 summary is not attached to its terminal hop.")
            fields.update(
                {"http.redirect_outcome": probe.redirect_outcome, "http.downgrade": probe.downgrade}
            )
            subject = probe.initial_origin
            inferred = True
        value = fields.get(attribute)
        kind = (
            EvidenceType.UNKNOWN
            if value is None
            else EvidenceType.INFERRED
            if inferred
            else EvidenceType.OBSERVED
        )
        verification = (
            VerificationStatus.VERIFIED
            if attribute == "http.tls_verified" and value is True
            else VerificationStatus.UNVERIFIED
        )
        if (
            attribute not in fields
            or (hop_id, attribute) in seen
            or type(value) is not type(item.value)
            or value != item.value
            or item.source != "T03"
            or item.subject != subject
            or item.observed_at != hop.observed_at
            or item.evidence_type != kind
            or item.verification_status != verification
            or item.details.get("probe_id") != str(probe.probe_id)
            or item.details.get("observation_id") != hop_id
            or item.details.get("t01_execution_id") != str(data.t01_execution_id)
            or item.details.get("policy_version") != data.policy_version
            or item.details.get("config_version") != data.config_version
            or item.details.get("resolver_address") != data.resolver.address
            or item.details.get("resolver_port") != data.resolver.port
            or item.details.get("resolver_source") != data.resolver.source
            or item.details.get("resolution_id")
            != (str(hop.peer.resolution_id) if hop.peer else None)
            or item.details.get("query_ids")
            != ([str(key) for key in hop.peer.query_ids] if hop.peer else None)
            or item.details.get("peer_ip") != (hop.peer.peer_ip if hop.peer else None)
            or item.details.get("peer_port") != (hop.peer.peer_port if hop.peer else None)
            or item.details.get("tls_policy_version") != hop.tls_policy_version
            or item.details.get("trust_store_version") != hop.trust_store_version
            or item.details.get("trust_store_sha256") != hop.trust_store_sha256
            or item.details.get("trust_store") != ("certifi" if hop.trust_store_version else None)
        ):
            raise ValueError("T03 evidence provenance or value does not reconcile.")
        if kind == EvidenceType.INFERRED:
            allowed = (
                {"http.status_code", "http.redirect_target"}
                if summary
                else {"http.status_code", "http.content_type"}
            )
            expected = {
                candidate.evidence_id
                for candidate in index.values()
                if candidate.evidence_type == EvidenceType.OBSERVED
                and candidate.attribute in allowed
                and (
                    candidate.details.get("probe_id") == str(probe.probe_id)
                    if summary
                    else candidate.details.get("hop_id") == hop_id
                )
            }
            if set(item.supporting_evidence_ids) != expected:
                raise ValueError("T03 evidence supports an inconsistent inference.")
        seen.add((hop_id, attribute))
    incomplete_evidence = source.status == ToolStatus.PARTIAL and any(
        item.code == "evidence_construction_failed" for item in source.errors
    )
    for hop_id in artifacts:
        if (hop_id, "http.artifact.sha256") not in seen and (
            not incomplete_evidence or any(probe_hop == hop_id for probe_hop, _ in seen)
        ):
            raise ValueError("Missing T03 artifact digest evidence.")


@dataclass(frozen=True)
class Match:
    rule: Rule
    ordinal: int
    version: str | None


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
    CDATA_CONTENT_ELEMENTS = (*HTMLParser.CDATA_CONTENT_ELEMENTS, "iframe")  # type: ignore[misc]

    def __init__(self, budget: Budget, origin: str, catalogue: Catalogue) -> None:
        super().__init__(convert_charrefs=False)
        self.budget = budget
        self.origin = origin
        self.rules = catalogue.rules
        self.matches: dict[tuple[str, str | None], Match] = {}
        self.ordinal = 0
        self.inert: list[str] = []
        self.recovered_style_blocks = 0
        self.oversized_values_omitted = 0

    def _event(self) -> None:
        self.budget.require_remaining()
        self.ordinal += 1
        if self.ordinal > 100_000:
            raise ParserLimit("event_limit")

    INERT_ELEMENTS = frozenset(
        {"template", "noscript", "textarea", "title", "xmp", "iframe", "plaintext"}
    )

    def _ambiguous_empty_tag(self, tag: str, self_closing: bool) -> bool:
        return self_closing and (tag in self.INERT_ELEMENTS or tag in self.CDATA_CONTENT_ELEMENTS)

    def _opening(self, tag: str) -> bool:
        self._event()
        if tag in self.INERT_ELEMENTS:
            if len(self.inert) >= 64:
                raise ParserLimit("inert_nesting_limit")
            visible_iframe = tag == "iframe" and not self.inert
            self.inert.append(tag)
            return visible_iframe
        return not self.inert

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        visible = self._opening(tag)
        if len(attrs) > ATTRIBUTES or any(len(key) > NAME for key, _ in attrs):
            raise ParserLimit("tag_or_attribute_limit")
        if omitted := sum(len(value or "") > VALUE for _, value in attrs):
            raw = self.get_starttag_text()
            if raw is None:
                raise ParserBoundary
            recovery = oversized_tag(raw, 0, self.budget.require_remaining)
            if (
                recovery.name != tag
                or recovery.end != len(raw)
                or recovery.count < omitted
                or self._ambiguous_empty_tag(tag, recovery.self_closing)
            ):
                raise ParserBoundary
            self.oversized_values_omitted += recovery.count
            return
        if not visible:
            return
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
            rule_id, _, _, _, kind, token, _, _ = rule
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
                        raise ParserLimit("match_limit")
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

    def parse_endtag(self, i: int) -> int:
        if self.cdata_elem == "style" and not STYLE_END.match(self.rawdata, i):
            suffix = self.rawdata[i + len("</style") :]
            if suffix.strip("\t\n\r\f "):
                raise ParserBoundary
            return -1
        return super().parse_endtag(i)

    def _buffered(self) -> int:
        # Patched CPython batches retries of unfinished tokens outside rawdata.
        return len(self.rawdata) + getattr(self, "_pending_len", 0)

    def _clear_buffer(self) -> None:
        self.rawdata = ""
        if pending := getattr(self, "_pending", None):
            pending.clear()
        if hasattr(self, "_parse_threshold"):
            self._pending_len = 0
            self._parse_threshold = 1

    def _resume(self, text: str, start: int) -> int:
        if self.cdata_elem == "style":
            close, end = style_close(text, start, self.budget.require_remaining)
            if close > start:
                self._event()  # One raw-text data event precedes the closing tag.
            self.handle_endtag("style")
            self.clear_cdata_mode()
            self.recovered_style_blocks += 1
            self._clear_buffer()
            return end
        if self.cdata_elem:
            raise ParserLimit("raw_text_buffer")
        if not text.startswith("<", start) or not (
            start + 1 < len(text) and text[start + 1].isascii() and text[start + 1].isalpha()
        ):
            raise ParserLimit("unfinished_buffer")
        token = oversized_tag(text, start, self.budget.require_remaining)
        if not token.count:
            raise ParserLimit("unfinished_buffer")
        if self._ambiguous_empty_tag(token.name, token.self_closing):
            raise ParserBoundary
        self._opening(token.name)
        self.oversized_values_omitted += token.count
        if token.self_closing:
            self.handle_endtag(token.name)
        elif token.name in self.CDATA_CONTENT_ELEMENTS or token.name == "plaintext":
            self.set_cdata_mode(token.name)
        elif token.name in getattr(self, "RCDATA_CONTENT_ELEMENTS", ("textarea", "title")):
            # Older stdlib readers keep these inert via _opening rather than RCDATA.
            if hasattr(self, "RCDATA_CONTENT_ELEMENTS"):
                self.set_cdata_mode(token.name, escapable=True)
        self._clear_buffer()
        return token.end

    def scan(self, text: str, *, complete: bool) -> None:
        offset = 0
        while offset < len(text):
            self.budget.require_remaining()
            end = min(len(text), (offset // CHUNK + 1) * CHUNK)
            self.feed(text[offset:end])
            buffered = self._buffered()
            offset = self._resume(text, end - buffered) if buffered > BUFFER else end
        self.budget.require_remaining()
        if getattr(self, "_pending_len", 0):
            # Flush the already bounded final queue while the parser can still
            # report an unfinished token instead of discarding it at EOF.
            self._parse_threshold = 1
            self.feed("")
            self.budget.require_remaining()
        if self.cdata_elem == "style" or (not self.cdata_elem and STYLE_START.match(self.rawdata)):
            raise ParserBoundary
        if complete:
            self.close()
            if self.cdata_elem == "style":
                raise ParserBoundary
        self.budget.require_remaining()


def _scan(
    artifact: HttpArtifact, budget: Budget, catalogue: Catalogue
) -> tuple[ArtifactAssessment, tuple[Match, ...]]:
    parser = MarkerParser(budget, artifact.final_origin, catalogue)
    decoding: Decoding | None = None
    state: Literal["analyzed", "partial", "skipped", "error"] = "analyzed"
    reason: Reason | None = None
    resource_guard = None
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
            elif parser.oversized_values_omitted:
                state, reason = "partial", "oversized_attribute"
    except CancelledError:
        raise
    except UnicodeError:
        state, reason = "partial", "encoding"
    except ParserBoundary:
        state, reason = "partial", "truncated" if artifact.truncated else "ambiguous_boundary"
    except ParserLimit as exc:
        state, reason = "partial", "resource_limit"
        resource_guard = exc.args[0]
    except TimeoutError:
        state, reason = "partial", "timeout"
    except Exception:
        state, reason = ("partial" if parser.matches else "error"), "analysis_failed"
    return _web.construct(
        ArtifactAssessment,
        artifact_id=artifact.artifact_id,
        probe_id=artifact.probe_id,
        hop_id=artifact.hop_id,
        origin=artifact.final_origin,
        sha256=artifact.sha256,
        observed_at=artifact.observed_at,
        state=state,
        reason=reason,
        decoding=decoding,
        truncated=artifact.truncated,
        resource_guard=resource_guard,
        recovered_style_blocks=parser.recovered_style_blocks,
        oversized_values_omitted=parser.oversized_values_omitted,
    ), tuple(parser.matches.values())


class TechnologyDetector:
    def __init__(self, *, clock: Callable[[], float] = monotonic) -> None:
        self._clock = clock

    def execute(self, request: TechnologyRequest) -> TechnologyToolResult:
        return self._run(request, Budget.start(request.timeout, self._clock))

    def execute_file(
        self, path: Path, timeout: float, output: Path | None = None
    ) -> TechnologyToolResult:
        budget = Budget.start(timeout, self._clock)
        result = TechnologyToolResult(
            execution_id=uuid4(),
            target="[redacted]",
            status=ToolStatus.FAILED,
            started_at=datetime.now(UTC),
            duration_ms=0,
        )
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

    def _run(self, request: TechnologyRequest, budget: Budget) -> TechnologyToolResult:
        start = budget.deadline - request.timeout
        result = TechnologyToolResult(
            execution_id=uuid4(),
            target="[redacted]",
            status=ToolStatus.FAILED,
            started_at=datetime.now(UTC),
            duration_ms=0,
        )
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
        self._limit_output(result)
        return _web.seal_assessment(result, MAX_TECHNOLOGY_OUTPUT)

    @staticmethod
    def _limit_output(result: TechnologyToolResult) -> None:
        data = result.data
        if data is None or result.serialized_size() <= MAX_TECHNOLOGY_OUTPUT:
            return
        _web.construction_problem(result, "output_limit")
        findings = list(data.findings)
        features = list(data.feature_signals)
        limitations = tuple(dict.fromkeys((*data.limitations, "output_limit")))
        while (findings or features) and result.serialized_size() > MAX_TECHNOLOGY_OUTPUT:
            removed = (features if features else findings).pop()
            identifiers = {removed.evidence_id, *removed.observation_ids}
            result.evidence = [
                item for item in result.evidence if item.evidence_id not in identifiers
            ]
            result.data = TechnologyResult.model_validate(
                data.model_dump(mode="python")
                | {
                    "findings": findings,
                    "feature_signals": features,
                    "limitations": limitations,
                    "detection_state": "detected" if findings or features else "unknown",
                }
            )

    def _analyze(
        self,
        source: HTTPArtifactSource,
        artifacts: tuple[HttpArtifact, ...],
        catalogue: Catalogue,
        budget: Budget,
        result: TechnologyToolResult,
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
            try:
                assessment, matches = _scan(artifact, budget, catalogue)
            except CancelledError:
                raise
            except Exception:
                if "construction_failed" not in limitations:
                    limitations.append("construction_failed")
                continue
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
            try:
                finding, items = _finding(
                    source.execution_id, origin, matches_by_artifact, versions
                )
            except CancelledError:
                raise
            except Exception:
                if "construction_failed" not in limitations:
                    limitations.append("construction_failed")
                continue
            if len(versions) > 1 and "version_conflict" not in limitations:
                limitations.append("version_conflict")
            (features if finding.category == "feature" else findings).append(finding)
            evidence.extend(items)
        analyzed = sum(a.decoding is not None for a in assessments)
        fields = dict(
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
        try:
            result.data = _web.construct(TechnologyResult, **fields)
        except CancelledError:
            raise
        except Exception:
            if "construction_failed" not in limitations:
                limitations.append("construction_failed")
            result.data = TechnologyResult.model_validate(fields)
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
        elif "construction_failed" in limitations and not assessments:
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
    confidence = confidence_for(
        [(artifact.artifact_id, match.ordinal, match.rule) for artifact, match in matches],
        versions,
    )
    for artifact, match in matches:
        rule_id, _, _, _, kind, token, _, family = match.rule
        evidence.append(
            _web.construct(
                Evidence,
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
                    "signal_family": family,
                    "tag_ordinal": match.ordinal,
                    "version": match.version,
                },
            )
        )
    _, technology_id, name, category, _, _, _, _ = matches[0][1].rule
    inferred = _web.construct(
        Evidence,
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
    finding = _web.construct(
        TechnologyFinding,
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
