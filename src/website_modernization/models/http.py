from base64 import b64decode
from hashlib import sha256
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import Field, model_validator

from .common import UtcDatetime
from .domain import WebScheme
from .tool import ToolError
from .web import (
    TLS_POLICY,
    WEB_SCHEMES,
    PeerObservation,
    ProbeStatus,
    WebHostname,
    WebInventory,
    WebModel,
    WebOrigin,
    WebProbe,
    WebRequest,
    distinct_proofs,
    web_hosts,
)

MAX_BODY = 2 * 1024 * 1024
MAX_HTTP_OUTPUT = 12 * 1024 * 1024
REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
HTML_TYPES = frozenset({"text/html", "application/xhtml+xml"})
MEDIA_COMPONENT = r"[a-z0-9][a-z0-9!#$&^_.+-]{0,59}"
type MediaType = Annotated[str, Field(pattern=rf"^{MEDIA_COMPONENT}/{MEDIA_COMPONENT}$")]
type StatusCode = Annotated[int, Field(ge=200, le=599)]
type BodyOutcome = Literal[
    "not_read", "complete", "truncated", "unsupported", "error", "not_html", "unknown_content_type"
]
type RedirectOutcome = Literal[
    "not_redirected",
    "followed",
    "blocked",
    "invalid",
    "loop",
    "limit",
    "missing_location",
    "unknown",
]
type SHA256 = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class HTTPRequest(WebRequest):
    timeout: Annotated[float, Field(strict=True, gt=0, le=120)] = 60.0


class ResponseHeader(WebModel):
    name: Literal[
        "content-type",
        "content-length",
        "content-encoding",
        "server",
        "x-powered-by",
        "cache-control",
        "strict-transport-security",
    ]
    value: str = Field(max_length=1024, pattern=r"^[ -~]*$")

    @model_validator(mode="after")
    def check_technology_privacy(self) -> Self:
        if self.name in {"server", "x-powered-by"} and self.value != "[redacted]":
            raise ValueError("Technology header values must be redacted.")
        return self


class HTTPHop(WebModel):
    hop_id: UUID
    origin: WebOrigin
    url_id: SHA256
    status_code: StatusCode | None = None
    observed_at: UtcDatetime
    duration_ms: int = Field(ge=0)
    headers: tuple[ResponseHeader, ...] = Field(default=(), max_length=100)
    content_type: MediaType | None = None
    content_encoding: str | None = None
    content_length: int | None = Field(default=None, ge=0)
    peer: PeerObservation | None = None
    tls_verified: bool | None = None
    tls_policy_version: Literal["1.0"] | None = None
    trust_store_version: str | None = None
    trust_store_sha256: SHA256 | None = None
    redirect_target: WebOrigin | None = None
    body_outcome: BodyOutcome = "not_read"
    artifact_id: UUID | None = None
    artifact_omission: Literal["aggregate_limit", "deadline", "construction_failed"] | None = None
    error: ToolError | None = None

    @model_validator(mode="after")
    def check_transport(self) -> Self:
        https = self.origin.startswith("https:")
        port = 443 if https else 80
        body_expected = self.status_code is not None and self.status_code not in (
            REDIRECT_CODES | {204, 304}
        )
        captured = self.body_outcome in {"complete", "truncated"}
        if (
            ((self.body_outcome != "not_read") != body_expected)
            or (
                self.status_code is None
                and (
                    self.headers
                    or self.content_type is not None
                    or self.content_encoding is not None
                    or self.content_length is not None
                    or self.error is None
                )
            )
            or (self.redirect_target is not None and self.status_code not in REDIRECT_CODES)
            or (captured != (self.artifact_id is not None or self.artifact_omission is not None))
            or (self.artifact_id is not None and self.artifact_omission is not None)
            or (self.artifact_omission is not None and self.error is None)
            or (
                self.body_outcome in {"error", "unsupported", "truncated", "unknown_content_type"}
                and self.error is None
            )
            or (
                self.body_outcome in {"complete", "truncated", "unsupported"}
                and self.content_type not in HTML_TYPES
            )
            or (
                self.body_outcome == "not_html"
                and (self.content_type is None or self.content_type in HTML_TYPES)
            )
            or (self.body_outcome == "unknown_content_type" and self.content_type is not None)
        ):
            raise ValueError("HTTP response and body observations do not reconcile.")

        if (
            (self.peer is not None and self.peer.peer_port not in {None, port})
            or (
                not https
                and (self.tls_verified is not None or self.trust_store_version is not None)
            )
            or self.tls_policy_version != (TLS_POLICY if https else None)
            or ((self.trust_store_version is None) != (self.trust_store_sha256 is None))
            or (
                self.tls_verified is not None
                and (
                    self.trust_store_version is None
                    or self.peer is None
                    or self.peer.peer_port != 443
                )
            )
            or (self.tls_verified is False and self.status_code is not None)
            or (
                self.status_code is not None
                and (
                    self.peer is None
                    or self.peer.peer_port != port
                    or (https and self.tls_verified is not True)
                )
            )
            or (self.artifact_id is not None and self.body_outcome not in {"complete", "truncated"})
        ):
            raise ValueError("HTTP hop transport observations do not reconcile.")
        return self


class HttpArtifact(WebModel):
    artifact_id: UUID
    probe_id: UUID
    hop_id: UUID
    requested_origin: WebOrigin
    final_origin: WebOrigin
    observed_at: UtcDatetime
    status_code: StatusCode
    content_type: Literal["text/html", "application/xhtml+xml"]
    charset: str | None = Field(default=None, max_length=40)
    bytes_base64: str = Field(max_length=4 * ((MAX_BODY + 2) // 3))
    captured_bytes: int = Field(ge=0, le=MAX_BODY)
    sha256: SHA256
    complete: bool
    truncated: bool
    decoded_size: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def check_bytes(self) -> Self:
        raw = b64decode(self.bytes_base64, validate=True)
        if (
            len(raw) != self.captured_bytes
            or sha256(raw).hexdigest() != self.sha256
            or self.complete == self.truncated
            or (self.complete and self.decoded_size != len(raw))
            or (self.truncated and self.decoded_size is not None and self.decoded_size <= len(raw))
        ):
            raise ValueError("Artifact bytes, hash or completeness do not reconcile.")
        return self


class HTTPProbe(WebProbe):
    initial_origin: WebOrigin
    scheme: WebScheme
    hostname: WebHostname
    started_at: UtcDatetime | None = None
    hops: tuple[HTTPHop, ...] = Field(default=(), max_length=6)
    final_origin: WebOrigin | None = None
    final_status_code: StatusCode | None = None
    redirect_outcome: RedirectOutcome = "unknown"
    downgrade: bool | None = None

    @model_validator(mode="after")
    def check_final(self) -> Self:
        skipped = self.status == ProbeStatus.SKIPPED_BUDGET
        usable = any(hop.status_code is not None for hop in self.hops)
        redirected = any(hop.status_code in REDIRECT_CODES for hop in self.hops)
        downgraded = any(
            a.origin.startswith("https:") and b.origin.startswith("http:")
            for a, b in zip(self.hops, self.hops[1:])
        )
        last = self.hops[-1] if self.hops else None
        final = (
            (last.origin, last.status_code)
            if (last and last.status_code is not None and last.status_code not in REDIRECT_CODES)
            else (None, None)
        )
        failure_status = (
            {
                "destination_denied": ProbeStatus.BLOCKED,
                "operation_timeout": ProbeStatus.TIMEOUT,
                "tls_verification_failed": ProbeStatus.TLS_VERIFICATION_FAILED,
                "invalid_http_response": ProbeStatus.INVALID_RESPONSE,
                "response_limit": ProbeStatus.LIMIT_EXCEEDED,
            }.get(self.error.code, ProbeStatus.TRANSPORT_ERROR)
            if self.error is not None
            else None
        )
        if (
            self.initial_origin != f"{self.scheme}://{self.hostname}"
            or (self.hops and self.hops[0].origin != self.initial_origin)
            or (
                not self.hops
                and not skipped
                and (
                    self.status != ProbeStatus.TRANSPORT_ERROR
                    or self.error is None
                    or self.error.code != "probe_construction_failed"
                )
            )
            or (self.downgrade != (downgraded if redirected else None))
            or (redirected and self.redirect_outcome == "not_redirected")
            or (not redirected and self.redirect_outcome not in {"not_redirected", "unknown"})
            or (self.final_origin, self.final_status_code) != final
            or skipped != (self.started_at is None)
            or (
                skipped
                and (self.hops or self.redirect_outcome != "unknown" or self.downgrade is not None)
            )
            or any(
                a.status_code not in REDIRECT_CODES
                or a.redirect_target != b.origin
                or a.error is not None
                for a, b in zip(self.hops, self.hops[1:])
            )
            or (len({hop.url_id for hop in self.hops}) != len(self.hops))
            or (
                self.status == ProbeStatus.COMPLETE
                and (
                    self.final_status_code is None
                    or last is None
                    or last.error is not None
                    or last.body_outcome not in {"not_read", "complete", "not_html"}
                    or self.redirect_outcome
                    != ("followed" if len(self.hops) > 1 else "not_redirected")
                )
            )
            or (self.status == ProbeStatus.PARTIAL and not usable)
            or (not usable and not skipped and self.status != failure_status)
            or (last is not None and last.error != self.error)
            or (last is None and self.redirect_outcome != "unknown")
        ):
            raise ValueError("HTTP probe and final response do not reconcile.")
        return self


class HTTPResult(WebInventory[HTTPProbe]):
    artifacts: tuple[HttpArtifact, ...] = Field(default=(), max_length=4)
    artifacts_omitted: bool = False

    @model_validator(mode="after")
    def check_artifacts(self) -> Self:
        expected = tuple(
            (host, scheme)
            for host in web_hosts(self.hostname, self.registrable_domain)
            for scheme in WEB_SCHEMES
        )
        if tuple((probe.hostname, probe.scheme) for probe in self.probes) != expected:
            raise ValueError("HTTP probes must follow the deterministic plan.")
        hops = tuple(hop for probe in self.probes for hop in probe.hops)
        distinct_proofs(hop.peer for hop in hops if hop.peer is not None)
        if self.artifacts_omitted != any(hop.artifact_omission is not None for hop in hops):
            raise ValueError("Artifact omission summary must match the hops.")
        references = {
            (hop.artifact_id, probe.probe_id, hop.hop_id): (probe.initial_origin, hop)
            for probe in self.probes
            for hop in probe.hops
            if hop.artifact_id is not None
        }
        artifacts = {
            (item.artifact_id, item.probe_id, item.hop_id): item for item in self.artifacts
        }
        if (
            artifacts.keys() != references.keys()
            or len({item.artifact_id for item in self.artifacts}) != len(self.artifacts)
            or len({hop.hop_id for probe in self.probes for hop in probe.hops})
            != sum(len(probe.hops) for probe in self.probes)
        ):
            raise ValueError("Artifact and hop references do not reconcile.")
        for key, artifact in artifacts.items():
            origin, hop = references[key]
            if (
                artifact.requested_origin,
                artifact.final_origin,
                artifact.observed_at,
                artifact.status_code,
                artifact.content_type,
                artifact.complete,
            ) != (
                origin,
                hop.origin,
                hop.observed_at,
                hop.status_code,
                hop.content_type,
                hop.body_outcome == "complete",
            ):
                raise ValueError("Artifact metadata does not match its HTTP observation.")
        return self
