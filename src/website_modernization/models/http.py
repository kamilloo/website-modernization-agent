from base64 import b64decode
from hashlib import sha256
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import Field, model_validator

from .common import UtcDatetime
from .domain import WebScheme
from .tool import ToolError
from .web import (
    PeerObservation,
    ProbeStatus,
    WebHostname,
    WebInventory,
    WebModel,
    WebOrigin,
    WebProbe,
    WebRequest,
)

MAX_BODY = 2 * 1024 * 1024
MAX_HTTP_OUTPUT = 12 * 1024 * 1024
type StatusCode = Annotated[int, Field(ge=200, le=599)]
type BodyOutcome = Literal["not_read", "complete", "truncated", "unsupported", "error", "not_html"]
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


class HTTPHop(WebModel):
    hop_id: UUID
    origin: WebOrigin
    url_id: SHA256
    status_code: StatusCode | None = None
    observed_at: UtcDatetime
    duration_ms: int = Field(ge=0)
    headers: tuple[ResponseHeader, ...] = Field(default=(), max_length=100)
    content_type: str | None = None
    content_encoding: str | None = None
    content_length: int | None = Field(default=None, ge=0)
    peer: PeerObservation | None = None
    tls_verified: bool | None = None
    trust_store_version: str | None = None
    trust_store_sha256: SHA256 | None = None
    redirect_target: WebOrigin | None = None
    body_outcome: BodyOutcome = "not_read"
    artifact_id: UUID | None = None
    error: ToolError | None = None

    @model_validator(mode="after")
    def check_transport(self) -> Self:
        https = self.origin.startswith("https:")
        port = 443 if https else 80
        if (
            (self.peer is not None and self.peer.peer_port not in {None, port})
            or (
                not https
                and (self.tls_verified is not None or self.trust_store_version is not None)
            )
            or ((self.trust_store_version is None) != (self.trust_store_sha256 is None))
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
        final = (self.final_origin, self.final_status_code)
        if (
            self.initial_origin != f"{self.scheme}://{self.hostname}"
            or (self.final_origin is None) != (self.final_status_code is None)
            or (self.status == ProbeStatus.COMPLETE and self.final_status_code is None)
            or (self.status == ProbeStatus.SKIPPED_BUDGET) != (self.started_at is None)
            or (
                self.final_origin is not None
                and (not self.hops or final != (self.hops[-1].origin, self.hops[-1].status_code))
            )
        ):
            raise ValueError("HTTP probe and final response do not reconcile.")
        return self


class HTTPResult(WebInventory[HTTPProbe]):
    artifacts: tuple[HttpArtifact, ...] = Field(default=(), max_length=4)
    artifacts_omitted: bool = False

    @model_validator(mode="after")
    def check_artifacts(self) -> Self:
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
