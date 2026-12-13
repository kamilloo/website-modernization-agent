"""Pinned RDAP registry policy and transport over the M05 socket boundary."""

from collections.abc import Callable
from datetime import datetime
from email.utils import parsedate_to_datetime
from hashlib import sha256
from importlib.resources import files
from math import ceil
from threading import Lock
from typing import Annotated, Literal

import httpx
from pydantic import Field

from ..models._json import strict_json
from ..models.http import REDIRECT_CODES
from ..models.registration import REGISTRY_MANIFEST_SHA256
from ..models.web import WebModel
from .budget import Budget
from .destination import Destination
from .http import InvalidResponse, ResponseReader, media_type
from .policy import checked_hostname
from .transport import ConnectionTrace, SecureTransport, tls_context, trust_bundle

MANIFEST_SHA256 = REGISTRY_MANIFEST_SHA256
JSON_TYPES = frozenset({"application/rdap+json", "application/json"})


class RegistryManifest(WebModel):
    version: Literal["1.0"]
    registry_id: Literal["nask-pl"]
    suffix: Literal["pl"]
    origin: Literal["https://rdap.dns.pl"]
    prefix: Literal["/domain/"]
    redirect_templates: tuple[
        Annotated[str, Field(pattern=r"^https://[a-z0-9.-]+/(?:[a-z0-9_-]+/)*domain/\{domain\}$")],
        ...,
    ] = Field(max_length=3)
    source: Literal["https://www.dns.pl/en/RDAP_in_NASK"]
    verified_on: str
    access: Literal["unverified", "approved"]
    minimum_interval: int = Field(ge=1, le=86400)

    def supports(self, domain: str) -> bool:
        return checked_hostname(domain).endswith("." + self.suffix)

    def lookup_url(self, domain: str) -> str:
        if not self.supports(domain):
            raise ValueError("Unsupported registry domain.")
        return self.origin + self.prefix + domain

    def redirect_url(self, domain: str, locations: list[str], current: str) -> str | None:
        if len(locations) != 1:
            return None
        location = locations[0]
        if location.startswith("/") and not location.startswith("//"):
            origin, _, _ = current[8:].partition("/")
            location = "https://" + origin + location
        if location in {template.format(domain=domain) for template in self.redirect_templates}:
            return location
        return None


def load_manifest() -> RegistryManifest:
    with files(__package__).joinpath("registry_endpoints.json").open("rb") as stream:
        raw = stream.read(16 * 1024)
    if sha256(raw).hexdigest() != MANIFEST_SHA256:
        raise ValueError("Registry manifest integrity check failed.")
    return RegistryManifest.model_validate(strict_json(raw, max_nodes=64, max_string=2048))


class RegistryLimiter:
    def __init__(self) -> None:
        self._lock = Lock()
        self._next: dict[str, float] = {}
        self._active: set[str] = set()

    def acquire(self, manifest: RegistryManifest, budget: Budget) -> bool:
        with self._lock:
            key = manifest.registry_id
            now = budget.clock()
            if key in self._active or now < self._next.get(key, now):
                return False
            self._active.add(key)
            return True

    def release(self, manifest: RegistryManifest, budget: Budget, cooldown: int | None) -> None:
        with self._lock:
            key = manifest.registry_id
            self._next[key] = budget.clock() + max(manifest.minimum_interval, cooldown or 0)
            self._active.remove(key)


LIMITER = RegistryLimiter()


def retry_after(headers: httpx.Headers, now: datetime) -> int | None:
    values = headers.get_list("retry-after")
    if len(values) != 1 or len(values[0]) > 80:
        return None
    value = values[0]
    if value.isascii() and value.isdecimal():
        return min(86400, int(value))
    try:
        until = parsedate_to_datetime(value)
        if until.tzinfo is not None:
            return min(86400, max(0, ceil((until - now).total_seconds())))
    except (ValueError, OverflowError):
        pass
    return None


def exchange(
    transport: SecureTransport,
    manifest: RegistryManifest,
    domain: str,
    url: str,
    budget: Budget,
    trace: ConnectionTrace,
    response: Callable[[int], None],
) -> tuple[int, httpx.Headers, list[str], dict[str, object] | None]:
    first = manifest.lookup_url(domain)
    if manifest.access != "approved" or (
        url != first and manifest.redirect_url(domain, [url], first) != url
    ):
        raise ValueError("Registry endpoint is not approved.")
    hostname, _, path = url.removeprefix("https://").partition("/")
    destination = Destination(hostname, "https", 443)
    budget.require_remaining()
    context = tls_context()
    _, trace.trust_store_version, trace.trust_store_sha256 = trust_bundle()
    with transport.tls(destination, budget, trace, context) as sock:
        reader = ResponseReader(budget)
        status, raw_headers, locations = reader.get(
            sock, hostname, ("/" + path).encode("ascii"), b"application/rdap+json, application/json"
        )
        response(status)
        headers = httpx.Headers(raw_headers)
        if status in REDIRECT_CODES or status not in {200, 404}:
            return status, headers, locations, None
        if media_type(headers) not in JSON_TYPES:
            if status == 404:
                return status, headers, locations, None
            raise InvalidResponse
        encodings = headers.get_list("content-encoding")
        if encodings and [v.strip().lower() for v in encodings] != ["identity"]:
            raise InvalidResponse
        body = reader.body(sock, strict_end=True)
        if body.outcome != "complete" or body.content is None:
            raise body.error or InvalidResponse()
        budget.require_remaining()
        try:
            payload = strict_json(body.content, max_nodes=20_000, max_string=16_384)
        except ValueError:
            raise InvalidResponse from None
        budget.require_remaining()
        return status, headers, locations, payload
