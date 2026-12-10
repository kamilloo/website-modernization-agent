from enum import StrEnum
from typing import Literal, Self
from urllib.parse import urlunsplit

import idna
from pydantic import BaseModel, StrictBool, StrictInt, model_validator

from .common import RequiredText

type WebScheme = Literal["http", "https"]


class DomainReason(StrEnum):
    INVALID_URL = "invalid_url"
    INVALID_HOSTNAME = "invalid_hostname"
    INVALID_IDNA = "invalid_idna"
    UNKNOWN_SUFFIX = "unknown_suffix"
    PUBLIC_SUFFIX_ONLY = "public_suffix_only"
    INPUT_TOO_LONG = "input_too_long"
    INVALID_PORT = "invalid_port"
    IP_LITERAL = "ip_literal"
    UNSAFE_SCHEME = "unsafe_scheme"
    CREDENTIALS = "credentials"
    UNSAFE_PORT = "unsafe_port"
    LOCAL_TARGET = "local_target"
    UNSAFE_AUTHORITY = "unsafe_authority"
    DEPENDENCY_FAILURE = "dependency_failure"
    INTERNAL_ERROR = "internal_error"


class ValidatedDomain(BaseModel):
    is_valid: StrictBool
    original_input: RequiredText
    normalized_url: str | None = None
    normalized_origin: str | None = None
    scheme: WebScheme | None = None
    scheme_inferred: StrictBool | None = None
    hostname: str | None = None
    registrable_domain: str | None = None
    subdomain: str | None = None
    public_suffix: str | None = None
    path: str | None = None
    query: str | None = None
    fragment: str | None = None
    port: StrictInt | None = None
    is_idn: StrictBool | None = None
    reason_code: DomainReason | None = None

    @model_validator(mode="after")
    def validate_identity(self) -> Self:
        identity = (
            self.normalized_url,
            self.normalized_origin,
            self.scheme,
            self.scheme_inferred,
            self.hostname,
            self.registrable_domain,
            self.subdomain,
            self.public_suffix,
            self.path,
            self.query,
            self.fragment,
            self.port,
            self.is_idn,
        )
        if not self.is_valid:
            if self.reason_code is None or any(value is not None for value in identity):
                raise ValueError("A rejected domain requires a reason and no normalized fields.")
            return self

        if (
            self.reason_code is not None
            or not self.scheme
            or self.scheme_inferred is None
            or not self.hostname
            or not self.registrable_domain
            or not self.public_suffix
            or self.path is None
            or self.is_idn is None
        ):
            raise ValueError("A valid domain requires a complete identity and no rejection reason.")

        label, _, suffix = self.registrable_domain.partition(".")
        hostname = (
            f"{self.subdomain}.{self.registrable_domain}"
            if self.subdomain is not None
            else self.registrable_domain
        )
        if not label or suffix != self.public_suffix or hostname != self.hostname:
            raise ValueError("Hostname, subdomain, registrable domain and suffix must agree.")
        if not (
            hostname.isascii()
            and hostname == hostname.lower()
            and not hostname.endswith(".")
            and not hostname.rsplit(".", 1)[-1].isdecimal()
            and idna.encode(hostname, strict=True).decode("ascii") == hostname
        ):
            raise ValueError("The hostname must be a canonical ASCII DNS name.")

        default_port = 80 if self.scheme == "http" else 443
        if self.port is not None and self.port != default_port:
            raise ValueError("An explicit port must match the scheme default.")
        if self.scheme_inferred and self.scheme != ("http" if self.port == 80 else "https"):
            raise ValueError("The inferred scheme must match the bare-target port policy.")
        if self.normalized_origin != f"{self.scheme}://{hostname}":
            raise ValueError("The normalized origin must match the scheme and hostname.")
        if (
            (self.path and not self.path.startswith("/"))
            or "?" in self.path
            or "#" in self.path
            or "#" in (self.query or "")
            or self.normalized_url
            != urlunsplit((self.scheme, hostname, self.path, self.query or "", ""))
        ):
            raise ValueError(
                "The normalized URL must match the normalized identity and components."
            )
        return self
