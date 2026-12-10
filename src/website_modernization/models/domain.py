from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, StrictBool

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
    port: int | None = None
    is_idn: StrictBool | None = None
    reason_code: DomainReason | None = None
