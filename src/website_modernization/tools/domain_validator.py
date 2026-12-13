import re
import subprocess
import sys
from concurrent.futures import CancelledError
from datetime import UTC, datetime
from ipaddress import IPv6Address
from time import monotonic_ns
from typing import Literal
from unicodedata import category
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

import idna
from pydantic import JsonValue, TypeAdapter

from ..models.domain import DomainReason, ValidatedDomain, WebScheme
from ..models.evidence import Evidence, EvidenceType, VerificationStatus
from ..models.tool import ToolError, ToolRequest, ToolResult, ToolStatus
from ._offline_psl import PSL_COMMIT, PSL_SHA256, PSL_SOURCE, PSL_VERSION, TLDEXTRACT_VERSION

_PSL_RESULT = TypeAdapter(tuple[str, str, str])
REDACTED = "[redacted]"
POLICY_VERSION = "1.0"
CONFIG_VERSION = "1.0"
MAX_PSL_TIMEOUT_SECONDS = 10.0

_MAX_INPUT_BYTES = 4096
_EXPLICIT_SCHEME = re.compile(r"([a-z][a-z0-9+.-]*)://", re.ASCII | re.IGNORECASE)
_OPAQUE_SCHEME = re.compile(r"[a-z][a-z0-9+-]*:", re.ASCII | re.IGNORECASE)
_PORT = re.compile(r"[1-9][0-9]{0,4}")
_NUMERIC_LABEL = re.compile(r"(?:[0-9]+|0x[0-9a-f]*)")
_LOCAL_NAMES = frozenset(
    {"localhost", "local", "internal", "lan", "home.arpa", "test", "invalid", "example", "onion"}
)
_BLOCKED_MESSAGES = {
    DomainReason.IP_LITERAL: "IP and ambiguous numeric targets are prohibited.",
    DomainReason.UNSAFE_SCHEME: "Only HTTP and HTTPS targets are allowed.",
    DomainReason.CREDENTIALS: "Credentials in the authority are prohibited.",
    DomainReason.UNSAFE_PORT: "Only the scheme's default port is allowed.",
    DomainReason.LOCAL_TARGET: "Local or special-use names are prohibited.",
    DomainReason.UNSAFE_AUTHORITY: "The authority contains prohibited syntax.",
}


class _Rejected(Exception):
    def __init__(self, reason: DomainReason, *, syntax_valid: bool | None = None) -> None:
        self.reason = reason
        self.syntax_valid = syntax_valid


class _DependencyFailure(Exception):
    pass


class _PslTimeout(Exception):
    pass


class _UnsupportedVersion(Exception):
    def __init__(self, kind: Literal["policy", "config"]) -> None:
        self.kind = kind


def _safe_rejected_target(raw: str) -> str:
    if len(raw.encode("utf-8")) <= _MAX_INPUT_BYTES:
        candidate = raw.strip(" ")
        scheme = _EXPLICIT_SCHEME.match(candidate)
        if scheme:
            if scheme[1].lower() not in ("http", "https"):
                return REDACTED
            candidate = candidate[scheme.end() :]
        elif (opaque := _OPAQUE_SCHEME.match(candidate)) and not candidate[
            opaque.end() :
        ].isdecimal():
            return REDACTED
        if (
            ":" in candidate
            and not re.fullmatch(r"[0-9a-fA-F.:\[\]]+", candidate)
            and not re.fullmatch(r"[^:]+:[0-9]*", candidate)
        ):
            return REDACTED
        if candidate and all(char.isalnum() or char in ".-_:[]" for char in candidate):
            return raw
    return REDACTED


def _parse_authority(authority: str) -> tuple[str, int | None]:
    if not authority:
        raise _Rejected(DomainReason.INVALID_URL, syntax_valid=False)
    if "@" in authority:
        raise _Rejected(DomainReason.CREDENTIALS)
    if "%" in authority or any(category(char) == "Cf" for char in authority):
        raise _Rejected(DomainReason.UNSAFE_AUTHORITY)
    if "[" in authority or "]" in authority or authority.count(":") > 1:
        bracketed = re.fullmatch(r"\[([^\[\]]+)\](?::[^:]*)?", authority)
        try:
            IPv6Address(bracketed[1] if bracketed else authority)
        except ValueError:
            raise _Rejected(DomainReason.UNSAFE_AUTHORITY) from None
        raise _Rejected(DomainReason.IP_LITERAL)

    host, separator, port_text = authority.partition(":")
    if not separator:
        return host, None
    if not _PORT.fullmatch(port_text) or int(port_text) > 65535:
        raise _Rejected(DomainReason.INVALID_PORT, syntax_valid=False)
    return host, int(port_text)


def _normalize_hostname(host: str) -> str:
    if "_" in host:
        raise _Rejected(DomainReason.INVALID_HOSTNAME, syntax_valid=False)
    try:
        # UTS #46 may ignore some invisible characters. Reject them before mapping.
        if any(not idna.uts46_remap(char) for char in host if not char.isascii()):
            raise _Rejected(DomainReason.UNSAFE_AUTHORITY)
        mapped = idna.uts46_remap(host, std3_rules=True, transitional=False).removesuffix(".")
    except idna.IDNAError:
        raise _Rejected(DomainReason.INVALID_IDNA, syntax_valid=False) from None

    labels = mapped.split(".")
    if any(
        not label or "_" in label or label.startswith("-") or label.endswith("-")
        for label in labels
    ):
        raise _Rejected(DomainReason.INVALID_HOSTNAME, syntax_valid=False)
    if _NUMERIC_LABEL.fullmatch(labels[-1]):
        raise _Rejected(DomainReason.IP_LITERAL)
    try:
        return idna.encode(mapped, strict=True).decode("ascii")
    except idna.IDNAError:
        raise _Rejected(DomainReason.INVALID_IDNA, syntax_valid=False) from None


class _PslLookup:
    def __init__(self, started_ns: int, timeout: float) -> None:
        self.started_ns = started_ns
        self.timeout = timeout
        self.status: Literal["not_attempted", "incomplete", "completed"] = "not_attempted"

    def extract(self, hostname: str) -> tuple[str, str, str]:
        launch_ns = monotonic_ns()
        remaining = self.timeout - (launch_ns - self.started_ns) / 1_000_000_000
        budget = min(remaining, MAX_PSL_TIMEOUT_SECONDS)
        if budget <= 0:
            raise _PslTimeout
        self.status = "incomplete"
        try:
            process = subprocess.run(
                [sys.executable, "-m", "website_modernization.tools._offline_psl"],
                input=hostname,
                capture_output=True,
                encoding="utf-8",
                timeout=budget,
                check=True,
            )
            if process.stderr:
                raise _DependencyFailure
            result = _PSL_RESULT.validate_json(process.stdout)
        except subprocess.TimeoutExpired:
            raise _PslTimeout from None
        except (OSError, ValueError, subprocess.SubprocessError):
            raise _DependencyFailure from None
        # Process creation can outlast the wait timeout on some platforms.
        if (monotonic_ns() - launch_ns) / 1_000_000_000 >= budget:
            raise _PslTimeout
        # A complete worker response is emitted only after the hash check and extraction.
        self.status = "completed"
        return result


class DomainValidator:
    def _validate(self, raw: str, psl: _PslLookup) -> ValidatedDomain:
        if len(raw.encode("utf-8")) > _MAX_INPUT_BYTES:
            raise _Rejected(DomainReason.INPUT_TOO_LONG)
        target = raw.strip(" ")
        if any(char.isspace() or category(char) == "Cc" for char in target):
            raise _Rejected(DomainReason.INVALID_URL, syntax_valid=False)
        if "\\" in target or target.startswith("//"):
            raise _Rejected(DomainReason.UNSAFE_AUTHORITY)

        prefix = _EXPLICIT_SCHEME.match(target)
        scheme: WebScheme = "https"
        if prefix:
            match prefix[1].lower():
                case "http":
                    scheme = "http"
                case "https":
                    pass
                case _:
                    raise _Rejected(DomainReason.UNSAFE_SCHEME)
            target = target[prefix.end() :]

        authority = re.split(r"[/?#]", target, maxsplit=1)[0]
        opaque = _OPAQUE_SCHEME.match(authority)
        if not prefix and opaque and "@" not in authority:
            remainder = authority[opaque.end() :]
            scheme_name = opaque[0][:-1].lower()
            if scheme_name in {"http", "https"} or (
                scheme_name not in _LOCAL_NAMES
                and remainder
                and not remainder.isdecimal()
                and ":" not in remainder
            ):
                raise _Rejected(DomainReason.UNSAFE_SCHEME)

        host, port = _parse_authority(authority)
        hostname = _normalize_hostname(host)
        if not prefix and port == 80:
            scheme = "http"
        if port is not None and port != (80 if scheme == "http" else 443):
            raise _Rejected(DomainReason.UNSAFE_PORT)
        if any(hostname == name or hostname.endswith("." + name) for name in _LOCAL_NAMES):
            raise _Rejected(DomainReason.LOCAL_TARGET)

        try:
            parts = urlsplit(f"{scheme}://{authority}{target[len(authority) :]}")
        except ValueError:
            raise _Rejected(DomainReason.UNSAFE_AUTHORITY) from None
        registrable_domain, subdomain, suffix = psl.extract(hostname)
        if not suffix:
            if "." not in hostname:
                raise _Rejected(DomainReason.LOCAL_TARGET)
            raise _Rejected(DomainReason.UNKNOWN_SUFFIX, syntax_valid=True)
        if not registrable_domain:
            raise _Rejected(DomainReason.PUBLIC_SUFFIX_ONLY, syntax_valid=True)

        before_fragment, fragment_delimiter, fragment = target.partition("#")
        return ValidatedDomain(
            is_valid=True,
            original_input=raw,
            normalized_url=urlunsplit((scheme, hostname, parts.path, parts.query, "")),
            normalized_origin=f"{scheme}://{hostname}",
            scheme=scheme,
            scheme_inferred=prefix is None,
            hostname=hostname,
            registrable_domain=registrable_domain,
            subdomain=subdomain or None,
            public_suffix=suffix,
            path=parts.path,
            query=parts.query if "?" in before_fragment else None,
            fragment=fragment if fragment_delimiter else None,
            port=port,
            is_idn=not host.isascii()
            or any(label.startswith("xn--") for label in hostname.split(".")),
        )

    def execute(self, request: ToolRequest) -> ToolResult[ValidatedDomain]:
        started_at = datetime.now(UTC)
        started_ns = monotonic_ns()
        psl = _PslLookup(started_ns, request.timeout)
        versions_applied = False
        target = request.target
        errors: list[ToolError] = []
        warnings: list[str] = []
        facts: dict[str, JsonValue] = {}
        data: ValidatedDomain | None = None
        try:
            if request.policy_version != POLICY_VERSION:
                raise _UnsupportedVersion("policy")
            if request.config_version != CONFIG_VERSION:
                raise _UnsupportedVersion("config")
            versions_applied = True
            data = self._validate(target, psl)
        except _Rejected as rejected:
            target = _safe_rejected_target(target)
            data = ValidatedDomain(
                is_valid=False, original_input=target, reason_code=rejected.reason
            )
            facts["validation_passed"] = False
            if rejected.syntax_valid is not None:
                facts["syntax_valid"] = rejected.syntax_valid
            status = ToolStatus.SUCCESS
            if rejected.reason in _BLOCKED_MESSAGES:
                status = ToolStatus.BLOCKED
                facts["policy_allowed"] = False
                errors.append(
                    ToolError(
                        code=rejected.reason.value,
                        message=_BLOCKED_MESSAGES[rejected.reason],
                        retryable=False,
                    )
                )
        except _PslTimeout:
            status = ToolStatus.TIMEOUT
            target = REDACTED
            errors.append(
                ToolError(code="psl_timeout", message="PSL extraction timed out.", retryable=True)
            )
        except _UnsupportedVersion as unsupported:
            status = ToolStatus.FAILED
            target = REDACTED
            errors.append(
                ToolError(
                    code=f"unsupported_{unsupported.kind}_version",
                    message="The requested policy or configuration version is unsupported.",
                    retryable=False,
                )
            )
        except _DependencyFailure:
            status = ToolStatus.FAILED
            target = REDACTED
            errors.append(
                ToolError(
                    code=DomainReason.DEPENDENCY_FAILURE.value,
                    message="The pinned Public Suffix List could not be used.",
                    retryable=False,
                )
            )
        except CancelledError:
            raise
        except Exception:
            status = ToolStatus.FAILED
            target = REDACTED
            errors.append(
                ToolError(
                    code=DomainReason.INTERNAL_ERROR.value,
                    message="Domain validation could not be completed.",
                    retryable=False,
                )
            )
        else:
            status = ToolStatus.SUCCESS
            facts.update(
                validation_passed=True,
                syntax_valid=True,
                policy_allowed=True,
                hostname=data.hostname,
                registrable_domain=data.registrable_domain,
                public_suffix=data.public_suffix,
            )
            if data.scheme_inferred:
                warnings.append(
                    "The scheme was inferred from the input; availability was not checked."
                )

        details: dict[str, JsonValue] = {
            "applied_policy_version": POLICY_VERSION if versions_applied else None,
            "applied_config_version": CONFIG_VERSION if versions_applied else None,
            "idna_version": idna.__version__,
            "tldextract_version": TLDEXTRACT_VERSION,
            "configured_psl": {
                "source": PSL_SOURCE,
                "version": PSL_VERSION,
                "commit": PSL_COMMIT,
                "sha256": PSL_SHA256,
                "section": "ICANN",
            },
            "psl_lookup_status": psl.status,
            "psl_integrity_verified": True if psl.status == "completed" else None,
            "psl_used": (None if psl.status == "incomplete" else psl.status == "completed"),
        }
        if status in {ToolStatus.FAILED, ToolStatus.TIMEOUT}:
            facts["validation_passed"] = None
        observed_at = datetime.now(UTC)
        return ToolResult[ValidatedDomain](
            tool_name="T01",
            tool_version="0.1.1",
            execution_id=uuid4(),
            target=target,
            status=status,
            started_at=started_at,
            duration_ms=(monotonic_ns() - started_ns) // 1_000_000,
            data=data,
            evidence=[
                Evidence(
                    evidence_id=uuid4(),
                    subject=(data.hostname if data and data.hostname else "T01 target"),
                    attribute=f"domain.{attribute}",
                    value=value,
                    evidence_type=EvidenceType.UNKNOWN if value is None else EvidenceType.OBSERVED,
                    source="T01",
                    observed_at=observed_at,
                    verification_status=(
                        VerificationStatus.UNVERIFIED
                        if value is None
                        else VerificationStatus.VERIFIED
                    ),
                    details=details,
                )
                for attribute, value in facts.items()
            ],
            warnings=warnings,
            errors=errors,
        )
