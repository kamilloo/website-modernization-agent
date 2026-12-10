"""Versioned rules shared by resolver configuration and destination authorization."""

import re
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from typing import Annotated, Literal

import idna
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StrictStr

POLICY_VERSION: Literal["1.0"] = "1.0"
CONFIG_VERSION: Literal["1.0"] = "1.0"
MAX_TIMEOUT = 120
QUERY_TIMEOUT = 5
MAX_WIRE = 65535
MAX_QUERY_RECORDS = 128
MAX_TEXT = 4096
MAX_ALIASES = 8
MAX_RECORDS = 512
MAX_RECORD_JSON = 1536 * 1024
MAX_OUTPUT = 2 * 1024 * 1024

# Explicit exclusions cover gaps and cross-version differences in ipaddress.
_IPV4_DENIED = tuple(
    ip_network(prefix)
    for prefix in (
        "0.0.0.0/8",
        "100.64.0.0/10",
        "168.63.129.16/32",  # Azure platform virtual address.
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
    )
)
_IPV6_GLOBAL = ip_network("2000::/3")
_IPV6_DENIED = tuple(
    ip_network(prefix)
    for prefix in (
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/20",
    )
)
_LOCAL_NAMES = {
    "localhost",
    "local",
    "internal",
    "lan",
    "home.arpa",
    "test",
    "invalid",
    "example",
    "onion",
    "alt",
    "arpa",
}


def numeric_ip(value: str) -> IPv4Address | IPv6Address:
    address = ip_address(value)
    if "%" in value or str(address) != value:
        raise ValueError("IP address must be canonical and unscoped.")
    return address


def address_disposition(value: str) -> Literal["permitted", "prohibited"]:
    address = numeric_ip(value)
    if (
        not address.is_global
        or address.is_private
        or address.is_reserved
        or address.is_multicast
        or address.is_loopback
        or address.is_link_local
        or address.is_unspecified
    ):
        return "prohibited"
    if isinstance(address, IPv4Address):
        denied = any(address in network for network in _IPV4_DENIED)
    else:
        denied = address not in _IPV6_GLOBAL or any(address in network for network in _IPV6_DENIED)
    return "prohibited" if denied else "permitted"


def checked_hostname(host: str) -> str:
    if (
        not host.isascii()
        or host != host.lower()
        or host.endswith(".")
        or "." not in host
        or re.fullmatch(r"[0-9]+|0x[0-9a-f]*", host.rsplit(".", 1)[-1])
        or any(host == name or host.endswith("." + name) for name in _LOCAL_NAMES)
        or idna.encode(host, strict=True).decode("ascii") != host
    ):
        raise ValueError("Destination requires a canonical public hostname.")
    return host


def _canonical_ip(value: str) -> str:
    numeric_ip(value)
    return value


type NumericIP = Annotated[StrictStr, AfterValidator(_canonical_ip)]
type TimeoutSeconds = Annotated[float, Field(strict=True, gt=0, le=MAX_TIMEOUT)]


class ResolverConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    address: NumericIP
    port: Literal[53] = 53
    source: Literal["operator_configured"] = "operator_configured"


def require_resolver(resolver: ResolverConfig | None, allow_network: bool) -> ResolverConfig:
    if (
        allow_network is not True
        or resolver is None
        or resolver.port != 53
        or resolver.source != "operator_configured"
        or address_disposition(resolver.address) != "permitted"
    ):
        raise ValueError("An approved recursive resolver and explicit network opt-in are required.")
    return resolver
