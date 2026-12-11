import base64
import binascii
from enum import StrEnum
from typing import Annotated, Literal, Self
from uuid import UUID

import dns.exception
import dns.name
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictStr,
    model_validator,
)

from ..network.policy import (
    CONFIG_VERSION,
    MAX_ALIASES,
    MAX_QUERY_RECORDS,
    MAX_RECORD_JSON,
    MAX_RECORDS,
    MAX_TEXT,
    POLICY_VERSION,
    NumericIP,
    ResolverConfig,
    TimeoutSeconds,
    address_disposition,
    checked_hostname,
    numeric_ip,
)
from .common import RequiredText, UtcDatetime
from .tool import ToolError, ToolRequest


def _absolute_name(value: str) -> str:
    try:
        name = dns.name.from_text(value, origin=None)
    except (dns.exception.DNSException, UnicodeError):
        raise ValueError("Invalid DNS name.") from None
    if not name.is_absolute() or name.canonicalize().to_text() != value:
        raise ValueError("Expected a canonical absolute DNS name.")
    return value


def _decode(value: str, bound: int) -> bytes:
    if len(value) > (bound + 2) // 3 * 4:
        raise ValueError("DNS byte value exceeds its limit.")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("Invalid base64 DNS value.") from None
    if len(decoded) > bound or base64.b64encode(decoded).decode("ascii") != value:
        raise ValueError("Invalid or oversized canonical base64 DNS value.")
    return decoded


type DNSName = Annotated[StrictStr, AfterValidator(_absolute_name)]
type Hostname = Annotated[StrictStr, AfterValidator(checked_hostname)]
type UInt32 = Annotated[int, Field(strict=True, ge=0, le=4294967295)]
type UInt16 = Annotated[int, Field(strict=True, ge=0, le=65535)]
type UInt8 = Annotated[int, Field(strict=True, ge=0, le=255)]
type Count = Annotated[int, Field(strict=True, ge=0, le=12)]


class RecordType(StrEnum):
    A = "A"
    AAAA = "AAAA"
    CNAME = "CNAME"
    NS = "NS"
    MX = "MX"
    TXT = "TXT"
    SOA = "SOA"
    CAA = "CAA"


class QueryStatus(StrEnum):
    ANSWER = "answer"
    NODATA = "nodata"
    NXDOMAIN = "nxdomain"
    REFERRAL = "referral"
    INCONCLUSIVE = "inconclusive"
    ADAPTER_ERROR = "adapter_error"
    SERVFAIL = "servfail"
    REFUSED = "refused"
    TIMEOUT = "timeout"
    TRANSPORT_ERROR = "transport_error"
    MALFORMED = "malformed_response"
    OTHER_RCODE = "other_rcode"
    LIMIT = "limit_exceeded"
    SKIPPED = "skipped_budget"
    BLOCKED = "blocked"


INCOMPLETE_NEGATIVE = frozenset({QueryStatus.REFERRAL, QueryStatus.INCONCLUSIVE})
COMPLETED = frozenset({QueryStatus.ANSWER, QueryStatus.NODATA, QueryStatus.NXDOMAIN})


class DNSRequest(ToolRequest):
    model_config = ConfigDict(frozen=True, extra="forbid")

    timeout: TimeoutSeconds = 60.0
    policy_version: RequiredText = POLICY_VERSION
    config_version: RequiredText = CONFIG_VERSION
    resolver: ResolverConfig | None = None
    allow_network: StrictBool = False


class _DNSModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", revalidate_instances="always")


class AddressData(_DNSModel):
    kind: Literal["address"] = "address"
    ip: NumericIP

    @property
    def disposition(self) -> Literal["permitted", "prohibited"]:
        return address_disposition(self.ip)


class NameData(_DNSModel):
    kind: Literal["name"] = "name"
    target: DNSName


class MXData(_DNSModel):
    kind: Literal["mx"] = "mx"
    preference: UInt16
    exchange: DNSName


class TXTData(_DNSModel):
    kind: Literal["txt"] = "txt"
    segments_base64: Annotated[tuple[StrictStr, ...], Field(min_length=1, max_length=MAX_TEXT)]
    text: StrictStr | None = None

    @model_validator(mode="after")
    def check_bytes(self) -> Self:
        segments = tuple(_decode(value, 255) for value in self.segments_base64)
        if sum(map(len, segments)) > MAX_TEXT:
            raise ValueError("TXT data exceeds its byte limit.")
        if self.text is not None and self.text.encode("utf-8") != b"".join(segments):
            raise ValueError("TXT text must match its original bytes.")
        return self


class SOAData(_DNSModel):
    kind: Literal["soa"] = "soa"
    mname: DNSName
    rname: DNSName
    serial: UInt32
    refresh: UInt32
    retry: UInt32
    expire: UInt32
    minimum: UInt32


class CAAData(_DNSModel):
    kind: Literal["caa"] = "caa"
    flags: UInt8
    tag_base64: StrictStr
    value_base64: StrictStr

    @model_validator(mode="after")
    def check_bytes(self) -> Self:
        tag = _decode(self.tag_base64, 255)
        if not tag:
            raise ValueError("CAA tag must be nonempty.")
        _decode(self.value_base64, 65533 - len(tag))
        return self


type RecordData = Annotated[
    AddressData | NameData | MXData | TXTData | SOAData | CAAData,
    Field(discriminator="kind"),
]

_PAYLOAD_TYPES = {
    RecordType.A: AddressData,
    RecordType.AAAA: AddressData,
    RecordType.CNAME: NameData,
    RecordType.NS: NameData,
    RecordType.MX: MXData,
    RecordType.TXT: TXTData,
    RecordType.SOA: SOAData,
    RecordType.CAA: CAAData,
}


class DNSRecord(_DNSModel):
    owner: DNSName
    rrtype: RecordType
    ttl: UInt32
    observed_at: UtcDatetime
    query_id: UUID
    payload: RecordData

    @model_validator(mode="after")
    def check_payload(self) -> Self:
        if not isinstance(self.payload, _PAYLOAD_TYPES[self.rrtype]):
            raise ValueError("DNS record payload and type disagree.")
        if isinstance(self.payload, AddressData):
            family = 4 if self.rrtype == RecordType.A else 6
            if numeric_ip(self.payload.ip).version != family:
                raise ValueError("DNS address family and record type disagree.")
        return self


class DNSQueryResult(_DNSModel):
    query_id: UUID
    qname: DNSName
    qtype: RecordType
    status: QueryStatus
    rcode: Annotated[int, Field(strict=True, ge=0, le=4095)] | None = None
    queried_at: UtcDatetime | None = None
    observed_at: UtcDatetime | None = None
    duration_ms: Annotated[int, Field(strict=True, ge=0)]
    resolver: ResolverConfig
    records: Annotated[tuple[DNSRecord, ...], Field(max_length=MAX_QUERY_RECORDS)] = ()
    cname_chain: Annotated[tuple[DNSName, ...], Field(max_length=MAX_ALIASES)] = ()
    terminal_name: DNSName | None = None
    negative_ttl: UInt32 | None = None
    truncated: StrictBool = False
    error: ToolError | None = None

    @model_validator(mode="after")
    def check_outcome(self) -> Self:
        completed = self.status in COMPLETED
        unattempted = self.status in {QueryStatus.SKIPPED, QueryStatus.BLOCKED}
        negative = self.status in {QueryStatus.NODATA, QueryStatus.NXDOMAIN}
        response_data = completed or self.status in INCOMPLETE_NEGATIVE
        expected_rcode = {
            QueryStatus.ANSWER: 0,
            QueryStatus.NODATA: 0,
            QueryStatus.REFERRAL: 0,
            QueryStatus.INCONCLUSIVE: 0,
            QueryStatus.NXDOMAIN: 3,
            QueryStatus.SERVFAIL: 2,
            QueryStatus.REFUSED: 5,
        }.get(self.status)
        if (
            (expected_rcode is not None and self.rcode != expected_rcode)
            or (self.status == QueryStatus.OTHER_RCODE and self.rcode in (None, 0, 2, 3, 5))
            or (unattempted and self.rcode is not None)
            or ((self.queried_at is None) != unattempted)
            or (unattempted and self.duration_ms != 0)
            or ((self.error is None) != completed)
            or (self.negative_ttl is not None and not negative)
            or (self.status == QueryStatus.NODATA and self.negative_ttl is None)
            or (self.rcode is not None and self.observed_at is None)
            or (response_data and self.observed_at is None)
            or (
                self.observed_at is not None
                and (self.queried_at is None or self.observed_at < self.queried_at)
            )
            or (self.truncated != (self.status == QueryStatus.LIMIT))
            or (self.terminal_name is None and (response_data or self.records or self.cname_chain))
            or (self.terminal_name is not None and not (response_data or self.truncated))
            or (self.records and not (response_data or self.truncated))
        ):
            raise ValueError("DNS query fields contradict its outcome.")
        names = (self.qname, *self.cname_chain)
        if len(set(names)) != len(names) or (
            self.terminal_name is not None and self.terminal_name != names[-1]
        ):
            raise ValueError("Invalid DNS alias chain.")
        found_requested = False
        aliases: dict[str, str] = {}
        for record in self.records:
            if (
                record.query_id != self.query_id
                or self.queried_at is None
                or record.observed_at != self.observed_at
            ):
                raise ValueError("DNS record provenance disagrees with its query.")
            if record.rrtype == RecordType.CNAME and isinstance(record.payload, NameData):
                if record.owner in aliases:
                    raise ValueError("Duplicate or conflicting alias.")
                aliases[record.owner] = record.payload.target
                found_requested |= self.qtype == RecordType.CNAME and record.owner == self.qname
            elif record.rrtype == self.qtype and record.owner == self.terminal_name:
                found_requested = True
            else:
                raise ValueError("DNS record is unrelated to its query.")
        if aliases != dict(zip(names[:-1], names[1:], strict=True)):
            raise ValueError("DNS alias records disagree with their chain.")
        if (self.status == QueryStatus.ANSWER and not found_requested) or (
            (negative or self.status in INCOMPLETE_NEGATIVE)
            and found_requested
            and not (self.status == QueryStatus.NXDOMAIN and self.qtype == RecordType.CNAME)
        ):
            raise ValueError("DNS records contradict the answer status.")
        return self


def query_plan(hostname: str, domain: str) -> tuple[tuple[str, RecordType], ...]:
    www = f"www.{domain}"
    hosts = (domain, www) if hostname in (domain, www) else (hostname,)
    return (
        *(
            (f"{host}.", rrtype)
            for host in hosts
            for rrtype in (RecordType.A, RecordType.AAAA, RecordType.CNAME)
        ),
        *(
            (f"{domain}.", rrtype)
            for rrtype in (
                RecordType.NS,
                RecordType.MX,
                RecordType.TXT,
                RecordType.SOA,
                RecordType.CAA,
            )
        ),
        (f"_dmarc.{domain}.", RecordType.TXT),
    )


class DNSResult(_DNSModel):
    hostname: Hostname
    registrable_domain: Hostname
    t01_execution_id: UUID
    resolver: ResolverConfig
    policy_version: Literal["1.0"] = POLICY_VERSION
    config_version: Literal["1.0"] = CONFIG_VERSION
    planned_count: Count
    attempted_count: Count
    completed_count: Count
    failed_count: Count
    skipped_count: Count
    queries: Annotated[tuple[DNSQueryResult, ...], Field(min_length=1, max_length=12)]
    inventory_complete: StrictBool

    @model_validator(mode="after")
    def check_inventory(self) -> Self:
        attempted = sum(query.queried_at is not None for query in self.queries)
        completed = sum(query.status in COMPLETED for query in self.queries)
        records = [record for query in self.queries for record in query.records]
        if (
            not (
                self.hostname == self.registrable_domain
                or self.hostname.endswith("." + self.registrable_domain)
            )
            or address_disposition(self.resolver.address) != "permitted"
            or self.planned_count != len(self.queries)
            or self.attempted_count != attempted
            or self.completed_count != completed
            or self.failed_count != attempted - completed
            or self.skipped_count != len(self.queries) - attempted
            or self.inventory_complete != (completed == len(self.queries))
            or any(query.resolver != self.resolver for query in self.queries)
            or len({query.query_id for query in self.queries}) != len(self.queries)
            or tuple((q.qname, q.qtype) for q in self.queries)
            != query_plan(self.hostname, self.registrable_domain)
            or len(records) > MAX_RECORDS
            or sum(record_json_size(record) for record in records) > MAX_RECORD_JSON
        ):
            raise ValueError("DNS inventory contradicts its plan, counts or limits.")
        return self


def record_json_size(record: DNSRecord) -> int:
    return len(record.model_dump_json().encode("utf-8"))
