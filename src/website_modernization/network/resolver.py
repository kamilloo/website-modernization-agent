"""Single-endpoint recursive DNS transport and bounded answer parsing."""

import base64
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import ip_address
from socket import AF_INET, AF_INET6, SOCK_DGRAM, SOCK_STREAM, AddressFamily, socket
from typing import Protocol
from uuid import UUID

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdataclass
import dns.rdatatype
from dns.rdata import Rdata
from dns.rdtypes.ANY.CAA import CAA
from dns.rdtypes.ANY.CNAME import CNAME
from dns.rdtypes.ANY.MX import MX
from dns.rdtypes.ANY.NS import NS
from dns.rdtypes.ANY.SOA import SOA
from dns.rdtypes.ANY.TXT import TXT
from dns.rdtypes.IN.A import A
from dns.rdtypes.IN.AAAA import AAAA
from dns.rrset import RRset

from ..models.common import UtcDatetime
from ..models.dns import (
    COMPLETED,
    AddressData,
    CAAData,
    DNSQueryResult,
    DNSRecord,
    MXData,
    NameData,
    QueryStatus,
    RecordData,
    RecordType,
    SOAData,
    TXTData,
)
from ..models.tool import ToolError
from .budget import Budget
from .policy import (
    MAX_ALIASES,
    MAX_QUERY_RECORDS,
    MAX_TEXT,
    MAX_WIRE,
    QUERY_TIMEOUT,
    ResolverConfig,
    require_resolver,
)

_MESSAGES = {
    QueryStatus.SERVFAIL: "The recursive resolver reported a server failure.",
    QueryStatus.REFUSED: "The recursive resolver refused the question.",
    QueryStatus.TIMEOUT: "The DNS query deadline expired.",
    QueryStatus.TRANSPORT_ERROR: "The recursive resolver transport failed.",
    QueryStatus.MALFORMED: "The DNS response did not match the query or answer contract.",
    QueryStatus.OTHER_RCODE: "The recursive resolver returned another DNS error.",
    QueryStatus.LIMIT: "The DNS response exceeded a processing or retention limit.",
    QueryStatus.SKIPPED: "The execution budget expired before this query.",
    QueryStatus.BLOCKED: "Resolver transport was denied by policy.",
}


@dataclass(frozen=True)
class Question:
    query_id: UUID
    qname: str
    qtype: RecordType

    def outcome(
        self,
        resolver: ResolverConfig,
        status: QueryStatus,
        queried_at: UtcDatetime | None,
        duration_ms: int,
        *,
        rcode: int | None = None,
        records: tuple[DNSRecord, ...] = (),
        chain: tuple[str, ...] = (),
        terminal: str | None = None,
        negative_soa: bool = False,
    ) -> DNSQueryResult:
        return DNSQueryResult(
            query_id=self.query_id,
            qname=self.qname,
            qtype=self.qtype,
            resolver=resolver,
            status=status,
            queried_at=queried_at,
            duration_ms=duration_ms,
            rcode=rcode,
            records=records,
            cname_chain=chain,
            terminal_name=terminal,
            truncated=status == QueryStatus.LIMIT,
            negative_soa=negative_soa,
            error=None
            if status in COMPLETED
            else ToolError(
                code=status.value,
                message=_MESSAGES[status],
                retryable=status
                in {
                    QueryStatus.SERVFAIL,
                    QueryStatus.TIMEOUT,
                    QueryStatus.TRANSPORT_ERROR,
                    QueryStatus.SKIPPED,
                },
            ),
        )


class Resolver(Protocol):
    def query(
        self,
        question: Question,
        resolver: ResolverConfig,
        budget: Budget,
        *,
        allow_network: bool = False,
    ) -> DNSQueryResult: ...


class _LimitExceeded(Exception):
    pass


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _name(value: dns.name.Name) -> str:
    return value.canonicalize().to_text()


def _payload(value: Rdata) -> RecordData:
    match value:
        case A() | AAAA():
            return AddressData(ip=str(ip_address(value.address)))
        case CNAME() | NS():
            return NameData(target=_name(value.target))
        case MX():
            return MXData(preference=value.preference, exchange=_name(value.exchange))
        case TXT():
            if sum(map(len, value.strings)) > MAX_TEXT or len(value.strings) > MAX_TEXT:
                raise _LimitExceeded
            try:
                text = b"".join(value.strings).decode("utf-8")
            except UnicodeDecodeError:
                text = None
            return TXTData(segments_base64=tuple(map(_b64, value.strings)), text=text)
        case SOA():
            return SOAData(
                mname=_name(value.mname),
                rname=_name(value.rname),
                serial=value.serial,
                refresh=value.refresh,
                retry=value.retry,
                expire=value.expire,
                minimum=value.minimum,
            )
        case CAA():
            return CAAData(
                flags=value.flags, tag_base64=_b64(value.tag), value_base64=_b64(value.value)
            )
        case _:
            raise ValueError("Unexpected DNS payload.")


def _answers(
    response: dns.message.Message, question: Question, observed_at: datetime
) -> tuple[tuple[DNSRecord, ...], tuple[str, ...], bool]:
    rrsets: dict[tuple[str, RecordType], RRset] = {}
    count = 0
    for rrset in response.answer:
        count += len(rrset)
        if count > MAX_QUERY_RECORDS:
            raise _LimitExceeded
        rrtype = RecordType(dns.rdatatype.to_text(rrset.rdtype))
        key = (_name(rrset.name), rrtype)
        if (
            rrset.rdclass != dns.rdataclass.IN
            or not rrset
            or rrtype not in (question.qtype, RecordType.CNAME)
        ):
            raise ValueError("Unexpected DNS answer set.")
        collected = rrsets.setdefault(key, RRset(rrset.name, rrset.rdclass, rrset.rdtype))
        for item in rrset:
            collected.add(item, rrset.ttl)

    chain: list[str] = []
    records: list[DNSRecord] = []
    owner = question.qname
    while (alias := rrsets.pop((owner, RecordType.CNAME), None)) is not None:
        if len(alias) != 1 or (owner, question.qtype) in rrsets:
            raise ValueError("Contradictory DNS alias answer.")
        item = next(iter(alias))
        if not isinstance(item, CNAME):
            raise ValueError("Invalid DNS alias.")
        target = _name(item.target)
        if target == question.qname or target in chain:
            raise ValueError("DNS alias loop.")
        if len(chain) == MAX_ALIASES:
            raise _LimitExceeded
        chain.append(target)
        records.append(
            DNSRecord(
                owner=owner,
                rrtype=RecordType.CNAME,
                ttl=alias.ttl,
                observed_at=observed_at,
                query_id=question.query_id,
                payload=NameData(target=target),
            )
        )
        owner = target

    terminal = rrsets.pop((owner, question.qtype), None)
    if rrsets:
        raise ValueError("Unrelated DNS answer owner.")
    limited = False
    if terminal is not None:
        for item in sorted(terminal, key=lambda record: record.to_digestable()):
            try:
                value = _payload(item)
            except _LimitExceeded:
                limited = True
                continue
            records.append(
                DNSRecord(
                    owner=owner,
                    rrtype=question.qtype,
                    ttl=terminal.ttl,
                    observed_at=observed_at,
                    query_id=question.query_id,
                    payload=value,
                )
            )
    return tuple(records), tuple(chain), limited


def _verify(question: dns.message.Message, response: dns.message.Message) -> None:
    if response.wire is not None and len(response.wire) > MAX_WIRE:
        raise _LimitExceeded
    if (
        not question.is_response(response)
        or response.question != question.question
        or not response.flags & dns.flags.QR
        or response.opcode() != question.opcode()
    ):
        raise ValueError("Unmatched DNS response.")


class _DeadlineSocket:
    """Supply blocking I/O with monotonic remaining time to dnspython's wire API."""

    def __init__(self, sock: socket, budget: Budget) -> None:
        self._sock = sock
        self._budget = budget
        self.family: AddressFamily = sock.family

    def _arm(self) -> None:
        self._sock.settimeout(self._budget.require_remaining())

    def sendto(self, data: bytes, endpoint: tuple[str, int]) -> int:
        self._arm()
        return self._sock.sendto(data, endpoint)

    def recvfrom(self, size: int) -> tuple[bytes, tuple[str, int]]:
        self._arm()
        return self._sock.recvfrom(size)

    def send(self, data: bytes) -> int:
        self._arm()
        return self._sock.send(data)

    def recv(self, size: int) -> bytes:
        self._arm()
        return self._sock.recv(size)


def _exchange(
    request: dns.message.Message, resolver: ResolverConfig, budget: Budget, *, tcp: bool
) -> dns.message.Message:
    budget.require_remaining()
    family = AF_INET if ip_address(resolver.address).version == 4 else AF_INET6
    with socket(family, SOCK_STREAM if tcp else SOCK_DGRAM) as sock:
        wire_socket = _DeadlineSocket(sock, budget)
        if tcp:
            sock.settimeout(budget.require_remaining())
            sock.connect((resolver.address, resolver.port))
            return dns.query.tcp(
                request,
                resolver.address,
                port=resolver.port,
                timeout=budget.require_remaining(),
                one_rr_per_rrset=True,
                sock=wire_socket,
            )
        try:
            return dns.query.udp(
                request,
                resolver.address,
                port=resolver.port,
                timeout=budget.require_remaining(),
                raise_on_truncation=True,
                one_rr_per_rrset=True,
                sock=wire_socket,
            )
        except dns.message.Truncated as truncated:
            return truncated.message()  # type: ignore[no-any-return, no-untyped-call]


class DnspythonResolver:
    def query(
        self,
        question: Question,
        resolver: ResolverConfig,
        budget: Budget,
        *,
        allow_network: bool = False,
    ) -> DNSQueryResult:
        require_resolver(resolver, allow_network)
        name = dns.name.from_text(question.qname, origin=None)
        if not name.is_absolute():
            raise ValueError("DNS transport requires an absolute question.")
        start = budget.clock()
        queried_at = datetime.now(UTC)
        budget = budget.limit(QUERY_TIMEOUT)
        request = dns.message.make_query(name, question.qtype.value, dns.rdataclass.IN)
        rcode = None
        records: tuple[DNSRecord, ...] = ()
        chain: tuple[str, ...] = ()
        terminal = None
        try:
            response = _exchange(request, resolver, budget, tcp=False)
            _verify(request, response)
            rcode = response.rcode()
            if response.flags & dns.flags.TC:
                response = _exchange(request, resolver, budget, tcp=True)
                _verify(request, response)
                rcode = response.rcode()
                if response.flags & dns.flags.TC:
                    raise _LimitExceeded
            budget.require_remaining()
            if rcode in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                records, chain, limited = _answers(
                    response, question, max(queried_at, datetime.now(UTC))
                )
                terminal = chain[-1] if chain else question.qname
                if rcode == dns.rcode.NXDOMAIN:
                    if any(record.rrtype != RecordType.CNAME for record in records):
                        raise ValueError("NXDOMAIN response contains requested data.")
                    status = QueryStatus.NXDOMAIN
                else:
                    found = any(record.rrtype == question.qtype for record in records)
                    status = QueryStatus.ANSWER if found else QueryStatus.NODATA
                if limited:
                    status = QueryStatus.LIMIT
            else:
                status = {
                    dns.rcode.SERVFAIL: QueryStatus.SERVFAIL,
                    dns.rcode.REFUSED: QueryStatus.REFUSED,
                }.get(rcode, QueryStatus.OTHER_RCODE)
            budget.require_remaining()
        except (TimeoutError, dns.exception.Timeout):
            status = QueryStatus.TIMEOUT
        except _LimitExceeded:
            status = QueryStatus.LIMIT
        except (dns.exception.DNSException, ValueError):
            status = QueryStatus.MALFORMED
        except (OSError, EOFError):
            status = QueryStatus.TRANSPORT_ERROR
        if status not in COMPLETED and status != QueryStatus.LIMIT:
            records, chain, terminal = (), (), None
        negative_soa = False
        if status in {QueryStatus.NODATA, QueryStatus.NXDOMAIN} and terminal is not None:
            terminal_dns = dns.name.from_text(terminal)
            negative_soa = any(
                rrset.rdclass == dns.rdataclass.IN
                and rrset.rdtype == dns.rdatatype.SOA
                and len(rrset) == 1
                and isinstance(next(iter(rrset)), SOA)
                and terminal_dns.is_subdomain(rrset.name)
                for rrset in response.authority
            )
        return question.outcome(
            resolver,
            status,
            queried_at,
            int((budget.clock() - start) * 1000),
            rcode=rcode,
            records=records,
            chain=chain,
            terminal=terminal,
            negative_soa=negative_soa,
        )
