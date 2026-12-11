from dataclasses import replace
from datetime import UTC, datetime
from ipaddress import ip_address
from uuid import uuid4

import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rrset
import pytest
from pydantic import ValidationError

from website_modernization.models.dns import (
    AddressData,
    DNSQueryResult,
    DNSRecord,
    NameData,
    QueryStatus,
    RecordType,
    TXTData,
)
from website_modernization.network import resolver as transport
from website_modernization.network.budget import Budget
from website_modernization.network.destination import Destination, DestinationAuthorizer
from website_modernization.network.policy import ResolverConfig, address_disposition

RESOLVER = ResolverConfig(address="9.9.9.9")


class Clock:
    now = 0.0

    def __call__(self):
        return self.now


class Wire:
    """Feed synthetic packets through dnspython's actual UDP/TCP processing."""

    def __init__(self, monkeypatch, respond, *, clock=None, udp_seconds=0, source=None):
        self.respond = respond
        self.clock = clock
        self.udp_seconds = udp_seconds
        self.source = source
        self.calls = []
        self.timeouts = []
        self.connections = []
        monkeypatch.setattr(transport, "socket", self.make_socket)

    def make_socket(self, family, kind):
        wire = self

        class Socket:
            framed = b""

            def __enter__(self):
                self.family = family
                return self

            def __exit__(self, *_):
                pass

            def settimeout(self, value):
                assert value > 0
                wire.timeouts.append(value)

            def connect(self, endpoint):
                wire.connections.append(endpoint)

            def sendto(self, data, endpoint):
                assert kind == transport.SOCK_DGRAM
                assert endpoint[:2] == (RESOLVER.address, 53)
                self.destination = endpoint
                self.datagram = self.reply(data, "udp")
                return len(data)

            def recvfrom(self, size):
                assert size == 65535
                if wire.clock is not None:
                    wire.clock.now += wire.udp_seconds
                return self.datagram, wire.source or self.destination

            def send(self, data):
                assert kind == transport.SOCK_STREAM
                assert len(data) - 2 == int.from_bytes(data[:2], "big")
                reply = self.reply(data[2:], "tcp")
                self.framed = len(reply).to_bytes(2, "big") + reply
                return len(data)

            def recv(self, size):
                chunk, self.framed = self.framed[:size], self.framed[size:]
                return chunk

            def reply(self, data, protocol):
                question = dns.message.from_wire(data)
                wire.calls.append((protocol, question))
                return wire.respond(question, protocol).to_wire()

        return Socket()


def check(rrtype=RecordType.A, *, clock=lambda: 0.0, timeout=60):
    return transport.DnspythonResolver().query(
        transport.Question(uuid4(), "example.com.", rrtype),
        RESOLVER,
        Budget.start(timeout, clock),
        allow_network=True,
    )


# M04-T03, T04, T21
@pytest.mark.parametrize(
    ("rrtype", "rdata", "payload"),
    [
        ("A", ["192.0.2.2", "192.0.2.1"], {"ip": "192.0.2.1"}),
        ("AAAA", ["2001:0db8::1"], {"ip": "2001:db8::1"}),
        ("NS", ["NS.EXAMPLE.COM."], {"target": "ns.example.com."}),
        ("CNAME", ["ALIAS.EXAMPLE.COM."], {"target": "alias.example.com."}),
        ("MX", ["0 ."], {"exchange": ".", "preference": 0}),
        ("TXT", ['"abc" "\\255"'], {"text": None, "segments_base64": ("YWJj", "/w==")}),
        (
            "TXT",
            ['"caf\\195\\169" "!"'],
            {"text": "café!", "segments_base64": ("Y2Fmw6k=", "IQ==")},
        ),
        ("SOA", ["NS.EXAMPLE.COM. hostmaster.example.com. 4 5 6 7 8"], {"minimum": 8}),
        ("CAA", ['0 issue "ca.example.com"'], {"tag_base64": "aXNzdWU="}),
    ],
)
def test_wire_records(monkeypatch, rrtype, rdata, payload):
    def respond(q, _):
        assert q.flags & dns.flags.RD
        assert q.question[0].name.to_text() == "example.com."
        assert q.question[0].rdclass == dns.rdataclass.IN
        message = dns.message.make_response(q)
        message.answer.append(dns.rrset.from_text("example.com.", 25, "IN", rrtype, *rdata))
        message.additional.append(
            dns.rrset.from_text("ignored.example.com.", 1, "IN", "A", "1.1.1.1")
        )
        return message

    wire = Wire(monkeypatch, respond)
    result = check(RecordType(rrtype))
    assert result.status == QueryStatus.ANSWER
    assert len(result.records) == len(rdata)
    assert result.records[0].ttl == 25
    assert payload.items() <= result.records[0].payload.model_dump().items()
    assert DNSQueryResult.model_validate_json(result.model_dump_json()) == result
    assert len(wire.calls) == 1


# M04-T05, T06, T13, T21
@pytest.mark.parametrize(
    ("rcode", "answer", "expected"),
    [
        (dns.rcode.NOERROR, None, QueryStatus.NODATA),
        (dns.rcode.NXDOMAIN, None, QueryStatus.NXDOMAIN),
        (dns.rcode.NXDOMAIN, "alias", QueryStatus.NXDOMAIN),
        (dns.rcode.NOERROR, "alias", QueryStatus.NODATA),
        (dns.rcode.NOERROR, "final", QueryStatus.ANSWER),
        (dns.rcode.NOERROR, "loop", QueryStatus.MALFORMED),
        (dns.rcode.NOERROR, "wrong_owner", QueryStatus.MALFORMED),
        (dns.rcode.NXDOMAIN, "final", QueryStatus.MALFORMED),
        (dns.rcode.SERVFAIL, None, QueryStatus.SERVFAIL),
        (dns.rcode.REFUSED, None, QueryStatus.REFUSED),
        (dns.rcode.NOTIMP, None, QueryStatus.OTHER_RCODE),
    ],
)
def test_rcode_and_alias(monkeypatch, rcode, answer, expected):
    def respond(q, _):
        message = dns.message.make_response(q)
        message.set_rcode(rcode)
        if answer:
            target = "example.com." if answer == "loop" else "alias.example.com."
            message.answer.append(dns.rrset.from_text("example.com.", 20, "IN", "CNAME", target))
            if answer in {"final", "wrong_owner"}:
                owner = target if answer == "final" else "wrong.example.com."
                message.answer.append(dns.rrset.from_text(owner, 5, "IN", "A", "8.8.8.8"))
        if rcode in (0, 3):
            message.authority.append(
                dns.rrset.from_text(
                    "example.com.",
                    5,
                    "IN",
                    "SOA",
                    "ns.example.com. . 1 2 3 4 5",
                )
            )
        return message

    Wire(monkeypatch, respond)
    result = check(RecordType.MX if answer is None and rcode == 0 else RecordType.A)
    assert result.status == expected
    assert result.rcode == rcode
    if answer == "alias":
        assert result.cname_chain == ("alias.example.com.",)
        assert result.terminal_name == "alias.example.com."
        assert result.negative_ttl == 5
        assert result.records[0].rrtype == RecordType.CNAME


# M04-T06, T09, T23, T25
@pytest.mark.parametrize(
    "problem", ["id", "opcode", "qr", "qtype", "class", "source", "timeout", "os"]
)
def test_failed_transport_never_falls_back(monkeypatch, problem):
    def respond(q, _):
        if problem == "timeout":
            raise TimeoutError("private diagnostic")
        if problem == "os":
            raise OSError("private diagnostic")
        message = dns.message.make_response(q)
        if problem == "id":
            message.id ^= 1
        if problem == "opcode":
            message.set_opcode(dns.opcode.NOTIFY)
        if problem == "qr":
            message.flags &= ~dns.flags.QR
        if problem in {"class", "qtype"}:
            other = dns.message.make_query(
                "example.com.",
                "TXT" if problem == "qtype" else "A",
                "CH" if problem == "class" else "IN",
            )
            message.question = other.question
        return message

    wire = Wire(monkeypatch, respond, source=("1.1.1.1", 53) if problem == "source" else None)
    result = check()
    assert result.status == {
        "timeout": QueryStatus.TIMEOUT,
        "os": QueryStatus.TRANSPORT_ERROR,
    }.get(problem, QueryStatus.MALFORMED)
    assert result.rcode is None and not result.records
    assert "private diagnostic" not in result.model_dump_json()
    assert len(wire.calls) == 1
    assert wire.connections == []


# M04-T08, T09, T23
@pytest.mark.parametrize(
    ("spent", "seconds", "tcp_truncated", "expected", "operations"),
    [
        (2, 60, False, QueryStatus.INCONCLUSIVE, [5, 5, 3, 3, 3, 3]),
        (2, 3, True, QueryStatus.LIMIT, [3, 3, 1, 1, 1, 1]),
        (5, 60, False, QueryStatus.TIMEOUT, [5, 5]),
    ],
)
def test_truncated_fallback_shares_monotonic_deadline(
    monkeypatch, spent, seconds, tcp_truncated, expected, operations
):
    def respond(q, protocol):
        message = dns.message.make_response(q)
        if protocol == "udp" or tcp_truncated:
            message.flags |= dns.flags.TC
        return message

    clock = Clock()
    monkeypatch.setenv("HTTPS_PROXY", "http://localhost:7000")
    monkeypatch.setenv("LOCALDOMAIN", "private.invalid")
    wire = Wire(monkeypatch, respond, clock=clock, udp_seconds=spent)
    assert check(clock=clock, timeout=seconds).status == expected
    assert wire.timeouts == operations
    assert wire.connections == ([] if spent >= 5 else [(RESOLVER.address, 53)])
    assert [proto for proto, _ in wire.calls] == (["udp"] if spent >= 5 else ["udp", "tcp"])


# M04-T10, T11
@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "224.1.2.3",
        "240.0.0.1",
        "100.64.0.1",
        "198.18.0.1",
        "203.0.113.1",
        "0.0.0.0",
        "192.0.0.9",
        "192.88.99.2",
        "168.63.129.16",
        "192.0.2.1",
        "::",
        "::1",
        "fc00::1",
        "fe80::1",
        "fec0::1",
        "ff02::1",
        "2001:db8::1",
        "::ffff:808:808",
        "::808:808",
        "2002:808:808::1",
        "2001::1",
        "64:ff9b::808:808",
        "64:ff9b:1::1",
        "3fff::1",
        "100::1",
    ],
)
def test_special_addresses(address):
    assert address_disposition(str(ip_address(address))) == "prohibited"


@pytest.mark.parametrize(
    "address",
    [
        "127.1",
        "0177.0.0.1",
        "0x7f000001",
        "2130706433",
        "fe80::1%lo",
        "8.8.8.8 ",
        "[::1]",
        "2001:0DB8::1",
        "2001:db8:0:0:0:0:0:1",
    ],
)
def test_ambiguous_ip(address):
    with pytest.raises(ValueError):
        address_disposition(address)


def test_transport_requires_opt_in_and_numeric_public_resolver():
    adapter = transport.DnspythonResolver()
    question = transport.Question(uuid4(), "example.com.", RecordType.A)
    with pytest.raises(ValueError):
        adapter.query(question, RESOLVER, Budget.start(1))
    with pytest.raises(ValueError):
        adapter.query(
            question,
            ResolverConfig(address="127.0.0.1"),
            Budget.start(1),
            allow_network=True,
        )


class DestinationDNS:
    def __init__(
        self, addresses=("8.8.8.8",), *, alias=None, ttl=20, v6=QueryStatus.NODATA, negative_ttl=90
    ):
        self.addresses = addresses
        self.alias = alias
        self.ttl = ttl
        self.v6 = v6
        self.negative_ttl = negative_ttl
        self.calls = []

    def query(self, question, resolver, budget, *, allow_network=False):
        assert allow_network
        self.calls.append(question)
        now = datetime.now(UTC)
        owner = self.alias or question.qname
        chain = (self.alias,) if self.alias else ()
        records = []
        if self.alias:
            records.append(
                DNSRecord(
                    owner=question.qname,
                    query_id=question.query_id,
                    ttl=self.ttl,
                    observed_at=now,
                    rrtype=RecordType.CNAME,
                    payload=NameData(target=self.alias),
                )
            )
        if question.qtype == RecordType.A:
            records.extend(
                DNSRecord(
                    owner=owner,
                    query_id=question.query_id,
                    ttl=self.ttl,
                    observed_at=now,
                    rrtype=RecordType.A,
                    payload=AddressData(ip=ip),
                )
                for ip in self.addresses
            )
            return question.outcome(
                resolver,
                QueryStatus.ANSWER,
                now,
                0,
                rcode=0,
                observed_at=now,
                records=tuple(records),
                chain=chain,
                terminal=owner,
            )
        if self.v6 == QueryStatus.NODATA:
            return question.outcome(
                resolver,
                self.v6,
                now,
                0,
                rcode=0,
                observed_at=now,
                negative_ttl=self.negative_ttl,
                records=tuple(records),
                chain=chain,
                terminal=owner,
            )
        if self.v6 == QueryStatus.NXDOMAIN:
            return question.outcome(
                resolver, self.v6, now, 0, rcode=3, observed_at=now, terminal=question.qname
            )
        if self.v6 == QueryStatus.INCONCLUSIVE:
            return question.outcome(
                resolver,
                self.v6,
                now,
                0,
                rcode=0,
                observed_at=now,
                terminal=question.qname,
            )
        return question.outcome(resolver, self.v6, now, 0)


class Peer:
    closed = False

    def __init__(self, peer):
        self._peer = peer

    def peer(self):
        return self._peer

    def close(self):
        self.closed = True


# M04-T12–T17
@pytest.mark.parametrize(
    "options",
    [
        {"addresses": ("8.8.8.8", "192.0.2.1")},
        {"alias": "resolver.internal."},
        {"ttl": 0},
        {"v6": QueryStatus.TIMEOUT},
        {"v6": QueryStatus.NXDOMAIN},
    ],
)
def test_destination_requires_safe_complete_resolution(options):
    adapter = DestinationDNS(**options)
    access = DestinationAuthorizer(adapter, RESOLVER, allow_network=True)
    with pytest.raises(ValueError):
        access.authorize(Destination("example.com", "https", 443), Budget.start(30))


@pytest.mark.parametrize(
    "peer",
    [
        ("8.8.8.8", 443),
        ("8.8.4.4", 443),
        ("127.0.0.1", 443),
        ("8.8.8.8", 80),
        ("::ffff:808:808", 443),
    ],
)
def test_numeric_pinning_and_peer_verification(peer):
    adapter = DestinationDNS(ttl=100)
    clock = Clock()
    budget = Budget.start(120, clock)
    access = DestinationAuthorizer(adapter, RESOLVER, allow_network=True)
    destination = Destination("example.com", "https", 443)
    proof = access.authorize(destination, budget)
    assert (proof.expires_at - proof.queried_at).total_seconds() == 60
    adapter.addresses = ("127.0.0.1",)
    calls = []
    connection = Peer(peer)

    def dial(address, port, timeout):
        calls.append((address, port, timeout))
        return connection

    with pytest.raises(ValueError):
        access.dial(destination, replace(proof), "8.8.8.8", dial, budget)
    with pytest.raises(ValueError):
        access.dial(Destination("example.com", "http", 80), proof, "8.8.8.8", dial, budget)
    with pytest.raises(ValueError):
        access.dial(Destination("www.example.com", "https", 443), proof, "8.8.8.8", dial, budget)
    if peer == ("8.8.8.8", 443):
        assert access.dial(destination, proof, "8.8.8.8", dial, budget) is connection
        assert not connection.closed
    else:
        with pytest.raises(ValueError):
            access.dial(destination, proof, "8.8.8.8", dial, budget)
        assert connection.closed
    assert calls == [("8.8.8.8", 443, 60.0)]
    assert len(adapter.calls) == 2
    with pytest.raises(ValueError):
        access.dial(destination, proof, "8.8.8.8", dial, budget)
    with pytest.raises(ValueError):
        access.authorize(destination, budget)  # Same-origin redirect requires fresh resolution.
    assert len(adapter.calls) == 3


@pytest.mark.parametrize(
    "hostname, scheme, port",
    [
        ("127.0.0.1", "http", 80),
        ("test.internal", "https", 443),
        ("person@example.com", "https", 443),
        ("WWW.example.com", "https", 443),
        ("example.com", "https", 80),
        ("example.com", "ftp", 21),
    ],
)
def test_blocked_redirect_destination(hostname, scheme, port):
    with pytest.raises(ValueError):
        Destination(hostname, scheme, port)


def test_proof_expiry_cannot_be_extended_with_another_budget():
    clock = Clock()
    access = DestinationAuthorizer(DestinationDNS(ttl=1), RESOLVER, allow_network=True)
    destination = Destination("example.com", "http", 80)
    proof = access.authorize(destination, Budget.start(60, clock))
    clock.now = 1

    def dial(*_):
        pytest.fail("Expired proof reached the dialer")

    with pytest.raises(TimeoutError):
        access.dial(destination, proof, "8.8.8.8", dial, Budget.start(60, Clock()))


# M04-T18, T19
@pytest.mark.parametrize("limit", ["records", "aliases", "txt", "wire"])
def test_wire_limits(monkeypatch, limit):
    def respond(q, _):
        message = dns.message.make_response(q)
        if limit == "records":
            message.answer.append(
                dns.rrset.from_text(
                    "example.com.",
                    1,
                    "IN",
                    "A",
                    *(f"8.8.8.{i}" for i in range(129)),
                )
            )
        if limit == "aliases":
            owner = "example.com."
            for i in range(9):
                target = f"alias{i}.example.com."
                message.answer.append(dns.rrset.from_text(owner, 1, "IN", "CNAME", target))
                owner = target
        if limit == "txt":
            oversized = " ".join(['"' + "x" * 250 + '"'] * 17)
            message.answer.append(
                dns.rrset.from_text(
                    "example.com.",
                    1,
                    "IN",
                    "TXT",
                    oversized,
                    '"keep"',
                )
            )
        if limit == "wire":
            message.wire = bytes(65536)
        return message

    if limit == "wire":
        monkeypatch.setattr(transport, "_exchange", lambda q, *_, tcp: respond(q, "udp"))
    else:
        Wire(monkeypatch, respond)
    result = check(RecordType.TXT if limit == "txt" else RecordType.A)
    assert result.status == QueryStatus.LIMIT and result.truncated
    assert len(result.records) == (1 if limit == "txt" else 0)


def test_typed_record_and_query_invariants():
    with pytest.raises(ValidationError):
        TXTData(segments_base64=("YWJj",), text="different")
    now = datetime.now(UTC)
    with pytest.raises(ValidationError):
        DNSRecord(
            owner="example.com.",
            rrtype=RecordType.A,
            ttl=0,
            observed_at=now,
            query_id=uuid4(),
            payload=AddressData(ip="2001:db8::1"),
        )
    question = transport.Question(uuid4(), "example.com.", RecordType.A)
    with pytest.raises(ValidationError):
        question.outcome(
            RESOLVER, QueryStatus.ANSWER, now, 0, rcode=0, observed_at=now, terminal=question.qname
        )
    with pytest.raises(ValidationError):
        question.outcome(
            RESOLVER, QueryStatus.NODATA, now, 0, rcode=3, observed_at=now, terminal=question.qname
        )


@pytest.mark.parametrize(
    ("scenario", "qtype", "expected", "hops"),
    [
        ("direct", RecordType.CNAME, QueryStatus.ANSWER, 1),
        ("chain", RecordType.CNAME, QueryStatus.ANSWER, 2),
        ("chain", RecordType.A, QueryStatus.INCONCLUSIVE, 2),
        ("nxdomain", RecordType.AAAA, QueryStatus.NXDOMAIN, 2),
        ("nxdomain", RecordType.CNAME, QueryStatus.NXDOMAIN, 2),
        ("conflict", RecordType.CNAME, QueryStatus.MALFORMED, 0),
        ("conflict", RecordType.A, QueryStatus.MALFORMED, 0),
        ("coexists", RecordType.A, QueryStatus.MALFORMED, 0),
        ("coexists", RecordType.CNAME, QueryStatus.MALFORMED, 0),
        ("unrelated", RecordType.CNAME, QueryStatus.MALFORMED, 0),
    ],
)
def test_direct_cname_and_traversal(monkeypatch, scenario, qtype, expected, hops):
    def respond(q, _protocol):
        reply = dns.message.make_response(q)
        reply.answer.append(
            dns.rrset.from_text("example.com.", 10, "IN", "CNAME", "alias.example.com.")
        )
        if scenario in {"chain", "nxdomain", "unrelated"}:
            owner = "elsewhere.example.com." if scenario == "unrelated" else "alias.example.com."
            reply.answer.append(
                dns.rrset.from_text(owner, 5, "IN", "CNAME", "terminal.example.com.")
            )
        if scenario == "nxdomain":
            reply.set_rcode(dns.rcode.NXDOMAIN)
        if scenario == "conflict":
            reply.answer.append(
                dns.rrset.from_text("example.com.", 10, "IN", "CNAME", "different.example.com.")
            )
        if scenario == "coexists":
            reply.answer.append(dns.rrset.from_text("example.com.", 10, "IN", "A", "8.8.8.8"))
        return reply

    wire = Wire(monkeypatch, respond)
    result = check(qtype)
    assert result.status == expected
    assert len(result.records) == len(result.cname_chain) == hops
    assert result.terminal_name == (result.cname_chain[-1] if hops else None)
    if hops:
        assert result.records[0].owner == result.qname
        assert result.observed_at >= result.queried_at
        assert all(record.observed_at == result.observed_at for record in result.records)
        fields = result.model_dump(mode="json")
        fields["terminal_name"] = "elsewhere.example.com."
        with pytest.raises(ValidationError):
            DNSQueryResult.model_validate(fields)
    assert len(wire.calls) == 1


@pytest.mark.parametrize(
    ("soa", "ns", "status", "negative_ttl"),
    [
        (None, None, QueryStatus.INCONCLUSIVE, None),
        (("elsewhere.com.", 10, 4), None, QueryStatus.INCONCLUSIVE, None),
        (("example.com.", 10, 4), None, QueryStatus.NODATA, 4),
        (("example.com.", 2, 4), None, QueryStatus.NODATA, 2),
        (("example.com.", 10, 0), None, QueryStatus.NODATA, 0),
        (None, "example.com.", QueryStatus.REFERRAL, None),
        (("com.", 10, 4), "example.com.", QueryStatus.REFERRAL, None),
        (("example.com.", 10, 4), "example.com.", QueryStatus.NODATA, 4),
        (None, "elsewhere.com.", QueryStatus.INCONCLUSIVE, None),
    ],
)
def test_empty_noerror_classification(monkeypatch, soa, ns, status, negative_ttl):
    def respond(q, _protocol):
        reply = dns.message.make_response(q)
        if soa:
            owner, ttl, minimum = soa
            reply.authority.append(
                dns.rrset.from_text(
                    owner,
                    ttl,
                    "IN",
                    "SOA",
                    f"ns.example.com. . 1 2 3 4 {minimum}",
                )
            )
        if ns:
            reply.authority.append(dns.rrset.from_text(ns, 60, "IN", "NS", "ns.example.com."))
        return reply

    wire = Wire(monkeypatch, respond)
    result = check()
    assert result.status == status
    assert not result.records and result.negative_ttl == negative_ttl
    assert (result.error is None) == (status == QueryStatus.NODATA)
    assert result.rcode == 0 and result.terminal_name == "example.com."
    assert len(wire.calls) == 1
    fields = result.model_dump(mode="json")
    fields["negative_ttl"] = None if status == QueryStatus.NODATA else 60
    with pytest.raises(ValidationError):
        DNSQueryResult.model_validate(fields)


def test_negative_ttl_caps_mixed_family_proof():
    clock = Clock()
    budget = Budget.start(120, clock)
    access = DestinationAuthorizer(
        DestinationDNS(ttl=90, negative_ttl=2), RESOLVER, allow_network=True
    )
    destination = Destination("example.com", "https", 443)
    proof = access.authorize(destination, budget)
    assert (proof.expires_at - proof.queried_at).total_seconds() == 2
    clock.now = 2
    with pytest.raises(TimeoutError):
        access.dial(destination, proof, "8.8.8.8", lambda *_: pytest.fail("Expired"), budget)


@pytest.mark.parametrize("negative_ttl", [0, None])
def test_negative_family_with_no_usable_ttl_cannot_authorize(negative_ttl):
    options = {"negative_ttl": negative_ttl}
    if negative_ttl is None:
        options["v6"] = QueryStatus.INCONCLUSIVE
    adapter = DestinationDNS(**options)
    access = DestinationAuthorizer(adapter, RESOLVER, allow_network=True)
    with pytest.raises(ValueError):
        access.authorize(Destination("example.com", "https", 443), Budget.start(60))


@pytest.mark.parametrize("negative", ["duplicate", "conflict", "contradictory_referral"])
def test_negative_authority_handles_repeated_soa_and_conflicts(monkeypatch, negative):
    def respond(q, _protocol):
        reply = dns.message.make_response(q)
        if negative == "contradictory_referral":
            reply.set_rcode(dns.rcode.NXDOMAIN)
            reply.authority.append(
                dns.rrset.from_text("example.com.", 10, "IN", "NS", "ns.example.com.")
            )
        else:
            for index, ttl in enumerate((60, 9)):
                serial = index if negative == "conflict" else 1
                reply.authority.append(
                    dns.rrset.from_text(
                        "example.com.", ttl, "IN", "SOA", f"ns.example.com. . {serial} 2 3 4 15"
                    )
                )
        return reply

    Wire(monkeypatch, respond)
    result = check()
    assert result.status == (
        QueryStatus.NODATA if negative == "duplicate" else QueryStatus.MALFORMED
    )
    assert result.negative_ttl == (9 if negative == "duplicate" else None)
