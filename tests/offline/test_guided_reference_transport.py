"""Drive the reference transport against DNS wire messages and fake sockets."""

import socket
from datetime import UTC, datetime, timedelta

import certifi
import dns.message
import dns.rcode
import dns.rrset
import pytest
from test_guided_evaluation import workflow

HOST = "example.com"
ALIAS = "www.example.com"
STAMP = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.mark.parametrize(
    ("scenario", "error"),
    [
        ("ok", None),
        ("alias", None),
        ("zero-positive", "proof expired"),
        ("zero-negative", "proof expired"),
        ("expired-before-dial", "proof expired"),
        ("expired-in-connect", "proof expired"),
        ("nxdomain", "lacks positive or NODATA"),
        ("no-negative-soa", "negative TTL"),
        ("inconsistent-alias", "inconsistent address alias"),
        ("mixed", "prohibited DNS answer"),
        ("refused", "DNS server stop"),
        ("cancelled", "lane stopped"),
        ("resolver-peer", "peer mismatch"),
        ("target-peer", "peer mismatch"),
        ("tls-peer", "peer mismatch"),
        ("referral", "closer referral"),
        ("external-alias", None),
        ("unapproved-alias", "address alias is outside scope"),
        ("nonpublic-alias", "prohibited DNS answer"),
        ("alias-redirect", "outside root origin"),
        ("dns-timeout", "dns"),
        ("connect-timeout", "tcp_connect"),
        ("handshake-timeout", "tls_handshake"),
        ("header-timeout", "http_headers"),
        ("body-timeout", "http_body"),
        ("shared-destination", "shared destination after case exclusion"),
    ],
)
def test_reference_requires_fresh_consistent_address_proof(scenario, error):
    elapsed = 0
    connected = []
    sent_http = []
    external = scenario in {
        "external-alias",
        "unapproved-alias",
        "nonpublic-alias",
        "alias-redirect",
    }
    alias = "edge.example.net" if external else ALIAS

    class Wire:
        def __init__(self, kind):
            self.kind = kind

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def settimeout(self, timeout):
            assert timeout > 0

        def connect(self, address):
            nonlocal elapsed
            self.address = address
            if self.kind == socket.SOCK_STREAM:
                connected.append(address)
                if scenario == "connect-timeout":
                    raise TimeoutError
                if scenario == "expired-in-connect":
                    elapsed = 60

        def getpeername(self):
            if (self.kind == socket.SOCK_DGRAM and scenario == "resolver-peer") or (
                self.kind == socket.SOCK_STREAM and scenario == "target-peer"
            ):
                return ("8.8.4.4", self.address[1])
            return self.address

        def send(self, raw):
            self.query = dns.message.from_wire(raw)
            return len(raw)

        def recv(self, _size):
            nonlocal elapsed
            if self.kind == socket.SOCK_STREAM:
                if scenario == "header-timeout":
                    raise TimeoutError
                if scenario == "body-timeout":
                    if getattr(self, "headers_sent", False):
                        raise TimeoutError
                    self.headers_sent = True
                    return b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                if scenario == "alias-redirect":
                    return f"HTTP/1.1 302 Found\r\nLocation: http://{alias}/\r\n\r\n".encode()
                return b"HTTP/1.1 404 Not Found\r\n\r\n"
            if scenario == "dns-timeout":
                raise TimeoutError
            query = self.query
            assert query.question[0].name.to_text() == HOST + "."
            reply = dns.message.make_response(query)
            kind = query.question[0].rdtype
            owner = HOST + "."
            if (
                external
                or scenario in {"alias", "referral"}
                or (scenario == "inconsistent-alias" and kind == 1)
            ):
                reply.answer.append(dns.rrset.from_text(owner, 60, "IN", "CNAME", alias + "."))
                owner = alias + "."
            if scenario == "refused":
                reply.set_rcode(dns.rcode.REFUSED)
            elif kind == 1:
                answers = ["8.8.8.8", "127.0.0.1"] if scenario == "mixed" else ["8.8.8.8"]
                if scenario == "nonpublic-alias":
                    answers = ["127.0.0.1"]
                ttl = 0 if scenario == "zero-positive" else 60
                reply.answer.append(dns.rrset.from_text(owner, ttl, "IN", "A", *answers))
            elif scenario == "nxdomain":
                reply.set_rcode(dns.rcode.NXDOMAIN)
            elif scenario != "no-negative-soa":
                minimum = 0 if scenario == "zero-negative" else 60
                reply.authority.append(
                    dns.rrset.from_text(
                        (alias if external else HOST) + ".",
                        60,
                        "IN",
                        "SOA",
                        f"ns.{HOST}. hostmaster.{HOST}. 1 60 60 60 {minimum}",
                    )
                )
            if scenario == "referral" and kind != 1:
                reply.authority.append(
                    dns.rrset.from_text(
                        ALIAS + ".",
                        60,
                        "IN",
                        "NS",
                        f"ns.{ALIAS}.",
                    )
                )
            if scenario == "expired-before-dial":
                elapsed += 35
            return reply.to_wire()

        def sendall(self, raw):
            sent_http.append(raw)

    plan = {
        "hosts": [HOST],
        "resolver": {"address": "9.9.9.9", "port": 53},
        "questions": [
            (name + ".", kind)
            for name in ((HOST,) if external else (HOST, ALIAS))
            for kind in ("A", "AAAA")
        ],
        "dns_only_aliases": [alias] if external and scenario != "unapproved-alias" else [],
        "starts_at": STAMP.isoformat(),
        "expires_at": (STAMP + timedelta(minutes=5)).isoformat(),
        "seconds": 300,
        "transactions": 40,
        "connections": 8,
        "application_response_bytes": 8 * 1024**2,
        "redirect_hops": 3,
    }
    session = workflow.Session(
        plan,
        trust_file=certifi.where(),
        retain=lambda *_: None,
        cancelled=lambda: scenario == "cancelled",
        clock=lambda: elapsed,
        wall=lambda: STAMP + timedelta(seconds=elapsed),
        open_socket=lambda _, kind: Wire(kind),
        excluded_peers={"8.8.8.8"} if scenario == "shared-destination" else (),
    )
    url = f"http://{HOST}/"
    if scenario == "tls-peer":
        url = f"https://{HOST}/"

        def wrong_tls_peer(_tcp, *, server_hostname):
            assert server_hostname == HOST
            tls = Wire(socket.SOCK_STREAM)
            tls.address = ("8.8.4.4", 443)
            return tls

        session.context.wrap_socket = wrong_tls_peer
    if scenario == "handshake-timeout":
        url = f"https://{HOST}/"

        def handshake_timeout(_tcp, *, server_hostname):
            assert server_hostname == HOST
            raise TimeoutError

        session.context.wrap_socket = handshake_timeout
    if scenario.endswith("-timeout"):
        with pytest.raises(TimeoutError) as caught:
            session.root(url)
        assert caught.value.guided_operation["stage"] == error
        assert session.stopped
    elif error is None:
        session.root(url)
        assert connected == [("8.8.8.8", 80)] and len(sent_http) == 1
        assert f"Host: {HOST}\r\n".encode() in sent_http[0]
        assert session.transactions == 2
    else:
        with pytest.raises(RuntimeError, match=error):
            session.root(url)
        assert len(sent_http) == (1 if scenario == "alias-redirect" else 0)
        assert bool(connected) == (
            scenario in {"expired-in-connect", "target-peer", "tls-peer", "alias-redirect"}
        )
        prior = session.transactions
        with pytest.raises(RuntimeError, match="lane stopped"):
            session.root(url)
        assert session.transactions == prior
