"""Socket-boundary fixtures and installed-wheel smoke for T03 and T04."""

import io
import json
import socket
import ssl
import sys
from collections import deque
from contextlib import ExitStack, redirect_stdout
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from website_modernization.cli import main
from website_modernization.models.dns import (
    AddressData,
    DNSRecord,
    NameData,
    QueryStatus,
    RecordType,
)
from website_modernization.models.http import HTTPResult
from website_modernization.models.tls import TLSResult
from website_modernization.models.tool import ToolResult
from website_modernization.tools import http_checker, tls_checker

HOST = "shop.example.com"
TARGET = "https://shop.example.com/private?token=synthetic-secret"
OPT_IN = ["--resolver", "9.9.9.9", "--allow-network"]
RESPONSE = (
    b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=UTF-8\r\n"
    b"Content-Length: 32\r\nSet-Cookie: synthetic-secret\r\n\r\n"
    b'<img src="/synthetic-secondary">'
)


class Resolver:
    def __init__(self, answers=None):
        self.answers = deque(answers or [])
        self.calls = []

    def query(self, question, config, budget, *, allow_network=False):
        assert allow_network and config.address == "9.9.9.9"
        assert 0 < budget.remaining() <= 5 and question.qname.endswith(".")
        self.calls.append(question)
        answer = (
            self.answers.popleft()
            if self.answers
            else {
                RecordType.A: ["8.8.8.8"],
                RecordType.AAAA: [],
            }.get(question.qtype, [])
        )
        if isinstance(answer, Exception):
            raise answer
        timestamp = datetime.now(UTC)
        if isinstance(answer, QueryStatus):
            rcode = {QueryStatus.REFERRAL: 0, QueryStatus.SERVFAIL: 2}.get(answer)
            terminal = question.qname if answer == QueryStatus.REFERRAL else None
            return question.outcome(
                config,
                answer,
                timestamp,
                0,
                rcode=rcode,
                terminal=terminal,
                observed_at=timestamp if rcode is not None else None,
            )
        if isinstance(answer, dict):
            addresses = answer.get("addresses", [])
            ttl = answer.get("ttl", 60)
            chain = answer.get("chain", ())
        else:
            addresses, ttl, chain = answer, 60, ()
        owner = chain[-1] if chain else question.qname
        aliases = tuple(
            DNSRecord(
                owner=source,
                query_id=question.query_id,
                rrtype=RecordType.CNAME,
                ttl=ttl,
                observed_at=timestamp,
                payload=NameData(target=target),
            )
            for source, target in zip((question.qname, *chain)[:-1], chain, strict=True)
        )
        if not addresses:
            return question.outcome(
                config,
                QueryStatus.NODATA,
                timestamp,
                0,
                rcode=0,
                chain=chain,
                records=aliases,
                terminal=owner,
                negative_ttl=ttl,
                observed_at=timestamp,
            )
        records = aliases + tuple(
            DNSRecord(
                owner=owner,
                query_id=question.query_id,
                rrtype=question.qtype,
                ttl=ttl,
                observed_at=timestamp,
                payload=AddressData(ip=address),
            )
            for address in addresses
        )
        return question.outcome(
            config,
            QueryStatus.ANSWER,
            timestamp,
            0,
            records=records,
            rcode=0,
            chain=chain,
            terminal=owner,
            observed_at=timestamp,
        )


class Clock:
    def __init__(self):
        self.value = 0.0

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += seconds


class Wire:
    def __init__(
        self,
        response=b"",
        *,
        peer=None,
        wrapped_peer=None,
        context=None,
        clock=None,
        connect_delay=0,
        handshake_delay=0,
        delay=0,
        segment=8192,
        connect_error=None,
        read_error=None,
        write_error=None,
    ):
        self.response = response
        self.offset = 0
        self.peer = peer
        self.wrapped_peer = wrapped_peer
        self.context = context
        self.clock = clock
        self.connect_delay = connect_delay
        self.handshake_delay = handshake_delay
        self.delay = delay
        self.segment = segment
        self.connect_error = connect_error
        self.read_error = read_error
        self.write_error = write_error
        self.endpoint = None
        self.family = None
        self.closed = False
        self.writes = []
        self.timeouts = []
        self.tls = None

    def settimeout(self, value):
        assert value > 0
        self.timeouts.append(value)

    def connect(self, address):
        self.endpoint = address
        if self.clock:
            self.clock.advance(self.connect_delay)
        if self.connect_error:
            raise self.connect_error

    def getpeername(self):
        return self.peer or self.endpoint

    def sendall(self, data):
        if self.write_error:
            raise self.write_error
        self.writes.append(data)

    def recv(self, size):
        if self.read_error:
            raise self.read_error
        if self.clock:
            self.clock.advance(self.delay)
        end = self.offset + min(size, self.segment)
        data = self.response[self.offset : end]
        self.offset += len(data)
        return data

    def close(self):
        self.closed = True


class Bio:
    def __init__(self, wire, context, hostname):
        self.wire = wire
        server = wire.context
        if server is None:
            raise AssertionError("Unexpected SSL wrapping.")
        self.context = context
        self.server_context = server
        self.host = hostname
        self.client_in, self.client_out = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.server_in, self.server_out = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.client = context.wrap_bio(self.client_in, self.client_out, server_hostname=hostname)
        self.server = server.wrap_bio(self.server_in, self.server_out, server_side=True)
        self.application_data = []
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.closed = True
        self.wire.close()

    def settimeout(self, seconds):
        self.wire.settimeout(seconds)

    def getpeername(self):
        return self.wire.wrapped_peer or self.wire.getpeername()

    def do_handshake(self):
        if self.wire.clock:
            self.wire.clock.advance(self.wire.handshake_delay)
        first = second = False
        for _ in range(20):
            if not first:
                try:
                    self.client.do_handshake()
                    first = True
                except ssl.SSLWantReadError:
                    pass
            if self.client_out.pending:
                self.server_in.write(self.client_out.read())
            if not second:
                try:
                    self.server.do_handshake()
                    second = True
                except ssl.SSLWantReadError:
                    pass
            if self.server_out.pending:
                self.client_in.write(self.server_out.read())
            if first and second:
                return
        raise AssertionError("Synthetic handshake did not finish.")

    def sendall(self, data):
        # Record actual decrypted application data from the synthetic TLS server.
        assert self.client.write(data) == len(data)
        self.server_in.write(self.client_out.read())
        self.application_data.append(self.server.read(len(data)))
        self.wire.sendall(data)

    def recv(self, size):
        return self.wire.recv(size)

    def version(self):
        return self.client.version()

    def cipher(self):
        return self.client.cipher()

    def selected_alpn_protocol(self):
        return self.client.selected_alpn_protocol()

    def getpeercert(self, binary_form):
        return self.client.getpeercert(binary_form=binary_form)


class Boundary:
    def __init__(self, wires, ca=None):
        self.queue = deque(wires)
        self.sockets = []
        self.ca = ca
        self.stack = ExitStack()

    def socket(self, family, kind):
        assert kind == socket.SOCK_STREAM and family in {socket.AF_INET, socket.AF_INET6}
        if not self.queue:
            raise AssertionError("Unexpected target socket.")
        wire = self.queue.popleft()
        wire.family = family
        self.sockets.append(wire)
        return wire

    @staticmethod
    def wrap(context, wire, *, server_hostname, do_handshake_on_connect, suppress_ragged_eofs):
        assert not do_handshake_on_connect and not suppress_ragged_eofs
        wire.tls = Bio(wire, context, server_hostname)
        return wire.tls

    def __enter__(self):
        self.stack.enter_context(
            patch("website_modernization.network.transport.socket.socket", self.socket)
        )
        self.stack.enter_context(patch.object(ssl.SSLContext, "wrap_socket", self.wrap))
        if self.ca is not None:

            def trust():
                return self.ca, "synthetic", sha256(self.ca).hexdigest()

            self.stack.enter_context(
                patch("website_modernization.network.transport.trust_bundle", trust)
            )
            self.stack.enter_context(patch.object(tls_checker, "trust_bundle", trust))
            self.stack.enter_context(
                patch("website_modernization.network.http.trust_bundle", trust)
            )
        return self

    def __exit__(self, *args):
        return self.stack.__exit__(*args)


def certificate_fixture(tmp_path, kind="trusted", hostname=HOST, *, now=None, additional_hosts=()):
    now = now or datetime.now(UTC)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "WMA synthetic root")])
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(100)
        .not_valid_before(now - timedelta(days=30))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    before, after = now - timedelta(days=2), now + timedelta(days=2)
    if kind == "expired":
        after = now - timedelta(seconds=10)
    if kind == "future":
        before = now + timedelta(days=1)
    san = "other.example.com" if kind == "mismatch" else hostname
    self_signed = kind == "untrusted"
    builder = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(leaf_name if self_signed else ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(123)
        .not_valid_before(before)
        .not_valid_after(after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in (san, *additional_hosts)]),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), False)
    )
    leaf = builder.sign(leaf_key if self_signed else ca_key, hashes.SHA256())
    cert_file, key_file = tmp_path / "synthetic.pem", tmp_path / "synthetic-key.pem"
    cert_file.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert_file, key_file)
    server.set_alpn_protocols(["http/1.1"])
    return ca.public_bytes(serialization.Encoding.PEM), server, leaf


def cli(command, resolver, wires=(), ca=None, *, extra=(), opt_in=True):
    module = http_checker if command == "http" else tls_checker
    stdout = io.StringIO()
    with Boundary(wires, ca), patch.object(module, "DnspythonResolver", lambda: resolver):
        with redirect_stdout(stdout):
            code = main([command, TARGET, *(OPT_IN if opt_in else []), *extra])
    return code, stdout.getvalue()


def installed_smoke(examples=False):
    with TemporaryDirectory() as directory:
        path = Path(directory)
        ca, server, _ = certificate_fixture(path)
        for status, resolver, wires, opt_in, expected in (
            ("success", Resolver(), [Wire(RESPONSE), Wire(RESPONSE, context=server)], True, 0),
            ("partial", Resolver(), [Wire(RESPONSE), Wire(connect_error=OSError())], True, 3),
            ("blocked", Resolver(), [], False, 3),
            ("timeout", Resolver([QueryStatus.TIMEOUT] * 2), [], True, 1),
            ("failed", Resolver([QueryStatus.SERVFAIL] * 2), [], True, 1),
        ):
            code, document = cli("http", resolver, wires, ca, opt_in=opt_in)
            result = ToolResult[HTTPResult].model_validate_json(document)
            assert result.status.value == status and code == expected
            assert "synthetic-secret" not in document and "/private" not in document
            if examples and status in {"success", "partial"}:
                print(document, end="")
            elif not examples:
                print(f"Installed HTTP wheel {status}, exit={code}")
        if examples:
            code, document = cli(
                "http",
                Resolver(),
                [
                    Wire(RESPONSE),
                    Wire(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", context=server),
                ],
                ca,
            )
            result = ToolResult[HTTPResult].model_validate_json(document)
            assert (
                code == 3 and result.data.probes[1].hops[0].body_outcome == "unknown_content_type"
            )
            print(document, end="")
        for kind, reason in (("trusted", None), ("untrusted", "untrusted"), ("expired", "expired")):
            ca, server, _ = certificate_fixture(path, kind)
            wires = [Wire(context=server) for _ in range(2 if reason else 1)]
            code, document = cli("tls", Resolver(), wires, ca)
            result = ToolResult[TLSResult].model_validate_json(document)
            assert code == 0 and result.data.probes[0].verified_attempt.verify_reason == reason
            assert all(not wire.writes for wire in wires)
            if examples:
                print(document, end="")
            else:
                print(f"Installed TLS wheel {kind}, exit={code}")
        for status, answers, opt_in, expected in (
            ("blocked", [], False, 3),
            ("timeout", [QueryStatus.TIMEOUT], True, 1),
            ("failed", [QueryStatus.SERVFAIL], True, 1),
        ):
            code, document = cli("tls", Resolver(answers), opt_in=opt_in)
            assert code == expected and json.loads(document)["status"] == status


if __name__ == "__main__":
    installed_smoke("--examples" in sys.argv)
