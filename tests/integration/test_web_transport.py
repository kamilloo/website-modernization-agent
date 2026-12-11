"""M05 transport acceptance scenarios through production code and synthetic I/O."""

import json
import runpy
import socket
import ssl
from base64 import b64decode
from concurrent.futures import CancelledError
from datetime import timedelta
from hashlib import sha256
from ipaddress import ip_address
from pathlib import Path
from stat import S_IMODE
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.serialization import Encoding
from pydantic import ValidationError

from website_modernization.cli import main
from website_modernization.models.http import MAX_BODY, HTTPRequest, HTTPResult
from website_modernization.models.tls import TLSRequest, TLSResult
from website_modernization.models.tool import ToolResult
from website_modernization.network.budget import Budget
from website_modernization.network.destination import Destination, DestinationAuthorizer
from website_modernization.network.policy import ResolverConfig
from website_modernization.network.transport import ConnectionTrace, SecureTransport, tls_context
from website_modernization.tools import http_checker, tls_checker

fixture = SimpleNamespace(**runpy.run_path(str(Path(__file__).parents[1] / "offline/web_smoke.py")))
RESOLVER = ResolverConfig(address="9.9.9.9")
OPTIONS = {"allow_network": True, "resolver": RESOLVER}
OK = b"HTTP/1.1 204 No Content\r\n\r\n"


def http(wires, ca=None, *, resolver=None, **options):
    with fixture.Boundary(wires, ca) as boundary:
        result = http_checker.HTTPChecker(
            resolver or fixture.Resolver(),
            **options,
        ).execute(HTTPRequest(target=fixture.TARGET, **OPTIONS))
    assert all(w.closed for w in boundary.sockets)
    assert result.data is not None, result.model_dump_json()
    return result


def tls(wires, ca=None, *, resolver=None, diagnostic=True, **options):
    with fixture.Boundary(wires, ca) as boundary:
        result = tls_checker.TLSChecker(resolver or fixture.Resolver(), **options).execute(
            TLSRequest(target=fixture.TARGET, diagnostic=diagnostic, **OPTIONS)
        )
    assert all(w.closed and not w.writes for w in boundary.sockets)
    assert result.data is not None, result.model_dump_json()
    return result


def redirect(location):
    return b"HTTP/1.1 302 Found\r\nLocation: " + location + b"\r\n\r\n"


@pytest.mark.parametrize(
    "checker,request_type",
    [
        (http_checker.HTTPChecker, HTTPRequest),
        (tls_checker.TLSChecker, TLSRequest),
    ],
)
@pytest.mark.parametrize(
    "change",
    [
        {"allow_network": False},
        {"resolver": None},
        {"policy_version": "2"},
        {"config_version": "2"},
        {"target": "https://user:secret@example.com"},
        {"target": "http://127.0.0.1"},
        {"target": "https://example.com:8443"},
        {"target": "https://weird.local"},
        {"target": "https://[::1]"},
    ],
)
def test_t01_preflight(checker, request_type, change):
    resolver = fixture.Resolver()
    args = {"target": fixture.TARGET, **OPTIONS, **change}
    with fixture.Boundary([]) as boundary:
        result = checker(resolver).execute(request_type(**args))
    assert result.status == "blocked" and result.data is None
    assert not resolver.calls and not boundary.sockets and "secret" not in result.model_dump_json()


@pytest.mark.parametrize(
    "target,hosts",
    [
        ("example.com", ["example.com", "www.example.com"]),
        ("www.example.com", ["example.com", "www.example.com"]),
        ("shop.example.com", ["shop.example.com"]),
    ],
)
def test_t02_plans(target, hosts):
    resolver = fixture.Resolver()
    with fixture.Boundary([fixture.Wire(connect_error=OSError()) for _ in range(6)]):
        h = http_checker.HTTPChecker(resolver).execute(HTTPRequest(target=target, **OPTIONS))
        t = tls_checker.TLSChecker(resolver).execute(TLSRequest(target=target, **OPTIONS))
    assert [(p.hostname, p.scheme) for p in h.data.probes] == [
        (host, scheme) for host in hosts for scheme in ("http", "https")
    ]
    assert [p.hostname for p in t.data.probes] == hosts


@pytest.mark.parametrize(
    "answers,family,endpoint",
    [
        ([["8.8.8.9", "8.8.8.8"], ["2606:4700::1111"]], socket.AF_INET, ("8.8.8.8", 80)),
        ([[], ["2606:4700:4700::1111"]], socket.AF_INET6, ("2606:4700:4700::1111", 80, 0, 0)),
    ],
)
def test_t03_numeric_socket_arguments(monkeypatch, answers, family, endpoint):
    def unexpected(*args, **kwargs):
        pytest.fail("Implicit address lookup attempted")

    monkeypatch.setattr(socket, "getaddrinfo", unexpected)
    monkeypatch.setattr(socket, "create_connection", unexpected)
    wire = fixture.Wire(OK)
    result = http([wire], resolver=fixture.Resolver([*answers, ["127.0.0.1"]]))
    assert wire.endpoint == endpoint and wire.family == family
    assert result.data.probes[0].hops[0].peer.peer_ip == endpoint[0]
    assert wire.writes[0].startswith(b"GET / HTTP/1.1\r\nHost: shop.example.com\r\n")


@pytest.mark.parametrize(
    "answers",
    [
        [["8.8.8.8", "10.0.0.1"]],
        [["127.0.0.1"]],
        [[], [str(ip_address("::ffff:808:808"))]],
        [["8.8.8.8"], "referral"],
        [["8.8.8.8"], {"ttl": 0}],
        [["8.8.8.8"], ["2001:db8::1"]],
        [{"addresses": ["8.8.8.8"], "chain": ("secret.internal.",)}],
        [{"addresses": ["8.8.8.8"], "chain": ("other.example.com.",)}, []],
    ],
)
def test_t04_resolution_refusals(answers):
    from website_modernization.models.dns import QueryStatus

    answers = [QueryStatus(item) if isinstance(item, str) else item for item in answers]
    resolver = fixture.Resolver([*answers, ["127.0.0.1"], ["127.0.0.1"]])
    result = http([], resolver=resolver)
    assert result.status == "blocked"
    assert all(p.status == "blocked" and p.hops[0].peer is None for p in result.data.probes)


def test_t05_deadline_single_use_and_rebinding():
    clock = fixture.Clock()
    authorizer = DestinationAuthorizer(
        fixture.Resolver(
            [
                {"addresses": ["8.8.8.8"], "ttl": 1},
                [],
                ["8.8.8.8"],
                [],
            ]
        ),
        RESOLVER,
        allow_network=True,
    )
    transport = SecureTransport(authorizer)
    dest = Destination(fixture.HOST, "http", 80)
    budget = Budget.start(10, clock)
    late = fixture.Wire(clock=clock, connect_delay=1)
    with fixture.Boundary([late]) as boundary, pytest.raises(TimeoutError):
        with transport.tcp(dest, budget, ConnectionTrace()):
            pytest.fail("An expired proof allowed application traffic.")
    assert late.closed and not late.writes and len(boundary.sockets) == 1
    proof = authorizer.authorize(dest, budget)

    class Peer:
        def peer(self):
            return "8.8.8.8", 80

        def close(self):
            pass

    authorizer.dial(dest, proof, "8.8.8.8", lambda *_: Peer(), budget).close()
    with pytest.raises(ValueError):
        authorizer.dial(dest, proof, "8.8.8.8", lambda *_: pytest.fail("reused"), budget)
    resolver = fixture.Resolver([["8.8.8.8"], [], ["10.0.0.1"], ["10.0.0.1"]])
    wire = fixture.Wire(redirect(b"/next"))
    result = http([wire], resolver=resolver)
    first, second = result.data.probes
    assert first.status == "partial" and first.redirect_outcome == "blocked"
    assert second.status == "blocked" and len(resolver.calls) == 4


@pytest.mark.parametrize("peer", [("8.8.4.4", 443), ("8.8.8.8", 444), ("10.0.0.1", 443)])
def test_t06_wrong_peer_closes_before_clienthello(peer):
    wire = fixture.Wire(peer=peer)
    result = tls([wire])
    assert result.status == "blocked" and wire.tls is None and not wire.writes


def test_t06_wrapped_peer_never_sends_http(tmp_path):
    ca, server, _ = fixture.certificate_fixture(tmp_path)
    wire = fixture.Wire(OK, context=server, wrapped_peer=("8.8.4.4", 443))
    result = http([fixture.Wire(OK), wire], ca)
    assert result.data.probes[1].status == "blocked"
    assert wire.tls.closed and not wire.tls.application_data


def test_t07_t08_t09_tls_host_environment_and_no_write(tmp_path, monkeypatch):
    sni = []
    ca, server, _ = fixture.certificate_fixture(tmp_path)
    server.set_servername_callback(lambda sslobj, host, context: sni.append(host))
    for name in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "SSLKEYLOGFILE",
    ):
        monkeypatch.setenv(name, str(tmp_path / "forbidden"))
    wire = fixture.Wire(OK, context=server)
    result = http([fixture.Wire(OK), wire], ca)
    assert result.status == "success" and sni == [fixture.HOST]
    assert b"Host: shop.example.com\r\n" in wire.tls.application_data[0]
    assert wire.tls.context.check_hostname and wire.tls.context.verify_mode == ssl.CERT_REQUIRED
    assert wire.tls.context.minimum_version is ssl.TLSVersion.TLSv1_2
    assert not (tmp_path / "forbidden").exists()
    assert tls_context().get_ca_certs()
    ca, server, _ = fixture.certificate_fixture(tmp_path, "mismatch")
    wire = fixture.Wire(OK, context=server)
    result = http([fixture.Wire(OK), wire], ca)
    assert result.data.probes[1].status == "tls_verification_failed"
    assert not wire.writes and not wire.tls.application_data


@pytest.mark.parametrize(
    "location,path,host",
    [
        (b"/next#secret", b"/next", "shop.example.com"),
        (b"next", b"/next", "shop.example.com"),
        (b"//redir.example.org/new", b"/new", "redir.example.org"),
        (b"http://REDIR.example.org:80/a/../new", b"/new", "redir.example.org"),
    ],
)
def test_t10_t11_redirects_authorize_again(location, path, host):
    resolver = fixture.Resolver([["8.8.8.8"], [], ["8.8.4.4"], [], ["10.0.0.1"]])
    initial, final = fixture.Wire(redirect(location)), fixture.Wire(OK)
    result = http([initial, final], resolver=resolver)
    probe = result.data.probes[0]
    assert probe.status == "complete" and probe.redirect_outcome == "followed"
    assert final.endpoint == ("8.8.4.4", 80)
    assert final.writes[0].startswith(b"GET " + path + b" HTTP/1.1\r\n")
    assert [q.qname for q in resolver.calls[:4]] == [fixture.HOST + "."] * 2 + [host + "."] * 2
    assert probe.hops[0].peer.resolution_id != probe.hops[1].peer.resolution_id
    document = result.model_dump_json()
    assert "#secret" not in document and path.decode() not in document


@pytest.mark.parametrize(
    "location",
    [
        b"http://user:pass@foo.example.com",
        b"http://127.0.0.1",
        b"ftp://example.com/",
        b"http://example.com:81/",
        b"//[::1]/",
        b"///example.com/",
        b"http:/example.com/",
        b"/bad path",
        b"/bad-tab\t",
        b"/bad\\path",
        b"/bad%zz",
        b"/bad%0d",
        b"http://example%2ecom/",
        b"http://localhost/",
        b"http://0x7f000001/",
        b"/private?token=synthetic-secret",
    ],
)
def test_t12_reject_redirect_before_new_authorization(location):
    resolver = fixture.Resolver([["8.8.8.8"], [], ["10.0.0.1"]])
    result = http([fixture.Wire(redirect(location))], resolver=resolver)
    probe = result.data.probes[0]
    assert probe.status == "partial" and probe.hops[0].status_code == 302
    assert len(probe.hops) == 1 and len(resolver.calls) == 3
    assert "synthetic-secret" not in result.model_dump_json()


@pytest.mark.parametrize(
    "response,outcome",
    [
        (redirect(b"/#fragment"), "loop"),
        (b"HTTP/1.1 302 Found\r\n\r\n", "missing_location"),
        (b"HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: /b\r\n\r\n", "invalid"),
    ],
)
def test_t13_terminal_redirect_errors(response, outcome):
    result = http([fixture.Wire(response), fixture.Wire(connect_error=OSError())])
    first = result.data.probes[0]
    assert first.final_status_code is None and first.redirect_outcome == outcome


def test_t13_redirect_limit_and_downgrade(tmp_path):
    ca, server, _ = fixture.certificate_fixture(tmp_path)
    wires = [fixture.Wire(redirect(f"/{idx}".encode())) for idx in range(6)]
    wires.extend(
        [fixture.Wire(redirect(b"http://shop.example.com/"), context=server), fixture.Wire(OK)]
    )
    result = http(wires, ca)
    first, second = result.data.probes
    assert first.redirect_outcome == "limit" and len(first.hops) == 6
    assert second.downgrade is True and second.final_status_code == 204


@pytest.mark.parametrize("status", [200, 304, 403, 429, 500])
def test_t14_statuses_are_observations(status):
    wire = fixture.Wire(
        f"HTTP/1.1 {status} Status\r\nContent-Type: text/plain\r\n"
        "Content-Length: 0\r\n\r\n".encode()
    )
    result = http([wire, fixture.Wire(connect_error=OSError())])
    assert result.data.probes[0].final_status_code == status and len(wire.writes) == 1
    assert result.data.probes[0].status == "complete" and result.status == "partial"


@pytest.mark.parametrize("stage", ["connect_error", "read_error", "write_error"])
def test_t15_io_failure_preserves_next_probe(tmp_path, stage):
    ca, server, _ = fixture.certificate_fixture(tmp_path)
    first = fixture.Wire(**{stage: OSError("private exception")})
    result = http([first, fixture.Wire(OK, context=server)], ca)
    assert [p.status for p in result.data.probes] == ["transport_error", "complete"]
    assert "private exception" not in result.model_dump_json()


def test_t16_header_body_and_handshake_deadlines(tmp_path):
    ca, server, _ = fixture.certificate_fixture(tmp_path)
    clock = fixture.Clock()
    slow = fixture.Wire(OK, clock=clock, delay=1, segment=1)
    handshake = fixture.Wire(OK, clock=clock, context=server, handshake_delay=11)
    result = http([slow, handshake], ca, clock=clock)
    assert [p.status for p in result.data.probes] == ["timeout", "timeout"]
    assert slow.timeouts[-1] < slow.timeouts[0] and not handshake.writes
    clock = fixture.Clock()
    headers = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
    drip = fixture.Wire(headers + b"z" * 200000, clock=clock, delay=2, segment=len(headers))
    result = http([drip, fixture.Wire(connect_error=OSError())], clock=clock)
    first = result.data.probes[0]
    assert first.status == "partial" and first.error.code == "operation_timeout"
    assert first.final_status_code == 200 and not result.data.artifacts


@pytest.mark.parametrize(
    "delta,type_header,body_outcome",
    [
        (0, b"", "complete"),
        (1, b"", "truncated"),
        (1, b"Content-Encoding: gzip\r\n", "unsupported"),
        (1, b"Content-Encoding: nonsense\r\n", "unsupported"),
    ],
)
def test_t17_streaming_identity_limit(delta, type_header, body_outcome):
    payload = b"x" * (MAX_BODY + delta)
    raw = (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
        + type_header
        + f"Content-Length: {len(payload)}\r\n\r\n".encode()
        + payload
    )
    wire = fixture.Wire(raw)
    result = http([wire, fixture.Wire(connect_error=OSError())])
    assert result.data.probes[0].hops[0].body_outcome == body_outcome
    if body_outcome == "unsupported":
        assert not result.data.artifacts and wire.offset < len(raw)
    else:
        (artifact,) = result.data.artifacts
        assert b64decode(artifact.bytes_base64) == payload[:MAX_BODY]


@pytest.mark.parametrize(
    "raw,expected",
    [
        (b"HTTP/1.1 200 " + b"a" * 8200, "limit_exceeded"),
        (b"HTTP/1.1 200 OK\r\nX: " + b"a" * 65536, "limit_exceeded"),
        (b"HTTP/1.1 200 OK\r\n" + b"X: a\r\n" * 101 + b"\r\n", "limit_exceeded"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n", "invalid_response"),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
            "invalid_response",
        ),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", "invalid_response"),
        (b"HTTP/1.1 101 Switching Protocols\r\n\r\n", "invalid_response"),
        (b"HTTP/1.1 103 Early Hints\r\n\r\n" * 4 + OK, "limit_exceeded"),
        (b"HTTP/1.1 200 OK\r\n", "invalid_response"),
        (b"HTTP/1.1 200 OK\r\nX: a\r\n value\r\n\r\n", "invalid_response"),
    ],
)
def test_t18_bounded_headers_and_framing(raw, expected):
    wire = fixture.Wire(raw)
    result = http([wire, fixture.Wire(connect_error=OSError())])
    assert result.data.probes[0].status == expected and wire.offset <= 65536


@pytest.mark.parametrize(
    "chunks,outcome",
    [
        (b"3\r\nabc\r\n0\r\nX: y\r\n\r\n", "complete"),
        (b"Z\r\nabc", "error"),
        (b"3\r\nab", "error"),
        (b"1\r\na\r\n" * 400000, "truncated"),
    ],
)
def test_t17_t18_chunked_wire_and_trailers(chunks, outcome):
    wire = fixture.Wire(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n"
        + chunks,
    )
    result = http([wire, fixture.Wire(connect_error=OSError())])
    assert result.data.probes[0].hops[0].body_outcome == outcome
    assert wire.offset <= MAX_BODY + 65536 + 100
    assert "X: y" not in result.model_dump_json()


def test_t19_t20_t34_private_artifacts_no_secondary_requests(tmp_path):
    ca, server, _ = fixture.certificate_fixture(tmp_path)
    resolver = fixture.Resolver()
    first = fixture.Wire(
        fixture.RESPONSE.replace(
            b"Set-Cookie:", b"Server: synthetic-secret\r\nX-Powered-By: secret\r\nSet-Cookie:"
        )
    )
    second = fixture.Wire(OK, context=server)
    result = http([first, second], ca, resolver=resolver)
    document = result.model_dump_json()
    (artifact,) = result.data.artifacts
    assert b64decode(artifact.bytes_base64) == b'<img src="/synthetic-secondary">'
    assert artifact.charset == "utf-8" and artifact.complete and artifact.captured_bytes == 32
    assert artifact.sha256 == sha256(b64decode(artifact.bytes_base64)).hexdigest()
    assert all(secret not in document for secret in ("synthetic-secret", "/private", "Set-Cookie"))
    assert b"Accept-Encoding: identity" in first.writes[0]
    assert b"Referer:" not in first.writes[0] and b"Authorization:" not in first.writes[0]
    assert len(first.writes) == len(second.writes) == 1 and len(resolver.calls) == 4


def test_t21_trim_newest_artifact(monkeypatch, tmp_path):
    monkeypatch.setattr(http_checker, "MAX_HTTP_OUTPUT", 32_000)
    ca, server, _ = fixture.certificate_fixture(tmp_path)
    raw = (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 20000\r\n\r\n"
        + b"z" * 20000
    )
    result = http([fixture.Wire(fixture.RESPONSE), fixture.Wire(raw, context=server)], ca)
    assert result.data.artifacts_omitted and result.data.completed_count == 1
    assert result.data.probes[1].hops[0].artifact_id is None and len(result.data.artifacts) == 1
    assert len(result.model_dump_json().encode()) + 1 <= 32_000


@pytest.mark.parametrize(
    "kind,reason",
    [
        ("trusted", None),
        ("expired", "expired"),
        ("future", "not_yet_valid"),
        ("untrusted", "untrusted"),
        ("mismatch", "hostname_mismatch"),
    ],
)
def test_t22_to_t26_t32_real_tls_modes(tmp_path, kind, reason):
    ca, server, leaf = fixture.certificate_fixture(tmp_path, kind)
    resolver = fixture.Resolver([["8.8.8.8"], [], ["8.8.4.4"], []])
    wires = [fixture.Wire(context=server) for _ in range(2 if reason else 1)]
    result = tls(wires, ca, resolver=resolver)
    assert result.status == "success"
    (probe,) = result.data.probes
    first = probe.verified_attempt
    assert first.verify_reason == reason
    assert probe.tls_available is True
    if reason:
        second = probe.diagnostic_attempt
        assert first.verification_passed is False and first.certificate is None
        assert first.trust_valid is first.hostname_valid is first.chain_valid is None
        assert second.verification_passed is second.trust_store is None
        assert first.peer.resolution_id != second.peer.resolution_id
        assert second.peer.peer_ip == "8.8.4.4" and len(resolver.calls) == 4
        assert wires[0].tls.context is not wires[1].tls.context
        assert wires[1].tls.context.verify_mode == ssl.CERT_NONE
        assert wires[1].tls.host == fixture.HOST and not wires[1].tls.application_data
    else:
        second = first
        assert first.verification_passed is first.trust_valid is first.hostname_valid is True
        assert len(resolver.calls) == 2 and probe.diagnostic_attempt is None
    cert = second.certificate
    assert cert.sha256 == sha256(leaf.public_bytes(Encoding.DER)).hexdigest()
    assert cert.serial_hex == "7b" and cert.dns_sans
    assert cert.not_after.utcoffset() == timedelta(0)
    assert second.negotiated_version in {"TLSv1.2", "TLSv1.3"} and second.cipher
    assert second.alpn == "http/1.1"


def test_t23_missing_cert_and_no_diagnostic_after_protocol_failure():
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    wire = fixture.Wire(context=server)
    result = tls([wire])
    assert result.status == "failed"
    probe = result.data.probes[0]
    assert probe.status == "protocol_error" and probe.tls_available is None
    assert probe.diagnostic_attempt is None


def test_t24_diagnostic_disable_and_rebinding(tmp_path):
    ca, server, _ = fixture.certificate_fixture(tmp_path, "untrusted")
    result = tls([fixture.Wire(context=server)], ca, diagnostic=False)
    assert result.status == "partial" and result.data.probes[0].diagnostic_attempt is None
    resolver = fixture.Resolver([["8.8.8.8"], [], ["10.0.0.1"]])
    result = tls([fixture.Wire(context=server)], ca, resolver=resolver)
    assert result.status == "partial" and result.data.probes[0].diagnostic_attempt.peer is None


def test_t27_expiry_boundaries_fixed_clock(tmp_path):
    _, _, leaf = fixture.certificate_fixture(tmp_path)
    der = leaf.public_bytes(Encoding.DER)
    for delta, seconds, days, expired in (
        (-0.1, 0, 0, False),
        (0, 0, 0, True),
        (0.1, -1, -1, True),
    ):
        result = tls_checker._certificate(der, leaf.not_valid_after_utc + timedelta(seconds=delta))
        assert (result.seconds_until_expiry, result.days_until_expiry, result.is_expired) == (
            seconds,
            days,
            expired,
        )
    with pytest.raises(ValueError):
        tls_checker._certificate(b"0" * (128 * 1024 + 1), leaf.not_valid_after_utc)


def test_t28_json_round_trip_and_provenance(tmp_path):
    ca, server, _ = fixture.certificate_fixture(tmp_path)
    result = http([fixture.Wire(fixture.RESPONSE), fixture.Wire(OK, context=server)], ca)
    assert ToolResult[HTTPResult].model_validate_json(result.model_dump_json()) == result
    h = result.data.probes[0].hops[0]
    e = next(e for e in result.evidence if e.attribute == "http.artifact.sha256")
    assert e.details["observation_id"] == str(h.hop_id)
    assert e.details["resolution_id"] == str(h.peer.resolution_id)
    assert e.value == result.data.artifacts[0].sha256
    invalid = result.data.model_dump()
    invalid["completed_count"] += 1
    with pytest.raises(ValidationError):
        HTTPResult.model_validate(invalid)
    t = tls([fixture.Wire(context=server)], ca)
    assert ToolResult[TLSResult].model_validate_json(t.model_dump_json()) == t
    malformed = t.data.model_dump()
    malformed["probes"][0]["verified_attempt"]["mode"] = "diagnostic"
    with pytest.raises(ValidationError):
        TLSResult.model_validate(malformed)


def test_t29_unexpected_exceptions_cleanup_and_cancellation(tmp_path, monkeypatch):
    ca, server, _ = fixture.certificate_fixture(tmp_path)
    wire = fixture.Wire(read_error=RuntimeError("secret"))
    result = http([wire, fixture.Wire(OK, context=server)], ca)
    assert wire.closed and result.status == "partial" and "secret" not in result.model_dump_json()
    cancelled = fixture.Wire(read_error=CancelledError())
    with fixture.Boundary([cancelled]), pytest.raises(CancelledError):
        http_checker.HTTPChecker(fixture.Resolver()).execute(
            HTTPRequest(target=fixture.TARGET, **OPTIONS)
        )
    assert cancelled.closed

    def broken_evidence(*args):
        raise RuntimeError("should not leak")

    monkeypatch.setattr(http_checker, "_evidence", broken_evidence)
    result = http([fixture.Wire(OK), fixture.Wire(OK, context=server)], ca)
    assert result.status == "partial" and result.data.completed_count == 2
    assert result.errors[0].code == "evidence_construction_failed"


@pytest.mark.parametrize("command", ["http", "tls"])
def test_t30_cli_atomic_private_and_safe(command, capsys, tmp_path):
    output = tmp_path / "result.json"
    output.write_text("obsolete")
    output.chmod(0o644)
    assert main([command, fixture.TARGET, "--output", str(output)]) == 3
    assert S_IMODE(output.stat().st_mode) == 0o600
    assert json.loads(output.read_text())["status"] == "blocked"
    assert capsys.readouterr().out == "blocked\n"
    with pytest.raises(SystemExit) as exc:
        main([command, fixture.TARGET, "--unknown=synthetic-secret"])
    assert exc.value.code == 2 and "synthetic-secret" not in capsys.readouterr().err
    assert main([command, fixture.TARGET, "--timeout", "nan"]) == 2


def test_t31_t33_smoke():
    fixture.installed_smoke()


def test_t07_idna_preserves_canonical_host_in_wire_and_sni(tmp_path):
    host = "xn--bcher-kva.example.com"
    ca, server, _ = fixture.certificate_fixture(tmp_path, hostname=host)
    first, second = fixture.Wire(OK), fixture.Wire(OK, context=server)
    with fixture.Boundary([first, second], ca):
        result = http_checker.HTTPChecker(fixture.Resolver()).execute(
            HTTPRequest(target="https://bücher.example.com/private", **OPTIONS)
        )
    assert result.status == "success" and second.tls.host == host
    assert b"Host: " + host.encode() + b"\r\n" in first.writes[0]
    assert b"Host: " + host.encode() + b"\r\n" in second.tls.application_data[0]


def test_t16_total_budget_skips_remaining_plan():
    clock = fixture.Clock()
    first = fixture.Wire(OK, clock=clock, delay=1, segment=1)
    with fixture.Boundary([first]):
        result = http_checker.HTTPChecker(fixture.Resolver(), clock=clock).execute(
            HTTPRequest(target="example.com", timeout=1.5, **OPTIONS)
        )
    assert result.status == "timeout"
    assert result.data.skipped_count == 3 and result.data.attempted_count == 1


def test_t24_diagnostic_retains_distinct_certificate(tmp_path):
    ca, original, rejected = fixture.certificate_fixture(tmp_path, "expired")
    _, other, second = fixture.certificate_fixture(tmp_path)
    result = tls([fixture.Wire(context=original), fixture.Wire(context=other)], ca)
    first = result.data.probes[0].verified_attempt
    diagnostic = result.data.probes[0].diagnostic_attempt
    assert first.verify_reason == "expired" and first.certificate is None
    assert diagnostic.certificate.is_expired is False
    assert diagnostic.certificate.sha256 == sha256(second.public_bytes(Encoding.DER)).hexdigest()
    assert diagnostic.certificate.sha256 != sha256(rejected.public_bytes(Encoding.DER)).hexdigest()


def test_t19_oversized_content_type_retains_status_without_artifact():
    wire = fixture.Wire(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html; x="
        + b"z" * 2048
        + b"\r\nContent-Length: 1\r\n\r\na"
    )
    result = http([wire, fixture.Wire(connect_error=OSError())])
    first = result.data.probes[0]
    assert first.final_status_code == 200 and result.status == "partial"
    assert first.hops[0].content_type is None and not result.data.artifacts


@pytest.mark.parametrize(
    "content_type",
    [
        b"",
        b"Content-Type: invalid\r\n",
        b"Content-Type: text/*\r\n",
        b"Content-Type: text/plain; charset=\r\n",
        b"Content-Type: text/plain; charset=utf-8; charset=latin-1\r\n",
        b"Content-Type: text/plain, text/html\r\n",
        b"Content-Type: text/plain\r\nContent-Type: text/html\r\n",
        b"Content-Type: text/html\r\nContent-Type: text/html\r\n",
    ],
)
def test_review_unknown_content_type_preserves_status_without_sniffing(content_type):
    response = b"HTTP/1.1 200 OK\r\n" + content_type + b"Content-Length: 6\r\n\r\n<html>"
    wire = fixture.Wire(response, segment=response.index(b"<html>"))
    result = http([wire, fixture.Wire(connect_error=OSError())])
    probe = result.data.probes[0]
    hop = probe.hops[0]
    assert probe.final_status_code == 200 and probe.status == "partial"
    assert hop.body_outcome == "unknown_content_type" and hop.content_type is None
    assert hop.error.code == "unknown_content_type" and not result.data.artifacts
    assert wire.offset == len(response) - 6


def assert_rejected(model, payload, path, value):
    current = payload
    for part in path[:-1]:
        current = current[part]
    current[path[-1]] = value
    with pytest.raises(ValidationError):
        model(**payload)
    with pytest.raises(ValidationError):
        model.model_validate_json(json.dumps(payload))


@pytest.mark.parametrize(
    "path,value",
    [
        (("registrable_domain",), "unrelated.example.org"),
        (("probes", 0, "hostname"), "example.com"),
        (("probes", 0, "initial_origin"), "https://shop.example.com"),
        (("probes", 0, "hops", 0, "origin"), "http://other.example.com"),
        (("probes", 0, "hops", 0, "body_outcome"), "not_html"),
        (("probes", 0, "hops", 0, "artifact_id"), None),
        (("probes", 0, "hops", 0, "content_type"), "invalid"),
        (
            ("probes", 0, "hops", 0, "error"),
            {"code": "invalid", "message": "Safe.", "retryable": False},
        ),
        (("probes", 1, "hops", 0, "tls_policy_version"), None),
        (("probes", 1, "hops", 0, "trust_store_sha256"), None),
        (("probes", 0, "status"), "skipped_budget"),
        (("probes", 0, "status"), "transport_error"),
        (("artifacts_omitted",), True),
        (("resolver", "address"), "127.0.0.1"),
    ],
)
def test_review_http_rejects_inconsistent_contracts(tmp_path, path, value):
    ca, server, _ = fixture.certificate_fixture(tmp_path)
    result = http([fixture.Wire(fixture.RESPONSE), fixture.Wire(OK, context=server)], ca)
    assert_rejected(HTTPResult, result.data.model_dump(mode="json"), path, value)


@pytest.mark.parametrize(
    "path,value",
    [
        (("registrable_domain",), "unrelated.example.org"),
        (("probes", 0, "hostname"), "another.example.com"),
        (("probes", 0, "verified_attempt", "tls_handshake_completed"), True),
        (("probes", 0, "verified_attempt", "peer", "peer_port"), None),
        (("probes", 0, "verified_attempt", "trust_store_version"), None),
        (("probes", 0, "verified_attempt", "verification_passed"), None),
        (("probes", 0, "diagnostic_attempt", "verification_passed"), True),
        (("probes", 0, "diagnostic_attempt", "certificate"), None),
        (("probes", 0, "diagnostic_attempt", "cipher"), None),
        (("probes", 0, "diagnostic_outcome"), "disabled"),
        (("probes", 0, "tls_available"), None),
        (("probes", 0, "status"), "partial"),
    ],
)
def test_review_tls_rejects_inconsistent_contracts(tmp_path, path, value):
    ca, server, _ = fixture.certificate_fixture(tmp_path, "untrusted")
    result = tls([fixture.Wire(context=server), fixture.Wire(context=server)], ca)
    assert_rejected(TLSResult, result.data.model_dump(mode="json"), path, value)


def test_review_rejects_reordered_plans_and_reused_provenance(tmp_path):
    ca, server, _ = fixture.certificate_fixture(tmp_path, "untrusted")
    result = tls([fixture.Wire(context=server), fixture.Wire(context=server)], ca)
    payload = result.data.model_dump(mode="json")
    query_ids = payload["probes"][0]["verified_attempt"]["peer"]["query_ids"]
    assert_rejected(
        TLSResult,
        payload,
        ("probes", 0, "diagnostic_attempt", "peer", "query_ids"),
        query_ids,
    )
    ca, server, _ = fixture.certificate_fixture(tmp_path)
    result = http([fixture.Wire(OK), fixture.Wire(OK, context=server)], ca)
    data = result.data.model_dump(mode="json")
    assert_rejected(HTTPResult, data, ("probes",), data["probes"][::-1])


def test_review_http_processing_deadline_at_artifact_and_header_boundaries(tmp_path, monkeypatch):
    clock = fixture.Clock()
    ca, server, _ = fixture.certificate_fixture(tmp_path)
    original = http_checker.HTTPChecker._artifact

    def slow_artifact(*args):
        artifact = original(*args)
        clock.advance(11)
        return artifact

    monkeypatch.setattr(http_checker.HTTPChecker, "_artifact", staticmethod(slow_artifact))
    result = http(
        [fixture.Wire(fixture.RESPONSE), fixture.Wire(OK, context=server)], ca, clock=clock
    )
    first, second = result.data.probes
    assert first.final_status_code == 200 and first.error.code == "operation_timeout"
    assert (
        first.hops[0].body_outcome == "complete" and first.hops[0].artifact_omission == "deadline"
    )
    assert result.data.artifacts_omitted and not result.data.artifacts
    assert result.status == "partial" and second.status == "complete"

    safe_headers = http_checker._safe_headers

    def slow_headers(headers):
        if "content-type" in headers:
            clock.advance(11)
        return safe_headers(headers)

    monkeypatch.setattr(http_checker, "_safe_headers", slow_headers)
    wire = fixture.Wire(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\r\n")
    result = http([wire, fixture.Wire(OK, context=server)], ca, clock=clock)
    first = result.data.probes[0]
    assert first.final_status_code == 200 and first.error.code == "operation_timeout"
    assert first.hops[0].content_type == "text/plain" and first.hops[0].body_outcome == "not_html"


def test_review_total_deadline_after_valid_observations(tmp_path, monkeypatch):
    clock = fixture.Clock()
    ca, server, _ = fixture.certificate_fixture(tmp_path)
    original = http_checker._web.construct

    def slow_inventory(model, **fields):
        result = original(model, **fields)
        if model is HTTPResult:
            clock.advance(61)
        return result

    monkeypatch.setattr(http_checker._web, "construct", slow_inventory)
    result = http([fixture.Wire(OK), fixture.Wire(OK, context=server)], ca, clock=clock)
    assert result.status == "partial" and result.errors[0].code == "final_processing_timeout"
    assert result.data.completed_count == 2


def test_review_http_preserves_earlier_and_later_probes_on_model_failure(tmp_path, monkeypatch):
    ca, server, _ = fixture.certificate_fixture(tmp_path, hostname="example.com")
    original = http_checker._web.construct

    def fail_probe(model, **fields):
        if model is http_checker.HTTPProbe and fields["initial_origin"] == "https://example.com":
            raise ValueError("private diagnostic detail")
        return original(model, **fields)

    monkeypatch.setattr(http_checker._web, "construct", fail_probe)
    wires = [
        fixture.Wire(OK),
        fixture.Wire(OK, context=server),
        fixture.Wire(OK),
        fixture.Wire(connect_error=OSError()),
    ]
    with fixture.Boundary(wires, ca):
        result = http_checker.HTTPChecker(fixture.Resolver()).execute(
            HTTPRequest(target="example.com", **OPTIONS)
        )
    assert [p.status for p in result.data.probes] == [
        "complete",
        "transport_error",
        "complete",
        "transport_error",
    ]
    assert result.data.probes[1].error.code == "probe_construction_failed"
    assert "private diagnostic detail" not in result.model_dump_json()
    assert all(w.closed for w in wires)


def test_review_tls_preserves_verified_failure_if_diagnostic_model_fails(tmp_path, monkeypatch):
    ca, server, _ = fixture.certificate_fixture(tmp_path, "untrusted")
    original = tls_checker._web.construct

    def fail_diagnostic(model, **fields):
        if model is tls_checker.TLSAttempt and fields["mode"] == "diagnostic":
            raise ValueError("private diagnostic detail")
        return original(model, **fields)

    monkeypatch.setattr(tls_checker._web, "construct", fail_diagnostic)
    result = tls([fixture.Wire(context=server), fixture.Wire(context=server)], ca)
    probe = result.data.probes[0]
    assert probe.status == "partial" and probe.diagnostic_outcome == "construction_failed"
    assert probe.error.code == "attempt_construction_failed"
    assert probe.verified_attempt.verification_passed is False and probe.diagnostic_attempt is None
    assert "private diagnostic detail" not in result.model_dump_json()


@pytest.mark.parametrize("kind", ["http", "tls"])
def test_review_late_inventory_and_evidence_failure_keeps_observations(tmp_path, monkeypatch, kind):
    ca, server, _ = fixture.certificate_fixture(tmp_path)
    mod, model = (http_checker, HTTPResult) if kind == "http" else (tls_checker, TLSResult)
    original = mod._web.construct
    count = 0

    def fail_inventory(actual, **fields):
        nonlocal count
        if actual is model:
            count += 1
            raise ValueError("private diagnostic detail")
        return original(actual, **fields)

    monkeypatch.setattr(mod._web, "construct", fail_inventory)
    wires = (
        [fixture.Wire(OK), fixture.Wire(OK, context=server)]
        if kind == "http"
        else [
            fixture.Wire(context=server),
        ]
    )
    with fixture.Boundary(wires, ca):
        if kind == "http":
            result = mod.HTTPChecker(fixture.Resolver()).execute(
                HTTPRequest(target=fixture.TARGET, **OPTIONS)
            )
        else:
            result = mod.TLSChecker(fixture.Resolver()).execute(
                TLSRequest(target=fixture.TARGET, **OPTIONS)
            )
    assert count == 1 and result.status == "partial" and result.data is None
    assert result.evidence and result.errors[0].code == "inventory_construction_failed"
    assert "private diagnostic detail" not in result.model_dump_json()
    assert all(w.closed for w in wires)


def test_review_constructor_retry_does_not_repeat_network(tmp_path, monkeypatch):
    ca, server, _ = fixture.certificate_fixture(tmp_path)
    original = http_checker.HTTPProbe.__init__
    calls = 0

    def fail_init(self, **fields):
        nonlocal calls
        calls += 1
        if fields["scheme"] == "https":
            raise ValueError("private diagnostic detail")
        original(self, **fields)

    monkeypatch.setattr(http_checker.HTTPProbe, "__init__", fail_init)
    resolver = fixture.Resolver()
    result = http([fixture.Wire(OK), fixture.Wire(OK, context=server)], ca, resolver=resolver)
    assert result.status == "success" and result.data.completed_count == 2
    assert calls == 2 and len(resolver.calls) == 4


def test_review_evidence_provenance_and_verification_semantics(tmp_path):
    ca, server, _ = fixture.certificate_fixture(tmp_path)
    result = http([fixture.Wire(OK), fixture.Wire(OK, context=server)], ca)
    assert result.tool_name == "T03"
    secure = result.data.probes[1].hops[0]
    (verified,) = [item for item in result.evidence if item.verification_status.value == "verified"]
    assert verified.attribute == "http.tls_verified" and verified.details["hop_id"] == str(
        secure.hop_id
    )
    assert verified.details["trust_store_sha256"] == secure.trust_store_sha256

    t = tls([fixture.Wire(context=server)], ca)
    assert t.tool_name == "T04"
    attempt = t.data.probes[0].verified_attempt
    for item in t.evidence:
        details = item.details
        assert (
            details["policy_version"]
            == details["config_version"]
            == details["tls_policy_version"]
            == "1.0"
        )
        assert details["resolver_address"] == "9.9.9.9" and details["resolver_port"] == 53
        assert details["attempt_id"] == str(attempt.attempt_id)
        assert details["resolution_id"] == str(attempt.peer.resolution_id)
        assert details["trust_store_version"] == attempt.trust_store_version
        assert details["trust_store_sha256"] == attempt.trust_store_sha256
        if item.attribute != "tls.verification_passed":
            assert item.verification_status.value == "unverified"
        if item.attribute in {"tls.certificate.expired", "tls.certificate.days_until_expiry"}:
            assert item.evidence_type.value == "inferred"
            assert set(item.supporting_evidence_ids) <= {fact.evidence_id for fact in t.evidence}
            assert item.supporting_evidence_ids


def test_review_attempt_evidence_failure_keeps_independent_attempt(tmp_path, monkeypatch):
    ca, server, _ = fixture.certificate_fixture(tmp_path, "untrusted")
    original = tls_checker._attempt_evidence

    def fail_verified(plan, probe, attempt):
        if attempt.mode == "verified":
            raise ValueError("private diagnostic detail")
        return original(plan, probe, attempt)

    monkeypatch.setattr(tls_checker, "_attempt_evidence", fail_verified)
    result = tls([fixture.Wire(context=server), fixture.Wire(context=server)], ca)
    assert result.status == "partial" and result.data.completed_count == 1
    assert {item.details["mode"] for item in result.evidence} == {"diagnostic"}
    assert result.errors[0].code == "evidence_construction_failed"
    assert "private diagnostic detail" not in result.model_dump_json()


@pytest.mark.parametrize("interrupt", [CancelledError, KeyboardInterrupt])
def test_review_attempt_construction_propagates_interruptions(tmp_path, monkeypatch, interrupt):
    ca, server, _ = fixture.certificate_fixture(tmp_path, "untrusted")
    original = tls_checker.TLSAttempt.__init__

    def interrupted(self, **fields):
        if fields["mode"] == "diagnostic":
            raise interrupt()
        original(self, **fields)

    monkeypatch.setattr(tls_checker.TLSAttempt, "__init__", interrupted)
    wires = [fixture.Wire(context=server), fixture.Wire(context=server)]
    with fixture.Boundary(wires, ca), pytest.raises(interrupt):
        tls_checker.TLSChecker(fixture.Resolver()).execute(
            TLSRequest(
                target=fixture.TARGET,
                **OPTIONS,
            )
        )
    assert all(wire.closed for wire in wires)
