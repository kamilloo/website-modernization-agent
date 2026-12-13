"""M06-T01–T16 and T33 on the production registry transport."""

import runpy
from concurrent.futures import CancelledError
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from website_modernization.models._json import strict_json
from website_modernization.models.dns import QueryStatus
from website_modernization.models.http import MAX_BODY
from website_modernization.models.registration import RegistrationRequest, RegistrationResult
from website_modernization.models.tool import ToolResult
from website_modernization.network import registry, transport
from website_modernization.network.budget import Budget
from website_modernization.network.policy import ResolverConfig
from website_modernization.tools.registration_checker import RegistrationChecker

offline = Path(__file__).parents[1] / "offline"
web = SimpleNamespace(**runpy.run_path(str(offline / "web_smoke.py")))
TARGET = "https://shop.example.pl/private?token=synthetic-secret"
HOST = "rdap.dns.pl"
ORIGIN = "https://" + HOST
OPT = {"resolver": ResolverConfig(address="9.9.9.9"), "allow_network": True}
FOUND = {"objectClassName": "domain", "ldhName": "example.pl"}
NOW = datetime(2030, 1, 1, tzinfo=UTC)


def response(body=b"", status=200, media=b"application/rdap+json", headers=b""):
    import json

    if isinstance(body, dict):
        body = json.dumps(body).encode()
    return (
        f"HTTP/1.1 {status} Fixture\r\n".encode()
        + b"Content-Type: "
        + media
        + b"\r\n"
        + headers
        + f"Content-Length: {len(body)}\r\n\r\n".encode()
        + body
    )


@pytest.fixture
def endpoint(tmp_path):
    ca, server, _ = web.certificate_fixture(tmp_path, hostname=HOST)
    return ca, server


def lookup(endpoint, *wires, target=TARGET, resolver=None, redirects=(), **options):
    ca, _ = endpoint
    manifest = registry.load_manifest().model_copy(
        update={"access": "approved", "redirect_templates": redirects}
    )
    resolver = resolver or web.Resolver()
    checker = RegistrationChecker(
        resolver, now=lambda: NOW, limiter=registry.RegistryLimiter(), **options
    )
    with (
        web.Boundary(wires, ca) as boundary,
        patch.object(registry, "load_manifest", return_value=manifest),
        patch.object(registry, "trust_bundle", transport.trust_bundle),
    ):
        result = checker.execute(RegistrationRequest(target=target, **OPT))
    assert all(w.closed for w in boundary.sockets)
    assert result.data is not None, result.model_dump_json()
    assert ToolResult[RegistrationResult].model_validate_json(result.model_dump_json()) == result
    return result, resolver.calls


@pytest.mark.parametrize(
    "overrides,status",
    [
        ({"allow_network": False}, "blocked"),
        ({"resolver": None}, "blocked"),
        ({"policy_version": "2"}, "blocked"),
        ({"target": "https://u:synthetic-secret@example.pl"}, "blocked"),
        ({"target": "example.com"}, "skipped"),
        ({}, "blocked"),
    ],
)
def test_t01_t02_t03_preflight_and_pinned_gate(overrides, status):
    resolver = web.Resolver()
    request = RegistrationRequest(**({"target": TARGET, **OPT} | overrides))
    result = RegistrationChecker(resolver).execute(request)
    assert result.status == status and not resolver.calls
    assert "synthetic-secret" not in result.model_dump_json()
    if not overrides:
        assert result.data.error.code == "registry_access_unverified"
    assert registry.load_manifest().lookup_url("example.pl") == ORIGIN + "/domain/example.pl"


def test_t03_manifest_integrity(monkeypatch):
    monkeypatch.setattr(registry, "MANIFEST_SHA256", "0" * 64)
    with pytest.raises(ValueError):
        registry.load_manifest()


def test_t04_t10_t15_t33_production_path(endpoint):
    _, server = endpoint
    wire = web.Wire(
        response(FOUND | {"notices": [{"description": ["synthetic-secret"]}]}), context=server
    )
    result, calls = lookup(endpoint, wire)
    assert result.status == "success" and result.data.registration_state == "registered"
    assert result.target == "shop.example.pl" and result.data.registrable_domain == "example.pl"
    assert [query.qname for query in calls] == [HOST + "."] * 2
    assert wire.endpoint == ("8.8.8.8", 443)
    assert wire.tls.host == HOST and wire.tls.context.check_hostname
    assert wire.tls.context.minimum_version.name == "TLSv1_2"
    assert wire.tls.application_data == wire.writes and len(wire.writes) == 1
    request = wire.writes[0]
    assert request.startswith(b"GET /domain/example.pl HTTP/1.1\r\nHost: rdap.dns.pl\r\n")
    assert b"Accept-Encoding: identity" in request and b"Cookie" not in request
    assert "synthetic-secret" not in result.model_dump_json()


@pytest.mark.parametrize(
    "peer,wrapped_peer",
    [
        (("8.8.4.4", 443), None),
        (None, ("8.8.8.8", 80)),
    ],
)
def test_t04_actual_peer_checks(endpoint, peer, wrapped_peer):
    _, server = endpoint
    wire = web.Wire(response(FOUND), context=server, peer=peer, wrapped_peer=wrapped_peer)
    result, _ = lookup(endpoint, wire)
    assert result.status == "blocked" and not wire.writes
    assert (wire.tls is None) == (peer is not None)


@pytest.mark.parametrize("kind", ["mismatch", "untrusted", "expired"])
def test_t04_t33_certificate_failure_has_no_diagnostic_retry(tmp_path, kind):
    ca, server, _ = web.certificate_fixture(tmp_path, kind, hostname=HOST)
    wire = web.Wire(response(FOUND), context=server)
    result, calls = lookup((ca, server), wire)
    assert result.data.error.code == "tls_verification_failed"
    assert len(calls) == 2 and not wire.writes


@pytest.mark.parametrize(
    "answers",
    [
        [["127.0.0.1"], []],
        [["8.8.8.8", "192.168.0.1"], []],
        [["8.8.8.8"], QueryStatus.SERVFAIL],
        [{"addresses": ["8.8.8.8"], "ttl": 0}, []],
    ],
)
def test_t05_authorization_failure(endpoint, answers):
    result, _ = lookup(endpoint, resolver=web.Resolver(answers))
    assert result.status in {"blocked", "failed"} and result.data.http_status is None


def test_t06_redirect_uses_fresh_proof_and_rejects_rebinding(endpoint):
    _, server = endpoint
    template = ORIGIN + "/alternate/domain/{domain}"
    redirection = response(status=302, headers=b"Location: /alternate/domain/example.pl\r\n")
    wires = [web.Wire(redirection, context=server), web.Wire(response(FOUND), context=server)]
    result, calls = lookup(endpoint, *wires, redirects=(template,))
    assert result.status == "success" and len(calls) == 4
    first, second = result.data.hops
    assert first.redirect == "followed" and first.peer.resolution_id != second.peer.resolution_id
    assert wires[1].writes[0].startswith(b"GET /alternate/domain/example.pl ")
    result, calls = lookup(
        endpoint,
        web.Wire(redirection, context=server),
        redirects=(template,),
        resolver=web.Resolver([["8.8.8.8"], [], ["10.0.0.1"], []]),
    )
    assert result.status == "blocked" and len(calls) == 3 and len(result.data.hops) == 2


@pytest.mark.parametrize(
    "location",
    [
        b"https://other.example.com/alternate/domain/example.pl",
        b"/domain/example.pl",
        b"/alternate/domain/wrong.pl",
        b"/other/domain/example.pl",
        b"http://rdap.dns.pl/alternate/domain/example.pl",
        b"https://u@rdap.dns.pl/alternate/domain/example.pl",
        b"/alternate/domain/example.pl?secret=1",
        b"/alternate/domain/example.pl#fragment",
        b"/alternate%2fdomain/example.pl",
        b"/other/../alternate/domain/example.pl",
        b"/alternate/domain/example.pl\r\nLocation: /alternate/domain/example.pl",
        b"/alternate/domain/example.pl\t",
    ],
)
def test_t07_redirect_denial(endpoint, location):
    _, server = endpoint
    wire = web.Wire(
        response(status=302, headers=b"Location: " + location + b"\r\n"), context=server
    )
    result, calls = lookup(endpoint, wire, redirects=(ORIGIN + "/alternate/domain/{domain}",))
    assert result.status == "blocked" and len(calls) == 2
    assert result.data.hops[0].redirect == "denied"


def test_t07_loop(endpoint):
    _, server = endpoint
    wire = web.Wire(
        response(status=302, headers=b"Location: /domain/example.pl\r\n"), context=server
    )
    result, calls = lookup(endpoint, wire, redirects=(ORIGIN + "/domain/{domain}",))
    assert result.data.hops[0].redirect == "loop" and len(calls) == 2


@pytest.mark.parametrize(
    "raw",
    [
        response(FOUND, headers=b"Content-Encoding: gzip\r\n"),
        response(FOUND, headers=b"Transfer-Encoding: chunked\r\n"),
        response(FOUND, headers=b"Content-Type: application/json\r\n"),
        response(FOUND, media=b"text/html"),
        response(b" " * (MAX_BODY + 1)),
        response(FOUND)[:-1],
        b"HTTP/2 200 OK\r\n\r\n",
        b"HTTP/1.1 200 " + b"a" * 8192 + b"\r\n\r\n",
        b"HTTP/1.1 103 Early\r\n\r\n" * 4 + response(FOUND),
        response(b'{"extra":1e999}'),
    ],
)
def test_t08_t09_response_bounds(endpoint, raw):
    _, server = endpoint
    result, _ = lookup(endpoint, web.Wire(raw, context=server))
    assert result.status == "failed" and result.data.outcome == "invalid_response"
    assert result.data.registration_state == "unknown"


def test_t08_slow_drip(endpoint):
    _, server = endpoint
    clock = web.Clock()
    wire = web.Wire(response(FOUND), context=server, clock=clock, segment=2, delay=1)
    result, _ = lookup(endpoint, wire, clock=clock)
    assert result.status == "timeout" and not result.data.http_status


@pytest.mark.parametrize(
    "raw",
    [
        b'{"a":1,"a":2}',
        b'{"a":NaN}',
        b'{"a":Infinity}',
        b'{"a":"\\ud800"}',
        b"[]",
        b'{"x":' + b"[" * 33 + b"]" * 33 + b"}",
        b'{"x":[' + b"0," * 20_000 + b"0]}",
        b'{"x":"' + b"x" * 16_385 + b'"}',
        b'{"x":"\xff"}',
    ],
)
def test_t09_json_rejects_invalid(raw):
    with pytest.raises(ValueError):
        strict_json(raw, max_nodes=20_000, max_string=16_384)


@pytest.mark.parametrize(
    "payload",
    [
        {"objectClassName": "entity"},
        {"ldhName": "other.pl"},
        {"unicodeName": "other.pl"},
        {"ldhName": "example.pl/path"},
        {"errorCode": 404},
    ],
)
def test_t10_domain_identity(endpoint, payload):
    _, server = endpoint
    result, _ = lookup(endpoint, web.Wire(response(FOUND | payload), context=server))
    assert result.data.outcome == "invalid_response"


def test_t10_idna(endpoint):
    _, server = endpoint
    payload = FOUND | {"ldhName": "XN--D-IGA0K.PL", "unicodeName": "łódź.pl"}
    import idna

    payload["ldhName"] = idna.encode(payload["unicodeName"]).decode().upper()
    result, _ = lookup(endpoint, web.Wire(response(payload), context=server), target="łódź.pl")
    assert result.status == "success"


def test_t11_t12_t15_extraction(endpoint):
    _, server = endpoint
    card = [
        "vcard",
        [
            ["kind", {}, "text", "org"],
            ["fn", {}, "text", "Synthetic Registrar"],
            ["email", {}, "text", "synthetic-secret@example.org"],
        ],
    ]
    payload = FOUND | {
        "entities": [
            {"roles": ["registrar"], "vcardArray": card},
            {"roles": ["registrant"], "vcardArray": card, "handle": "synthetic-secret"},
        ],
        "status": ["Active", "unrecognized registry value"],
        "nask0_state": "expired",
        "nameservers": [{"ldhName": "NS.EXAMPLE.PL"}],
        "events": [
            {"eventAction": action, "eventDate": "2029-12-31T02:00:00+02:00"}
            for action in ("registration", "last changed", "expiration")
        ],
    }
    result, _ = lookup(endpoint, web.Wire(response(payload), context=server))
    data = result.data
    assert result.status == "success" and data.registrar == "Synthetic Registrar"
    assert data.nameservers == ("ns.example.pl",) and data.statuses[0] == "active"
    assert data.registration_state == "registered" and data.registry_state == "expired"
    assert data.expires_at == data.registered_at == data.last_changed_at == NOW - timedelta(days=1)
    assert (data.expiry_state, data.seconds_until_expiry, data.days_until_expiry) == (
        "elapsed",
        -86400,
        -1,
    )
    assert "synthetic-secret" not in result.model_dump_json()
    assert result.evidence[-1].supporting_evidence_ids == [result.evidence[-2].evidence_id]


@pytest.mark.parametrize(
    "date,conflicts",
    [
        ("2031-02-01T00:00:00Z", ("expiration",)),
        ("2031-01-01T00:00:00", ()),
    ],
)
def test_t12_conflicting_and_malformed_expiry(endpoint, date, conflicts):
    _, server = endpoint
    payload = FOUND | {
        "events": [
            {"eventAction": "expiration", "eventDate": value}
            for value in ("2031-01-01T00:00:00Z", date)
        ]
    }
    result, _ = lookup(endpoint, web.Wire(response(payload), context=server))
    assert result.status == "partial" and result.data.conflicts == conflicts
    assert result.data.expires_at is None and result.data.seconds_until_expiry is None


@pytest.mark.parametrize(
    "status,payload,outcome",
    [
        (404, {"errorCode": 404}, "not_found"),
        (404, {}, "inconclusive"),
        (404, {"errorCode": "404"}, "inconclusive"),
        (403, {}, "access_denied"),
        (429, {}, "rate_limited"),
        (503, {}, "inconclusive"),
    ],
)
def test_t13_t14_registry_status(endpoint, status, payload, outcome):
    _, server = endpoint
    wire = web.Wire(response(payload, status, headers=b"Retry-After: 30\r\n"), context=server)
    result, calls = lookup(endpoint, wire)
    assert result.data.outcome == outcome and len(calls) == 2
    assert result.data.registration_state == ("not_found" if outcome == "not_found" else "unknown")
    assert result.data.retry_after_seconds == (30 if status == 429 else None)


def test_t14_shared_quota_and_retry_after():
    import httpx

    clock = web.Clock()
    budget = Budget.start(120, clock)
    manifest = registry.load_manifest()
    limiter = registry.RegistryLimiter()
    assert limiter.acquire(manifest, budget)
    assert not limiter.acquire(manifest, budget)
    limiter.release(manifest, budget, 30)
    clock.advance(29)
    assert not limiter.acquire(manifest, budget)
    clock.advance(1)
    assert limiter.acquire(manifest, budget)
    assert (
        registry.retry_after(httpx.Headers({"Retry-After": "Tue, 01 Jan 2030 00:01:00 GMT"}), NOW)
        == 60
    )
    assert registry.retry_after(httpx.Headers({"Retry-After": "999999"}), NOW) == 86400
    assert registry.retry_after(httpx.Headers({"Retry-After": "invalid"}), NOW) is None


def test_t16_invariants_and_cancellation(endpoint):
    _, server = endpoint
    result, _ = lookup(endpoint, web.Wire(response(FOUND), context=server))
    fields = result.data.model_dump() | {"registration_state": "not_found"}
    with pytest.raises(ValidationError):
        RegistrationResult.model_validate(fields)
    wire = web.Wire(response(FOUND), context=server, read_error=CancelledError())
    with pytest.raises(CancelledError):
        lookup(endpoint, wire)
    assert wire.closed
