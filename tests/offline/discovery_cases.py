"""Labelled synthetic end-to-end decisions through accepted production tools."""

import json
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from unittest.mock import patch

from web_smoke import Boundary, Clock, Resolver, Wire, certificate_fixture

from website_modernization.discovery.contracts import OUTCOMES, RunSettings
from website_modernization.discovery.replay import replay
from website_modernization.discovery.workflow import discover
from website_modernization.network.policy import ResolverConfig

HOST = "shop.example.pl"
BASE = b"<html><title>Synthetic</title></html>"
OFFLINE = RunSettings()
ONLINE_FIXTURE = RunSettings(allow_network=True, resolver=ResolverConfig(address="9.9.9.9"))


def page(body=BASE, status=200):
    return (
        f"HTTP/1.1 {status} Synthetic\r\nContent-Type: text/html\r\n"
        f"Content-Length: {len(body)}\r\n\r\n".encode()
        + body
    )


def redirect(destination):
    return b"HTTP/1.1 302 Found\r\nLocation: " + destination.encode() + b"\r\n\r\n"


# Labels are input expectations. Every case imports and persists a separate run.
CASES = (
    ("plain-home", "CANDIDATE", "plain", 200, BASE),
    ("plain-created", "CANDIDATE", "plain", 201, BASE),
    ("plain-accepted", "CANDIDATE", "plain", 202, BASE),
    ("plain-hsts-irrelevant", "CANDIDATE", "plain", 203, BASE),
    (
        "plain-wordpress-marker",
        "CANDIDATE",
        "plain",
        200,
        b'<meta name="generator" content="WordPress 4.1">',
    ),
    ("expired-leaf", "CANDIDATE", "expired", 404, BASE),
    ("untrusted-leaf", "CANDIDATE", "untrusted", 404, BASE),
    ("hostname-mismatch", "CANDIDATE", "mismatch", 404, BASE),
    ("future-leaf", "CANDIDATE", "future", 404, BASE),
    ("server-500", "REQUIRES_REVIEW", "plain", 500, BASE),
    ("server-502", "REQUIRES_REVIEW", "plain", 502, BASE),
    ("server-503", "REQUIRES_REVIEW", "plain", 503, BASE),
    ("form-over-candidate", "REQUIRES_REVIEW", "plain", 200, b"<form></form>"),
    (
        "payment-over-candidate",
        "REQUIRES_REVIEW",
        "plain",
        200,
        b'<script src="https://js.stripe.com/v3/"></script>',
    ),
    (
        "booking-over-candidate",
        "REQUIRES_REVIEW",
        "plain",
        200,
        b'<script src="https://assets.calendly.com/embed.js"></script>',
    ),
    (
        "static-over-candidate",
        "REQUIRES_REVIEW",
        "plain",
        200,
        b'<meta name="generator" content="Hugo 0.121">',
    ),
    ("https-transport-corroboration", "REQUIRES_REVIEW", "transport", 200, BASE),
    ("https-downgrade", "REQUIRES_REVIEW", "downgrade", 200, BASE),
    ("external-redirect", "REQUIRES_REVIEW", "external", 200, BASE),
    ("trust-conflict", "REQUIRES_REVIEW", "conflict", 200, BASE),
    ("secure-basic", "NOT_QUALIFIED", "secure", 200, BASE),
    ("secure-created", "NOT_QUALIFIED", "secure", 201, BASE),
    ("secure-accepted", "NOT_QUALIFIED", "secure", 202, BASE),
    (
        "secure-alternate-title",
        "NOT_QUALIFIED",
        "secure",
        200,
        b"<title>Other synthetic title</title>",
    ),
    (
        "secure-cms-unknown-age",
        "NOT_QUALIFIED",
        "secure",
        200,
        b'<meta name="generator" content="WordPress 6.0">',
    ),
    ("offline-pl", "INSUFFICIENT_DATA", "offline", 0, HOST),
    ("offline-com", "INSUFFICIENT_DATA", "offline", 0, "shop.example.com"),
    ("offline-idn", "INSUFFICIENT_DATA", "offline", 0, "żółć.pl"),
    ("missing-http", "INSUFFICIENT_DATA", "plain", 404, BASE),
    ("http-no-content", "INSUFFICIENT_DATA", "plain", 204, b""),
    ("secure-no-html", "INSUFFICIENT_DATA", "secure", 204, b""),
    ("ipv4-target", "INVALID_TARGET", "offline", 0, "http://192.0.2.1"),
    ("localhost", "INVALID_TARGET", "offline", 0, "http://localhost"),
    ("userinfo", "INVALID_TARGET", "offline", 0, "https://user:synthetic@shop.example.pl"),
    ("unsupported-scheme", "INVALID_TARGET", "offline", 0, "ftp://shop.example.pl"),
    ("nonstandard-port", "INVALID_TARGET", "offline", 0, "https://shop.example.pl:10000"),
)


def run_case(root, case):
    label, expected, mode, status, body = case
    root.mkdir(exist_ok=True)
    file = root / "input.json"
    target = body if mode == "offline" else f"https://{HOST}/source?seed=synthetic-secret"
    file.write_text(
        json.dumps(
            {
                "groups": [
                    {
                        "group_id": "synthetic",
                        "name": "Synthetic",
                        "websites": [target],
                    }
                ]
            }
        )
    )
    clock = Clock()
    resolver = Resolver()
    ca = None
    wires = []
    opened = ()
    if mode != "offline":
        if mode in {"transport", "external"}:
            plain = (
                redirect("http://external.example.org/")
                if mode == "external"
                else page(body, status)
            )
            wires = [Wire(plain)]
            if mode == "external":
                wires.append(Wire(page()))
            wires.extend([Wire(connect_error=ConnectionRefusedError()) for _ in range(2)])
        else:
            assert mode in {
                "plain",
                "secure",
                "downgrade",
                "conflict",
                "expired",
                "untrusted",
                "mismatch",
                "future",
            }
            ca, trusted, _ = certificate_fixture(root, hostname=HOST)
            if mode == "plain":
                wires = [
                    Wire(page(body, status)),
                    Wire(page(), context=trusted),
                    Wire(context=trusted),
                ]
            elif mode == "downgrade":
                wires = [
                    Wire(page(body, status)),
                    Wire(redirect(f"http://{HOST}/downgrade"), context=trusted),
                    Wire(page(body, status)),
                    Wire(context=trusted),
                ]
            elif mode == "secure":
                data = page(body, status)
                wires = [
                    Wire(redirect(f"https://{HOST}/")),
                    Wire(data, context=trusted),
                    Wire(data, context=trusted),
                    Wire(context=trusted),
                ]
            elif mode == "conflict":
                _, rejected, _ = certificate_fixture(root, "untrusted", hostname=HOST)
                wires = [
                    Wire(page(body, status)),
                    Wire(page(body), context=trusted),
                    Wire(context=rejected),
                    Wire(context=rejected),
                ]
            else:
                ca, rejected, _ = certificate_fixture(root, mode, hostname=HOST)
                wires = [
                    Wire(page(body, status)),
                    Wire(context=rejected),
                    Wire(context=rejected),
                    Wire(context=rejected),
                ]
    began = perf_counter()
    with ExitStack() as stack:
        boundary = stack.enter_context(Boundary(wires, ca))
        for module in ("dns_checker", "http_checker", "tls_checker", "registration_checker"):
            stack.enter_context(
                patch(
                    f"website_modernization.tools.{module}.DnspythonResolver", return_value=resolver
                )
            )
        settings = OFFLINE if mode == "offline" else ONLINE_FIXTURE
        batch = discover(file, root / "output", settings, clock=clock, wait=clock.advance)
        opened = tuple(boundary.sockets)
        assert not boundary.queue
    assert all(wire.closed for wire in opened)
    assert not any(question.qname == "rdap.dns.pl." for question in resolver.calls)
    (audit,) = batch.audits
    run_dir = root / "output" / str(batch.run_id)
    result = replay(run_dir, audit.identity)
    decisive = [
        item
        for rule in result.rules
        for item in rule.scoped
        if item.state in {"matched", "not_matched"} or item.review
    ]
    return {
        "label": label,
        "expected": expected,
        "actual": result.status,
        "decisive": len(decisive),
        "with_evidence": sum(bool(item.evidence) for item in decisive),
        "unknown": sum(rule.state == "unknown" for rule in result.rules),
        "rules": len(result.rules),
        "runtime_seconds": perf_counter() - began,
    }


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        root = Path(directory)
        cases = [run_case(root / case[0], case) for case in CASES]
        counts = Counter((item["expected"], item["actual"]) for item in cases)
        print(
            json.dumps(
                {
                    "cases": cases,
                    "matrix": {
                        row: {column: counts[row, column] for column in OUTCOMES}
                        for row in OUTCOMES
                    },
                    "decisive": sum(item["decisive"] for item in cases),
                    "with_evidence": sum(item["with_evidence"] for item in cases),
                    "unknown": sum(item["unknown"] for item in cases),
                    "rules": sum(item["rules"] for item in cases),
                    "runtime_seconds": sum(item["runtime_seconds"] for item in cases),
                },
                indent=2,
            )
        )
