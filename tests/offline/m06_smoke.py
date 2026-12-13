"""M06 socket fixtures and guarded installed-wheel smoke."""

import io
import json
import sys
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from web_smoke import OPT_IN, Boundary, Resolver, Wire, certificate_fixture, cli

from website_modernization.cli import main
from website_modernization.models.dns import QueryStatus
from website_modernization.network import registry, transport
from website_modernization.tools import registration_checker

REGISTRY_HOST = "rdap.dns.pl"
TARGET = "https://shop.example.pl/private?token=synthetic-secret"
FOUND = {
    "objectClassName": "domain",
    "ldhName": "example.pl",
    "nask0_state": "registered",
    "status": ["active"],
    "nameservers": [{"ldhName": "ns.example.pl"}],
    "events": [{"eventAction": "expiration", "eventDate": "2040-01-01T10:00:00+01:00"}],
}


def response(body=b"", status=200, media=b"application/rdap+json", headers=b""):
    if isinstance(body, dict):
        body = json.dumps(body).encode()
    kind = b"Content-Type: " + media + b"\r\n" if media else b""
    return (
        f"HTTP/1.1 {status} Fixture\r\n".encode()
        + kind
        + headers
        + f"Content-Length: {len(body)}\r\n\r\n".encode()
        + body
    )


def capture(args):
    stdout = io.StringIO()
    with redirect_stdout(stdout):
        code = main(args)
    return code, json.loads(stdout.getvalue())


def installed_smoke(examples=False):
    with TemporaryDirectory() as directory:
        path = Path(directory)
        ca, server, _ = certificate_fixture(path, hostname=REGISTRY_HOST)
        approved = registry.load_manifest().model_copy(update={"access": "approved"})
        for expected, outcome, payload, answers, opt_in in (
            (0, "found", response(FOUND), [], True),
            (0, "not_found", response({"errorCode": 404}, 404), [], True),
            (1, "rate_limited", response(status=429, headers=b"Retry-After: 30\r\n"), [], True),
            (3, None, None, [], False),
            (1, "timeout", None, [QueryStatus.TIMEOUT], True),
            (1, "transport_error", None, [QueryStatus.SERVFAIL], True),
        ):
            wires = [Wire(payload, context=server)] if payload is not None else []
            with (
                Boundary(wires, ca),
                patch.object(registry, "load_manifest", return_value=approved),
                patch.object(registry, "trust_bundle", transport.trust_bundle),
                patch.object(
                    registration_checker, "DnspythonResolver", return_value=Resolver(answers)
                ),
                patch.object(
                    registration_checker.RegistrationChecker,
                    "__init__",
                    new=_fresh_checker,
                ),
            ):
                code, result = capture(["registration", TARGET, *(OPT_IN if opt_in else [])])
            assert code == expected
            assert (result["data"] or {}).get("outcome") == outcome
            if examples and outcome == "found":
                print(json.dumps(result))
        code, result = capture(["registration", TARGET, *OPT_IN])
        assert code == 3 and result["data"]["error"]["code"] == "registry_access_unverified"

        ca, server, _ = certificate_fixture(path)
        source = path / "http.json"
        for expected, marker, media, partial in (
            (0, b'<meta name="generator" content="WordPress 6.7">', b"text/html", False),
            (0, b"<p>Synthetic</p>", b"text/html", False),
            (3, b"<form></form>", b"text/html", True),
            (3, b"{}", b"application/json", False),
        ):
            wire = response(marker, media=media)
            second = Wire(connect_error=OSError()) if partial else Wire(wire, context=server)
            _, document = cli("http", Resolver(), [Wire(wire), second], ca)
            source.write_text(document)
            code, result = capture(["technology", "--input", str(source)])
            assert code == expected, result
            assert result["data"]["detection_state"] == (
                "detected" if b"<meta" in marker or partial else "unknown"
            )
            if examples and b"<meta" in marker:
                print(json.dumps(result))
        source.write_text('{"schema_version":"1.0","schema_version":"1.0"}')
        code, result = capture(["technology", "--input", str(source)])
        assert code == 1 and result["errors"][0]["code"] == "invalid_artifact_input"
        if not examples:
            print("Installed T05 and T06 wheel smoke passed")


_init = registration_checker.RegistrationChecker.__init__


def _fresh_checker(self):
    _init(self, limiter=registry.RegistryLimiter())


if __name__ == "__main__":
    installed_smoke("--examples" in sys.argv)
