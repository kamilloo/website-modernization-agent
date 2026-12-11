import json
import os
import subprocess
import sys
from pathlib import Path
from stat import S_IMODE

import pytest

from website_modernization.cli import main
from website_modernization.tools.dns_checker import DNSChecker

# Import the same fixture that is passed to the installed-wheel interpreter.
sys.path.insert(0, str(Path(__file__).parents[1] / "offline"))
from dns_smoke import SyntheticDNS, exercise  # noqa: E402

sys.path.pop()


# M04-T02, T07, T12, T20–T24
@pytest.mark.parametrize(
    ("mode", "status", "code", "completed"),
    [
        ("success", "success", 0, 12),
        ("partial", "partial", 3, 10),
        ("failed", "failed", 1, 0),
        ("timeout", "timeout", 1, 0),
        ("negative", "success", 0, 12),
    ],
)
def test_injected_cli(mode, status, code, completed):
    exit_code, result, document, calls = exercise(mode)
    assert exit_code == code and result.status.value == status
    assert result.data is not None
    data = result.data
    assert result.target == "www.example.com"
    assert (data.hostname, data.registrable_domain) == ("www.example.com", "example.com")
    assert data.completed_count == completed
    assert data.planned_count == data.attempted_count == len(calls) == 12
    assert data.failed_count == 12 - completed
    assert data.skipped_count == 0
    assert data.inventory_complete == (completed == 12)
    assert data.policy_version == data.config_version == "1.0"
    assert data.resolver.source == "operator_configured"
    assert "private" not in document and "synthetic-secret" not in document
    assert [(query.qname, query.qtype.value) for query in calls] == [
        *(
            (host, rr)
            for host in ("example.com.", "www.example.com.")
            for rr in ("A", "AAAA", "CNAME")
        ),
        *(("example.com.", rr) for rr in ("NS", "MX", "TXT", "SOA", "CAA")),
        ("_dmarc.example.com.", "TXT"),
    ]
    if mode == "success":
        assert {r.payload.disposition for r in data.queries[0].records} == {
            "permitted",
            "prohibited",
        }
        assert any(e.attribute == "dns.address_policy" for e in result.evidence)
    if mode in {"failed", "timeout"}:
        rcode = next(e for e in result.evidence if e.attribute == "dns.rcode")
        assert rcode.value is None and rcode.evidence_type.value == "unknown"


# M04-T22, T23, T25
@pytest.mark.parametrize(
    "arguments",
    [
        [],
        ["--resolver", "9.9.9.9"],
        ["--allow-network"],
        ["--allow-network", "--resolver", "127.0.0.1"],
    ],
)
def test_module_no_network_without_valid_operator_opt_in(arguments):
    offline = Path(__file__).parents[1] / "offline"
    run = subprocess.run(
        [
            sys.executable,
            "-m",
            "website_modernization",
            "dns",
            "http://example.com/secret",
            *arguments,
        ],
        env={**os.environ, "PYTHONPATH": str(offline)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 3 and not run.stderr
    result = json.loads(run.stdout)
    assert result["status"] == "blocked" and result["target"] == "[redacted]"


@pytest.mark.parametrize(
    "args",
    [
        ["--resolver", "resolver.invalid"],
        ["--timeout", "nan"],
        ["--timeout", "121"],
        ["--timeout", "0"],
        ["--timeout", "secret"],
        ["--allow-net"],
        ["--secret"],
    ],
)
def test_dns_cli_malformed_arguments_are_redacted(args, capsys):
    argv = ["dns", "https://example.com/secret", *args]
    try:
        assert main(argv) == 2
    except SystemExit as error:
        assert error.code == 2
    captured = capsys.readouterr()
    assert not captured.out and "secret" not in captured.err


def test_private_atomic_output(tmp_path, capsys, monkeypatch):
    destination = tmp_path / "nested" / "dns.json"
    adapter = SyntheticDNS("success")
    code = main(
        [
            "dns",
            "mobile.example.com/private",
            "--resolver",
            "9.9.9.9",
            "--allow-network",
            "--output",
            str(destination),
        ],
        dns_checker=DNSChecker(adapter),
    )
    assert code == 0
    original = destination.read_bytes()
    assert len(adapter.calls) == 9
    assert [q.qname for q in adapter.calls[:3]] == ["mobile.example.com."] * 3
    assert json.loads(original)["data"]["planned_count"] == 9
    if os.name == "posix":
        assert S_IMODE(destination.stat().st_mode) == 0o600
    captured = capsys.readouterr()
    assert "9/9" in captured.out and "mobile.example.com" not in captured.out
    assert not captured.err

    def fail_replace(*_):
        raise OSError("private path")

    monkeypatch.setattr(Path, "replace", fail_replace)
    code = main(["dns", "example.com", "--output", str(destination)])
    assert code == 1
    assert "private path" not in capsys.readouterr().err
    assert destination.read_bytes() == original
    assert list(destination.parent.iterdir()) == [destination]


def test_unexpected_dns_cli_failure_has_safe_diagnostic(capsys):
    class BrokenChecker:
        def execute(self, _request):
            raise RuntimeError("https://user:secret@example.com/private")

    code = main(["dns", "example.com"], dns_checker=BrokenChecker())
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert captured.err == "DNS check failed: could not construct the result.\n"
