import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from website_modernization.cli import main
from website_modernization.models.domain import ValidatedDomain
from website_modernization.models.tool import ToolResult
from website_modernization.supply.manual_importer import ManualImporter
from website_modernization.tools import domain_validator

ROOT = Path(__file__).resolve().parents[2]
OFFLINE = ROOT / "tests" / "offline"
WMA = Path(sys.executable).with_name("wma.exe" if os.name == "nt" else "wma")


def invoke(*command, env=None):
    return subprocess.run(
        command,
        capture_output=True,
        encoding="utf-8",
        env=os.environ | {"PYTHONPATH": str(OFFLINE)} | (env or {}),
        timeout=15,
    )


@pytest.mark.parametrize("entry", [(str(WMA),), (sys.executable, "-m", "website_modernization")])
def test_m03_t16_stdout_json(entry):
    result = invoke(*entry, "domain", "example.com")
    assert result.returncode == 0 and not result.stderr
    typed = ToolResult[ValidatedDomain].model_validate_json(result.stdout)
    assert typed.data and typed.data.hostname == "example.com"


def test_m03_t16_private_atomic_output(tmp_path):
    output = tmp_path / "nested" / "result.json"
    target = "https://WWW.example.com/synthetic-secret?token=synthetic-secret"
    output.parent.mkdir()
    output.write_text("obsolete", encoding="utf-8")
    result = invoke(str(WMA), "domain", target, "--output", str(output))
    assert result.returncode == 0 and not result.stderr
    assert "success: valid=true" in result.stdout
    assert "synthetic-secret" not in result.stdout
    assert json.loads(output.read_text(encoding="utf-8"))["target"] == target
    assert list(output.parent.iterdir()) == [output]
    if os.name == "posix":
        assert output.stat().st_mode & 0o077 == 0

    result = invoke(str(WMA), "domain", target, "--output", str(output.parent))
    assert result.returncode == 1 and not result.stdout
    assert "could not write" in result.stderr and "synthetic-secret" not in result.stderr
    assert list(output.parent.iterdir()) == [output]


@pytest.mark.parametrize(
    ("target", "status", "reason"),
    [
        ("example.synthetic-tld/?synthetic-secret", "success", "unknown_suffix"),
        ("https://user:synthetic-secret@example.com", "blocked", "credentials"),
    ],
)
def test_m03_t16_rejected_result(tmp_path, target, status, reason):
    output = tmp_path / "result.json"
    result = invoke(str(WMA), "domain", target, "--output", str(output))
    assert result.returncode == 3 and reason in result.stderr
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["status"] == status and payload["data"]["reason_code"] == reason
    assert payload["target"] == "[redacted]"
    assert "synthetic-secret" not in result.stdout + result.stderr


@pytest.mark.parametrize("args", [(" ",), ("example.com", "--bogus=synthetic-secret"), ()])
def test_m03_t16_argument_errors(tmp_path, args):
    output = tmp_path / "result.json"
    result = invoke(str(WMA), "domain", "--output", str(output), *args)
    assert result.returncode == 2 and result.stderr and not result.stdout
    assert "synthetic-secret" not in result.stderr and not output.exists()


@pytest.mark.parametrize(
    ("failure", "status", "code"),
    [
        (subprocess.CalledProcessError(1, ["synthetic-secret"]), "failed", "dependency_failure"),
        (subprocess.TimeoutExpired(["synthetic-secret"], 1), "timeout", "psl_timeout"),
    ],
)
def test_m03_t16_failed_result(monkeypatch, tmp_path, capsys, failure, status, code):
    def fail(*args, **kwargs):
        raise failure

    monkeypatch.setattr(domain_validator.subprocess, "run", fail)
    output = tmp_path / "result.json"
    assert main(["domain", "example.com/synthetic-secret", "--output", str(output)]) == 1
    streams = capsys.readouterr()
    assert code in streams.err
    assert "synthetic-secret" not in streams.out + streams.err
    result = ToolResult[ValidatedDomain].model_validate_json(output.read_bytes())
    assert result.status == status and result.data is None and result.target == "[redacted]"
    assert result.evidence[0].details["psl_lookup_status"] == "incomplete"
    assert result.evidence[0].details["psl_integrity_verified"] is None
    assert result.evidence[0].details["psl_used"] is None


@pytest.mark.parametrize("snapshot", ["None", "b'corrupt'"])
def test_m03_t13_missing_or_corrupt_packaged_snapshot(snapshot):
    result = invoke(
        sys.executable,
        "-c",
        "from website_modernization.tools import _offline_psl as psl; "
        f"psl.get_data = lambda *_: {snapshot}; psl._extract('example.com')",
    )
    assert result.returncode == 1
    assert "does not match the pinned snapshot" in result.stderr
    assert "Offline test blocked" not in result.stderr


@pytest.mark.parametrize("unavailable", [False, True])
def test_m03_t17_first_use_without_cache(tmp_path, unavailable):
    cache = tmp_path / "cache"
    if unavailable:
        cache.write_bytes(b"not a directory")
    result = invoke(
        str(WMA),
        "domain",
        "tenant.blogspot.com",
        env={
            "XDG_CACHE_HOME": str(cache),
            "TLDEXTRACT_CACHE": str(cache),
            "TLDEXTRACT_PUBLIC_SUFFIX_LIST_URLS": "https://example.invalid/unusable.dat",
            "TLDEXTRACT_DEFAULT_FETCH_TIMEOUT": "invalid environment override",
        },
    )
    assert result.returncode == 0 and not result.stderr
    data = json.loads(result.stdout)["data"]
    assert data["registrable_domain"] == "blogspot.com"
    if unavailable:
        assert cache.read_bytes() == b"not a directory"
    else:
        assert not cache.exists()


def test_m03_t18_import_result_remains_unchanged(capsys):
    imported = ManualImporter().fetch(ROOT / "input" / "website_groups.example.json")
    before = imported.model_dump_json()
    seed = imported.groups[0].websites[0]
    assert main(["domain", seed.original_url]) == 0
    assert json.loads(capsys.readouterr().out)["data"]["is_valid"] is True
    assert imported.model_dump_json() == before
    assert seed.hostname is None and seed.registrable_domain is None
