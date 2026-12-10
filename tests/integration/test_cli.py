import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from website_modernization.cli import main
from website_modernization.models.import_result import ImportResult

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "input" / "website_groups.example.json"
OFFLINE = ROOT / "tests" / "offline"
WMA = Path(sys.executable).with_name("wma.exe" if os.name == "nt" else "wma")


def run_cli(*args, module=False):
    entry = [sys.executable, "-m", "website_modernization"] if module else [str(WMA)]
    return subprocess.run(
        [*entry, *map(str, args)],
        env=os.environ | {"PYTHONPATH": str(OFFLINE)},
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )


@pytest.mark.parametrize(
    ("payload", "exit_code"),
    [
        ('{"seeds":[]}', 0),
        ('{"seeds":[{}]}', 3),
        (
            '{"seeds":[{"group_id":"G1","group_name":"Sample","website":"example.com"},'
            '{"group_id":"G1","group_name":"Sample","website":""}]}',
            3,
        ),
        ("{", 1),
    ],
)
def test_t20_import_exit_codes(tmp_path, payload, exit_code):
    source = tmp_path / "synthetic.json"
    output = tmp_path / "nested" / "result.json"
    source.write_text(payload, encoding="utf-8")
    run = run_cli("import", "--input", source, "--output", output)
    assert run.returncode == exit_code
    if exit_code == 1:
        assert not output.exists()
        assert "failed" in run.stderr
        assert not run.stdout
    else:
        result = ImportResult.model_validate_json(output.read_bytes())
        assert result.status == ("partial" if exit_code == 3 else "success")
        assert not run.stderr


def test_t20_arguments_and_metadata():
    assert run_cli("import").returncode == 2
    assert run_cli().returncode == 2
    help_result = run_cli("--help", module=True)
    assert help_result.returncode == 0
    assert "import" in help_result.stdout
    assert run_cli("--version").stdout.strip() == "0.1.0"


def test_t21_committed_example(tmp_path):
    output = tmp_path / "result.json"
    output.write_text("synthetic previous result", encoding="utf-8")
    run = run_cli("import", "--input", EXAMPLE, "--output", output, module=True)
    assert run.returncode == 0
    assert not run.stderr
    result = ImportResult.model_validate_json(output.read_bytes())
    assert result.counts.model_dump() == {
        "group_count": 2,
        "input_records": 4,
        "accepted_records": 4,
        "rejected_records": 0,
        "distinct_raw_targets": 3,
        "duplicate_occurrences": 1,
    }
    assert "example.com" not in run.stdout
    assert "duplicate_occurrences=1" in run.stdout


@pytest.mark.parametrize("kind", ["direct", "symlink", "hardlink"])
def test_t22_input_aliases(tmp_path, kind):
    source = tmp_path / "synthetic.json"
    source.write_bytes(EXAMPLE.read_bytes())
    output = tmp_path / "output.json"
    if kind == "direct":
        output = source
    elif kind == "symlink":
        output.symlink_to(source)
    else:
        output.hardlink_to(source)
    run = run_cli("import", "--input", source, "--output", output)
    assert run.returncode == 1
    assert "must not refer" in run.stderr
    assert not run.stdout
    assert source.read_bytes() == EXAMPLE.read_bytes()


def test_t22_output_replace_failure(tmp_path):
    output = tmp_path / "existing-directory"
    output.mkdir()
    run = run_cli("import", "--input", EXAMPLE, "--output", output)
    assert run.returncode == 1
    assert "could not persist" in run.stderr
    assert not run.stdout
    assert list(tmp_path.iterdir()) == [output]


def test_t22_fatal_input_preserves_previous_output(tmp_path):
    source = tmp_path / "synthetic.json"
    output = tmp_path / "result.json"
    output.write_text("synthetic previous result", encoding="utf-8")
    assert main(["import", "--input", str(source), "--output", str(output)]) == 1
    assert output.read_text(encoding="utf-8") == "synthetic previous result"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFO support required")
def test_nonregular_input_is_rejected_without_opening_a_writer(tmp_path):
    source = tmp_path / "synthetic.json"
    output = tmp_path / "result.json"
    os.mkfifo(source)
    run = run_cli("import", "--input", source, "--output", output)
    assert run.returncode == 1
    assert "Input must be a regular file." in run.stderr
    assert not output.exists()


def test_t23_offline_guard(tmp_path):
    check = subprocess.run(
        [sys.executable, "-c", "import socket; socket.getaddrinfo('example.invalid', 80)"],
        env=os.environ | {"PYTHONPATH": str(OFFLINE)},
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert check.returncode != 0
    assert "Offline test blocked a socket operation" in check.stderr
    source = tmp_path / "synthetic.json"
    source.write_text(
        json.dumps(
            {"seeds": [{"group_id": "G1", "group_name": "A", "website": "https://example.invalid"}]}
        ),
        encoding="utf-8",
    )
    run = run_cli("import", "--input", source, "--output", tmp_path / "result.json")
    assert run.returncode == 0
    assert not run.stderr
