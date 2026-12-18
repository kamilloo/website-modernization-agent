"""Guarded BAT-003 comparator tests against real historical synthetic stores."""

import io
import json
import os
import shutil
import stat
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

import pytest

from website_modernization.discovery.contracts import RunConfig

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "evaluations"))
try:
    import compare_ed002 as adapter
finally:
    sys.path.pop(0)


@pytest.fixture(scope="module")
def historical_runs(tmp_path_factory):
    directory = tmp_path_factory.mktemp("historical-comparison")
    script = """
from pathlib import Path
import os
import runpy
import sys
archive, tests, destination = map(Path, sys.argv[1:])
sys.path[:0] = [str(archive / "src"), str(tests)]
os.environ["PYTHONPATH"] = os.pathsep.join(
    (str(archive / "tests/offline"), str(archive / "src"))
)
runpy.run_path(str(archive / "tests/offline/sitecustomize.py"))
from test_ed002 import APEX, page, paired, run
for name in ("canonical", "candidate"):
    root = destination / name
    root.mkdir()
    paths = paired()
    if name == "candidate":
        paths[0] = [(f"http://{APEX}", page())]
    qualification, _, _, _, _ = run.__wrapped__(root)(paths)
    assert qualification.status == {
        "canonical": "INSUFFICIENT_DATA",
        "candidate": "CANDIDATE",
    }[name]
"""
    with adapter.historical_source() as source:
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "-c",
                script,
                str(source),
                str(ROOT / "tests/offline"),
                str(directory),
            ],
            check=True,
            timeout=60,
        )
    return directory


@pytest.fixture
def source_case(historical_runs, tmp_path, monkeypatch):
    def prepare(name="canonical"):
        source = historical_runs / name
        raw_run = next((source / "runs").iterdir())
        run = tmp_path / raw_run.name
        shutil.copytree(raw_run, run)
        expected = dict.fromkeys(adapter.OUTCOMES, 0)
        expected["INSUFFICIENT_DATA" if name == "canonical" else "CANDIDATE"] = 1
        monkeypatch.setattr(adapter, "EXPECTED", expected)
        return run, source / "input.json", tmp_path / "ledger.jsonl"

    return prepare


def snapshot(run):
    return {
        path.relative_to(run): sha256(path.read_bytes()).digest() for path in run.rglob("*.json")
    }


@pytest.mark.parametrize(
    ("case", "before", "after"),
    [("canonical", "INSUFFICIENT_DATA", "NOT_QUALIFIED"), ("candidate", "CANDIDATE", "CANDIDATE")],
)
def test_complete_comparison(source_case, case, before, after):
    run, seeds, ledger = source_case(case)
    original = snapshot(run)
    output = adapter.compare(run, seeds, ledger, "synthetic-test")
    assert snapshot(run) == original
    assert output["transitions"][before][after] == 1
    assert sum(sum(row.values()) for row in output["transitions"].values()) == 1
    assert stat.S_IMODE(ledger.stat().st_mode) == 0o600
    header, row = map(json.loads, ledger.read_text().splitlines())
    assert header["source_manifest_sha256"] == original[Path("run.json")].hex()
    assert header["historical_reader"] == adapter.BASE
    assert row["original_qualification_ref"]["identity"] == row["original_audit"]["audit_id"]
    assert row["original_qualification"]["schema_version"] == "1.2"
    assert row["derived_qualification"]["schema_version"] == "1.3"
    assert row["derived_qualification"]["run_id"] == header["derived_run_id"] != run.name
    assert row["derived_qualification"]["audit_id"] != row["original_audit"]["audit_id"]
    with pytest.raises(FileExistsError):
        adapter.compare(run, seeds, ledger, "synthetic-test")
    assert [path.name for path in ledger.parent.iterdir() if path.is_file()] == [ledger.name]


def rewrite(path, document, reference=None):
    raw = json.dumps(document).encode()
    path.write_bytes(raw)
    if reference is not None:
        reference.update(bytes=len(raw), sha256=sha256(raw).hexdigest())


@pytest.mark.parametrize(
    "change",
    ["batch_hash", "duplicate", "substituted", "qualification", "t06_lineage", "rules", "config"],
)
def test_historical_replay_rejects_mixed_or_rehashed_records(source_case, change):
    run, seeds, ledger = source_case()
    manifest_path = run / "run.json"
    manifest = json.loads(manifest_path.read_bytes())
    batch_path = run / "batch.json"
    batch = json.loads(batch_path.read_bytes())
    (audit_ref,) = batch["audits"]
    audit_path = run / "audits" / (audit_ref["identity"] + ".json")
    audit = json.loads(audit_path.read_bytes())
    if change == "batch_hash":
        batch_path.write_bytes(batch_path.read_bytes() + b" ")
    elif change == "duplicate":
        batch["audits"].append(audit_ref.copy())
        rewrite(batch_path, batch, manifest["batch"])
    elif change in {"rules", "config"}:
        config = manifest["config"]
        config["rules_sha256" if change == "rules" else "psl_sha256"] = "0" * 64
        config["config_sha256"] = RunConfig.digest(
            {key: value for key, value in config.items() if key != "config_sha256"}
        )
    else:
        if change == "substituted":
            audit["hostname"] = "substitute.example.pl"
        elif change == "qualification":
            ref = audit["qualification"]
            path = run / "qualifications" / (ref["identity"] + ".json")
            old = json.loads(path.read_bytes())
            old["limitations"] = ["substituted_qualification"]
            rewrite(path, old, ref)
            batch["qualifications"][0] = ref
        else:
            tool = audit["slots"][5]["artifact"]
            path = run / "tools" / (tool["identity"] + ".json")
            result = json.loads(path.read_bytes())
            result["data"]["input_execution_id"] = str(uuid4())
            rewrite(path, result, tool)
        rewrite(audit_path, audit, audit_ref)
        rewrite(batch_path, batch, manifest["batch"])
    rewrite(manifest_path, manifest)
    with pytest.raises(subprocess.CalledProcessError):
        adapter.compare(run, seeds, ledger, "synthetic-test")
    assert not ledger.exists()


def test_source_changed_after_receipt_fails_closed(source_case, monkeypatch):
    run, seeds, ledger = source_case()
    verify = adapter.verify_historical

    def mutate_after_verified(path, digest):
        receipt = verify(path, digest)
        file = next((path / "tools").glob("*.json"))
        raw = file.read_bytes()
        file.write_bytes(b"[" + raw[1:])
        return receipt

    monkeypatch.setattr(adapter, "verify_historical", mutate_after_verified)
    with pytest.raises(ValueError, match="integrity check"):
        adapter.compare(run, seeds, ledger, "synthetic-test")
    assert not ledger.exists()
    assert not list(ledger.parent.glob(".bat003-*"))


def test_wrong_input_snapshot(source_case, tmp_path):
    run, _, ledger = source_case()
    alternate = tmp_path / "alternate.json"
    alternate.write_text("{}")
    with pytest.raises(ValueError, match="identical input"):
        adapter.compare(run, alternate, ledger, "synthetic-test")
    assert not ledger.exists()


@pytest.mark.parametrize("mode", ["oversize", "fifo"])
def test_input_limits_precede_historical_replay(source_case, tmp_path, monkeypatch, mode):
    from website_modernization.config import MAX_INPUT_BYTES
    from website_modernization.supply.manual_importer import ImportFailure

    run, _, ledger = source_case()
    source = tmp_path / "unusable-input"
    if mode == "fifo":
        os.mkfifo(source)
    else:
        with source.open("wb") as stream:
            stream.truncate(MAX_INPUT_BYTES + 1)
    monkeypatch.setattr(adapter, "verify_historical", lambda *_: pytest.fail("Replay was started"))
    with pytest.raises(ImportFailure):
        adapter.compare(run, source, ledger, "synthetic-test")
    assert not ledger.exists()


def test_declared_artifact_limits_are_enforced_before_record_decode(source_case):
    from website_modernization.discovery.contracts import RUN_CAP, TOOL_CAPS
    from website_modernization.discovery.store import Store

    run, _, _ = source_case()
    manifest = json.loads((run / "run.json").read_bytes())
    batch = json.loads((run / "batch.json").read_bytes())
    (audit_ref,) = batch["audits"]
    audit = json.loads((run / "audits" / (audit_ref["identity"] + ".json")).read_bytes())
    reference = audit["slots"][0]["artifact"]
    with Store.open(run) as store:
        records = adapter.HistoricalRecords(store, b"")
        with pytest.raises(ValueError, match="Reference exceeds file limit"):
            records.read_bytes(dict(reference, bytes=TOOL_CAPS["T01"] + 1), "tools")
        records.bytes = RUN_CAP - manifest["batch"]["bytes"] + 1
        with pytest.raises(ValueError, match="aggregate run limit"):
            records.read_bytes(manifest["batch"], "batch")


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"{}",
        b"{}\n{}\n",
        b"{" * (adapter.RECEIPT_CAP + 1),
        b"{bad}\n",
        b'{"replay_seconds":1,"replay_seconds":2}\n',
        b'{"replay_seconds":NaN}\n',
        b'{"replay_seconds":1e999}\n',
        b'{"replay_seconds":1,"source_manifest_sha256":"wrong"}\n',
        b'{"replay_seconds":1,"source_manifest_sha256":"wrong","extra":0}\n',
    ],
)
def test_bad_receipt_is_rejected_before_use(payload):
    class BoundedStream(io.BytesIO):
        def read(self, size=-1):
            assert size == adapter.RECEIPT_CAP + 1
            return super().read(size)

    with pytest.raises(ValueError):
        adapter.read_receipt(BoundedStream(payload), "a" * 64)


def test_failed_match_preservation_publishes_neither_ledger_nor_aggregate(
    source_case, monkeypatch, capsys
):
    run, seeds, ledger = source_case("candidate")
    evaluate = adapter.evaluate

    def drop_opportunity(*args):
        revised = evaluate(*args)
        rules = tuple(
            rule.model_copy(
                update={
                    "scoped": tuple(
                        row.model_copy(update={"opportunity": None}) for row in rule.scoped
                    )
                }
            )
            for rule in revised.rules
        )
        return revised.model_copy(update={"rules": rules})

    monkeypatch.setattr(adapter, "evaluate", drop_opportunity)
    monkeypatch.setattr(adapter, "comparison_revision", lambda: "synthetic-test")
    # Keep the CLI's process-wide guard out of the parent pytest process.
    monkeypatch.setattr(adapter.runpy, "run_path", lambda _: None)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "compare_ed002.py",
            "--historical-run",
            str(run),
            "--source-input",
            str(seeds),
            "--ledger",
            str(ledger),
        ],
    )
    with pytest.raises(SystemExit, match="comparison failed"):
        adapter.main()
    assert not ledger.exists()
    assert not list(ledger.parent.glob(".bat003-*"))
    assert not capsys.readouterr().out
