"""Bounds and evidence preservation for the Stage C comparison."""

import io
import subprocess
import sys
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "evaluations"))
try:
    import compare_ed002
    import compare_ed003 as adapter
finally:
    sys.path.pop(0)


@pytest.mark.parametrize("record", [b"", b"{}", b'{"a":1,"a":2}\n', b'{"time":NaN}\n'])
def test_stage_b_frame_rejects_missing_or_invalid_json(record):
    with pytest.raises(ValueError):
        adapter.read_stage_b_row(io.BytesIO(record))


def test_stage_b_frame_charges_a_fixed_read_bound(monkeypatch):
    monkeypatch.setattr(adapter, "B_ROW_CAP", 16)

    class Bounded(io.BytesIO):
        def readline(self, limit):
            assert limit == 17
            return super().readline(limit)

    with pytest.raises(ValueError, match="oversized Stage B"):
        adapter.read_stage_b_row(Bounded(b"x" * 17 + b"\n"))


def observations(*, state, ordinal, confidence, versions=(), signatures=("wp-generator",)):
    artifact = {
        "artifact_id": "capture",
        "probe_id": "probe",
        "hop_id": "hop",
        "origin": "https://example.pl",
        "sha256": "digest",
        "observed_at": "2026-01-01T00:00:00Z",
        "truncated": False,
        "state": state,
        "reason": "resource_limit" if state == "partial" else None,
        "resource_guard": None,
    }
    marker = {
        "attribute": "technology.marker",
        "subject": artifact["origin"],
        "details": {
            "artifact_id": artifact["artifact_id"],
            "signature_id": "wp-generator",
            "version": None,
            "tag_ordinal": ordinal,
        },
    }
    return {
        "data": {
            "artifacts": [artifact],
            "findings": [
                {
                    "technology_id": "wordpress",
                    "origin": artifact["origin"],
                    "confidence": confidence,
                    "versions": list(versions),
                    "signature_ids": list(signatures),
                }
            ],
            "feature_signals": [],
        },
        "evidence": [marker],
    }


def test_stage_c_reconciles_recovery_without_accepting_evidence_loss():
    original = observations(state="partial", ordinal=1, confidence="medium")
    recovered = observations(state="analyzed", ordinal=1, confidence="high")
    artifacts, reasons, findings = Counter(), Counter(), Counter()
    adapter.compare_artifacts(original, recovered, artifacts, reasons, findings)
    assert artifacts == {("partial", "analyzed"): 1}
    assert findings == {("updated", "wordpress"): 1}
    recovered["evidence"].clear()
    with pytest.raises(ValueError, match="marker or its locator was lost"):
        adapter.compare_artifacts(original, recovered, Counter(), Counter(), Counter())


def test_stage_c_immutable_directory_cannot_receive_ledger(tmp_path):
    with pytest.raises(ValueError, match="outside the original run"):
        adapter.compare(tmp_path, tmp_path / "input", tmp_path / "ledger", "synthetic")


@pytest.mark.parametrize("revised_state", ["partial", "error", "skipped"])
@pytest.mark.parametrize("empty", [False, True])
def test_stage_c_rejects_analyzed_coverage_loss(revised_state, empty):
    old = observations(state="analyzed", ordinal=1, confidence="medium")
    new = observations(state=revised_state, ordinal=1, confidence="medium")
    if empty:
        for report in (old, new):
            report["data"]["findings"].clear()
            report["evidence"].clear()
    with pytest.raises(ValueError, match="lost coverage"):
        adapter.compare_artifacts(old, new, Counter(), Counter(), Counter())


def test_stage_c_rejects_changed_partial_marker_locator():
    old = observations(state="partial", ordinal=1, confidence="medium")
    new = observations(state="analyzed", ordinal=2, confidence="medium")
    with pytest.raises(ValueError, match="marker or its locator was lost"):
        adapter.compare_artifacts(old, new, Counter(), Counter(), Counter())


@pytest.mark.parametrize("support", ["signature_ids", "versions"])
def test_stage_c_rejects_historical_finding_support_loss(support):
    old = observations(
        state="partial",
        ordinal=1,
        confidence="high",
        versions=("6.1",),
        signatures=("wp-generator", "wp-path"),
    )
    new = observations(
        state="analyzed",
        ordinal=1,
        confidence="high",
        versions=("6.1",),
        signatures=("wp-generator", "wp-path"),
    )
    new["data"]["findings"][0][support].pop()
    with pytest.raises(ValueError, match="lost signature or version support"):
        adapter.compare_artifacts(old, new, Counter(), Counter(), Counter())


@pytest.mark.parametrize("versions", [("6.1",), ("6.1", "6.2")])
def test_stage_c_classifies_only_explained_confidence_reduction(versions):
    old = observations(state="partial", ordinal=1, confidence="high", versions=("6.1",))
    new = observations(state="analyzed", ordinal=1, confidence="medium", versions=versions)
    changes = Counter()
    if len(versions) == 1:
        with pytest.raises(ValueError, match="lost confidence"):
            adapter.compare_artifacts(old, new, Counter(), Counter(), changes)
    else:
        adapter.compare_artifacts(old, new, Counter(), Counter(), changes)
        assert changes == {("version_conflict", "wordpress"): 1}


@pytest.mark.parametrize("state", ["committed", "staged", "unstaged", "untracked", "ignored"])
def test_stage_c_checks_its_own_adapter_revision(tmp_path, monkeypatch, state):
    def git(*args):
        return subprocess.check_output(
            ["git", "-C", str(tmp_path), *args], stderr=subprocess.DEVNULL
        )

    git("init", "--quiet")
    module = tmp_path / "src/website_modernization/__init__.py"
    module.parent.mkdir(parents=True)
    module.touch()
    comparison = Path("evaluations/compare_ed003.py")
    path = tmp_path / comparison
    path.parent.mkdir()
    if state not in {"untracked", "ignored"}:
        path.write_text("# committed adapter\n")
    if state == "ignored":
        (tmp_path / ".gitignore").write_text(f"/{comparison}\n")
    git("add", "--all")
    git("-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-qm", "Fixture")
    monkeypatch.setattr(compare_ed002, "ROOT", tmp_path)
    monkeypatch.setattr(
        compare_ed002, "website_modernization", SimpleNamespace(__file__=str(module))
    )
    if state == "committed":
        assert (
            adapter.comparison_revision(str(comparison))
            == git("rev-parse", "HEAD").decode().strip()
        )
    else:
        path.write_text("# modified adapter\n")
        if state == "staged":
            git("add", "--", str(comparison))
        with pytest.raises(ValueError, match="requires committed sources"):
            adapter.comparison_revision(str(comparison))


def test_stage_c_rejects_missing_historical_assessments():
    old = observations(state="analyzed", ordinal=1, confidence="high")
    with pytest.raises(ValueError, match="omitted historical"):
        adapter.compare_artifacts(old, None, Counter(), Counter(), Counter())
