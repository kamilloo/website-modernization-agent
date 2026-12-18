"""Bounds and evidence preservation for the Stage C comparison."""

import io
import sys
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "evaluations"))
try:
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


def observations(*, state, ordinal, confidence):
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
                    "versions": [],
                    "signature_ids": ["wp-generator"],
                }
            ],
            "feature_signals": [],
        },
        "evidence": [marker],
    }


def test_stage_c_reconciles_recovery_without_accepting_evidence_loss():
    original = observations(state="partial", ordinal=1, confidence="medium")
    recovered = observations(state="analyzed", ordinal=2, confidence="high")
    artifacts, reasons, findings = Counter(), Counter(), Counter()
    adapter.compare_artifacts(original, recovered, artifacts, reasons, findings)
    assert artifacts == {("partial", "analyzed"): 1}
    assert findings == {("updated", "wordpress"): 1}
    recovered["evidence"].clear()
    with pytest.raises(ValueError, match="marker was lost"):
        adapter.compare_artifacts(original, recovered, Counter(), Counter(), Counter())


def test_stage_c_immutable_directory_cannot_receive_ledger(tmp_path):
    with pytest.raises(ValueError, match="outside the original run"):
        adapter.compare(tmp_path, tmp_path / "input", tmp_path / "ledger", "synthetic")
