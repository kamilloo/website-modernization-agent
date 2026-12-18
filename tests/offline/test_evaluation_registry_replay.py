"""Typed registry policy provenance and historical reader compatibility."""

import io
import os
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
from discovery_cases import HOST, ONLINE_FIXTURE, page
from test_discovery import fake_resolvers, source
from web_smoke import Boundary, Resolver, Wire, certificate_fixture

from website_modernization.discovery import quota, workflow
from website_modernization.discovery.contracts import (
    AuditReport,
    BatchReport,
    ToolSlot,
    incomplete_slots,
    missing_slots,
)
from website_modernization.discovery.replay import replay
from website_modernization.discovery.store import Store, reference, serialize
from website_modernization.models.registration import RegistrationToolResult
from website_modernization.models.tool import ToolStatus
from website_modernization.network import registry

# This revision contains the exact pre-adapter ED-003 reader.
PRE_ADAPTER = "e1fb2bc1b931aa19c0fb283f1c82df39435f14d7"
UNSUPPORTED = "shop.example.com"


def _native_run(path, monkeypatch, host, *, dispatch):
    path.mkdir()
    fake_resolvers(monkeypatch, Resolver())
    ca, trusted, _ = certificate_fixture(path, hostname=host)
    with Boundary([Wire(page()), Wire(page(), context=trusted), Wire(context=trusted)], ca):
        batch = workflow.discover(
            source(path, [host]), path / "out", ONLINE_FIXTURE, dispatch_registration=dispatch
        )
    return path / "out" / str(batch.run_id), batch


def _audit(run, batch):
    with Store.open(run) as store:
        return AuditReport.model_validate_json(store.read(batch.audits[0]))


def _rewrite_registry_slot(run, batch, reason):
    audit = _audit(run, batch)
    slots = (
        *audit.slots[:4],
        ToolSlot(tool_id="T05", state="skipped", reason=reason),
        *audit.slots[5:],
    )
    fields = audit.model_dump() | {
        "slots": slots,
        "executed_slots": sum(slot.state == "executed" for slot in slots),
        "completed_slots": sum(slot.status == ToolStatus.SUCCESS for slot in slots),
        "evidence_counts": {
            key: count for key, count in audit.evidence_counts.items() if key != "T05"
        },
        "incomplete_assessments": incomplete_slots(slots),
        "missing_prerequisites": missing_slots(slots),
    }
    changed = AuditReport.model_validate(fields)
    raw = serialize(changed)
    (run / "audits" / f"{audit.audit_id}.json").write_bytes(raw)
    return BatchReport.model_validate(
        batch.model_dump()
        | {
            "audits": (reference("audits", audit.audit_id, raw),),
        }
    )


def _rewrite_batch(run, batch):
    with Store.open(run) as store:
        manifest = store.load_manifest()
    raw = serialize(batch)
    (run / "batch.json").write_bytes(raw)
    manifest = manifest.model_copy(update={"batch": reference("batch", batch.run_id, raw)})
    (run / "run.json").write_bytes(serialize(manifest))


@pytest.mark.parametrize(
    ("host", "reason"),
    [(HOST, "registry_access_unverified"), (UNSUPPORTED, "unsupported_registry")],
)
@pytest.mark.parametrize("dispatch", [False, True])
def test_native_replay_of_zero_reservation_policy_forms(
    tmp_path, monkeypatch, host, reason, dispatch
):
    run, batch = _native_run(tmp_path / "run", monkeypatch, host, dispatch=dispatch)
    audit = _audit(run, batch)
    (decision,) = batch.quota
    slot = audit.slots[4]
    assert decision.audit_id == audit.audit_id and decision.reason == reason
    assert decision.manifest_access == "unverified"
    assert decision.reserved_transactions == batch.registry_request_count == 0
    assert quota.permits_undispatched_t05(decision)
    if dispatch:
        assert slot.state == "executed" and slot.artifact is not None
        with Store.open(run) as store:
            result = RegistrationToolResult.model_validate_json(store.read(slot.artifact))
        assert result.data is not None and not result.data.hops
        assert result.data.outcome == ("blocked" if host == HOST else "unsupported")
    else:
        assert slot.state == "skipped" and slot.reason == reason and slot.artifact is None
    assert replay(run, audit.audit_id).status == "CANDIDATE"


@pytest.mark.parametrize("fault", ["wrong_reason", "missing_decision", "reserved_decision"])
def test_rehashed_native_run_does_not_bypass_t05_policy_provenance(tmp_path, monkeypatch, fault):
    run, batch = _native_run(tmp_path / "run", monkeypatch, HOST, dispatch=False)
    audit = _audit(run, batch)
    fields = batch.model_dump()
    if fault == "wrong_reason":
        batch = _rewrite_registry_slot(run, batch, "unsupported_registry")
        message = "Registry decision disagrees with the T05 slot"
    elif fault == "missing_decision":
        batch = BatchReport.model_validate(fields | {"quota": ()})
        message = "Registry slot is missing its batch quota decision"
    else:
        approved = registry.load_manifest().model_copy(update={"access": "approved"})
        monkeypatch.setattr(
            quota,
            "_VERIFIED_QUOTAS",
            {"nask-pl": quota.VerifiedQuota("synthetic", "1.0", 8, 1)},
        )
        coordinator = quota.RegistryCoordinator(lambda: 0.0)
        reserved = coordinator.enter(
            audit.audit_id, approved, "example.pl", decided_at=batch.quota[0].decided_at
        )
        decision = coordinator.leave(approved, reserved, None)
        assert decision.reserved_transactions == 4 and not quota.permits_undispatched_t05(decision)
        batch = BatchReport.model_validate(
            fields
            | {
                "quota": (decision,),
                "registry_reserved_transactions": 4,
                "registry_request_count": None,
            }
        )
        message = "Registry quota provenance or reservation history disagrees"
    _rewrite_batch(run, batch)
    with pytest.raises(ValueError, match=message):
        replay(run, audit.audit_id)


def test_approved_registry_does_not_allow_undispatched_policy_form(tmp_path, monkeypatch):
    approved = registry.load_manifest().model_copy(update={"access": "approved"})
    monkeypatch.setattr(registry, "load_manifest", lambda: approved)
    # This synthetic host is outside the registry suffix. Even under the synthetic
    # approved fixture, the only ordinary T05 result is a native unsupported response.
    run, batch = _native_run(tmp_path / "run", monkeypatch, UNSUPPORTED, dispatch=True)
    audit = _audit(run, batch)
    assert batch.quota[0].manifest_access == "approved"
    assert not quota.permits_undispatched_t05(batch.quota[0])
    _rewrite_batch(run, _rewrite_registry_slot(run, batch, "unsupported_registry"))
    with pytest.raises(ValueError, match="Registry decision disagrees with the T05 slot"):
        replay(run, audit.audit_id)


def test_pre_adapter_reader_accepts_executed_blocked_but_rejects_undispatched(
    tmp_path, monkeypatch
):
    repository = Path(__file__).resolve().parents[2]
    historic = tmp_path / "history"
    historic.mkdir()
    archived = subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(repository), "archive", PRE_ADAPTER, "src"],
        timeout=30,
    )
    with tarfile.open(fileobj=io.BytesIO(archived)) as package:
        package.extractall(historic, filter="data")
    guard = Path(__file__).resolve().parent
    environment = dict(
        os.environ, PYTHONPATH=f"{guard}:{historic / 'src'}", PYTHONDONTWRITEBYTECODE="1"
    )
    script = """
import sys
from pathlib import Path
from uuid import UUID
from website_modernization.discovery.replay import replay
from website_modernization import discovery
assert Path(discovery.__file__).is_relative_to(Path.cwd())
print(replay(Path(sys.argv[1]), UUID(sys.argv[2])).status)
"""
    for dispatch in (True, False):
        run, batch = _native_run(
            tmp_path / f"native-{dispatch}", monkeypatch, HOST, dispatch=dispatch
        )
        result = subprocess.run(
            [sys.executable, "-c", script, str(run), str(batch.audits[0].identity)],
            cwd=historic,
            env=environment,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if dispatch:
            assert result.returncode == 0 and result.stdout.strip() == "CANDIDATE", result.stderr
        else:
            assert result.returncode != 0
            assert "Registry decision disagrees with the T05 slot" in result.stderr
