"""Private metadata reconciliation. Run admission only on sealed operator custody."""

import json
import os
import stat
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from uuid import UUID

from website_modernization.discovery.contracts import BATCH_CAP, RUN_CAP, AuditReport, BatchReport
from website_modernization.discovery.replay import validate_run
from website_modernization.discovery.store import Store, directory
from website_modernization.evaluation_collection import (
    CollectionApproval,
    CollectionPlan,
    Receipt,
    collect,
)
from website_modernization.evaluation_replay import policy_pins
from website_modernization.pilot import load


def expect(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return {"sha256": sha256(raw).hexdigest(), "bytes": len(raw)}


def private_dir(fd):
    info = os.fstat(fd)
    expect(
        info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
        "expected private owner-only directory",
    )
    return info


def write_exclusive(fd, name, raw):
    file = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=fd)
    with os.fdopen(file, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(fd)


class ReferenceJournal:
    """One new reviewer-owned journal. Persistence failure propagates to the instrument."""

    def __init__(self, path, instrument):
        self.path, self.instrument, self.ordinal = path, instrument, 0
        with directory(path) as fd:
            private_dir(fd)
            expect(not os.listdir(fd), "reference intake must be empty")

    def __call__(self, kind, facts, raw):
        self.ordinal += 1
        stem = f"{self.ordinal:04d}"
        metadata = dict(
            kind=kind,
            instrument=self.instrument,
            facts=facts,
            artifact=dict(name=stem + ".raw", **digest(raw)) if raw else None,
        )
        with directory(self.path) as fd:
            private_dir(fd)
            if raw:
                write_exclusive(fd, stem + ".raw", raw)
            write_exclusive(
                fd, stem + ".json", json.dumps(metadata, sort_keys=True).encode() + b"\n"
            )


def admit(plan_path, approval_path, *, now=None):
    """Return private byte inventory after reconciling one authentic complete intake."""
    collect(plan_path)
    plan, plan_digest = load(plan_path, CollectionPlan, private=True)
    approval, approval_digest = load(approval_path, CollectionApproval, private=True)
    expect(
        (approval.plan_sha256, approval.revision) == (plan_digest, plan.revision),
        "approval scope differs",
    )
    output = Path(plan.output)
    with directory(Path(plan.approval_ledger)) as ledger:
        info = private_dir(ledger)
        expect(
            (info.st_dev, info.st_ino) == (approval.ledger_device, approval.ledger_inode),
            "approval ledger replaced",
        )
        marker_raw = Store(ledger)._read(ledger, plan_digest, 4096)
    marker = json.loads(marker_raw)
    expect(
        (marker["plan_sha256"], marker["approval_sha256"]) == (plan_digest, approval_digest),
        "consumption marker differs",
    )
    used = datetime.fromisoformat(marker["consumed_at"])
    expect(
        plan.starts_at <= used < plan.expires_at
        and datetime.fromisoformat(marker["expires_at"]) == plan.expires_at,
        "marker window differs",
    )
    with directory(output) as intake:
        private_dir(intake)
        expect(
            set(os.listdir(intake)) == {"receipt.json", "input.json", "discovery"},
            "unexpected or incomplete intake",
        )
        receipt_raw = Store(intake)._read(intake, "receipt.json", 32768)
        input_raw = Store(intake)._read(intake, "input.json", 32768)
    receipt = Receipt.model_validate_json(receipt_raw)
    expect(
        (
            receipt.case_id,
            receipt.plan_sha256,
            receipt.approval_sha256,
            receipt.evaluation_policy_pins,
        )
        == (plan.case_id, plan_digest, approval_digest, policy_pins()),
        "receipt scope differs",
    )
    expect(
        (receipt.input_sha256, receipt.input_bytes)
        == (sha256(input_raw).hexdigest(), len(input_raw)),
        "receipt input differs",
    )
    schedule = plan.retention_schedule(used)
    expect(
        receipt.review_by == schedule.get("review_by")
        and receipt.delete_by == schedule.get("delete_by")
        and (receipt.delete_by is None or (now or datetime.now(timezone.utc)) < receipt.delete_by),
        "retention window invalid",
    )
    expect(
        0 <= receipt.dns_attempts <= plan.transactions
        and 0 <= receipt.connection_attempts <= plan.connections
        and 0 <= receipt.reserved_application_bytes <= plan.application_response_bytes,
        "counters exceed plan",
    )
    document = json.loads(input_raw)
    expect(
        document
        == {
            "groups": [
                {
                    "group_id": "evaluation",
                    "name": "Evaluation",
                    "websites": [{"website": plan.websites[0], "country": "PL"}],
                }
            ]
        },
        "input case differs",
    )
    run_name, audit_id = str(UUID(receipt.run_id)), UUID(receipt.audit_id)
    with directory(output / "discovery") as discovery:
        private_dir(discovery)
        expect(os.listdir(discovery) == [run_name], "unexpected native run membership")
    root = output / "discovery" / run_name
    with Store.open(root) as store:
        manifest_raw = store._read(store.fd, "run.json", BATCH_CAP)
        manifest = store.load_manifest(receipt.run_manifest_sha256)
        expect(
            len(manifest_raw) == receipt.run_manifest_bytes
            and str(manifest.run_id) == run_name
            and manifest.batch is not None,
            "run manifest differs",
        )
        expect(
            (manifest.config.input_sha256, manifest.config.input_bytes)
            == (receipt.input_sha256, receipt.input_bytes),
            "run input differs",
        )
        batch = BatchReport.model_validate_json(store.read(manifest.batch))
        expect(len(batch.audits) == 1 and batch.registry_request_count == 0, "run scope differs")
        audit = AuditReport.model_validate_json(store.read(batch.audits[0]))
        expect(audit.audit_id == audit_id and audit.hostname == plan.websites[0], "audit differs")
        refs = {slot.tool_id: slot.artifact for slot in audit.slots}
        expect(
            refs.get("T03") == receipt.t03 and refs.get("T06") == receipt.t06, "tool refs differ"
        )
        validate_run(store, manifest, manifest.batch)
    files = {}
    total = 0
    for folder, dirs, names in os.walk(root, followlinks=False):
        with directory(Path(folder)) as parent:
            private_dir(parent)
            for name in dirs:
                info = os.stat(name, dir_fd=parent, follow_symlinks=False)
                expect(stat.S_ISDIR(info.st_mode), "unexpected directory entry")
            for name in sorted(names):
                raw = Store(parent)._read(
                    parent, name, min(BATCH_CAP + 4 * 1024**2, RUN_CAP - total)
                )
                total += len(raw)
                files[(Path(folder) / name).relative_to(root).as_posix()] = digest(raw)
    return dict(
        case_id=plan.case_id,
        run_id=run_name,
        audit_id=str(audit_id),
        files=files,
        run_disk_bytes=total,
        receipt=digest(receipt_raw),
        input=digest(input_raw),
        marker=digest(marker_raw),
        plan_sha256=plan_digest,
        approval_sha256=approval_digest,
        t03=receipt.t03.model_dump(mode="json") if receipt.t03 else None,
        t06=receipt.t06.model_dump(mode="json") if receipt.t06 else None,
    )
