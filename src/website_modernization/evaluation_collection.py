"""One approved ordinary public evaluation session using native discovery storage."""

import argparse
import json
import os
import stat
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from time import monotonic, sleep
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, Field, model_validator

from .discovery.contracts import BATCH_CAP, ArtifactRef, AuditReport, RunSettings
from .discovery.store import Store, directory, serialize
from .discovery.workflow import discover
from .evaluation import Key
from .evaluation_replay import policy_pins
from .models.dns import RecordType, query_plan
from .models.web import web_hosts
from .network.budget import Budget
from .network.pilot import PilotStop, active
from .network.policy import address_disposition
from .pilot import (
    Approval,
    Digest,
    PlanScope,
    Session,
    implementation_sha256,
    load,
    validate_identities,
)
from .supply.manual_importer import ManualImporter

PURPOSE = "m08-public-evaluation"
RETENTION_POLICY_ACCEPTED = False


def require_retention_policy_acceptance() -> None:
    if not RETENTION_POLICY_ACCEPTED:
        raise ValueError("Accept the revised retention policy and regenerate the collection plans.")


class CollectionPlan(PlanScope):
    purpose: Literal["m08-public-evaluation"]
    market: Literal["PL"]
    case_id: Key
    output: Annotated[str, Field(min_length=1, max_length=253)]
    approval_ledger: Annotated[str, Field(min_length=1, max_length=253)]
    evaluation_policy_pins: Digest
    retention_days: Annotated[int, Field(ge=1, le=90)] | None = None
    retention_review_days: Annotated[int, Field(ge=1, le=365)] | None = None
    websites: tuple[str]
    hosts: Annotated[tuple[str, ...], Field(min_length=1, max_length=2)]
    seconds: Annotated[int, Field(ge=1, le=600)] = 600
    connections: Annotated[int, Field(ge=1, le=24)] = 24
    transactions: Annotated[int, Field(ge=1, le=120)] = 120
    application_response_bytes: Annotated[int, Field(ge=1, le=24 * 1024 * 1024)] = 24 * 1024 * 1024

    @model_validator(mode="after")
    def retention_schedule_required(self) -> "CollectionPlan":
        if self.retention_days is None and self.retention_review_days is None:
            raise ValueError("Collection requires a retention review interval or deletion period.")
        return self

    def retention_schedule(self, start: datetime) -> dict[str, datetime]:
        dates = {}
        if self.retention_review_days is not None:
            dates["review_by"] = start + timedelta(days=self.retention_review_days)
        if self.retention_days is not None:
            dates["delete_by"] = start + timedelta(days=self.retention_days)
        return dates


class CollectionApproval(Approval):
    purpose: Literal["m08-public-evaluation"]
    ledger_device: Annotated[int, Field(ge=0)]
    ledger_inode: Annotated[int, Field(gt=0)]


class CollectionSession(Session):
    def connect(self, address: str, port: int, budget: Budget) -> None:
        if address_disposition(address) != "permitted" or port not in {80, 443}:
            raise PilotStop("connection_outside_scope")
        super().connect(address, port, budget)


# The final receipt is the operator handoff. No receipt is ever issued for a stopped run.
class Receipt(BaseModel, frozen=True):
    plan_sha256: Digest
    approval_sha256: Digest
    case_id: Key
    evaluation_policy_pins: Digest
    run_id: str
    run_manifest_sha256: Digest
    run_manifest_bytes: int
    audit_id: str
    input_sha256: Digest
    input_bytes: int
    t03: ArtifactRef | None
    t06: ArtifactRef | None
    dns_attempts: int
    connection_attempts: int
    reserved_application_bytes: int
    delete_by: AwareDatetime | None = None
    review_by: AwareDatetime | None = None


def _validate_scope(plan: CollectionPlan) -> None:
    for value in (plan.output, plan.approval_ledger):
        path = Path(value)
        if (
            not path.is_absolute()
            or value.startswith("//")
            or str(path) != value
            or ".." in path.parts
        ):
            raise ValueError("Approved storage requires canonical private paths.")
    output, ledger = Path(plan.output), Path(plan.approval_ledger)
    if output.is_relative_to(ledger) or ledger.is_relative_to(output):
        raise ValueError("Approval ledger and collection intake must be separate.")
    target = plan.websites[0]
    identities = {item["host"]: item["domain"] for item in validate_identities(plan)}
    domain = identities[target]
    if set(plan.hosts) != set(web_hosts(target, domain)):
        raise ValueError("The destination scope must equal the native hostname plan.")
    if "rdap.dns.pl" in plan.hosts or any(name == "rdap.dns.pl." for name, _ in plan.questions):
        raise ValueError("Registry destinations are out of scope.")
    required = set(query_plan(target, domain))
    required.update(
        (host + ".", kind) for host in plan.hosts for kind in (RecordType.A, RecordType.AAAA)
    )
    alias_types = {RecordType.A, RecordType.AAAA, RecordType.CNAME}
    if any(kind not in alias_types for _, kind in set(plan.questions) - required):
        raise ValueError("Extra DNS questions are limited to reviewed address aliases.")


def _now() -> datetime:
    return datetime.now(UTC)


def _discard_event(_event: dict[str, object]) -> None:
    """The native artifacts retain evidence. The receipt only adds aggregate counters."""


def _consume_approval(
    plan: CollectionPlan,
    approval: CollectionApproval,
    approval_digest: str,
    consumed_at: datetime,
) -> None:
    with directory(Path(plan.approval_ledger)) as ledger:
        info = os.fstat(ledger)
        if (
            info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700
            or (info.st_dev, info.st_ino) != (approval.ledger_device, approval.ledger_inode)
        ):
            raise OSError(
                "Approval ledger differs from the private directory authorized at issuance."
            )
        try:
            fd = os.open(
                approval.plan_sha256,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=ledger,
            )
        except FileExistsError:
            raise OSError("Collection plan has already been consumed.") from None
        # The exclusive claim is never rolled back, including failed persistence.
        with os.fdopen(fd, "w", encoding="utf-8") as marker:
            json.dump(
                {
                    "plan_sha256": approval.plan_sha256,
                    "approval_sha256": approval_digest,
                    "consumed_at": consumed_at.isoformat(),
                    "expires_at": plan.expires_at.isoformat(),
                },
                marker,
            )
            marker.write("\n")
            marker.flush()
            os.fsync(marker.fileno())
        os.fsync(ledger)


def collect(
    plan_path: Path, approval_path: Path | None = None, *, allow_network: bool = False
) -> Receipt | None:
    """Preflight offline by default. Claim the durable approval before any target traffic."""
    if allow_network is not True:
        if approval_path is not None:
            raise ValueError("An approval file requires explicit network opt-in.")
        plan, _ = load(plan_path, CollectionPlan, private=True)
        _validate_scope(plan)
        if plan.implementation_sha256 != implementation_sha256() or (
            plan.evaluation_policy_pins != policy_pins()
        ):
            raise ValueError("Collection implementation or policy pins differ.")
        return None

    if approval_path is None or active.get() is not None:
        raise ValueError("A separate ordinary collection approval is required.")
    plan, plan_digest = load(plan_path, CollectionPlan, private=True)
    approval, approval_digest = load(approval_path, CollectionApproval, private=True)
    if plan.retention_review_days is not None:
        require_retention_policy_acceptance()
    if (
        approval.plan_sha256 != plan_digest
        or approval.revision != plan.revision
        or plan.implementation_sha256 != implementation_sha256()
        or plan.evaluation_policy_pins != policy_pins()
    ):
        raise ValueError("Plan, approval or runtime pins differ.")
    _validate_scope(plan)
    output = Path(plan.output)
    start = _now()
    if not plan.starts_at <= start < plan.expires_at:
        raise ValueError("Collection is outside the approved window.")
    session = CollectionSession(
        plan, Budget.start(plan.seconds, monotonic), _now, sleep, _discard_event
    )
    with directory(output) as parent:
        info = os.fstat(parent)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700 or os.listdir(parent):
            raise OSError("Collection requires an empty private output directory.")
        _consume_approval(plan, approval, approval_digest, start)
        os.mkdir("discovery", 0o700, dir_fd=parent)
        store = Store(parent)

        seed = json.dumps(
            {
                "groups": [
                    {
                        "group_id": "evaluation",
                        "name": "Evaluation",
                        "websites": [{"website": plan.websites[0], "country": "PL"}],
                    }
                ],
            },
            separators=(",", ":"),
        ).encode()
        # Validate the exact seed before the workflow may perform any I/O.
        parsed = ManualImporter().parse(seed, ".json")
        if parsed.counts.accepted_records != 1 or parsed.counts.rejected_records:
            raise ValueError("Collection requires exactly one accepted import target.")
        store._atomic(parent, "input.json", seed)
        session.website()
        token = active.set(session)
        try:
            settings = RunSettings(
                resolver=plan.resolver,
                allow_network=True,
                website_timeout=min(plan.seconds, 300),
                batch_timeout=plan.seconds,
            )
            batch = discover(
                output / "input.json",
                output / "discovery",
                settings,
                clock=monotonic,
                wait=sleep,
                dispatch_registration=False,
            )
            session.remaining()
        finally:
            active.reset(token)
        if len(batch.audits) != 1 or batch.registry_request_count != 0:
            raise ValueError("Collection did not produce exactly one scoped audit.")
        input_digest = sha256(seed).hexdigest()
        with Store.open(output / "discovery" / str(batch.run_id)) as source:
            manifest_raw = source._read(source.fd, "run.json", BATCH_CAP)
            manifest_digest = sha256(manifest_raw).hexdigest()
            manifest = source.load_manifest(manifest_digest)
            if (
                manifest.config.input_sha256 != input_digest
                or manifest.config.input_bytes != len(seed)
                or manifest.batch is None
            ):
                raise ValueError("Final native run does not bind the exact approved input.")
            audit = AuditReport.model_validate_json(source.read(batch.audits[0]))
            refs = {
                slot.tool_id: slot.artifact for slot in audit.slots if slot.artifact is not None
            }
        receipt = Receipt(
            plan_sha256=plan_digest,
            approval_sha256=approval_digest,
            case_id=plan.case_id,
            evaluation_policy_pins=plan.evaluation_policy_pins,
            run_id=str(batch.run_id),
            run_manifest_sha256=manifest_digest,
            run_manifest_bytes=len(manifest_raw),
            audit_id=str(audit.audit_id),
            input_sha256=input_digest,
            input_bytes=len(seed),
            t03=refs.get("T03"),
            t06=refs.get("T06"),
            dns_attempts=session.dns_attempts,
            connection_attempts=session.connection_attempts,
            reserved_application_bytes=session.reserved_application_bytes,
            **plan.retention_schedule(start),
        )
        store._atomic(parent, "receipt.json", serialize(receipt))
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--approval", type=Path)
    parser.add_argument("--allow-network", action="store_true")
    args = parser.parse_args()
    try:
        receipt = collect(args.plan, args.approval, allow_network=args.allow_network)
    except PilotStop as stop:
        parser.exit(3, f"Collection stopped ({stop}).\n")
    except (OSError, ValueError):
        parser.exit(1, "Collection rejected or incomplete. Inspect private storage.\n")
    print(
        "Private collection receipt saved." if receipt else "Offline collection preflight passed."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
