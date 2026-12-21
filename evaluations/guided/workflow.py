"""One reviewed scope, one reference review, one private discrepancy report."""

import json
import os
import sys
from pathlib import Path
from subprocess import run
from time import monotonic, sleep

import certifi

from website_modernization.evaluation_collection import (
    CollectionApproval,
    CollectionPlan,
)

from .binding import bind, score_bound
from .custody import ReferenceJournal, admit
from .reference import VERSION, Session, observe
from .review import adjudicate
from .scope import REPO, checked_plan, checked_scope, require_guided_acceptance, window
from .storage import digest, inventory, load, now, read, write
from .supervisor import Outcome, ProcessSupervisor

ENTRY = REPO / "evaluations/guided_evaluation.py"
USER = "kamil"


def verify_approval(root):
    require_guided_acceptance()
    approval = load(root / "control/approval.json")
    scope = checked_scope(root, approval["scope"])
    if approval["operator"] != USER or set(approval["access"]) != set(scope["cases"]):
        raise ValueError("operator decision does not bind this scope")
    return approval, scope


def check_seal(root, approval):
    seal_path = root / "control/reference-seal.json"
    if digest(read(seal_path)) != load(root / "control/reference-pin.json"):
        raise ValueError("reference seal changed")
    seal = load(seal_path)
    if seal["approval"] != digest(read(root / "control/approval.json")) or (
        seal["reference"] != inventory(root / "reference") or seal["scope"] != approval["scope"]
    ):
        raise ValueError("reference seal changed")
    return seal


def reference_worker(root, case):
    approval, scope = verify_approval(root)
    if case not in scope["cases"] or (root / "control/reference-seal.json").exists():
        raise ValueError("reference phase closed")
    case_root = root / "control" / case
    if not (case_root / "reference-start.json").is_file():
        raise ValueError("reference requires the supervised start")
    ref = checked_plan(root, case, "reference", scope["cases"][case])
    start, stop = window(ref)
    if not start <= now() < stop:
        raise ValueError("reference approval expired")
    write(
        case_root / "reference-claim.json",
        dict(
            consumed_at=now().isoformat(),
            approval=digest(read(root / "control/approval.json")),
            plan=scope["cases"][case]["reference"],
        ),
    )
    with ProcessSupervisor(root / "control") as control:
        session = Session(
            ref,
            trust_file=certifi.where(),
            retain=ReferenceJournal(root / "reference" / case, VERSION),
            cancelled=control.cancelled,
        )
        observe(session)
        session.remaining()
    write(
        root / "reference" / case / "summary.json",
        dict(
            observed_at=now().isoformat(),
            transactions=session.transactions,
            connections=session.connections,
            reserved_bytes=session.reserved,
        ),
    )


def display_scope(root, scope, display, snapshot):
    display("PRIVATE scope review. Initial three cases only.")
    display("Maximum batch: 480 DNS attempts, 96 target connections, 96 MiB reservations.")
    display("Active lane ceilings: 300 s reference and 600 s WMA per case. Serial root GET only.")
    display("This decision also confirms the revised procedure has been reviewed.")
    for case, record in scope["cases"].items():
        plan = checked_plan(root, case, "wma", record)
        retention = (
            f"review within {plan['retention_review_days']} days"
            if plan["retention_review_days"] is not None
            else f"delete within {plan['retention_days']} days"
        )
        display(
            f"\n{case} Recruit: {record['recruitment']} ({record['search_date']})\n"
            f"Hosts: {', '.join(plan['hosts'])}  Resolver: {plan['resolver']['address']}:53\n"
            f"UTC window: {plan['starts_at']} to {plan['expires_at']}  "
            f"Retention: {retention} from batch start\n"
            f"DNS: {', '.join(name + ' ' + kind for name, kind in plan['questions'])}\n"
            f"WMA SHA-256 {record['wma']['sha256']}\n"
            f"Reference SHA-256 {record['reference']['sha256']}",
        )
    decision = snapshot["sha256"]
    display(f"Batch SHA-256 {decision}")
    return decision


def worker(root, supervisor, case, lane, command):
    case_root = root / "control" / case
    approval, scope = verify_approval(root)
    if lane == "wma":
        check_seal(root, approval)
    plan = checked_plan(root, case, lane, scope["cases"][case])
    with ProcessSupervisor(case_root) as process:
        try:
            result = process.worker(
                lane, command, window(plan), plan["seconds"], supervisor.cancelled
            )
            if result is not Outcome.CLEAN:
                raise ValueError(f"{lane} lane stopped")
        finally:
            process.terminate()
    if supervisor.cancelled():
        raise ValueError("operator cancellation")


def issue_wma(root, case, approval):
    check_seal(root, approval)
    scope = checked_scope(root, approval["scope"])
    control = root / "control" / case
    entry = scope["cases"][case]
    plan = checked_plan(root, case, "wma", entry)
    if not window(plan)[0] <= now() < window(plan)[1]:
        raise ValueError("WMA collection outside approved window")
    info = Path(plan["approval_ledger"]).lstat()
    if [info.st_dev, info.st_ino] != scope["cases"][case]["ledger"]:
        raise ValueError("approval ledger was replaced")
    path = control / "wma-approval.json"
    grant = CollectionApproval(
        purpose="m08-public-evaluation",
        plan_sha256=entry["wma"]["sha256"],
        revision=plan["revision"],
        authorization_id=approval["scope"]["sha256"],
        reviewer=USER,
        ledger_device=info.st_dev,
        ledger_inode=info.st_ino,
    )
    write(path, grant.model_dump(mode="json"))
    return path


def wma_worker(root, case, approval_path):
    control = root / "control" / case
    intake = admit(control / "wma-plan.json", approval_path)
    native = load(root / "wma" / case / "intake/receipt.json")
    audit = load(
        root
        / "wma"
        / case
        / "intake/discovery"
        / intake["run_id"]
        / "audits"
        / (intake["audit_id"] + ".json"),
    )
    intake["captured_at"] = audit["started_at"]
    intake["counters"] = {
        key: native[key]
        for key in ("dns_attempts", "connection_attempts", "reserved_application_bytes")
    }
    write(control / "admission.json", intake)
    return intake


def duplicate_cases(reviews):
    groups = {}
    for case, review in reviews.items():
        if review["family"]:
            groups.setdefault(("family", review["family"]), set()).add(case)
        for root in review["roots"]:
            groups.setdefault(("capture", root["sha256"]), set()).add(case)
    return sorted({case for group in groups.values() if len(group) > 1 for case in group})


def score_worker(root):
    approval, _ = verify_approval(root)
    seal = check_seal(root, approval)
    binding = load(root / "control/artifact-binding.json")
    if binding["reference"] != digest(read(root / "control/reference-seal.json")):
        raise ValueError("scoring binding does not match the reference seal")
    if not seal["reference"]:
        raise ValueError("reference evidence missing")
    score_bound(root, binding["datasets"])


def final_report(root, scope, times, reason):
    binding = root / "control/artifact-binding.json"
    bound = load(binding)["datasets"] if binding.exists() else {}
    lines = [
        "M08 guided evaluation — private discrepancy review",
        "",
        "Single-operator, prediction-blinded pilot. Independent human gates remain open.",
        f"Selected: {len(scope['cases'])}. Run disposition: {reason}.",
        "",
    ]
    for case in scope["cases"]:
        control = root / "control" / case
        admitted = control / "admission.json"
        reference = root / "reference" / case / "summary.json"
        attempted = (control / "wma-start.json").exists()
        lines.append(
            f"{case}: reference {'complete' if reference.exists() else 'unavailable'}; "
            f"WMA {'complete' if admitted.exists() else 'attempted' if attempted else 'not run'}"
        )
        for lane in ("reference", "wma"):
            exit_path = control / f"{lane}-exit.json"
            if exit_path.exists() and load(exit_path)["exit_code"]:
                lines.append(f"  {lane} stopped. See the private lane log in {control}.")
        if reference.exists():
            lines.append(f"  Reference accounting: {load(reference)}")
        if admitted.exists():
            admission = load(admitted)
            lines.append(
                f"  Native run bytes: {admission['run_disk_bytes']}; "
                f"T03 {bool(admission['t03'])}; T06 {bool(admission['t06'])}."
            )
            lines.append(f"  WMA accounting: {admission['counters']}")
    for dataset, result in bound.items():
        lines.append(
            f"\n{dataset}: {result['status']}; {result['admitted']} admitted; "
            f"{len(result['outside_scorer'])} outside scorer; "
            f"{result['projected_read_bytes']} estimated read bytes.",
        )
        for case, counts in result["factual_coverage"].items():
            lines.append(f"  {case} reference HTTP status coverage: {counts}")
        for case, notes in result["comparability"].items():
            lines.extend(f"  {case}: {note}" for note in notes)
        path = root / "scoring" / dataset / "report.json"
        if path.exists():
            report = load(path)
            lines.append(f"  Verified denominators: {report['denominators']}")
            lines.extend(f"  Discrepancy: {row}" for row in report["discrepancies"])
    lines.append(
        f"\nAutomated execution seconds: {times['automated']:.1f}. "
        f"Interactive scope/reference review seconds: {times['operator']:.1f}."
    )
    if reason == "completed":
        multiplier = 54 / len(scope["cases"])
        lines.append(
            f"Linear 54-case workload estimate: {times['automated'] * multiplier / 60:.0f} "
            f"automated minutes and {times['operator'] * multiplier / 60:.0f} review minutes "
            "before final discrepancy review. Three cases cannot establish full-cohort yield.",
        )
    text = "\n".join(lines) + "\n"
    write(root / "discrepancy-review.txt", text.encode())
    return text


class ReviewTimer:
    """Interactive elapsed review with an explicit pause for interruptions."""

    def __init__(self, ask, display):
        self.ask = ask
        self.display = display
        self.paused = 0.0

    def snapshot(self):
        return monotonic() - self.paused

    def prompt(self, message):
        value = self.ask(message)
        while value.strip() == ":pause":
            start = monotonic()
            try:
                self.ask("Review paused. Press Enter to resume: ")
            finally:
                self.paused += monotonic() - start
            value = self.ask(message)
        return value


def guided_run(root, *, ask=input, display=print):
    require_guided_acceptance()
    if os.getuid() != os.geteuid():
        raise ValueError("run under the project operator's ordinary account")
    import pwd

    if pwd.getpwuid(os.geteuid()).pw_name != USER:
        raise ValueError("run under the designated project operator")
    preflight_started = monotonic()
    snapshot = digest(read(root / "control/scope.json"))
    scope = checked_scope(root, snapshot)
    preflight_seconds = monotonic() - preflight_started
    control_dir = root / "control"
    review = ReviewTimer(ask, display)
    ask = review.prompt
    display("Enter :pause at any review prompt to exclude a break from review time.")
    start_review = review.snapshot()
    key = display_scope(root, scope, display, snapshot)
    access = {}
    for case in scope["cases"]:
        access[case] = ask(
            f"{case} public-root access, retention and exact evidence reuse basis: "
        ).strip()
        if not 1 <= len(access[case]) <= 2048:
            raise ValueError("case-specific public access and reuse must be confirmed")
    if ask(
        f"Type APPROVE {key[:12]} after confirming scope, procedure and retention: "
    ).strip() != (f"APPROVE {key[:12]}"):
        raise ValueError("exact batch approval was not given")
    scope = checked_scope(root, snapshot)
    approved_at = now()
    for case in scope["cases"]:
        for lane in ("reference", "wma"):
            start, end = window(checked_plan(root, case, lane, scope["cases"][case]))
            if not start <= approved_at < end:
                raise ValueError("reviewed batch window expired or has not started")
    times = dict(operator=review.snapshot() - start_review, automated=preflight_seconds)
    approval = dict(
        operator=USER,
        scope=snapshot,
        access=access,
        approved_at=approved_at.isoformat(),
    )
    # Claim once before writing any live approval. A partial write closes the batch.
    with ProcessSupervisor(control_dir) as supervisor:
        supervisor.record("attempt.json", state="claimed")
        if supervisor.cancelled():
            raise ValueError("batch cancelled before issuance")
        checked_scope(root, snapshot)
        write(control_dir / "approval.json", approval)
        first = now()
        dates = {}
        for case, entry in scope["cases"].items():
            plan = CollectionPlan.model_validate_json(
                json.dumps(checked_plan(root, case, "wma", entry))
            )
            for key, date in plan.retention_schedule(first).items():
                dates[key] = min(dates.get(key, date), date)
        schedule = dict(
            owner=USER,
            **{key: date.isoformat() for key, date in dates.items()},
            scope="entire private batch, including logs, quarantine, scoring copies and exports",
        )
        write(control_dir / "retention-schedule.json", schedule)
        reason = "completed"
        timer = monotonic()
        try:
            for case in scope["cases"]:
                worker(
                    root,
                    supervisor,
                    case,
                    "reference",
                    [
                        sys.executable,
                        str(ENTRY),
                        root.name,
                        "--reference-worker",
                        case,
                    ],
                )
                sleep(2)
            times["automated"] += monotonic() - timer
            started = review.snapshot()
            reviews = {}
            try:
                for case in scope["cases"]:
                    reply = adjudicate(root / "reference" / case, ask, display)
                    write(root / "reference" / case / "labels.json", reply)
                    reviews[case] = reply
            finally:
                times["operator"] += review.snapshot() - started
                timer = monotonic()
            if supervisor.cancelled():
                raise ValueError("batch cancelled before freeze")
            seal_pin = write(
                control_dir / "reference-seal.json",
                dict(
                    scope=approval["scope"],
                    approval=digest(read(control_dir / "approval.json")),
                    frozen_at=now().isoformat(),
                    reference=inventory(root / "reference"),
                    duplicate_cases=duplicate_cases(reviews),
                ),
            )
            write(control_dir / "reference-pin.json", seal_pin)
            cases = {}
            for case in scope["cases"]:
                if supervisor.cancelled():
                    raise ValueError("batch cancelled before WMA launch")
                grant = issue_wma(root, case, approval)
                worker(
                    root,
                    supervisor,
                    case,
                    "wma",
                    [
                        sys.executable,
                        "-m",
                        "website_modernization.evaluation_collection",
                        "--plan",
                        str(grant.with_name("wma-plan.json")),
                        "--approval",
                        str(grant),
                        "--allow-network",
                    ],
                )
                cases[case] = wma_worker(root, case, grant)
                sleep(2)
            if supervisor.cancelled():
                raise ValueError("batch cancelled before artifact binding")
            datasets = bind(
                root,
                cases,
                holdout_conflicts=duplicate_cases(reviews),
                regression_sha256=digest(
                    (REPO / "input/construction-lubuskie.json").read_bytes(),
                )["sha256"],
            )
            write(
                control_dir / "artifact-binding.json",
                dict(
                    reference=digest(read(control_dir / "reference-seal.json")),
                    datasets=datasets,
                ),
            )
            if supervisor.cancelled():
                raise ValueError("batch cancelled before verified scoring")
            result = run([sys.executable, str(ENTRY), root.name, "--offline-score"], check=False)
            if result.returncode:
                raise ValueError("verified scoring failed")
        except (OSError, ValueError, KeyboardInterrupt, EOFError) as exc:
            reason = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
            supervisor.record("stop.json", state="stopped", reason=reason)
        finally:
            times["automated"] += monotonic() - timer
        display(final_report(root, scope, times, reason))
        review_started = review.snapshot()
        try:
            ack = ask("Press Enter after reviewing the discrepancy report: ")
        except (EOFError, KeyboardInterrupt):
            ack = None
        times["final_review"] = review.snapshot() - review_started
        write(
            control_dir / "measurement.json",
            dict(
                seconds=times,
                planned_cohort=54,
                calibration_cases=len(scope["cases"]),
                review_acknowledged=ack is not None,
                disposition=reason,
                projected_seconds={
                    key: value * 54 / len(scope["cases"]) for key, value in times.items()
                }
                if reason == "completed"
                else None,
            ),
        )
        write(
            control_dir / "retention-inventory.json",
            dict(
                **schedule,
                files=inventory(root),
                inventory_self="control/retention-inventory.json",
            ),
        )
    display(
        f"Final discrepancy review: {times['final_review']:.1f} seconds. "
        f"Timing details: {control_dir / 'measurement.json'}"
    )
    return reason == "completed"
