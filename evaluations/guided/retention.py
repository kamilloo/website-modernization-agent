"""Private batch retention and authorization for reuse of bound evidence."""

import json
from contextlib import contextmanager
from datetime import datetime, timedelta
from fcntl import LOCK_EX, flock

from website_modernization.discovery.store import directory

from .custody import private_dir
from .scope import checked_plan
from .storage import digest, now, read, write

DECISION = "retention-decision.json"
DATE_FIELDS = {"retention_review_days": "review_by", "retention_days": "delete_by"}
PROMPT = (
    "After screening the private evidence, enter REUSE, RETAIN or EXCLUDE plus a basis. "
    "Press Enter to skip recording a decision: "
)


@contextmanager
def locked_retention(control):
    with directory(control) as fd:
        private_dir(fd)
        flock(fd, LOCK_EX)
        yield


def schedule_for(root, scope, approval):
    intervals = {}
    for case, entry in scope["cases"].items():
        plan = checked_plan(root, case, "wma", entry)
        for field, key in DATE_FIELDS.items():
            days = plan.get(field)
            if days is not None:
                intervals[key] = min(intervals.get(key, days), days)
    start = datetime.fromisoformat(approval["approved_at"])
    return {
        "owner": approval["operator"],
        "scope": approval["scope"],
        "approved_at": approval["approved_at"],
        **{key: (start + timedelta(days=days)).isoformat() for key, days in intervals.items()},
    }


def checked_schedule(root, scope, approval):
    raw = read(root / "control/retention-schedule.json")
    schedule = schedule_for(root, scope, approval)
    if json.loads(raw) != schedule:
        raise ValueError("retention schedule differs from the approved plans")
    return schedule, digest(raw)


def check_deletion_deadline(schedule, at):
    if (deadline := schedule.get("delete_by")) and at >= datetime.fromisoformat(deadline):
        raise ValueError("binding deletion deadline reached")


def record_decision(control, response, schedule, pins, *, first_review=False):
    action, _, basis = response.strip().partition(" ")
    basis = basis.strip()
    if action not in {"REUSE", "RETAIN", "EXCLUDE"} or not 1 <= len(basis) <= 2048:
        raise ValueError("record REUSE, RETAIN or EXCLUDE with a retention basis")
    at = now()
    check_deletion_deadline(schedule, at)
    first_due = schedule.get("review_by")
    if first_review and first_due and at >= datetime.fromisoformat(first_due):
        raise ValueError("first retention review is overdue")
    interval = review_interval(schedule)
    decision = dict(
        action=action,
        basis=basis,
        reviewed_at=at.isoformat(),
        review_by=first_due if first_review else (at + interval).isoformat(),
        pins=pins,
    )
    write(
        control / DECISION,
        {"decision": decision, "digest": decision_digest(decision)},
        replace=True,
    )


def decision_digest(decision):
    return digest(json.dumps(decision, sort_keys=True).encode())


def review_interval(schedule):
    if first_due := schedule.get("review_by"):
        return datetime.fromisoformat(first_due) - datetime.fromisoformat(schedule["approved_at"])
    return timedelta(days=365)


def require_reuse(control, schedule, pins, at):
    check_deletion_deadline(schedule, at)
    try:
        record = json.loads(read(control / DECISION))
        decision = record["decision"]
        if (
            record["digest"] != decision_digest(decision)
            or decision["pins"] != pins
            or decision["action"] not in {"REUSE", "RETAIN", "EXCLUDE"}
            or not 1 <= len(decision["basis"].strip()) <= 2048
        ):
            raise ValueError("record differs")
        reviewed_at = datetime.fromisoformat(decision["reviewed_at"])
        due = datetime.fromisoformat(decision["review_by"] or schedule["delete_by"])
        if not reviewed_at <= at or due > reviewed_at + review_interval(schedule):
            raise ValueError("review dates differ")
    except FileNotFoundError as exc:
        raise ValueError("retention decision missing") from exc
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise ValueError("invalid or tampered retention decision") from exc
    if decision["action"] != "REUSE":
        raise ValueError("retained evidence is excluded from reuse")
    if at >= due:
        raise ValueError("retention review overdue")
