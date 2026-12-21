"""Verify durable reference exclusions before allowing another case to run."""

import json
from urllib.parse import urlsplit

import dns.message

from .reference import AliasOutsideScope, Stop
from .scope import checked_plan, window
from .storage import digest, inventory, load, now, read

WEB_PHASES = {"tcp_connect", "tls_handshake", "http_send", "http_headers", "http_body"}


def describe(error, session):
    detail = getattr(error, "guided_operation", {})
    if isinstance(error, AliasOutsideScope):
        return dict(reason="alias_outside_scope", stage="dns", names=error.names)
    if isinstance(error, TimeoutError) and detail:
        expiry = detail.pop("proof_expiry")
        at = session.clock()
        return dict(
            detail,
            reason="operation_timeout",
            full_allowance=detail.get("timeout") == 5
            and expiry is not None
            and at < min(expiry, session.deadline)
            and session.wall() < session.end
            and not session.cancelled(),
        )
    return dict(
        detail,
        reason="policy_stop" if isinstance(error, Stop) else "worker_failure",
        error=type(error).__name__,
    )


def binding(root, case, entry):
    control = root / "control"
    return dict(
        case=case,
        lane="reference",
        plan=entry["reference"],
        approval=digest(read(control / "approval.json")),
        attempt=digest(read(control / "attempt.json")),
        claim=digest(read(control / case / "reference-claim.json")),
        start=digest(read(control / case / "reference-start.json")),
        journal=inventory(root / "reference" / case),
    )


def check_exclusion(root, case, entry, disposition):
    control = root / "control" / case
    raw = read(control / "reference-failure.json")
    record = json.loads(raw)
    detail = record["detail"]
    if (
        disposition["status"] != "excluded"
        or disposition["reason"] != detail["reason"]
        or disposition["stage"] != detail["stage"]
        or digest(raw) != disposition["diagnostic"]
        or digest(read(control / "reference-exit.json")) != disposition["exit"]
        or record["binding"] != binding(root, case, entry)
        or load(control / "reference-exclusion.json") != disposition
        or (control / "reference-supervisor-stop.json").exists()
    ):
        raise ValueError("reference exclusion changed")


def exclusion(root, case, scope):
    """Return a reviewable disposition only for a complete and isolated failure record."""
    control = root / "control" / case
    diagnostic = control / "reference-failure.json"
    if not diagnostic.exists():
        return None
    raw = read(diagnostic)
    record = json.loads(raw)
    entry = scope["cases"][case]
    if record["binding"] != binding(root, case, entry):
        raise ValueError("reference failure record changed")
    detail = record["detail"]
    plan = checked_plan(root, case, "reference", entry)
    start, end = window(plan)
    if not start <= now() < end:
        return None
    reason = detail["reason"]
    code = load(control / "reference-exit.json")["exit_code"]
    journal = root / "reference" / case
    observations = {
        name: load(journal / name)
        for name in sorted(record["binding"]["journal"])
        if name[:4].isdigit() and name.endswith(".json")
    }
    other_names = set()
    for other, other_entry in scope["cases"].items():
        if other != case:
            peer_plan = checked_plan(root, other, "reference", other_entry)
            other_names.update(peer_plan["hosts"])
            other_names.update(peer_plan["dns_only_aliases"])
    if set(plan["hosts"] + plan["dns_only_aliases"]) & other_names:
        return None
    if reason == "alias_outside_scope" and detail["stage"] == "dns" and code == 3:
        names = {name.removesuffix(".") for name in detail["names"]}
        if not names or names & other_names or not observations:
            return None
        for marker in (root / "control").glob("*/reference-exclusion.json"):
            if load(marker)["reason"] == "alias_outside_scope":
                previous = load(marker.with_name("reference-failure.json"))["detail"]
                if names & {name.removesuffix(".") for name in previous["names"]}:
                    return None
        metadata_name = next(reversed(observations))
        last = observations[metadata_name]
        if last["kind"] != "dns" or last["facts"]["question"] not in plan["questions"]:
            return None
        artifact = last["artifact"]
        if artifact["name"] != metadata_name.removesuffix(".json") + ".raw":
            raise ValueError("reference DNS evidence locator changed")
        wire = read(journal / artifact["name"])
        if digest(wire) != {key: artifact[key] for key in ("bytes", "sha256")}:
            raise ValueError("reference DNS evidence changed")
        chain = dns.message.from_wire(wire).resolve_chaining()
        observed_names = {
            item.target.canonicalize().to_text(omit_final_dot=True)
            for rrset in chain.cnames
            for item in rrset
        }
        if not names <= observed_names:
            return None
    elif (
        reason == "operation_timeout"
        and detail["stage"] in WEB_PHASES
        and detail["full_allowance"] is True
        and code == 1
    ):
        origin, peer = detail["origin"], detail["peer"]
        if urlsplit(origin).hostname not in plan["hosts"] or not any(
            observation["kind"] == "tls"
            and observation["facts"]["verified"] is True
            and observation["facts"]["origin"] != origin
            and observation["facts"]["peer"] != peer
            for observation in observations.values()
        ):
            return None
        # A second web timeout can indicate a shared incident. Known shared peers
        # also block continuation, even when the approved hostnames differ.
        for other in scope["cases"]:
            if other == case:
                continue
            previous = root / "control" / other / "reference-exclusion.json"
            if previous.exists() and load(previous)["reason"] == "operation_timeout":
                return None
            for observation in (root / "reference" / other).glob("[0-9][0-9][0-9][0-9].json"):
                if load(observation)["facts"].get("peer") == peer:
                    return None
    else:
        return None
    return dict(
        status="excluded",
        reason=reason,
        stage=detail["stage"],
        diagnostic=digest(raw),
        exit=digest(read(control / "reference-exit.json")),
    )
