"""Guided M08 contract tests using synthetic sources and socket-denied workers."""

import csv
import json
import pwd
import sys
from datetime import datetime, timedelta
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

import dns.message
import dns.rrset
import pytest
from discovery_cases import HOST, page
from test_discovery import fake_resolvers
from test_evaluation_collection import BoundedResolver, documents
from test_evaluation_collection import boundary_setup as boundary_setup
from web_smoke import Boundary, Wire, certificate_fixture

from website_modernization import evaluation_collection, evaluation_replay
from website_modernization.evaluation import Label, Prediction, score

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "evaluations"))
try:
    from guided import binding, retention, scope, workflow
    from guided.reference import AliasOutsideScope, Stop, operation
    from guided.review import adjudicate
    from guided.storage import digest, load, mkdir, now, read, write
    from guided.supervisor import Outcome, ProcessSupervisor
finally:
    sys.path.pop(0)


HTML = b'<meta name="generator" content="WordPress 6.7.1">'


@pytest.fixture
def batch(tmp_path, monkeypatch, request):
    monkeypatch.setattr(pwd, "getpwuid", lambda _: SimpleNamespace(pw_name="kamil"))
    monkeypatch.setattr(scope, "PRIVATE", tmp_path)
    root = tmp_path / "synthetic-batch"
    source = tmp_path / "inventory.csv"
    with source.open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(
            [
                "case_id",
                "normalized_hostname",
                "registrable_domain",
                "development_overlap",
                "public_search_result_url",
                "source_query",
                "search_date",
            ]
        )
        for i in range(54):
            host = f"synthetic-{i:02d}.com"
            writer.writerow(
                [
                    f"case-{i:02d}",
                    host,
                    f"synthetic-{i:02d}.com",
                    "no domain overlap in checked local historical inventories",
                    f"https://{host}/",
                    "synthetic fixture",
                    "2026-01-01",
                ]
            )
    start = now()
    scope.prepare(
        root,
        source,
        resolver="9.9.9.9",
        retention=None,
        starts=start,
        ends=start + timedelta(minutes=45),
        dns_aliases=getattr(request, "param", None),
    )
    return root


def answers(batch, *, confirm):
    key = digest(read(batch / "control/scope.json"))["sha256"]
    return iter(["synthetic rights"] * 3 + [f"APPROVE {key[:12]}" if confirm else "NO"])


def test_scope_is_offline_and_requires_exact_operator_confirmation(batch, monkeypatch):
    proposal = scope.checked_scope(batch)
    assert len(proposal["cases"]) == 3
    for case, entry in proposal["cases"].items():
        for lane in ("reference", "wma"):
            plan = scope.checked_plan(batch, case, lane, entry)
            assert plan["retention_review_days"] == 365 and plan["retention_days"] is None
    monkeypatch.setattr(evaluation_collection, "RETENTION_POLICY_ACCEPTED", False)
    with pytest.raises(ValueError, match="Accept the revised retention policy"):
        workflow.guided_run(batch)
    assert not (batch / "control/approval.json").exists()


@pytest.mark.parametrize("batch", [{"case-00": ["edge.example.net"]}], indirect=True)
def test_dns_only_alias_is_case_bound_and_cannot_change_after_display(batch):
    case = "case-00"
    scope_path = batch / "control/scope.json"
    snapshot = digest(read(scope_path))
    proposal = scope.checked_scope(batch, snapshot)
    display = []
    workflow.display_scope(batch, proposal, display.append, snapshot)
    assert "DNS-only aliases (A, AAAA, CNAME): edge.example.net" in display[4]
    assert all("edge.example.net" not in text for text in display[5:])
    record = proposal["cases"][case]
    ref = scope.checked_plan(batch, case, "reference", record)
    wma = scope.checked_plan(batch, case, "wma", record)
    assert ref["dns_only_aliases"] == ["edge.example.net"]
    assert set(map(tuple, wma["questions"])) - set(map(tuple, ref["questions"])) == {
        ("edge.example.net.", kind) for kind in ("A", "AAAA", "CNAME")
    }
    assert ref["hosts"] == wma["hosts"] == ["synthetic-00.com", "www.synthetic-00.com"]
    ref["questions"].append(["edge.example.net.", "A"])
    record["reference"] = write(batch / "control" / case / "reference-plan.json", ref, replace=True)
    write(scope_path, proposal, replace=True)
    with pytest.raises(ValueError, match="approved scope changed"):
        scope.checked_scope(batch, snapshot)
    with pytest.raises(ValueError, match="web or DNS scope differs"):
        scope.checked_scope(batch)
    assert not (batch / "control/approval.json").exists()


@pytest.fixture
def accepted_guided(batch, monkeypatch):
    monkeypatch.setattr(workflow, "require_guided_acceptance", lambda: None)
    return batch


def test_accepted_scope_still_requires_exact_operator_confirmation(accepted_guided):
    batch = accepted_guided
    choice = answers(batch, confirm=False)
    with pytest.raises(ValueError, match="approval was not given"):
        workflow.guided_run(batch, ask=lambda _: next(choice), display=lambda _: None)
    assert not (batch / "control/approval.json").exists()


def test_reference_stop_never_issues_wma_approval_and_never_restarts(accepted_guided, monkeypatch):
    batch = accepted_guided
    seen = []

    def refuse(_root, _supervisor, case, lane, _command):
        seen.append((case, lane))
        raise ValueError("synthetic transport stop")

    monkeypatch.setattr(workflow, "worker", refuse)
    choice = iter([*answers(batch, confirm=True), ""])
    assert not workflow.guided_run(batch, ask=lambda _: next(choice), display=lambda _: None)
    assert seen == [("case-00", "reference")]
    assert not list((batch / "control").glob("*/wma-approval.json"))
    schedule = load(batch / "control/retention-inventory.json")
    assert "review_by" in schedule and "delete_by" not in schedule
    assert load(batch / "control/stop.json")["state"] == "stopped"
    choice = answers(batch, confirm=True)
    with pytest.raises(FileExistsError):
        workflow.guided_run(batch, ask=lambda _: next(choice), display=lambda _: None)


def unresolved_review():
    return dict(
        label={
            "reference": "synthetic",
            "rationale": "unresolved",
            "facts": {},
            "unobservable": [],
            "eligible": [],
            "technology": [],
            "technology_absent": [],
            "technology_unobservable": [],
            "qualification": None,
            "technology_adjudicated": False,
        },
        roots=[],
        statuses=[],
        support=None,
        family="",
        strata={"D02": "", "D03": ""},
    )


def test_all_reference_reviews_sealed_before_wma_and_tamper_stops(accepted_guided, monkeypatch):
    batch = accepted_guided
    events = []
    monkeypatch.setattr(workflow, "sleep", lambda _: None)

    def simulate(root, _supervisor, case, lane, _command):
        if lane == "wma":
            seal = load(root / "control/reference-seal.json")
            assert set(entry.split("/")[0] for entry in seal["reference"]) == {
                "case-00",
                "case-01",
                "case-02",
            }
            events.append(lane)
            (root / "reference" / case / "labels.json").write_text("{}")
            workflow.check_seal(root, load(root / "control/approval.json"))
        events.append(lane)

    monkeypatch.setattr(workflow, "worker", simulate)
    monkeypatch.setattr(workflow, "adjudicate", lambda *_: unresolved_review())
    choice = iter([*answers(batch, confirm=True), ""])
    assert not workflow.guided_run(batch, ask=lambda _: next(choice), display=lambda _: None)
    assert events == ["reference", "reference", "reference", "wma"]
    assert load(batch / "control/stop.json")["reason"] == "reference seal changed"
    assert not list((batch / "control").glob("case-01/wma-approval.json"))


def synthetic_guided_run(batch, monkeypatch, response=""):
    historical = batch.parent / "input"
    historical.mkdir()
    (historical / "construction-lubuskie.json").write_bytes(b'{"synthetic": "historical input"}')
    monkeypatch.setattr(workflow, "REPO", batch.parent)
    events = []
    monkeypatch.setattr(workflow, "sleep", lambda _: None)
    monkeypatch.setattr(workflow, "worker", lambda *args: events.append(args[3]))
    monkeypatch.setattr(workflow, "adjudicate", lambda *_: unresolved_review())
    monkeypatch.setattr(workflow, "wma_worker", lambda *_: None)

    def score(*_args, **_kwargs):
        workflow.score_worker(batch, initial=True)
        return type("Exit", (), {"returncode": 0})()

    monkeypatch.setattr(workflow, "run", score)
    choice = iter([*answers(batch, confirm=True), response])
    assert workflow.guided_run(batch, ask=lambda _: next(choice), display=lambda _: None)
    return events


@pytest.mark.usefixtures("accepted_guided")
def test_sequential_pilot_measures_reviews_and_reports_unresolved(batch, monkeypatch):
    events = synthetic_guided_run(batch, monkeypatch)
    assert events == ["reference"] * 3 + ["wma"] * 3
    measurement = load(batch / "control/measurement.json")
    assert set(measurement["seconds"]) == {"automated", "operator", "final_review"}
    assert measurement["calibration_cases"] == 3 and measurement["planned_cohort"] == 54
    assert all(value >= 0 for value in measurement["seconds"].values())
    assert load(batch / "control/retention-inventory.json")["owner"] == "kamil"
    assert load(batch / "control/artifact-binding.json")["datasets"]["D02"]["admitted"] == 0


def use_runtime_acceptance(monkeypatch):
    monkeypatch.setattr(evaluation_collection, "RETENTION_POLICY_ACCEPTED", True)
    monkeypatch.setattr(
        scope, "ACCEPTED_IMPLEMENTATION", evaluation_collection.implementation_sha256()
    )
    monkeypatch.setattr(scope, "ACCEPTED_POLICY", evaluation_replay.policy_pins())


def test_reuse_requires_current_private_decision(batch, monkeypatch):
    with monkeypatch.context() as pending:
        pending.setattr(scope, "ACCEPTED_IMPLEMENTATION", "0" * 64)
        with pytest.raises(ValueError, match="accepted, locked M08-B-03 installation"):
            scope.require_guided_acceptance()
    use_runtime_acceptance(monkeypatch)
    synthetic_guided_run(batch, monkeypatch, "REUSE synthetic eligible evidence")
    control = batch / "control"
    decision_path = control / retention.DECISION
    assert decision_path.stat().st_mode & 0o777 == 0o600
    original = read(decision_path)
    schedule = load(control / "retention-schedule.json")
    due = datetime.fromisoformat(schedule["review_by"])
    clock = due - timedelta(microseconds=1)
    monkeypatch.setattr(workflow, "now", lambda: clock)
    monkeypatch.setattr(retention, "now", lambda: clock)
    assert workflow.score_worker(batch).is_dir()
    with pytest.raises(ValueError, match="initial scoring requires the active attempt"):
        workflow.score_worker(batch, initial=True)
    for clock in (due, due + timedelta(days=1)):
        with pytest.raises(ValueError, match="review overdue"):
            workflow.score_worker(batch)
    workflow.retention_review(batch, ask=lambda _: "REUSE continuing synthetic evaluation")
    assert workflow.score_worker(batch).is_dir()
    for action in ("RETAIN", "EXCLUDE"):
        workflow.retention_review(batch, ask=lambda _: f"{action} synthetic finding")
        with pytest.raises(ValueError, match="excluded from reuse"):
            workflow.score_worker(batch)
    edited = load(decision_path)
    edited["decision"]["action"] = "REUSE"
    decision_path.write_text(json.dumps(edited))
    with pytest.raises(ValueError, match="tampered retention decision"):
        workflow.score_worker(batch)
    decision_path.unlink()
    with pytest.raises(ValueError, match="decision missing"):
        workflow.score_worker(batch)
    # Scope-derived deadlines cannot be extended by editing the schedule.
    schedule["review_by"] = (clock + timedelta(days=365)).isoformat()
    (control / "retention-schedule.json").write_text(json.dumps(schedule))
    decision_path.write_bytes(original)
    decision_path.chmod(0o600)
    with pytest.raises(ValueError, match="schedule differs"):
        workflow.score_worker(batch)


def test_dual_obligations_visible_in_exact_approval_and_fixed_deadline_wins(batch, monkeypatch):
    use_runtime_acceptance(monkeypatch)
    control = batch / "control"
    snapshot = load(control / "scope.json")
    for case, entry in snapshot["cases"].items():
        for lane in ("reference", "wma"):
            path = control / case / f"{lane}-plan.json"
            plan = load(path)
            plan["retention_days"] = 2
            raw = json.dumps(plan).encode()
            path.write_bytes(raw)
            entry[lane] = digest(raw)
    (control / "scope.json").write_text(json.dumps(snapshot))
    shown = []
    choice = answers(batch, confirm=False)
    with pytest.raises(ValueError, match="approval was not given"):
        workflow.guided_run(batch, ask=lambda _: next(choice), display=shown.append)
    assert sum("review within 365 days and delete within 2 days" in line for line in shown) == 3
    assert shown[-1] == f"Batch SHA-256 {digest(read(control / 'scope.json'))['sha256']}"
    assert not (control / "approval.json").exists()
    synthetic_guided_run(batch, monkeypatch, "REUSE eligible within source terms")
    schedule = load(control / "retention-schedule.json")
    cutoff = datetime.fromisoformat(schedule["delete_by"])
    assert cutoff < datetime.fromisoformat(schedule["review_by"])
    clock = cutoff - timedelta(microseconds=1)
    monkeypatch.setattr(workflow, "now", lambda: clock)
    monkeypatch.setattr(retention, "now", lambda: clock)
    assert workflow.score_worker(batch).is_dir()
    clock = cutoff
    with pytest.raises(ValueError, match="binding deletion deadline"):
        workflow.retention_review(batch, ask=lambda _: "REUSE cannot extend the cutoff")
    with pytest.raises(ValueError, match="binding deletion deadline"):
        workflow.score_worker(batch)


def test_worksheet_defaults_to_explicit_unresolved(tmp_path):
    inputs = iter([""] * 9 + ["CONFIRM"])
    label = adjudicate(tmp_path, ask=lambda _: next(inputs), display=lambda _: None)["label"]
    assert label["qualification"] is None and not label["technology_adjudicated"]
    assert (tmp_path / "review.txt").is_file()


@pytest.mark.parametrize(
    "retention", [dict(retention_days=1), dict(retention_days=None, retention_review_days=365)]
)
def test_bound_native_bytes_replay_both_datasets(tmp_path, monkeypatch, boundary_setup, retention):
    root, case = tmp_path, "synthetic"
    for folder in ("wma", "reference", "scoring"):
        mkdir(root / folder)
    mkdir(root / "wma" / case)
    mkdir(root / "reference" / case)
    case_dir = root / "wma" / case
    ca, trusted, _ = certificate_fixture(case_dir, hostname=HOST)
    monkeypatch.setattr(
        evaluation_replay, "trust_bundle", lambda: (ca, "synthetic", digest(ca)["sha256"])
    )
    if "retention_review_days" in retention:
        monkeypatch.setattr(evaluation_collection, "RETENTION_POLICY_ACCEPTED", True)
    plan, approval, _output = documents(case_dir, **retention)
    fake_resolvers(monkeypatch, BoundedResolver())
    with Boundary(
        [Wire(page(HTML)), Wire(page(status=204), context=trusted), Wire(context=trusted)], ca
    ):
        result = evaluation_collection.collect(plan, approval, allow_network=True)
    assert result is not None
    data = workflow.admit(plan, approval)
    later = now() + timedelta(days=730)
    if result.delete_by is None:
        assert result.review_by is not None
        assert workflow.admit(plan, approval, now=later) == data
    else:
        assert result.review_by is None
        with pytest.raises(ValueError, match="retention window invalid"):
            workflow.admit(plan, approval, now=later)
    data["captured_at"] = now().isoformat()
    support = dict(
        origin=f"http://{HOST}",
        hop=0,
        peer="8.8.8.8",
        observed_at=now().isoformat(),
        sha256=sha256(HTML).hexdigest(),
    )
    frozen = unresolved_review()
    frozen.update(
        family="synthetic-family",
        strata={"D02": "cms", "D03": "informational"},
        roots=[support],
        support=support,
        statuses=[dict(support, status=200)],
    )
    frozen["label"].update(
        technology=["wordpress"], technology_adjudicated=True, qualification="CANDIDATE"
    )
    write(root / "reference" / case / "labels.json", frozen)
    results = binding.bind(root, {case: data}, regression_sha256=sha256(b"development").hexdigest())
    binding.score_bound(root, results)
    for dataset in results:
        assert results[dataset]["status"] == "bound"
        report = load(root / "scoring" / dataset / "report.json")
        assert report["prediction_mode"] == "verified_artifacts"
        assert not report["minimum_met"]
        if dataset == "D02":
            assert report["technology_micro"]["tp"] == 1
        else:
            assert report["qualification_agreement"] == 1


def test_worker_deadline_kills_synthetic_process_and_records_start(tmp_path):
    start = now()
    pid = tmp_path / "child"
    program = (
        "from pathlib import Path; import os,time; "
        f"Path({str(pid)!r}).write_text(str(os.getpid())); time.sleep(20)"
    )
    with ProcessSupervisor(tmp_path) as control:
        assert (
            control.worker(
                "reference",
                [sys.executable, "-c", program],
                (start - timedelta(seconds=1), start + timedelta(seconds=5)),
                0.4,
                lambda: False,
            )
            is Outcome.STOP
        )
        assert control.child is not None
        child = control.child
        control.terminate()
    assert child.returncode is not None and not (tmp_path / "reference-exit.json").exists()


@pytest.mark.usefixtures("accepted_guided")
def test_wma_stop_preserves_reference_seal_and_cancels_the_queue(batch, monkeypatch):
    events = []
    monkeypatch.setattr(workflow, "sleep", lambda _: None)
    monkeypatch.setattr(workflow, "adjudicate", lambda *_: unresolved_review())

    def simulate(_root, _supervisor, case, lane, _command):
        events.append((case, lane))
        if lane == "wma":
            raise ValueError("synthetic native access stop")

    monkeypatch.setattr(workflow, "worker", simulate)
    choice = iter([*answers(batch, confirm=True), ""])
    assert not workflow.guided_run(batch, ask=lambda _: next(choice), display=lambda _: None)
    assert events == [
        ("case-00", "reference"),
        ("case-01", "reference"),
        ("case-02", "reference"),
        ("case-00", "wma"),
    ]
    workflow.check_seal(batch, load(batch / "control/approval.json"))
    assert not list((batch / "control").glob("case-01/wma-approval.json"))


def test_duplicate_reference_capture_needs_independent_family_adjudication():
    reviews = dict(
        a=dict(family="different-family-1", roots=[dict(sha256="same")]),
        b=dict(family="different-family-2", roots=[dict(sha256="same")]),
        c=dict(family="different-family-3", roots=[]),
    )
    assert workflow.duplicate_cases(reviews) == ["a", "b"]


@pytest.mark.usefixtures("accepted_guided")
def test_expired_review_cannot_write_approval_or_attempt(batch, monkeypatch):
    expired_at = now() + timedelta(days=2)
    monkeypatch.setattr(workflow, "now", lambda: expired_at)
    choice = answers(batch, confirm=True)
    with pytest.raises(ValueError, match="window expired"):
        workflow.guided_run(batch, ask=lambda _: next(choice), display=lambda _: None)
    assert not (batch / "control/approval.json").exists()
    assert not (batch / "control/attempt.json").exists()


def rehash_plan(batch):
    control = batch / "control"
    path = control / "case-00/wma-plan.json"
    plan = load(path)
    plan["connections"] -= 1
    raw = json.dumps(plan).encode()
    path.write_bytes(raw)
    scope_path = control / "scope.json"
    edited = load(scope_path)
    edited["cases"]["case-00"]["wma"] = digest(raw)
    scope_path.write_text(json.dumps(edited))


@pytest.mark.usefixtures("accepted_guided")
def test_changed_displayed_scope_never_issues_approval(batch):
    choice = answers(batch, confirm=True)

    def answer(prompt):
        if prompt.startswith("Type APPROVE"):
            rehash_plan(batch)
        return next(choice)

    with pytest.raises(ValueError, match="approved scope changed"):
        workflow.guided_run(batch, ask=answer, display=lambda _: None)
    assert not (batch / "control/approval.json").exists()
    assert not (batch / "control/attempt.json").exists()


@pytest.mark.usefixtures("accepted_guided")
def test_rehashed_plan_after_freeze_never_issues_wma_approval(batch, monkeypatch):
    seen = []
    original = workflow.issue_wma

    def changed(root, case, approval):
        rehash_plan(root)
        return original(root, case, approval)

    monkeypatch.setattr(workflow, "issue_wma", changed)
    monkeypatch.setattr(workflow, "worker", lambda *args: seen.append(args[3]))
    monkeypatch.setattr(workflow, "adjudicate", lambda *_: unresolved_review())
    monkeypatch.setattr(workflow, "sleep", lambda _: None)
    choice = iter([*answers(batch, confirm=True), ""])
    assert not workflow.guided_run(batch, ask=lambda _: next(choice), display=lambda _: None)
    assert seen == ["reference"] * 3
    assert not list((batch / "control").glob("*/wma-approval.json"))
    assert load(batch / "control/stop.json")["reason"] == "approved scope changed"


@pytest.mark.usefixtures("accepted_guided")
def test_ordinary_operator_identity_is_required(batch, monkeypatch):
    monkeypatch.setattr(pwd, "getpwuid", lambda _: SimpleNamespace(pw_name="other"))
    with pytest.raises(ValueError, match="designated project operator"):
        workflow.guided_run(batch)
    assert not (batch / "control/approval.json").exists()


@pytest.mark.parametrize("kind", ["match", "missing", "different-peer"])
def test_reference_status_denominator(kind):
    origin, timestamp = "https://example.com", now().isoformat()
    ref = unresolved_review()
    ref["statuses"] = [
        dict(origin=origin, observed_at=timestamp, hop=0, peer="8.8.8.8", status=200)
    ]
    native = {
        "data": {
            "probes": [
                {
                    "initial_origin": origin,
                    "hops": [
                        dict(
                            origin=origin,
                            observed_at=timestamp,
                            hop_id="h1",
                            tls_verified=True,
                            peer=dict(peer_ip="8.8.4.4" if kind == "different-peer" else "8.8.8.8"),
                        )
                    ],
                }
            ]
        },
        "evidence": []
        if kind == "missing"
        else [dict(attribute="http.status_code", details=dict(hop_id="h1"))],
    }
    label, _, counts = binding.reconcile(ref, native)
    assert counts["selected"] == 1
    label = Label.model_validate_json(json.dumps(label))
    prediction = Prediction(
        input_sha256="a" * 64,
        facts={"T03:http.status_code.1": 200},
        completed=frozenset({"T03:http.status_code.1"}),
        technology=frozenset(),
        qualification=None,
        decisive=0,
        referenced=0,
        unknown=0,
    )
    report = score("M08-D02", {"fixture": (label, prediction)})
    if kind == "match":
        assert counts["comparable"] == 1 and not report["discrepancies"]
    elif kind == "missing":
        assert counts["comparable"] == counts["missing_mapping"] == 1
        assert report["discrepancies"][0]["missing"] is True
    else:
        assert counts["noncomparable"] == 1 and not label.facts and label.unobservable


@pytest.mark.usefixtures("accepted_guided")
@pytest.mark.parametrize(
    ("failure", "continues"),
    [
        ("alias", True),
        ("all_excluded", True),
        ("all_excluded_tamper", False),
        ("all_excluded_missing", False),
        ("all_excluded_frozen_tamper", False),
        ("mixed_post_wma_tamper", False),
        ("tcp_connect", True),
        ("tls_handshake", True),
        ("http_headers", True),
        ("dns", False),
        ("shared_peer", False),
        ("short_timeout", False),
        ("unknown", False),
        ("security", False),
        ("budget", False),
        ("integrity", False),
        ("disposition_integrity", False),
        ("cancellation", False),
    ],
)
def test_verified_exclusion_controls_continuation(batch, monkeypatch, failure, continues):
    historical = batch.parent / "input"
    historical.mkdir()
    (historical / "construction-lubuskie.json").write_bytes(b"synthetic")
    monkeypatch.setattr(workflow, "REPO", batch.parent)
    monkeypatch.setattr(workflow, "adjudicate", lambda *_: unresolved_review())
    monkeypatch.setattr(workflow, "wma_worker", lambda *_: None)
    monkeypatch.setattr(workflow, "run", lambda *_args, **_kw: SimpleNamespace(returncode=0))
    events = []
    failed = "case-01"
    all_excluded = failure.startswith("all_excluded")
    final_exclusion = batch / "control/case-02/reference-exclusion.json"

    def alter_final_exclusion():
        disposition = load(final_exclusion)
        disposition["reason"] = "operation_timeout"
        write(final_exclusion, disposition, replace=True)

    def pace(_seconds):
        marker = batch / "control" / failed / "reference-exclusion.json"
        if failure == "disposition_integrity" and marker.exists():
            disposition = load(marker)
            disposition["reason"] = "alias_outside_scope"
            write(marker, disposition, replace=True)
        if final_exclusion.exists():
            if failure == "all_excluded_tamper":
                alter_final_exclusion()
            elif failure == "all_excluded_missing":
                final_exclusion.unlink()

    monkeypatch.setattr(workflow, "sleep", pace)

    def write_and_tamper(path, value):
        result = write(path, value)
        if path.name == "reference-pin.json":
            alter_final_exclusion()
        return result

    if failure == "all_excluded_frozen_tamper":
        monkeypatch.setattr(workflow, "write", write_and_tamper)

    def observe(session):
        case = session.plan["case_id"]
        initial = session.plan["initial_hostname"]
        if case == "case-00" and failure == "shared_peer":
            session.keep("tls", dict(origin=f"https://{initial}", peer="8.8.8.8", verified=True))
        if case != failed and not all_excluded:
            return
        if failure == "unknown":
            raise TimeoutError
        if failure == "security":
            raise Stop("peer mismatch or scope")
        if failure == "budget":
            raise Stop("response budget")
        if failure == "cancellation":
            with ProcessSupervisor(batch / "control") as control:
                control.request_cancel()
            raise Stop("lane stopped")
        if failure in {"alias", "mixed_post_wma_tamper"} or all_excluded:
            query = dns.message.make_query(initial + ".", "A")
            reply = dns.message.make_response(query)
            alias = f"{case}.edge.example.net."
            reply.answer.append(dns.rrset.from_text(initial + ".", 60, "IN", "CNAME", alias))
            reply.answer.append(dns.rrset.from_text(alias, 60, "IN", "A", "8.8.8.8"))
            session.keep("dns", dict(question=[initial + ".", "A"]), reply.to_wire())
            raise AliasOutsideScope({alias})
        session.keep("tls", dict(origin=f"https://{initial}", peer="1.1.1.1", verified=True))
        other = next(host for host in session.hosts if host != initial)
        phase = failure if failure in {"tls_handshake", "http_headers", "dns"} else "tcp_connect"
        with operation(
            phase,
            timeout=1 if failure == "short_timeout" else 5,
            origin=f"https://{other}",
            peer="8.8.8.8",
            proof_expiry=session.clock() + 60,
        ):
            raise TimeoutError

    def process(self, lane, command, _window, _seconds, _cancelled):
        case = self.path.name
        events.append((case, lane))
        self.record(f"{lane}-start.json", lane=lane)
        if lane == "wma":
            seal = workflow.check_seal(batch, load(batch / "control/approval.json"))
            assert set(seal["dispositions"]) == {"case-00", failed, "case-02"}
            assert seal["dispositions"][failed]["status"] == "excluded"
            assert seal["dispositions"][case]["status"] == "eligible"
            self.record(f"{lane}-exit.json", lane=lane, exit_code=0)
            if failure == "mixed_post_wma_tamper" and case == "case-02":
                path = batch / "reference" / case / "labels.json"
                labels = load(path)
                labels["family"] = "changed-after-wma"
                write(path, labels, replace=True)
            return Outcome.CLEAN
        assert command[-1] == case
        try:
            workflow.reference_worker(batch, case)
        except (Stop, TimeoutError) as error:
            if failure == "integrity":
                (batch / "reference" / case / "0001.json").write_text("{}")
            self.record(
                f"{lane}-exit.json", lane=lane, exit_code=3 if isinstance(error, Stop) else 1
            )
            return Outcome.STOP
        self.record(f"{lane}-exit.json", lane=lane, exit_code=0)
        return Outcome.CLEAN

    monkeypatch.setattr(workflow, "observe", observe)
    monkeypatch.setattr(ProcessSupervisor, "worker", process)
    prompts = iter([*answers(batch, confirm=True), "" if continues else "REUSE synthetic basis"])
    assert (
        workflow.guided_run(batch, ask=lambda _: next(prompts), display=lambda _: None) is continues
    )
    assert (batch / "control/attempt.json").is_file()
    assert (batch / "control/approval.json").is_file()
    if not all_excluded:
        assert (batch / "reference/case-00/summary.json").is_file()
    assert not (batch / f"control/{failed}/wma-approval.json").exists()
    diagnostic = load(batch / f"control/{failed}/reference-failure.json")
    report = read(batch / "discrepancy-review.txt").decode()
    assert "Selected: 3." in report
    if all_excluded:
        assert events == [(case, "reference") for case in ("case-00", failed, "case-02")]
        assert not list((batch / "control").glob("*/wma-approval.json"))
        assert not (batch / "control/initial-score.json").exists()
        if continues:
            seal = workflow.check_seal(batch, load(batch / "control/approval.json"))
            assert all(item["status"] == "excluded" for item in seal["dispositions"].values())
            assert "Scored: 0" in report
        else:
            assert (batch / "control/reference-seal.json").exists() == (
                failure == "all_excluded_frozen_tamper"
            )
    elif failure == "mixed_post_wma_tamper":
        assert events[-2:] == [("case-00", "wma"), ("case-02", "wma")]
        assert load(batch / "control/stop.json")["reason"] == "reference seal changed"
    elif continues:
        reason, phase = (
            ("alias_outside_scope", "dns") if failure == "alias" else ("operation_timeout", failure)
        )
        assert diagnostic["detail"]["stage"] == phase
        assert events == [
            ("case-00", "reference"),
            (failed, "reference"),
            ("case-02", "reference"),
            ("case-00", "wma"),
            ("case-02", "wma"),
        ]
        for dataset in load(batch / "control/artifact-binding.json")["datasets"].values():
            assert dataset["selected"] == 3
            assert set(dataset["outside_scorer"]) == {"case-00", failed, "case-02"}
            assert dataset["exclusions"] == {failed: f"{reason} ({phase})"}
        assert f"reference excluded ({reason}" in report
    else:
        assert events == [("case-00", "reference"), (failed, "reference")]
        assert (batch / "control/stop.json").is_file()
        assert not (batch / "control/reference-seal.json").exists()
        assert "case-02: reference not run; WMA not run" in report
        if failure == "disposition_integrity":
            assert load(batch / "control/stop.json")["reason"] == "reference exclusion changed"
    if not continues:
        control = batch / "control"
        stop = load(control / "stop.json")
        assert stop["state"] == "stopped"
        assert load(control / "measurement.json")["disposition"] == stop["reason"]
        assert not (control / "artifact-binding.json").exists()
        assert not (control / "initial-score.json").exists()
        assert not (control / "retention-decision.json").exists()
