"""Offline recovery, evaluation, source maintenance and restricted pilot regressions."""

import json
from concurrent.futures import CancelledError
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from discovery_cases import HOST, ONLINE_FIXTURE, page, redirect
from test_discovery import audit, fake_resolvers, index, source
from web_smoke import Boundary, Clock, Resolver, Wire, certificate_fixture

from website_modernization.cli import main
from website_modernization.discovery import workflow
from website_modernization.discovery.replay import replay
from website_modernization.evaluation import Label, Prediction, score
from website_modernization.models.dns import query_plan
from website_modernization.models.http import HTTPRequest
from website_modernization.models.tool import ToolRequest
from website_modernization.network.budget import Budget
from website_modernization.network.pilot import PilotStop, active
from website_modernization.network.policy import address_disposition
from website_modernization.pilot import Plan, Session
from website_modernization.tools.domain_validator import DomainValidator
from website_modernization.tools.http_checker import HTTPChecker


@pytest.mark.parametrize("fault", ["transient", "permanent", "oversize", "validation"])
def test_t14_t15_t17_candidate_publication(tmp_path, monkeypatch, fault):
    original = workflow.candidate_report
    ids = []

    def build(report, qualification, candidate_id):
        ids.append(candidate_id)
        if fault == "transient" and len(ids) == 1 or fault == "permanent":
            raise ValueError("synthetic private failure")
        candidate = original(report, qualification, candidate_id)
        if fault == "validation":
            return candidate.model_copy(update={"hostname": "different.example.pl"})
        return candidate

    monkeypatch.setattr(workflow, "candidate_report", build)
    if fault == "oversize":
        serialize = workflow.serialize

        def oversized(model):
            if isinstance(model, workflow.CandidateReport):
                return b"x" * (workflow.REPORT_CAP + 1)
            return serialize(model)

        monkeypatch.setattr(workflow, "serialize", oversized)

    resolver = Resolver()
    fake_resolvers(monkeypatch, resolver)
    ca, trusted, _ = certificate_fixture(tmp_path, hostname=HOST)
    wires = [
        Wire(page()),
        Wire(connect_error=ConnectionRefusedError()),
        Wire(context=trusted),
        Wire(page(status=503)),
        Wire(connect_error=ConnectionRefusedError()),
        Wire(connect_error=ConnectionRefusedError()),
    ]
    with Boundary(wires, ca) as boundary:
        batch = workflow.discover(
            source(tmp_path, [HOST], [HOST, "other.example.pl"]),
            tmp_path / "out",
            ONLINE_FIXTURE,
        )
    assert not boundary.queue
    assert len(ids) == 2 and ids[0] == ids[1]
    report = audit(tmp_path, batch)
    again = replay(tmp_path / "out" / str(batch.run_id), report.audit_id)
    assert again.status == "CANDIDATE"
    assert (batch.unique_valid, batch.candidate_numerator, batch.candidate_rate) == (2, 1, 0.5)
    assert audit(tmp_path, batch, 1).slots[2].state == "executed"
    assert index(tmp_path, batch)[1].audit_id == report.audit_id
    failed = int(fault != "transient")
    assert batch.candidate_publication_failed == failed
    assert len(batch.candidates) == 1 - failed
    assert [group.candidate_publication_failed for group in batch.groups] == [failed, failed]
    assert report.candidate_publication == ("failed" if failed else "published")
    if failed:
        reason = "candidate_size_limit" if fault == "oversize" else "candidate_construction_failed"
        assert reason in report.processing_issues and batch.state == "partial"


@pytest.mark.parametrize("version", ["1.0", "1.1", "9.0", None])
def test_t18_explicit_incompatibility(tmp_path, version):
    run = tmp_path / str(uuid4())
    run.mkdir(mode=0o700)
    path = run / "run.json"
    path.write_text(json.dumps({"schema_version": version}))
    path.chmod(0o600)
    with pytest.raises(ValueError, match="Unsupported discovery schema"):
        replay(run, uuid4())


@pytest.mark.parametrize(
    ("target", "domain"),
    [
        ("tenant.org.bd", "tenant.org.bd"),
        ("tenant.com.kh", "tenant.com.kh"),
        ("tenant.bank.in", "bank.in"),
        ("żółć.pl", "xn--kda4b0koi.pl"),
        ("tenant.foo.ck", "tenant.foo.ck"),
        ("tenant.www.ck", "www.ck"),
        ("tenant.blogspot.com", "blogspot.com"),
    ],
)
def test_t09_retained_psl_identity(target, domain):
    result = DomainValidator().execute(
        ToolRequest(target=target, timeout=5.0, policy_version="1.0", config_version="1.0")
    )
    assert result.data.registrable_domain == domain


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("100.63.255.255", "permitted"),
        ("100.64.0.0", "prohibited"),
        ("100.127.255.255", "prohibited"),
        ("100.128.0.0", "permitted"),
        ("168.63.129.16", "prohibited"),
        ("192.0.0.9", "prohibited"),
        ("192.0.0.10", "prohibited"),
        ("192.88.99.2", "prohibited"),
        ("::ffff:8.8.8.8", "prohibited"),
        ("64:ff9b::808:808", "prohibited"),
        ("100:0:0:1::1", "prohibited"),
        ("2001:20::1", "prohibited"),
        ("2001:30::1", "prohibited"),
        ("2002::1", "prohibited"),
        ("3fff:fff::1", "prohibited"),
        ("5f00::1", "prohibited"),
        ("2606:4700::1111", "permitted"),
    ],
)
def test_t12_address_boundaries(value, expected):
    assert address_disposition(value) == expected


def plan_document(**overrides):
    now = datetime.now(UTC)
    return {
        "schema_version": "1.1",
        "revision": "0" * 40,
        "implementation_sha256": "0" * 64,
        "purpose_ref": "synthetic",
        "terms_ref": "synthetic",
        "reference_ref": "synthetic",
        "retention_days": 1,
        "starts_at": (now - timedelta(minutes=1)).isoformat(),
        "expires_at": (now + timedelta(minutes=20)).isoformat(),
        "resolver": {"address": "9.9.9.9"},
        "websites": [HOST],
        "hosts": [HOST],
        "protocols": "http_and_https",
        "questions": query_plan(HOST, "example.pl"),
        **overrides,
    }


def session(**overrides):
    plan = Plan.model_validate_json(json.dumps(plan_document(**overrides)))
    clock = Clock()
    events = []
    return Session(
        plan,
        Budget.start(plan.seconds, clock),
        lambda: datetime.now(UTC),
        clock.advance,
        events.append,
    ), events


def test_t22_dry_run_and_explicit_gate(tmp_path, capsys):
    path = tmp_path / "plan"
    path.write_text(json.dumps(plan_document()))
    assert main(["verify-plan", "--plan", str(path)]) == 0
    assert "transactions=0" in capsys.readouterr().out
    with pytest.raises(SystemExit) as exc:
        main(["verify-plan", "--plan", str(path), "--allow-network"])
    assert exc.value.code == 2


@pytest.mark.parametrize(
    "overrides",
    [
        {"hosts": []},
        {"hosts": [HOST, HOST]},
        {"questions": [[HOST, "A"]]},
        {"questions": [["x.local.", "A"]]},
        {"resolver": {"address": "127.0.0.1"}},
        {"seconds": 901},
        {"connections": 61},
        {"transactions": 201},
    ],
)
def test_t22_plan_rejected(overrides):
    with pytest.raises(ValueError):
        session(**overrides)


@pytest.mark.parametrize(
    ("wire", "reason"),
    [
        (redirect("https://outside.example.com/"), "destination_outside_scope"),
        (redirect(f"https://{HOST}/private"), "http_path_outside_scope"),
        (page(status=401), "access_restricted"),
        (page(status=403), "access_restricted"),
        (page(status=429), "access_restricted"),
    ],
)
def test_t23_t24_redirect_and_access_stop(wire, reason):
    pilot, events = session()
    token = active.set(pilot)
    try:
        resolver = Resolver()
        with Boundary([Wire(wire)]), pytest.raises(PilotStop, match=reason):
            HTTPChecker(resolver=resolver).execute(
                HTTPRequest(target=HOST, resolver=pilot.plan.resolver, allow_network=True)
            )
    finally:
        active.reset(token)
    assert pilot.connection_attempts == 1
    assert len(resolver.calls) == 2
    assert events[0]["attempt"] == 1


def test_t24_pacing_and_budgets():
    pilot, _ = session(transactions=2, connections=2, seconds=3)
    pilot.website()
    pilot.website()
    assert pilot.deadline.remaining() == 2
    for tcp in (False, True):
        pilot.dns(f"{HOST}.", "A", pilot.plan.resolver, pilot.deadline, tcp)
    with pytest.raises(PilotStop, match="dns_budget"):
        pilot.dns(f"{HOST}.", "A", pilot.plan.resolver, pilot.deadline, False)
    with pytest.raises(PilotStop, match="alias_outside_scope"):
        pilot.alias("external.example.pl.", "A")
    pilot.connect("8.8.8.8", 80, pilot.deadline)
    with pytest.raises(PilotStop, match="pacing_budget"):
        pilot.connect("8.8.8.8", 80, pilot.deadline)


def test_t16_candidate_cancel_and_storage_are_fatal(tmp_path, monkeypatch):
    resolver = Resolver()
    fake_resolvers(monkeypatch, resolver)
    ca, trusted, _ = certificate_fixture(tmp_path, hostname=HOST)
    for fault in (CancelledError, OSError):

        def fail(*args, **kwargs):
            raise fault("synthetic")

        with monkeypatch.context() as patch:
            if fault is CancelledError:
                patch.setattr(workflow, "candidate_report", fail)
            else:
                write = workflow.Store.write

                def storage(self, kind, *args, **kwargs):
                    if kind == "candidates":
                        fail()
                    return write(self, kind, *args, **kwargs)

                patch.setattr(workflow.Store, "write", storage)
            destination = tmp_path / fault.__name__
            wires = [
                Wire(page()),
                Wire(connect_error=ConnectionRefusedError()),
                Wire(context=trusted),
            ]
            with Boundary(wires, ca), pytest.raises(fault):
                workflow.discover(
                    source(tmp_path, [HOST, "other.example.pl"]), destination, ONLINE_FIXTURE
                )
            manifest = next(destination.glob("*/run.json"))
            assert json.loads(manifest.read_bytes())["batch"] is None


def test_t04_t06_t07_metric_denominators():
    label = Label(
        reference="synthetic",
        rationale="Unobservable technology and one missing fact.",
        facts={"T02:mx": True, "T03:status": 200},
        unobservable=frozenset({"T04:revocation"}),
        eligible=frozenset({"T02:mx", "T03:status"}),
        technology=frozenset({"cms"}),
        technology_unobservable=frozenset({"backend"}),
        qualification=None,
    )
    prediction = Prediction(
        input_sha256="a" * 64,
        facts={"T03:status": 200},
        completed=frozenset({"T03:status"}),
        technology=frozenset({"backend", "other"}),
        qualification=None,
        decisive=2,
        referenced=1,
        unknown=3,
    )
    result = score("M08-D02", {"fixture": (label, prediction)})
    assert result["facts_micro"]["accuracy"] == result["facts_micro"]["coverage"] == 0.5
    assert result["technology_micro"]["precision"] == result["technology_micro"]["recall"] == 0
    assert result["evidence"]["completeness"] == 0.5
    assert len(result["discrepancies"]) == 3


def test_t24_resolver_counts_wire_udp_and_tcp_fallback(monkeypatch):
    import socket

    import dns.flags
    import dns.message
    import dns.query

    from website_modernization.models.dns import RecordType
    from website_modernization.network import resolver

    pilot, events = session(transactions=2)
    sent = []

    class WireDNS:
        family = socket.AF_INET

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def settimeout(self, timeout):
            assert timeout > 0

        def sendto(self, data, endpoint):
            sent.append(("udp", endpoint))
            return len(data)

        def connect(self, endpoint):
            sent.append(("tcp", endpoint))

    def udp(query, address, *, sock, port, **_):
        sock.sendto(query.to_wire(), (address, port))
        response = dns.message.make_response(query)
        response.flags |= dns.flags.TC
        return response

    def tcp(query, address, **_):
        return dns.message.make_response(query)

    monkeypatch.setattr(resolver, "socket", lambda *_: WireDNS())
    monkeypatch.setattr(dns.query, "udp", udp)
    monkeypatch.setattr(dns.query, "tcp", tcp)
    token = active.set(pilot)
    try:
        adapter = resolver.DnspythonResolver()
        question = resolver.Question(uuid4(), f"{HOST}.", RecordType.A)
        adapter.query(question, pilot.plan.resolver, pilot.deadline, allow_network=True)
        with pytest.raises(PilotStop, match="dns_budget"):
            adapter.query(question, pilot.plan.resolver, pilot.deadline, allow_network=True)
    finally:
        active.reset(token)
    assert sent == [("udp", ("9.9.9.9", 53)), ("tcp", ("9.9.9.9", 53))]
    assert [event["tcp"] for event in events if "tcp" in event] == [False, True]


def test_t25_approval_revision_and_evidence_permissions(tmp_path, monkeypatch):
    from website_modernization import pilot

    monkeypatch.setattr(pilot, "implementation_sha256", lambda: "0" * 64)
    from hashlib import sha256

    plan_path = tmp_path / "plan.json"
    plan_path.write_text(json.dumps(plan_document()))
    approval_path = tmp_path / "approval.json"
    approval = pilot.Approval(
        plan_sha256="b" * 64, revision="0" * 40, authorization_id="synthetic", reviewer="fixture"
    )
    approval_path.write_text(approval.model_dump_json())
    approval_path.chmod(0o600)
    with pytest.raises(ValueError, match="Approval"):
        pilot.execute(plan_path, approval_path, tmp_path)
    approval_path.write_text(
        approval.model_copy(
            update={"plan_sha256": sha256(plan_path.read_bytes()).hexdigest()}
        ).model_dump_json()
    )

    def simulate(session, host):
        session.status(429)

    monkeypatch.setattr(pilot, "_observe", simulate)
    tmp_path.chmod(0o700)
    assert pilot.execute(plan_path, approval_path, tmp_path) == "access_restricted"
    journal = tmp_path / "pilot.jsonl"
    assert journal.stat().st_mode & 0o777 == 0o600
    initial, registry, status, finished = (
        json.loads(line) for line in journal.read_text().splitlines()
    )
    assert initial["approval"] == "synthetic" and status["access_status"] == 429
    assert registry["reason"] == "live_registry_prohibited"
    assert finished["dns"] == finished["connections"] == 0
    with pytest.raises(FileExistsError):
        pilot.execute(plan_path, approval_path, tmp_path)


def test_t03_t07_frozen_private_bundle(tmp_path):
    from hashlib import sha256

    from website_modernization.evaluation import assess

    tmp_path.chmod(0o700)
    now = datetime.now(UTC).isoformat()

    def write(name, raw):
        path = tmp_path / name
        path.write_bytes(raw)
        path.chmod(0o600)
        return {"name": name, "bytes": len(raw), "sha256": sha256(raw).hexdigest()}

    inputs = []
    predictions = {}
    label = write(
        "label",
        json.dumps(
            {
                "reference": "synthetic",
                "rationale": "Synthetic metric plumbing fixture",
                "facts": {},
                "unobservable": [],
                "eligible": [],
                "technology": [],
                "technology_unobservable": [],
                "qualification": None,
            }
        ).encode(),
    )
    for i in range(40):
        artifact = write(f"input-{i}", f"synthetic {i}".encode())
        case_id = f"synthetic-{i}"
        inputs.append(
            {
                "case_id": case_id,
                "stratum": "synthetic",
                "source_family": "fixture",
                "rights_ref": "fixture",
                "captured_at": now,
                "input": artifact,
                "label": label,
            }
        )
        predictions[case_id] = {
            "input_sha256": artifact["sha256"],
            "facts": {},
            "completed": [],
            "technology": [],
            "qualification": None,
            "decisive": 0,
            "referenced": 0,
            "unknown": 0,
        }
    manifest = write(
        "manifest.json",
        json.dumps(
            {
                "dataset": "M08-D02",
                "version": "fixture",
                "frozen_at": now,
                "reviewer": "fixture",
                "policy_pins": "b" * 64,
                "regression_input_hashes": ["c" * 64],
                "regression_families": ["development"],
                "cases": inputs,
            }
        ).encode(),
    )
    write(
        "predictions.json",
        json.dumps(
            {
                "manifest_sha256": manifest["sha256"],
                "policy_pins": "b" * 64,
                "cases": predictions,
            }
        ).encode(),
    )
    result = assess(tmp_path, manifest["sha256"])
    assert result["case_count"] == 40
    assert result["facts_micro"]["accuracy"] is None
    with pytest.raises(ValueError, match="freeze digest"):
        assess(tmp_path, "e" * 64)
    write("input-39", b"modified")
    with pytest.raises(ValueError, match="integrity"):
        assess(tmp_path, manifest["sha256"])
