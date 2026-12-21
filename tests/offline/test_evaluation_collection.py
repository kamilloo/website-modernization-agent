"""Guarded synthetic end-to-end coverage of ordinary evaluation collection."""

import json
import os
import shutil
import stat
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from threading import Barrier

import dns.message
import dns.rrset
import pytest
from discovery_cases import HOST, page, redirect
from test_discovery import fake_resolvers
from test_m08 import plan_document
from test_m08_corrections import dump
from web_smoke import Bio, Boundary, Clock, Resolver, Wire, certificate_fixture

from website_modernization import evaluation_collection as collection
from website_modernization import evaluation_replay
from website_modernization.discovery import workflow
from website_modernization.discovery.store import Store
from website_modernization.models.dns import RecordType
from website_modernization.network import resolver as dns_resolver
from website_modernization.network.budget import Budget
from website_modernization.network.pilot import PilotStop, active


def documents(tmp_path, **overrides):
    output = tmp_path / "intake"
    output.mkdir(mode=0o700)
    ledger = tmp_path / "ledger"
    ledger.mkdir(mode=0o700)
    ledger_info = ledger.stat()
    document = plan_document(
        purpose=collection.PURPOSE,
        market="PL",
        case_id="synthetic",
        output=str(output),
        approval_ledger=str(ledger),
        implementation_sha256=collection.implementation_sha256(),
        evaluation_policy_pins=collection.policy_pins(),
    )
    document.update(overrides)
    plan = tmp_path / "plan"
    approval = tmp_path / "approval"
    plan_ref = dump(plan, document)
    dump(
        approval,
        {
            "purpose": collection.PURPOSE,
            "plan_sha256": plan_ref["sha256"],
            "revision": document["revision"],
            "authorization_id": "synthetic",
            "reviewer": "synthetic",
            "ledger_device": ledger_info.st_dev,
            "ledger_inode": ledger_info.st_ino,
        },
    )
    return plan, approval, output


def test_review_based_plan_preflights_but_cannot_claim_before_policy_acceptance(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(collection, "RETENTION_POLICY_ACCEPTED", False)
    plan, approval, output = documents(tmp_path, retention_days=None, retention_review_days=365)
    assert collection.collect(plan) is None
    with pytest.raises(ValueError, match="Accept the revised retention policy"):
        collection.collect(plan, approval, allow_network=True)
    assert list(output.iterdir()) == []
    assert list((tmp_path / "ledger").iterdir()) == []


class BoundedResolver(Resolver):
    def __init__(self, address="8.8.8.8"):
        super().__init__()
        self.address = address
        self.transactions = []

    def query(self, question, config, budget, *, allow_network=False):
        restriction = active.get()
        assert restriction is not None
        restriction.dns(question.qname, question.qtype, config, budget, False)
        self.transactions.append(question.qname)
        if question.qtype == RecordType.A:
            self.answers.append([self.address])
        return super().query(question, config, budget, allow_network=allow_network)


@pytest.fixture
def boundary_setup(monkeypatch):
    clock = Clock()
    monkeypatch.setattr(collection, "monotonic", clock)
    monkeypatch.setattr(collection, "sleep", clock.advance)

    def prohibited(*_args, **_kwargs):
        pytest.fail("T05 must never dispatch")

    monkeypatch.setattr(workflow.RegistrationChecker, "execute", prohibited)
    return clock


def test_preflight_has_no_side_effects(tmp_path):
    plan, approval, output = documents(tmp_path)
    assert collection.collect(plan) is None
    with pytest.raises(ValueError, match="opt-in"):
        collection.collect(plan, approval)
    with pytest.raises(ValueError, match="approval"):
        collection.collect(plan, allow_network=True)
    plan.write_bytes(plan.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="pins differ"):
        collection.collect(plan, approval, allow_network=True)
    assert not list(output.iterdir())
    assert not list((tmp_path / "ledger").iterdir())


@pytest.mark.parametrize(
    "overrides",
    [
        {"resolver": {"address": "127.0.0.1"}},
        {"hosts": [HOST, "other.example.pl"]},
        {"questions": []},
        {"evaluation_policy_pins": "1" * 64},
        {"seconds": 601},
        {"connections": 25},
        {"transactions": 121},
        {"application_response_bytes": 24 * 1024 * 1024 + 1},
    ],
)
def test_invalid_plan_fails_closed(tmp_path, overrides):
    plan, _, output = documents(tmp_path, **overrides)
    with pytest.raises(ValueError):
        collection.collect(plan)
    assert not list(output.iterdir())


@pytest.mark.parametrize("private_object", ["plan", "approval", "output"])
def test_permissions_required_before_io(tmp_path, private_object):
    plan, approval, output = documents(tmp_path)
    {"plan": plan, "approval": approval, "output": output}[private_object].chmod(0o755)
    with pytest.raises((ValueError, OSError)):
        collection.collect(plan, approval, allow_network=True)
    assert not list(output.iterdir())


@pytest.mark.parametrize(
    ("response", "reason"),
    [
        (redirect("https://other.example.pl/"), "destination_outside_scope"),
        (redirect(f"https://{HOST}/outside"), "http_path_outside_scope"),
        (page(status=401), "access_restricted"),
        (page(status=403), "access_restricted"),
        (page(status=429), "access_restricted"),
        (page(status=451), "access_restricted"),
    ],
)
def test_first_restricted_hop_stops(tmp_path, monkeypatch, boundary_setup, response, reason):
    plan, approval, output = documents(tmp_path)
    resolver = BoundedResolver()
    fake_resolvers(monkeypatch, resolver)
    with Boundary([Wire(response)]) as sockets, pytest.raises(PilotStop, match=reason):
        collection.collect(plan, approval, allow_network=True)
    assert len(sockets.sockets) == 1
    assert not (output / "receipt.json").exists()
    with pytest.raises(OSError, match="empty private"):
        collection.collect(plan, approval, allow_network=True)
    assert active.get() is None


@pytest.mark.parametrize(
    ("overrides", "reason", "connections"),
    [
        ({"transactions": 1}, "dns_budget", 0),
        ({"application_response_bytes": 65536}, "response_byte_budget", 0),
        ({"connections": 1}, "connection_budget", 1),
        ({"seconds": 1}, "pacing_budget|elapsed_budget", 1),
    ],
)
def test_attempt_budgets_have_no_retry_expansion(
    tmp_path, monkeypatch, boundary_setup, overrides, reason, connections
):
    plan, approval, output = documents(tmp_path, **overrides)
    resolver = BoundedResolver()
    fake_resolvers(monkeypatch, resolver)
    with Boundary([Wire(connect_error=ConnectionRefusedError())] * connections) as sockets:
        with pytest.raises(PilotStop, match=reason):
            collection.collect(plan, approval, allow_network=True)
    assert len(sockets.sockets) == connections
    if reason in {"dns_budget", "response_byte_budget"}:
        assert len(resolver.transactions) == (1 if reason == "dns_budget" else 0)
    assert not (output / "receipt.json").exists()


def test_scope_and_transaction_hooks(tmp_path, boundary_setup):
    plan_path, _, _ = documents(tmp_path, transactions=2)
    plan, _ = collection.load(plan_path, collection.CollectionPlan)
    budget = Budget.start(plan.seconds, boundary_setup)
    session = collection.CollectionSession(
        plan, budget, collection._now, boundary_setup.advance, lambda _event: None
    )
    with pytest.raises(PilotStop, match="dns_outside_scope"):
        session.dns(
            f"{HOST}.", "A", plan.resolver.model_copy(update={"address": "8.8.8.8"}), budget, False
        )
    with pytest.raises(PilotStop, match="alias_outside_scope"):
        session.alias("unexpected.example.pl.", "A")
    with pytest.raises(PilotStop, match="connection_outside_scope"):
        session.connect("8.8.8.8", 8080, budget)
    session.dns(f"{HOST}.", "A", plan.resolver, budget, False)
    session.dns(f"{HOST}.", "A", plan.resolver, budget, True)
    with pytest.raises(PilotStop, match="dns_budget"):
        session.dns(f"{HOST}.", "AAAA", plan.resolver, budget, False)
    assert session.dns_attempts == 2


def test_nonpublic_resolution_never_dials(tmp_path, monkeypatch, boundary_setup):
    plan, approval, output = documents(tmp_path)
    fake_resolvers(monkeypatch, BoundedResolver("127.0.0.1"))
    with Boundary([]) as sockets, pytest.raises(PilotStop, match="destination_authorization"):
        collection.collect(plan, approval, allow_network=True)
    assert not sockets.sockets and not (output / "receipt.json").exists()


@pytest.mark.parametrize(
    ("scenario", "stop"),
    [
        ("public", None),
        ("unapproved", "alias_outside_scope"),
        ("nonpublic", "destination_authorization"),
        ("redirect", "destination_outside_scope"),
    ],
)
def test_collection_dns_only_alias_through_t02_and_web(
    tmp_path, monkeypatch, boundary_setup, scenario, stop
):
    alias = "edge.example.net."
    questions = list(plan_document()["questions"])
    if scenario != "unapproved":
        questions.extend(
            (alias, kind) for kind in (RecordType.A, RecordType.AAAA, RecordType.CNAME)
        )
    ca, trusted, _ = certificate_fixture(tmp_path, hostname=HOST)
    plan, approval, output = documents(tmp_path, questions=questions)
    queried = []

    def respond(request, resolver, budget, *, tcp):
        question = request.question[0]
        name, kind = question.name.to_text(), dns.rdatatype.to_text(question.rdtype)
        assert name != alias
        active.get().dns(name, kind, resolver, budget, tcp)
        queried.append(kind)
        reply = dns.message.make_response(request)
        if name == HOST + "." and kind in {"A", "AAAA", "CNAME"}:
            reply.answer.append(dns.rrset.from_text(name, 60, "IN", "CNAME", alias))
            if kind == "A":
                address = "127.0.0.1" if scenario == "nonpublic" else "8.8.8.8"
                reply.answer.append(dns.rrset.from_text(alias, 60, "IN", "A", address))
            if kind == "AAAA":
                reply.authority.append(
                    dns.rrset.from_text(
                        "example.net.",
                        60,
                        "IN",
                        "SOA",
                        "ns.example.net. hostmaster.example.net. 1 60 60 60 60",
                    )
                )
        return reply

    monkeypatch.setattr(dns_resolver, "_exchange", respond)
    wires = []
    if scenario == "public":
        wires = [Wire(page()), Wire(page(status=204), context=trusted), Wire(context=trusted)]
    if scenario == "redirect":
        wires = [Wire(redirect(f"https://{alias.removesuffix('.')}/"))]
    with Boundary(wires, ca) as sockets:
        if stop:
            with pytest.raises(PilotStop, match=stop):
                collection.collect(plan, approval, allow_network=True)
            assert not (output / "receipt.json").exists()
        else:
            receipt = collection.collect(plan, approval, allow_network=True)
            assert receipt is not None and receipt.connection_attempts == 3
            assert "CNAME" in queried
        assert len(sockets.sockets) == len(wires)
    if scenario == "unapproved":
        assert queried == ["A"]


def test_preflight_expired_window(tmp_path):
    now = datetime.now(UTC)
    plan, approval, output = documents(
        tmp_path,
        starts_at=(now - timedelta(minutes=2)).isoformat(),
        expires_at=(now - timedelta(minutes=1)).isoformat(),
    )
    with pytest.raises(ValueError, match="outside the approved window"):
        collection.collect(plan, approval, allow_network=True)
    assert not list(output.iterdir())


def test_persistence_fault_stops_before_later_tools(tmp_path, monkeypatch, boundary_setup):
    plan, approval, output = documents(tmp_path)
    fake_resolvers(monkeypatch, BoundedResolver())
    original = Store.write

    def write(self, kind, identity, model, tool_id=None, **options):
        if tool_id == "T03":
            raise OSError("synthetic ENOSPC")
        return original(self, kind, identity, model, tool_id, **options)

    monkeypatch.setattr(Store, "write", write)
    ca, trusted, _ = certificate_fixture(tmp_path, hostname=HOST)
    with Boundary([Wire(page()), Wire(page(), context=trusted)], ca) as sockets:
        with pytest.raises(OSError, match="ENOSPC"):
            collection.collect(plan, approval, allow_network=True)
    assert len(sockets.sockets) == 2 and not (output / "receipt.json").exists()
    manifest = next((output / "discovery").glob("*/run.json"))
    assert json.loads(manifest.read_bytes())["batch"] is None
    assert active.get() is None


def _copy_ref(source: Path, destination: Path):
    raw = source.read_bytes()
    destination.write_bytes(raw)
    destination.chmod(0o600)
    return {"name": destination.name, "bytes": len(raw), "sha256": sha256(raw).hexdigest()}


@pytest.mark.parametrize("dataset", ["M08-D02", "M08-D03"])
def test_intake_passes_verified_scorer(tmp_path, monkeypatch, boundary_setup, dataset):
    ca, trusted, _ = certificate_fixture(tmp_path, hostname=HOST)
    monkeypatch.setattr(
        evaluation_replay, "trust_bundle", lambda: (ca, "synthetic", sha256(ca).hexdigest())
    )
    plan, approval, output = documents(tmp_path)
    fake_resolvers(monkeypatch, BoundedResolver())
    html = b'<meta name="generator" content="WordPress 6.7.1">'
    attempts = []

    class TimestampedWire(Wire):
        def connect(self, address):
            attempts.append(boundary_setup())
            super().connect(address)

    wires = [
        TimestampedWire(page(html)),
        TimestampedWire(page(status=204), context=trusted),
        TimestampedWire(context=trusted),
    ]
    with Boundary(wires, ca):
        result = collection.collect(plan, approval, allow_network=True)
    assert result is not None and result.connection_attempts == 3 and result.dns_attempts > 0
    assert attempts == [0, 2, 4]
    assert all(
        path.stat().st_mode & 0o777 == (0o700 if path.is_dir() else 0o600)
        for path in output.rglob("*")
    )
    root = tmp_path / "score"
    root.mkdir(mode=0o700)
    run = output / "discovery" / result.run_id
    audit = json.loads((run / "audits" / f"{result.audit_id}.json").read_bytes())
    assert audit["slots"][4]["state"] == "skipped" and audit["slots"][4]["artifact"] is None
    d02 = dataset == "M08-D02"
    if d02:
        assert result.t03 and result.t06
        capture = _copy_ref(run / "tools" / f"{result.t03.identity}.json", root / "input")
        t06 = _copy_ref(run / "tools" / f"{result.t06.identity}.json", root / "result")
        assert capture["sha256"] == result.t03.sha256
        assert t06["sha256"] == result.t06.sha256
        source = {"kind": "capture", "result": t06}
    else:
        capture = _copy_ref(output / "input.json", root / "input")
        shutil.copytree(run, root / run.name)
        assert capture["sha256"] == result.input_sha256
        source = {
            "kind": "discovery",
            "run_id": result.run_id,
            "audit_id": result.audit_id,
            "manifest_sha256": result.run_manifest_sha256,
        }
    label = dump(
        root / "label",
        {
            "reference": "synthetic",
            "rationale": "Known fixture bytes and root response plan.",
            "facts": {},
            "unobservable": [],
            "eligible": [],
            "technology": ["wordpress"] if d02 else [],
            "technology_unobservable": [],
            "qualification": None if d02 else "CANDIDATE",
        },
    )
    now = datetime.now(UTC).isoformat()
    manifest = dump(
        root / "manifest.json",
        {
            "dataset": dataset,
            "version": "fixture",
            "frozen_at": now,
            "reviewer": "fixture",
            "policy_pins": result.evaluation_policy_pins,
            "regression_input_hashes": ["a" * 64],
            "regression_families": ["development"],
            "cases": [
                {
                    "case_id": "one",
                    "stratum": "fixture",
                    "source_family": "new",
                    "rights_ref": "fixture",
                    "captured_at": now,
                    "input": capture,
                    "label": label,
                    "audit_id": None if d02 else result.audit_id,
                }
            ],
        },
    )
    sources = dump(
        root / "verified-sources.json",
        {
            "manifest_sha256": manifest["sha256"],
            "cases": {"one": source},
        },
    )
    report = evaluation_replay.assess_verified(root, manifest["sha256"], sources["sha256"])
    assert report["prediction_mode"] == "verified_artifacts"
    assert report["denominators"]["evaluable_cases"] == 1
    assert not report["minimum_met"]
    if d02:
        assert report["technology_micro"]["tp"] == 1
        tampered = root / "result"
    else:
        assert report["qualification_agreement"] == 1
        tampered = root / run.name / "run.json"
    tampered.write_bytes(tampered.read_bytes()[:-1] + b" ")
    with pytest.raises(ValueError, match="integrity"):
        evaluation_replay.assess_verified(root, manifest["sha256"], sources["sha256"])


def _replace_intake(output):
    output.rename(output.with_name("prior-intake"))
    output.mkdir(mode=0o700)


@pytest.mark.parametrize("stopped", [False, True])
def test_single_use_survives_recreated_intake_and_copied_approval(
    tmp_path, monkeypatch, boundary_setup, stopped
):
    plan, approval, output = documents(tmp_path)
    fake_resolvers(monkeypatch, BoundedResolver())
    ca, trusted, _ = certificate_fixture(tmp_path, hostname=HOST)
    wires = (
        [Wire(page(status=403))]
        if stopped
        else [Wire(page()), Wire(page(), context=trusted), Wire(context=trusted)]
    )
    with Boundary(wires, ca):
        if stopped:
            with pytest.raises(PilotStop, match="access_restricted"):
                collection.collect(plan, approval, allow_network=True)
        else:
            assert collection.collect(plan, approval, allow_network=True) is not None
    marker = tmp_path / "ledger" / sha256(plan.read_bytes()).hexdigest()
    assert stat.S_IMODE(marker.stat().st_mode) == 0o600
    payload = json.loads(marker.read_bytes())
    assert payload["approval_sha256"] == sha256(approval.read_bytes()).hexdigest()
    assert payload["expires_at"] == json.loads(plan.read_bytes())["expires_at"]
    _replace_intake(output)
    copy = tmp_path / "copied-approval"
    copy.write_bytes(approval.read_bytes() + b"\n")
    copy.chmod(0o600)
    with Boundary([]), pytest.raises(OSError, match="already been consumed"):
        collection.collect(plan, copy, allow_network=True)
    assert not list(output.iterdir())


def test_independently_authorized_ledger_cannot_be_replaced(tmp_path):
    plan, approval, output = documents(tmp_path)
    _replace_intake(tmp_path / "ledger")
    with Boundary([]), pytest.raises(OSError, match="authorized at issuance"):
        collection.collect(plan, approval, allow_network=True)
    assert not list(output.iterdir())


def test_competing_attempts_have_one_durable_winner(tmp_path, monkeypatch):
    plan, approval, output = documents(tmp_path)
    pending = Barrier(2, timeout=10)
    original = collection._consume_approval

    def synchronized(*args):
        pending.wait()
        original(*args)

    def workflow_stop(*args, **kwargs):
        raise PilotStop("synthetic_claimed")

    def attempt():
        try:
            collection.collect(plan, approval, allow_network=True)
        except (PilotStop, OSError) as exc:
            return str(exc)
        pytest.fail("Synthetic workflow must stop")

    monkeypatch.setattr(collection, "_consume_approval", synchronized)
    monkeypatch.setattr(collection, "discover", workflow_stop)
    with Boundary([]), ThreadPoolExecutor(max_workers=2) as workers:
        assert sorted(workers.map(lambda _: attempt(), range(2))) == [
            "Collection plan has already been consumed.",
            "synthetic_claimed",
        ]
    assert len(list((tmp_path / "ledger").iterdir())) == 1
    assert not (output / "receipt.json").exists()


@pytest.mark.parametrize("directory_sync", [False, True])
def test_claim_persistence_failure_prevents_network_and_reuse(
    tmp_path, monkeypatch, directory_sync
):
    plan, approval, output = documents(tmp_path)
    original = os.fsync

    def failed_sync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode) == directory_sync:
            raise OSError("synthetic claim persistence failure")
        original(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", failed_sync)
        with Boundary([]), pytest.raises(OSError, match="claim persistence failure"):
            collection.collect(plan, approval, allow_network=True)
    assert len(list((tmp_path / "ledger").iterdir())) == 1
    assert not list(output.iterdir())
    with Boundary([]), pytest.raises(OSError, match="already been consumed"):
        collection.collect(plan, approval, allow_network=True)


@pytest.mark.parametrize("failure", ["malformed", "read_error", "mismatch"])
@pytest.mark.parametrize("tls", [False, True])
def test_unattested_peer_terminates_session(tmp_path, monkeypatch, boundary_setup, failure, tls):
    plan, approval, output = documents(tmp_path)
    fake_resolvers(monkeypatch, BoundedResolver())
    ca, trusted, _ = certificate_fixture(tmp_path, hostname=HOST)

    def failed_read(_self):
        if failure == "read_error":
            raise OSError("synthetic getpeername failure")
        if failure == "malformed":
            return "8.8.8.8", "443"
        return "8.8.4.4", 443 if tls else 80

    if tls:
        monkeypatch.setattr(Bio, "getpeername", failed_read)
        wires = [Wire(page()), Wire(context=trusted)]
    else:

        class UnverifiedWire(Wire):
            getpeername = failed_read

        wires = [UnverifiedWire()]
    stop = "unexpected_tls_peer" if tls else "unexpected_peer"
    with Boundary(wires, ca) as boundary, pytest.raises(PilotStop, match=stop):
        collection.collect(plan, approval, allow_network=True)
    assert len(boundary.sockets) == (2 if tls else 1)
    assert all(wire.closed for wire in wires)
    assert not wires[-1].writes
    if tls:
        assert wires[-1].tls.closed and not wires[-1].tls.application_data
    manifest = next((output / "discovery").glob("*/run.json"))
    assert json.loads(manifest.read_bytes())["batch"] is None
    assert not (output / "receipt.json").exists()
    assert active.get() is None


def test_tls_close_failure_does_not_mask_peer_stop(tmp_path, monkeypatch, boundary_setup):
    plan, approval, output = documents(tmp_path)
    fake_resolvers(monkeypatch, BoundedResolver())
    ca, trusted, _ = certificate_fixture(tmp_path, hostname=HOST)
    original_exit = Bio.__exit__

    def failed_exit(self, *args):
        original_exit(self, *args)
        raise OSError("synthetic TLS close failure")

    monkeypatch.setattr(Bio, "__exit__", failed_exit)
    wires = [Wire(page()), Wire(context=trusted, wrapped_peer=("8.8.4.4", 443))]
    with Boundary(wires, ca) as boundary, pytest.raises(PilotStop, match="unexpected_tls_peer"):
        collection.collect(plan, approval, allow_network=True)
    assert len(boundary.sockets) == 2 and all(wire.closed for wire in wires)
    assert not wires[-1].tls.application_data
    assert not (output / "receipt.json").exists()


@pytest.mark.parametrize("nested", [False, True])
def test_approval_ledger_requires_canonical_separate_path(tmp_path, nested):
    ledger = str(tmp_path / "intake" / "ledger") if nested else "/" + str(tmp_path / "ledger")
    plan, _, output = documents(tmp_path, approval_ledger=ledger)
    with pytest.raises(ValueError, match="canonical private paths|must be separate"):
        collection.collect(plan)
    assert not list(output.iterdir())
