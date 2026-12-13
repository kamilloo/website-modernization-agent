"""Focused independent M07 review corrections under the offline socket guard."""

import json
from concurrent.futures import CancelledError
from hashlib import sha256
from uuid import uuid4

import pytest
from discovery_cases import HOST, ONLINE_FIXTURE, page, redirect
from test_discovery import audit, fake_resolvers, registry_wire, source
from web_smoke import Boundary, Clock, Resolver, Wire, certificate_fixture

from website_modernization.discovery import quota, workflow
from website_modernization.discovery.contracts import (
    REPORT_CAP,
    RULES,
    TOOL_CAPS,
    TOOL_VERSIONS,
    TOOLS,
    ArtifactRef,
    AuditReport,
    EvidenceRef,
    Qualification,
    QuotaDecision,
    RuleResult,
    ScopedRule,
    ToolSlot,
    incomplete_slots,
    missing_slots,
)
from website_modernization.discovery.replay import replay
from website_modernization.discovery.store import serialize
from website_modernization.models.tool import ToolStatus
from website_modernization.network import registry
from website_modernization.tools import registration_checker, tls_checker


def fail(*args, **kwargs):
    raise RuntimeError("private synthetic failure")


def test_cr001_http_connections_contradict_without_t04(tmp_path, monkeypatch):
    resolver = Resolver()
    fake_resolvers(monkeypatch, resolver)
    monkeypatch.setattr(tls_checker.TLSChecker, "execute", fail)
    ca, trusted, _ = certificate_fixture(tmp_path, hostname=HOST)
    _, rejected, _ = certificate_fixture(tmp_path, "untrusted", hostname=HOST)
    with Boundary(
        [
            Wire(redirect(f"https://{HOST}/first")),
            Wire(page(), context=trusted),
            Wire(context=rejected),
        ],
        ca,
    ) as boundary:
        batch = workflow.discover(source(tmp_path, [HOST]), tmp_path / "out", ONLINE_FIXTURE)
    assert not boundary.queue
    report = audit(tmp_path, batch)
    assert report.slots[3].state == "failed_to_execute"
    decision = replay(tmp_path / "out" / str(batch.run_id), report.audit_id)
    assert decision.status == "REQUIRES_REVIEW"
    row = next(item for item in decision.rules[1].scoped if item.review)
    assert row.reason == "contradictory_certificate_observations"
    assert len({ref.hop_id for ref in row.evidence}) == 2
    assert {ref.execution_id for ref in row.evidence} == {report.slots[2].artifact.identity}
    assert all(ref.attempt_id is None for ref in row.evidence)


def test_cr001_nonterminal_https_verification_preserved(tmp_path, monkeypatch):
    fake_resolvers(monkeypatch, Resolver())
    monkeypatch.setattr(tls_checker.TLSChecker, "execute", fail)
    ca, trusted, _ = certificate_fixture(tmp_path, hostname=HOST)
    _, rejected, _ = certificate_fixture(tmp_path, "untrusted", hostname=HOST)
    with Boundary(
        [
            Wire(redirect(f"https://{HOST}/first")),
            Wire(redirect(f"https://{HOST}/second"), context=trusted),
            Wire(context=rejected),
            Wire(context=trusted, response=page()),
        ],
        ca,
    ):
        batch = workflow.discover(source(tmp_path, [HOST]), tmp_path / "out", ONLINE_FIXTURE)
    decision = replay(tmp_path / "out" / str(batch.run_id), batch.audits[0].identity)
    row = next(item for item in decision.rules[1].scoped if item.review)
    assert len({ref.hop_id for ref in row.evidence}) == 3


def test_cr002_match_and_review_survive_same_host(tmp_path, monkeypatch):
    fake_resolvers(monkeypatch, Resolver())
    ca, context, _ = certificate_fixture(tmp_path, hostname=HOST)
    with Boundary(
        [
            Wire(page()),
            Wire(redirect(f"http://{HOST}/other"), context=context),
            Wire(page()),
            Wire(context=context),
        ],
        ca,
    ):
        batch = workflow.discover(source(tmp_path, [HOST]), tmp_path / "out", ONLINE_FIXTURE)
    decision = replay(tmp_path / "out" / str(batch.run_id), batch.audits[0].identity)
    assert decision.status == "REQUIRES_REVIEW" and not batch.candidates
    rows = {item.reason: item for item in decision.rules[2].scoped}
    assert rows["http_only_success"].state == "matched"
    assert rows["http_only_success"].opportunity == "https_redirect_configuration"
    assert rows["redirect_downgrade"].review
    assert rows["redirect_downgrade"].evidence and rows["http_only_success"].evidence


@pytest.mark.parametrize(
    ("initial", "final", "attributed"),
    [
        (HOST, HOST, True),
        ("example.pl", "www.example.pl", True),
        (HOST, "outside.example.org", False),
    ],
)
def test_cr003_only_capture_after_redirect(tmp_path, monkeypatch, initial, final, attributed):
    fake_resolvers(monkeypatch, Resolver())
    monkeypatch.setattr(tls_checker.TLSChecker, "execute", fail)
    ca, context, _ = certificate_fixture(tmp_path, hostname=final)
    empty = b"HTTP/1.1 204 No Content\r\n\r\n"
    declined = Wire(connect_error=ConnectionRefusedError())
    wires = [
        Wire(redirect(f"https://{final}/landing")),
        Wire(page(b'<script src="https://js.stripe.com/v3/"></script>'), context=context),
        declined,
    ]
    if initial == "example.pl":
        wires.extend([Wire(empty), Wire(empty, context=context)])
    with Boundary(wires, ca) as boundary:
        batch = workflow.discover(source(tmp_path, [initial]), tmp_path / "out", ONLINE_FIXTURE)
    assert not boundary.queue
    decision = replay(tmp_path / "out" / str(batch.run_id), batch.audits[0].identity)
    assert decision.status == "REQUIRES_REVIEW"
    rows = decision.rules[7].scoped
    if attributed:
        (row,) = rows
        assert (row.scope, row.origin, row.state) == (final, "https://" + final, "matched")
        assert len(row.evidence) == 1
        assert row.evidence[0].execution_id == audit(tmp_path, batch).slots[5].artifact.identity
    else:
        assert all(item.state == "unknown" for item in rows)
        assert any(
            item.reason == "external_redirect_attribution" for item in decision.rules[2].scoped
        )


def republish_batch(run, data):
    raw = json.dumps(data, separators=(",", ":")).encode() + b"\n"
    (run / "batch.json").write_bytes(raw)
    manifest_path = run / "run.json"
    manifest = json.loads(manifest_path.read_bytes())
    manifest["batch"].update(bytes=len(raw), sha256=sha256(raw).hexdigest())
    manifest_path.write_text(json.dumps(manifest) + "\n")


@pytest.mark.parametrize("mutation", ["reservation", "missing", "source", "access", "totals"])
def test_cr004_rehashed_production_quota_tampering(tmp_path, monkeypatch, mutation):
    fake_resolvers(monkeypatch, Resolver())
    wires = [Wire(page()), Wire(connect_error=OSError()), Wire(connect_error=OSError())]
    with Boundary(wires):
        batch = workflow.discover(source(tmp_path, [HOST]), tmp_path / "out", ONLINE_FIXTURE)
    run = tmp_path / "out" / str(batch.run_id)
    data = json.loads((run / "batch.json").read_bytes())
    choice = data["quota"][0]
    assert choice["manifest_access"] == "unverified"
    if mutation == "reservation":
        choice.update(
            reason="registry_reserved",
            reserved_transactions=4,
            remaining=0,
            policy_transactions=4,
            policy_minimum_interval=1,
            cooldown_seconds=1,
            finished_seconds=choice["elapsed_seconds"],
        )
    elif mutation == "missing":
        data["quota"].clear()
    elif mutation == "source":
        choice["source"] = "synthetic altered policy provenance"
    elif mutation == "access":
        choice.update(manifest_access="approved", reason="registry_quota_unverified")
    else:
        data["registry_reserved_transactions"] = 4
    republish_batch(run, data)
    with pytest.raises(ValueError):
        replay(run, batch.audits[0].identity)


@pytest.mark.parametrize("mutation", ["response", "cooldown", "history", "remaining"])
def test_cr004_approved_quota_history_tampering(tmp_path, monkeypatch, mutation):
    manifest = registry.load_manifest().model_copy(update={"access": "approved"})
    monkeypatch.setattr(registry, "load_manifest", lambda: manifest)
    monkeypatch.setattr(
        quota,
        "_VERIFIED_QUOTAS",
        {"nask-pl": quota.VerifiedQuota("synthetic verified policy", "test", 16, 1)},
    )
    resolver = Resolver()
    fake_resolvers(monkeypatch, resolver)
    clock = Clock()
    ca, context, _ = certificate_fixture(tmp_path, hostname="rdap.dns.pl")
    from datetime import UTC, datetime

    observed = datetime.now(UTC)
    checker = registration_checker.RegistrationChecker(
        resolver, clock=clock, now=lambda: observed, limiter=registry.RegistryLimiter()
    )
    monkeypatch.setattr(workflow, "RegistrationChecker", lambda: checker)

    def website_wires():
        return [Wire(page()), Wire(connect_error=OSError()), Wire(connect_error=OSError())]

    with Boundary(
        [
            *website_wires(),
            registry_wire(429, 0, observed, context, retry=20),
            *website_wires(),
        ],
        ca,
    ) as boundary:
        batch = workflow.discover(
            source(tmp_path, [HOST], ["other.example.pl"]),
            tmp_path / "out",
            ONLINE_FIXTURE,
            clock=clock,
            wait=clock.advance,
        )
    assert not boundary.queue
    assert batch.registry_reserved_transactions == 4 and batch.registry_request_count is None
    run = tmp_path / "out" / str(batch.run_id)
    data = json.loads((run / "batch.json").read_bytes())
    first, second = data["quota"]
    assert second["reason"] == "registry_cooldown"
    QuotaDecision.model_validate_json(json.dumps(first))
    if mutation == "response":
        first.update(response_status=200, retry_after_seconds=None)
    elif mutation == "cooldown":
        first["cooldown_seconds"] = 21
    elif mutation == "history":
        second["elapsed_seconds"] = 21
    else:
        second["remaining"] = 13
    republish_batch(run, data)
    with pytest.raises(ValueError, match="(?i)registry|batch counts"):
        replay(run, batch.audits[0].identity)


def test_cr005_complete_envelopes_with_conservative_structural_bounds():
    # A maximal canonical DNS hostname and fully populated references overbound emitted rows.
    host = ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 61))
    timestamp = workflow.datetime.now(workflow.UTC)
    run, identifier = uuid4(), uuid4()
    digest = "f" * 64
    artifact = ArtifactRef(
        kind="qualifications", identity=identifier, sha256=digest, bytes=REPORT_CAP
    )
    slots = tuple(
        ToolSlot(
            tool_id=tool,
            state="executed",
            status=ToolStatus.FAILED,
            observations_retained=False,
            artifact=ArtifactRef(
                kind="tools",
                identity=uuid4(),
                sha256=digest,
                bytes=TOOL_CAPS[tool],
                tool_id=tool,
                tool_version=TOOL_VERSIONS[tool],
            ),
            reason="x" * 96,
            duration_ms=7200000,
        )
        for tool in TOOLS
    )
    report = AuditReport(
        run_id=run,
        audit_id=identifier,
        config_sha256=digest,
        hostname=host,
        registrable_domain=host,
        first_seed_id=uuid4(),
        status="partial",
        started_at=timestamp,
        finished_at=timestamp,
        duration_ms=7200000,
        slots=slots,
        qualification=artifact,
        executed_slots=6,
        completed_slots=0,
        missing_prerequisites=missing_slots(slots),
        incomplete_assessments=incomplete_slots(slots),
        processing_issues=(
            "qualification_size_limit",
            "evidence_index_failed",
            "audit_construction_failed",
        ),
        evidence_counts=TOOL_CAPS.copy(),
    )
    refs = tuple(
        EvidenceRef(
            execution_id=uuid4(),
            evidence_id=uuid4(),
            probe_id=uuid4(),
            hop_id=uuid4(),
            attempt_id=uuid4(),
            artifact_id=uuid4(),
            query_id=uuid4(),
        )
        for _ in range(30)
    )
    finding = ScopedRule(
        scope=host,
        origin="https://" + host,
        state="matched",
        reason="static_indicator_informational_content_unknown",
        review=True,
        evidence=(refs[0],),
    )
    web = ScopedRule(
        scope=host,
        state="matched",
        reason="corroborated_transport_failure_review",
        opportunity="https_redirect_configuration",
        evidence=refs,
    )

    def with_refs(count):
        assert count <= len(refs)
        return web.model_copy(update={"evidence": refs[:count]})

    def scoped_rows(rule):
        # Four T03 probes × six hops, two planned hosts and two T04 verified attempts.
        # The T06 finding rows cover the combined capacity of findings and feature signals.
        return {
            "R01": (with_refs(30),) * 2,
            "R02": (with_refs(2),) * 2 + (with_refs(30),) * 2,
            "R03": (with_refs(14),) * 2 + (with_refs(13),) * 4 + (finding,) * 24,
            "R04": (with_refs(1),),
            "R05": (with_refs(2),) * 2,
            "R06": (with_refs(4),),
            "R07": (with_refs(1),),
            "R08": (finding,) * 256,
        }[rule]

    qualification = Qualification(
        run_id=run,
        audit_id=identifier,
        config_sha256=digest,
        rules_sha256=digest,
        evaluated_at=timestamp,
        status="REQUIRES_REVIEW",
        limitations=("x" * 96,) * 8,
        rules=tuple(
            RuleResult(rule_id=rule, state="matched", scoped=scoped_rows(rule)) for rule in RULES
        ),
    )
    candidate_rules = []
    for rule in RULES:
        count = {"R01": 2, "R02": 2, "R03": 2, "R06": 1}.get(rule, 0)
        candidate_rules.append(
            RuleResult(
                rule_id=rule,
                state="matched" if count else "unknown",
                scoped=(web,) * count
                if count
                else (ScopedRule(scope=host, state="unknown", reason="unknown"),),
            )
        )
    candidate_qualification = Qualification(
        run_id=run,
        audit_id=identifier,
        config_sha256=digest,
        rules_sha256=digest,
        evaluated_at=timestamp,
        status="CANDIDATE",
        limitations=qualification.limitations,
        rules=tuple(candidate_rules),
    )
    candidate = workflow.candidate_report(report, candidate_qualification, uuid4())
    for model in (report, qualification, candidate):
        raw = serialize(model)
        assert len(raw) <= REPORT_CAP
        assert type(model).model_validate_json(raw) == model


def test_cr006_unavailable_and_retained_incomplete_assessments(tmp_path, monkeypatch):
    fake_resolvers(monkeypatch, Resolver())
    wires = [Wire(page()), Wire(connect_error=OSError()), Wire(connect_error=OSError())]
    with Boundary(wires):
        batch = workflow.discover(source(tmp_path, [HOST]), tmp_path / "out", ONLINE_FIXTURE)
    record = audit(tmp_path, batch)
    assert record.slots[2].status == "partial" and record.slots[2].observations_retained
    assert record.slots[3].status == "failed"
    assert any(reason.startswith("T03:") for reason in record.incomplete_assessments)
    assert not any(reason.startswith("T03:") for reason in record.missing_prerequisites)
    assert any(reason.startswith("T04:") for reason in record.incomplete_assessments)
    timed_out = ToolSlot(
        tool_id="T01",
        state="executed",
        status=ToolStatus.TIMEOUT,
        reason="psl_timeout",
        artifact=ArtifactRef(
            kind="tools",
            identity=uuid4(),
            sha256="0" * 64,
            bytes=100,
            tool_id="T01",
            tool_version=TOOL_VERSIONS["T01"],
        ),
    )
    assert missing_slots((timed_out,)) == incomplete_slots((timed_out,)) == ("T01:psl_timeout",)
    corrupt = record.model_dump()
    corrupt["incomplete_assessments"] = ()
    with pytest.raises(ValueError):
        AuditReport.model_validate(corrupt)


@pytest.mark.parametrize(
    ("stage", "issue"),
    [
        ("evaluate", "qualification_failed"),
        ("evidence_counts", "evidence_index_failed"),
        ("build_audit", "audit_construction_failed"),
    ],
)
def test_cr007_pure_failure_keeps_tools_and_continues(tmp_path, monkeypatch, stage, issue):
    fake_resolvers(monkeypatch, Resolver())
    actual = getattr(workflow, stage)
    calls = []

    def interrupted(*args, **kwargs):
        calls.append(True)
        if len(calls) == 1:
            raise RuntimeError("private synthetic failure")
        return actual(*args, **kwargs)

    monkeypatch.setattr(workflow, stage, interrupted)
    wires = [
        wire
        for _ in range(2)
        for wire in (
            Wire(page()),
            Wire(connect_error=OSError()),
            Wire(connect_error=OSError()),
        )
    ]
    clock = Clock()
    with Boundary(wires) as boundary:
        batch = workflow.discover(
            source(tmp_path, [HOST, "other.example.pl"]),
            tmp_path / "out",
            ONLINE_FIXTURE,
            clock=clock,
            wait=clock.advance,
        )
    assert not boundary.queue and len(boundary.sockets) == 6 and len(calls) == 2
    assert batch.state == "partial"
    first, second = audit(tmp_path, batch), audit(tmp_path, batch, 1)
    assert first.processing_issues == (issue,) and not second.processing_issues
    assert first.executed_slots == second.executed_slots == 6
    assert first.evidence_counts["T03"] > 0
    run = tmp_path / "out" / str(batch.run_id)
    assert all((run / "tools" / f"{slot.artifact.identity}.json").exists() for slot in first.slots)
    recovered = replay(run, first.audit_id)
    assert recovered.status == ("INSUFFICIENT_DATA" if stage == "evaluate" else "REQUIRES_REVIEW")


@pytest.mark.parametrize("error", [CancelledError, KeyboardInterrupt, OSError])
def test_cr007_processing_cancellation_and_storage_failure_stop(tmp_path, monkeypatch, error):
    fake_resolvers(monkeypatch, Resolver())
    if error is OSError:
        write = workflow.Store.write

        def stop_in_store(self, kind, *args, **kwargs):
            if kind == "qualifications":
                raise OSError("synthetic disk failure")
            return write(self, kind, *args, **kwargs)

        monkeypatch.setattr(workflow.Store, "write", stop_in_store)
    else:

        def cancel(*args, **kwargs):
            raise error

        monkeypatch.setattr(workflow, "evaluate", cancel)
    wires = [Wire(page()), Wire(connect_error=OSError()), Wire(connect_error=OSError())]
    with Boundary(wires) as boundary, pytest.raises(error):
        workflow.discover(
            source(tmp_path, [HOST, "other.example.pl"]), tmp_path / "out", ONLINE_FIXTURE
        )
    assert len(boundary.sockets) == 3 and not boundary.queue
    (run,) = (tmp_path / "out").iterdir()
    assert len(list((run / "tools").iterdir())) == 6
    assert json.loads((run / "run.json").read_bytes())["batch"] is None


def test_cr005_oversized_qualification_preserves_original_tool_artifacts(tmp_path, monkeypatch):
    actual = workflow.evaluate

    def over_limit(*args, **kwargs):
        result = actual(*args, **kwargs)
        return result.model_copy(update={"limitations": ("x" * REPORT_CAP,)})

    monkeypatch.setattr(workflow, "evaluate", over_limit)
    batch = workflow.discover(source(tmp_path, [HOST]), tmp_path / "out", workflow.RunSettings())
    record = audit(tmp_path, batch)
    assert record.processing_issues == ("qualification_size_limit",)
    assert record.slots[0].observations_retained and record.evidence_counts["T01"]
    decision = replay(tmp_path / "out" / str(batch.run_id), record.audit_id)
    assert decision.status == "INSUFFICIENT_DATA" and not batch.candidates
