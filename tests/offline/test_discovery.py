"""M07 acceptance scenarios using synthetic fixtures under the socket guard."""

import json
from concurrent.futures import CancelledError
from datetime import UTC, datetime, timedelta
from stat import S_IMODE
from uuid import uuid4

import pytest
from discovery_cases import CASES, HOST, OFFLINE, ONLINE_FIXTURE, page, run_case
from web_smoke import Boundary, Clock, Resolver, Wire, certificate_fixture

from website_modernization.cli import main
from website_modernization.discovery import quota, workflow
from website_modernization.discovery.contracts import AuditReport, OccurrenceIndex
from website_modernization.discovery.replay import replay
from website_modernization.network import registry
from website_modernization.tools import (
    dns_checker,
    domain_validator,
    http_checker,
    registration_checker,
    technology_detector,
    tls_checker,
)


def source(tmp_path, *groups):
    path = tmp_path / "input.json"
    path.write_text(
        json.dumps(
            {
                "groups": [
                    {
                        "group_id": str(index),
                        "name": f"Synthetic group {index}",
                        "websites": websites,
                    }
                    for index, websites in enumerate(groups)
                ]
            }
        )
    )
    return path


def index(tmp_path, batch):
    run = tmp_path / "out" / str(batch.run_id)
    return OccurrenceIndex.model_validate_json((run / "occurrences.json").read_bytes()).occurrences


def audit(tmp_path, batch, position=0):
    path = (
        tmp_path / "out" / str(batch.run_id) / "audits" / f"{batch.audits[position].identity}.json"
    )
    return AuditReport.model_validate_json(path.read_bytes())


@pytest.mark.parametrize("case", CASES, ids=[item[0] for item in CASES])
def test_t17_t27_t33_labelled_pipeline(tmp_path, case):
    actual = run_case(tmp_path, case)
    assert actual["expected"] == actual["actual"]
    assert actual["with_evidence"] == actual["decisive"]


@pytest.mark.parametrize(
    ("suffix", "document", "code", "accepted", "rejected"),
    [
        ("json", '{"seeds":[]}', 0, 0, 0),
        ("json", '{"groups":[]}', 0, 0, 0),
        ("json", '{"seeds":[{"group_id":"a","group_name":"A","website":"example.pl"},4]}', 3, 1, 1),
        ("csv", "group_id,group_name,website\na,A,example.pl\na,A,\n", 3, 1, 1),
        ("json", '{"groups":[', 1, None, None),
    ],
)
def test_t01_s01_cli(tmp_path, capsys, suffix, document, code, accepted, rejected):
    path = tmp_path / f"seeds.{suffix}"
    path.write_text(document)
    out = tmp_path / "out"
    assert main(["discover", "--input", str(path), "--output-dir", str(out)]) == code
    printed = capsys.readouterr().out
    if accepted is None:
        assert not out.exists() and not printed
    else:
        (report,) = out.glob("*/batch.json")
        data = json.loads(report.read_bytes())
        assert (data["accepted"], data["rejected"]) == (accepted, rejected)
        assert "example.pl" not in printed


def test_t02_t05_t28_t29_membership_and_privacy(tmp_path):
    path = source(
        tmp_path,
        [],
        ["EXAMPLE.PL", "www.example.pl", "żółć.pl"],
        [
            "https://example.pl/private?q=synthetic-secret",
            "xn--kda4b0koi.pl",
            {"website": "example.pl", "country": "DE"},
            "ftp://example.pl",
        ],
    )
    batch = workflow.discover(path, tmp_path / "out", OFFLINE)
    members = index(tmp_path, batch)
    assert [group.accepted for group in batch.groups] == [0, 3, 4]
    assert [item.disposition for item in members] == [
        "audited_new",
        "audited_new",
        "audited_new",
        "reused_audit",
        "reused_audit",
        "scope_excluded",
        "invalid_target",
    ]
    assert [item.scope for item in members] == ["unknown_country"] * 5 + [
        "out_of_scope",
        "unknown_country",
    ]
    assert members[0].audit_id == members[3].audit_id
    assert members[2].audit_id == members[4].audit_id
    assert members[0].identity_ref != members[3].identity_ref
    assert batch.unique_valid == 3 and batch.invalid == 1
    assert batch.candidate_denominator == 3 and batch.candidate_rate == 0
    run = tmp_path / "out" / str(batch.run_id)
    for artifact in run.rglob("*"):
        assert S_IMODE(artifact.stat().st_mode) == (0o700 if artifact.is_dir() else 0o600)
        if (
            artifact.is_file()
            and artifact.parent.name != "tools"
            and artifact.name != "import.json"
        ):
            assert b"synthetic-secret" not in artifact.read_bytes()


@pytest.mark.parametrize(
    "options",
    [
        ["--allow-network"],
        ["--resolver", "9.9.9.9"],
        ["--allow-network", "--resolver", "127.0.0.1"],
        ["--batch-timeout", "nan"],
        ["--batch-timeout", "7201"],
        ["--website-timeout", "0"],
        ["--website-timeout", "301"],
    ],
)
def test_t10_options_preflight(tmp_path, options):
    path = source(tmp_path, [HOST])
    output = tmp_path / "out"
    assert main(["discover", "--input", str(path), "--output-dir", str(output), *options]) == 2
    assert not output.exists()


def traced_tools(monkeypatch, log):
    for tool, cls in (
        ("T01", workflow.DomainValidator),
        ("T02", dns_checker.DNSChecker),
        ("T03", http_checker.HTTPChecker),
        ("T04", tls_checker.TLSChecker),
        ("T05", registration_checker.RegistrationChecker),
        ("T06", technology_detector.TechnologyDetector),
    ):
        original = cls.execute

        def traced(self, request, *, original=original, tool=tool):
            log.append((tool, request.target, request.timeout))
            return original(self, request)

        monkeypatch.setattr(cls, "execute", traced)


def fake_resolvers(monkeypatch, resolver):
    for module in (dns_checker, http_checker, tls_checker, registration_checker):
        monkeypatch.setattr(module, "DnspythonResolver", lambda: resolver)


def test_t06_t09_t14_t34_integrated_independence(tmp_path, monkeypatch):
    resolver = Resolver()
    fake_resolvers(monkeypatch, resolver)
    log = []
    traced_tools(monkeypatch, log)
    failed = dns_checker.DNSChecker.execute

    def execute(self, request):
        failed(self, request)
        raise RuntimeError("private synthetic failure")

    monkeypatch.setattr(dns_checker.DNSChecker, "execute", execute)
    path = source(tmp_path, [f"https://{HOST}/source?seed=secret"], [HOST])
    ca, context, _ = certificate_fixture(tmp_path, hostname=HOST)
    wires = [
        Wire(page()),
        Wire(connect_error=ConnectionRefusedError()),
        Wire(context=context),
    ]
    with Boundary(wires, ca) as boundary:
        batch = workflow.discover(path, tmp_path / "out", ONLINE_FIXTURE)
    assert not boundary.queue
    assert [entry[0] for entry in log] == [
        "T01",
        "T02",
        "T01",
        "T03",
        "T01",
        "T04",
        "T01",
        "T05",
        "T01",
        "T06",
        "T01",
        "T01",
    ]
    assert all(target == HOST for tool, target, _ in log if tool in {"T02", "T03", "T04", "T05"})
    assert batch.unique_valid == batch.candidate_numerator == 1
    result = audit(tmp_path, batch)
    assert result.slots[1].state == "failed_to_execute"
    assert result.slots[2].status == "partial"
    assert result.slots[4].status == "blocked" and result.slots[5].status == "partial"
    assert batch.quota[0].reason == "registry_access_unverified"
    assert batch.registry_request_count == 0
    assert not any(query.qname == "rdap.dns.pl." for query in resolver.calls)
    assert len(set((query.query_id for query in resolver.calls))) == len(resolver.calls)
    assert all(
        b"/source" not in data and b"secret" not in data for wire in wires for data in wire.writes
    )


@pytest.mark.parametrize("interrupt", [CancelledError, KeyboardInterrupt])
def test_t11_cancellation_incomplete(tmp_path, monkeypatch, interrupt):
    path = source(tmp_path, [HOST])

    def stop(self, target, psl):
        raise interrupt

    monkeypatch.setattr(workflow.DomainValidator, "_validate", stop)
    with pytest.raises(interrupt):
        workflow.discover(path, tmp_path / "out", OFFLINE)
    (manifest,) = (tmp_path / "out").glob("*/run.json")
    assert json.loads(manifest.read_bytes())["batch"] is None
    assert not manifest.with_name("batch.json").exists()


def test_t04_validation_timeout_is_unresolved(tmp_path, monkeypatch):
    def timeout(*_):
        raise domain_validator._PslTimeout

    monkeypatch.setattr(domain_validator._PslLookup, "extract", timeout)
    batch = workflow.discover(source(tmp_path, [HOST, HOST]), tmp_path / "out", OFFLINE)
    assert batch.state == "partial" and batch.unresolved == 2 and batch.invalid == 0
    assert all(item.audit_id for item in index(tmp_path, batch))


def test_t12_monotonic_partially_executed(tmp_path, monkeypatch):
    clock = Clock()
    actual = workflow.DomainValidator.execute
    timeouts = []

    def advance(self, request):
        timeouts.append(request.timeout)
        result = actual(self, request)
        clock.advance(1.0)
        return result

    monkeypatch.setattr(workflow.DomainValidator, "execute", advance)
    settings = ONLINE_FIXTURE.model_copy(update={"batch_timeout": 0.9, "website_timeout": 0.8})
    batch = workflow.discover(
        source(tmp_path, [HOST, "other.example.pl"]),
        tmp_path / "out",
        settings,
        clock=clock,
        wait=clock.advance,
    )
    assert timeouts == [0.8] and batch.state == "partial"
    assert all(slot.reason == "budget" for slot in audit(tmp_path, batch).slots[1:])
    assert index(tmp_path, batch)[1].disposition == "not_attempted_budget"


@pytest.mark.parametrize("limit", ["host", "storage", "input"])
def test_t13_limits(tmp_path, monkeypatch, limit):
    path = source(tmp_path, [HOST, HOST])
    out = tmp_path / "out"
    if limit == "input":
        monkeypatch.setattr(workflow, "OCCURRENCE_CAP", 1)
        with pytest.raises(ValueError):
            workflow.discover(path, out, OFFLINE)
        assert len(list(out.glob("*/import.json"))) == 1
    else:
        if limit == "host":
            monkeypatch.setattr(workflow, "HOST_CAP", 1)
        else:
            monkeypatch.setattr(workflow, "RUN_CAP", 20 * 1024 * 1024)
        batch = workflow.discover(path, out, OFFLINE)
        assert batch.state == "partial"
        assert index(tmp_path, batch)[-1].disposition == "not_attempted_limit"


def test_t30_t31_alias_hash_replay_and_failed_publish(tmp_path, monkeypatch):
    path = source(tmp_path, [HOST])
    out = tmp_path / "out"
    alias = tmp_path / "alias"
    alias.symlink_to(tmp_path, target_is_directory=True)
    for destination in (path, tmp_path, alias):
        with pytest.raises(OSError):
            workflow.discover(path, destination, OFFLINE)
    batch = workflow.discover(path, out, OFFLINE)
    run = out / str(batch.run_id)
    identifier = batch.audits[0].identity
    assert replay(run, identifier).status == "INSUFFICIENT_DATA"
    config_path = run / "run.json"
    original = config_path.read_bytes()
    config_path.write_bytes(original.replace(b'"market":"PL"', b'"market":"DE"'))
    with pytest.raises(ValueError):
        replay(run, identifier)
    config_path.write_bytes(original)
    (artifact,) = (run / "tools").iterdir()
    artifact.write_bytes(artifact.read_bytes().replace(b"shop.example.pl", b"fail.example.pl"))
    with pytest.raises(ValueError, match="integrity"):
        replay(run, identifier)
    attempted = []
    original_write = workflow.Store.write

    def fail(self, kind, *args, **kwargs):
        attempted.append(kind)
        if kind == "tools":
            raise OSError("synthetic disk failure")
        return original_write(self, kind, *args, **kwargs)

    monkeypatch.setattr(workflow.Store, "write", fail)
    with pytest.raises(OSError):
        workflow.discover(path, tmp_path / "failed", OFFLINE)
    assert attempted == ["import", "tools"]
    (checkpoint,) = (tmp_path / "failed").glob("*/run.json")
    assert json.loads(checkpoint.read_bytes())["batch"] is None


def registry_wire(code, expiry_seconds, observed, context, retry=None):
    raw = (
        json.dumps(
            {
                "objectClassName": "domain",
                "ldhName": "example.pl",
                "nask0_state": "registered",
                "status": ["active"],
                "events": [
                    {
                        "eventAction": "expiration",
                        "eventDate": (observed + timedelta(seconds=expiry_seconds)).isoformat(),
                    }
                ],
                "nameservers": [{"ldhName": "ns.example.pl"}],
            }
        ).encode()
        if code == 200
        else b""
    )
    headers = f"Retry-After: {retry}\r\n" if retry is not None else ""
    wire = (
        f"HTTP/1.1 {code} Synthetic\r\n{headers}Content-Type: application/rdap+json\r\n"
        f"Content-Length: {len(raw)}\r\n\r\n".encode()
        + raw
    )
    return Wire(wire, context=context)


@pytest.mark.parametrize(
    ("code", "retry", "reason"),
    [
        (429, 120, "registry_cooldown"),
        (429, None, "registry_backoff_unknown"),
        (403, None, "registry_access_denied"),
        (200, None, "registry_quota_exhausted"),
    ],
)
def test_t15_t16_registry_quota_across_groups(tmp_path, monkeypatch, code, retry, reason):
    registry_manifest = registry.load_manifest().model_copy(update={"access": "approved"})
    monkeypatch.setattr(registry, "load_manifest", lambda: registry_manifest)
    monkeypatch.setattr(
        quota,
        "_VERIFIED_QUOTAS",
        {
            "nask-pl": quota.VerifiedQuota(
                "synthetic policy",
                "test",
                4 if code == 200 else 20,
                1,
            )
        },
    )
    resolver = Resolver()
    fake_resolvers(monkeypatch, resolver)
    clock = Clock()
    now = datetime.now(UTC)
    checker = registration_checker.RegistrationChecker(
        resolver, clock=clock, now=lambda: now, limiter=registry.RegistryLimiter()
    )
    monkeypatch.setattr(workflow, "RegistrationChecker", lambda: checker)
    ca, context, _ = certificate_fixture(tmp_path, hostname="rdap.dns.pl")
    first = [
        Wire(page()),
        Wire(connect_error=ConnectionRefusedError()),
        Wire(connect_error=ConnectionRefusedError()),
    ]
    second = [
        Wire(page()),
        Wire(connect_error=ConnectionRefusedError()),
        Wire(connect_error=ConnectionRefusedError()),
    ]
    with Boundary(first + [registry_wire(code, 1, now, context, retry)] + second, ca) as boundary:
        batch = workflow.discover(
            source(tmp_path, [HOST], [HOST, "other.example.pl"]),
            tmp_path / "out",
            ONLINE_FIXTURE,
            clock=clock,
            wait=clock.advance,
        )
    assert not boundary.queue
    assert [item.reason for item in batch.quota] == ["registry_reserved", reason]
    assert batch.quota[0].response_status == code
    assert batch.quota[0].reserved_transactions == 4 and batch.quota[1].reserved_transactions == 0
    assert len([query for query in resolver.calls if query.qname == "rdap.dns.pl."]) == 2
    assert audit(tmp_path, batch, 1).slots[5].status == "partial"


@pytest.mark.parametrize(
    ("seconds", "state", "reason"),
    [
        (30 * 86400, "matched", "registry_expiry_within_window"),
        (30 * 86400 + 1, "not_matched", "registry_expiry_beyond_window"),
        (0, "unknown", "registry_expiry_elapsed"),
        (-1, "unknown", "registry_expiry_elapsed"),
    ],
)
def test_t22_expiry_actual_registry_artifact(tmp_path, monkeypatch, seconds, state, reason):
    registry_manifest = registry.load_manifest().model_copy(update={"access": "approved"})
    monkeypatch.setattr(registry, "load_manifest", lambda: registry_manifest)
    now = datetime.now(UTC)
    ca, context, _ = certificate_fixture(tmp_path, hostname="rdap.dns.pl")
    checker = registration_checker.RegistrationChecker(
        Resolver(), now=lambda: now, limiter=registry.RegistryLimiter()
    )
    from website_modernization.discovery.qualification import load_rules, registration_rule
    from website_modernization.models.registration import RegistrationRequest

    with Boundary([registry_wire(200, seconds, now, context)], ca):
        result = checker.execute(
            RegistrationRequest(target=HOST, allow_network=True, resolver=ONLINE_FIXTURE.resolver)
        )
    rule = registration_rule(result, HOST, load_rules())
    assert (rule.state, rule.reason) == (state, reason)
    assert all(ref.hop_id == result.data.hops[0].hop_id for ref in rule.evidence)
    assert result.data.resolver == ONLINE_FIXTURE.resolver


def test_t16_uncertain_dispatch_stops_later_reservation(monkeypatch):
    manifest = registry.load_manifest().model_copy(update={"access": "approved"})
    monkeypatch.setattr(
        quota,
        "_VERIFIED_QUOTAS",
        {"nask-pl": quota.VerifiedQuota("synthetic policy", "test", 20, 3)},
    )
    clock = Clock()
    coordinator = quota.RegistryCoordinator(clock)
    first = coordinator.enter(uuid4(), manifest, "example.pl")
    assert (
        coordinator.enter(uuid4(), manifest, "example.pl").reason == "registry_reservation_active"
    )
    assert coordinator.enter(uuid4(), manifest, "example.com").reason == "unsupported_registry"
    decision = coordinator.leave(manifest, first, None)
    assert decision.cooldown_seconds == 3
    clock.advance(120)
    assert coordinator.enter(uuid4(), manifest, "other.pl").reason == "registry_dispatch_unresolved"


def test_t08_missing_capture_does_not_dispatch_technology(tmp_path, monkeypatch):
    resolver = Resolver()
    fake_resolvers(monkeypatch, resolver)
    ca, context, _ = certificate_fixture(tmp_path, hostname=HOST)
    no_content = b"HTTP/1.1 204 No Content\r\n\r\n"
    wires = [Wire(no_content), Wire(no_content, context=context), Wire(context=context)]
    with Boundary(wires, ca) as boundary:
        batch = workflow.discover(source(tmp_path, [HOST]), tmp_path / "out", ONLINE_FIXTURE)
    assert not boundary.queue
    slots = audit(tmp_path, batch).slots
    assert slots[4].reason == "registry_access_unverified"
    assert slots[5].state == "skipped" and slots[5].reason == "missing_http_artifacts"
    assert batch.state == "completed" and batch.outcomes["INSUFFICIENT_DATA"] == 1


def test_t27_t28_reject_wrong_resolver_and_slot_identity(tmp_path, monkeypatch):
    from pydantic import ValidationError

    from website_modernization.discovery.contracts import ToolSlot
    from website_modernization.discovery.observations import checked_result

    resolver = Resolver()
    fake_resolvers(monkeypatch, resolver)
    ca, context, _ = certificate_fixture(tmp_path, hostname=HOST)
    with Boundary([Wire(context=context)], ca):
        result = tls_checker.TLSChecker(resolver).execute(
            tls_checker.TLSRequest(
                target=HOST, allow_network=True, resolver=ONLINE_FIXTURE.resolver
            )
        )
    checked_result("T04", result.model_dump_json().encode())
    result.evidence[0].details["resolver_address"] = "8.8.8.8"
    with pytest.raises(ValueError, match="provenance"):
        checked_result("T04", result.model_dump_json().encode())
    with pytest.raises(ValidationError):
        ToolSlot(tool_id="T04", state="executed", reason="tool_returned")


def test_t14_approved_mapping_without_verified_quota_is_blocked():
    approved = registry.load_manifest().model_copy(update={"access": "approved"})
    choice = quota.RegistryCoordinator().enter(uuid4(), approved, "example.pl")
    assert choice.reason == "registry_quota_unverified" and choice.reserved_transactions == 0


def test_t16_retry_after_expires_for_distinct_targets(tmp_path, monkeypatch):
    manifest = registry.load_manifest().model_copy(update={"access": "approved"})
    monkeypatch.setattr(registry, "load_manifest", lambda: manifest)
    monkeypatch.setattr(
        quota,
        "_VERIFIED_QUOTAS",
        {"nask-pl": quota.VerifiedQuota("synthetic verified quota", "test", 12, 1)},
    )
    clock = Clock()
    now = datetime.now(UTC)
    ca, context, _ = certificate_fixture(tmp_path, hostname="rdap.dns.pl")
    director = quota.RegistryCoordinator(clock)
    reservation = director.enter(uuid4(), manifest, "example.pl")
    checker = registration_checker.RegistrationChecker(
        Resolver(), clock=clock, now=lambda: now, limiter=registry.RegistryLimiter()
    )
    with Boundary([registry_wire(429, 0, now, context, retry=20)], ca):
        result = checker.execute(
            registration_checker.RegistrationRequest(
                target=HOST,
                allow_network=True,
                resolver=ONLINE_FIXTURE.resolver,
            )
        )
    decision = director.leave(manifest, reservation, result)
    assert decision.response_status == 429 and decision.cooldown_seconds == 20
    clock.advance(19.999)
    assert director.enter(uuid4(), manifest, "next.pl").reason == "registry_cooldown"
    clock.advance(0.001)
    assert director.enter(uuid4(), manifest, "later.pl").reason == "registry_reserved"


def test_t18_diagnostic_expiry_is_review_only(tmp_path):
    from website_modernization.discovery.observations import EvidenceIndex
    from website_modernization.discovery.qualification import WebObservations

    ca, context, _ = certificate_fixture(tmp_path, "expired", hostname=HOST)
    with Boundary([Wire(context=context), Wire(context=context)], ca):
        result = tls_checker.TLSChecker(Resolver()).execute(
            tls_checker.TLSRequest(
                target=HOST,
                allow_network=True,
                resolver=ONLINE_FIXTURE.resolver,
            )
        )
    assert result.data.probes[0].verified_attempt.verification_passed is False
    result.evidence = [item for item in result.evidence if item.details["mode"] == "diagnostic"]
    assessment = WebObservations(None, result.data, None, EvidenceIndex.from_result(result))
    rule = assessment.assess(HOST)["R02"]
    assert rule.state == "unknown" and rule.review and rule.opportunity is None
    assert rule.reason == "expired_diagnostic_leaf" and rule.evidence
