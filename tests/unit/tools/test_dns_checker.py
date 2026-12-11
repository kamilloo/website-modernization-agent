from asyncio import CancelledError as AsyncCancelled
from concurrent.futures import CancelledError as FutureCancelled
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from website_modernization.models.dns import (
    AddressData,
    CAAData,
    DNSRecord,
    DNSRequest,
    DNSResult,
    QueryStatus,
    RecordType,
)
from website_modernization.models.tool import ToolStatus
from website_modernization.network.policy import MAX_OUTPUT, ResolverConfig
from website_modernization.tools import domain_validator
from website_modernization.tools.dns_checker import DNSChecker

RESOLVER = ResolverConfig(address="9.9.9.9")


def request(target="example.com", **kwargs):
    return DNSRequest(target=target, resolver=RESOLVER, allow_network=True, **kwargs)


class Clock:
    elapsed = 0.0

    def __call__(self):
        return self.elapsed


class NoDNS:
    def query(self, *_args, **_kwargs):
        pytest.fail("A blocked or failed request reached DNS")


# M04-T01, T09, T20
@pytest.mark.parametrize(
    ("target", "failure", "status"),
    [
        ("https://user:secret@example.com/private?token=secret", None, ToolStatus.BLOCKED),
        ("bad host/?secret", None, ToolStatus.BLOCKED),
        ("example.com", "psl", ToolStatus.FAILED),
        ("example.com", "timeout", ToolStatus.TIMEOUT),
    ],
)
def test_preflight_safe_redaction(monkeypatch, target, failure, status):
    if failure:

        def fail(*_):
            if failure == "psl":
                raise domain_validator._DependencyFailure
            raise domain_validator._PslTimeout

        monkeypatch.setattr(domain_validator._PslLookup, "extract", fail)
    result = DNSChecker(NoDNS()).execute(request(target))
    assert result.status == status
    assert result.target == "[redacted]" and result.data is None
    output = result.model_dump_json()
    assert "secret" not in output and "/private" not in output
    assert not result.evidence


@pytest.mark.parametrize("unsupported", [{"policy_version": "2.0"}, {"config_version": "2.0"}])
def test_bad_version_fails_before_preflight(unsupported):
    class NoPreflight:
        def execute(self, _):
            pytest.fail("An unsupported version reached preflight")

    result = DNSChecker(NoDNS(), preflight=NoPreflight()).execute(request(**unsupported))
    assert result.status == ToolStatus.FAILED
    assert result.errors[0].code == "unsupported_version"
    assert "2.0" not in result.model_dump_json()


# M04-T07, T08, T20
@pytest.mark.parametrize("spend_in_preflight", [0.0, 3.0])
def test_preflight_and_queries_share_total_budget(spend_in_preflight):
    clock = Clock()
    calls = []

    class Preflight:
        def execute(self, original):
            assert original.timeout == 8
            result = domain_validator.DomainValidator().execute(original)
            clock.elapsed += spend_in_preflight
            return result

    class Adapter:
        def query(self, question, resolver, budget, *, allow_network):
            assert allow_network
            calls.append(budget.remaining())
            now = datetime.now(UTC)
            if len(calls) == 1:
                clock.elapsed += 2
                return question.outcome(
                    resolver,
                    QueryStatus.NODATA,
                    now,
                    0,
                    negative_ttl=60,
                    rcode=0,
                    observed_at=now,
                    terminal=question.qname,
                )
            clock.elapsed += budget.remaining()
            raise TimeoutError

    result = DNSChecker(Adapter(), preflight=Preflight(), clock=clock).execute(request(timeout=8))
    assert result.status == ToolStatus.PARTIAL
    assert result.duration_ms == 8000
    data = result.data
    assert calls == ([5, 5, 1] if spend_in_preflight == 0 else [5, 3])
    assert data.attempted_count == len(calls)
    assert data.completed_count == 1 and data.skipped_count + len(calls) == 12
    skipped = [query for query in data.queries if query.status == QueryStatus.SKIPPED]
    assert all(query.queried_at is None and query.rcode is None for query in skipped)
    ids = {e.details.get("query_id") for e in result.evidence}
    assert ids.isdisjoint(str(query.query_id) for query in skipped)


def test_preflight_can_exhaust_budget():
    clock = Clock()

    class SlowPreflight:
        def execute(self, original):
            result = domain_validator.DomainValidator().execute(original)
            clock.elapsed += 2
            return result

    result = DNSChecker(NoDNS(), preflight=SlowPreflight(), clock=clock).execute(request(timeout=1))
    assert result.status == ToolStatus.TIMEOUT and result.data is None


# M04-T18, T19
@pytest.mark.parametrize("quantity", ["record_count", "serialized_bytes"])
def test_inventory_retention_limits(quantity):
    class ManyRecords:
        def query(self, question, resolver, budget, *, allow_network):
            now = datetime.now(UTC)
            if quantity == "record_count" and question.qtype in {RecordType.A, RecordType.AAAA}:
                records = tuple(
                    DNSRecord(
                        query_id=question.query_id,
                        owner=question.qname,
                        rrtype=question.qtype,
                        ttl=60,
                        observed_at=now,
                        payload=AddressData(
                            ip=f"8.8.8.{i}"
                            if question.qtype == RecordType.A
                            else f"2001:4860::{i:x}"
                        ),
                    )
                    for i in range(1, 129)
                )
            elif quantity == "record_count" and question.qtype == RecordType.NS:
                from website_modernization.models.dns import NameData

                records = (
                    DNSRecord(
                        query_id=question.query_id,
                        owner=question.qname,
                        rrtype=question.qtype,
                        ttl=60,
                        observed_at=now,
                        payload=NameData(target="ns.example.com."),
                    ),
                )
            elif quantity == "serialized_bytes" and question.qtype == RecordType.CAA:
                records = tuple(
                    DNSRecord(
                        query_id=question.query_id,
                        owner=question.qname,
                        rrtype=question.qtype,
                        ttl=60,
                        observed_at=now,
                        payload=CAAData(
                            flags=i,
                            tag_base64="YQ==",
                            value_base64="AAAA" * 4300,
                        ),
                    )
                    for i in range(1, 129)
                )
            else:
                records = ()
            return question.outcome(
                resolver,
                QueryStatus.ANSWER if records else QueryStatus.NODATA,
                now,
                0,
                negative_ttl=None if records else 60,
                rcode=0,
                observed_at=now,
                records=records,
                terminal=question.qname,
            )

    result = DNSChecker(ManyRecords()).execute(request())
    assert result.status == ToolStatus.PARTIAL
    assert any(query.truncated for query in result.data.queries)
    assert len(result.model_dump_json().encode("utf-8")) < MAX_OUTPUT
    assert sum(len(query.records) for query in result.data.queries) == (
        512 if quantity == "record_count" else 0
    )
    document = result.data.model_dump(mode="json")
    assert DNSResult.model_validate(document) == result.data
    document["completed_count"] += 1
    with pytest.raises(ValidationError):
        DNSResult.model_validate(document)


def test_mismatched_adapter_response_is_malformed_and_other_queries_continue():
    class Mismatch:
        def query(self, question, resolver, budget, *, allow_network):
            now = datetime.now(UTC)
            if question.qtype == RecordType.A:
                from website_modernization.network.resolver import Question

                question = Question(question.query_id, "unrelated.example.com.", question.qtype)
            return question.outcome(
                resolver,
                QueryStatus.NODATA,
                now,
                0,
                negative_ttl=60,
                rcode=0,
                observed_at=now,
                terminal=question.qname,
            )

    result = DNSChecker(Mismatch()).execute(request())
    assert result.status == ToolStatus.PARTIAL
    assert result.data.completed_count == 10
    assert result.data.queries[0].status == QueryStatus.MALFORMED


@pytest.mark.parametrize(
    "stage", ["preflight", "adapter", "evidence", "summary", "inventory", "serialize", "fatal"]
)
def test_unexpected_failures_are_safe_and_preserve_observations(monkeypatch, stage):
    secret = "https://user:password@example.com/private?token=secret"
    calls = []

    class Adapter:
        def query(self, question, resolver, budget, *, allow_network):
            calls.append(question.qtype)
            if stage == "adapter" and len(calls) == 2:
                raise RuntimeError(secret)
            now = datetime.now(UTC)
            return question.outcome(
                resolver,
                QueryStatus.NODATA,
                now,
                0,
                rcode=0,
                observed_at=now,
                negative_ttl=30,
                terminal=question.qname,
            )

    class Preflight:
        def execute(self, original):
            if stage == "preflight":
                raise RuntimeError(secret)
            return domain_validator.DomainValidator().execute(original)

    from website_modernization.models.tool import ToolResult
    from website_modernization.tools import dns_checker as module

    target, name = {
        "evidence": (module, "_query_evidence"),
        "inventory": (module, "DNSResult"),
        "summary": (module, "Evidence"),
        "fatal": (module, "DNSResult"),
        "serialize": (ToolResult[DNSResult], "model_dump_json"),
    }.get(stage, (None, None))
    if target is not None:
        original = getattr(target, name)
        failures = 0

        def fail_once(*args, **kwargs):
            nonlocal failures
            if stage == "fatal" or (
                not failures
                and (stage != "summary" or kwargs.get("attribute") == "dns.inventory_complete")
            ):
                failures += 1
                raise RuntimeError(secret)
            return original(*args, **kwargs)

        monkeypatch.setattr(target, name, fail_once)

    result = DNSChecker(Adapter(), preflight=Preflight()).execute(request(secret.split("@")[1]))
    assert "secret" not in result.model_dump_json()
    assert "password" not in result.model_dump_json()
    if stage == "preflight":
        assert result.status == ToolStatus.FAILED and result.target == "[redacted]"
        assert result.errors[0].code == "preflight_failed"
        assert not calls and result.data is None
    elif stage == "fatal":
        assert len(calls) == 12 and result.status == ToolStatus.FAILED
        assert result.errors[0].code == "result_construction_failed"
        assert result.data is None and not result.evidence
    else:
        assert len(calls) == 12 and result.status == ToolStatus.PARTIAL
        assert result.data.completed_count == (11 if stage == "adapter" else 12)
        assert result.data.queries[0].status == QueryStatus.NODATA
        assert result.data.queries[-1].status == QueryStatus.NODATA
        if stage == "adapter":
            assert result.data.queries[1].error.code == "adapter_error"
        else:
            assert result.errors[0].code == "result_construction_failed"


def test_incomplete_negative_outcomes_do_not_count_as_completed():
    class Adapter:
        def query(self, question, resolver, budget, *, allow_network):
            status = {
                RecordType.A: QueryStatus.NODATA,
                RecordType.AAAA: QueryStatus.INCONCLUSIVE,
            }.get(question.qtype, QueryStatus.REFERRAL)
            now = datetime.now(UTC)
            return question.outcome(
                resolver,
                status,
                now,
                0,
                rcode=0,
                observed_at=now,
                terminal=question.qname,
                negative_ttl=10 if status == QueryStatus.NODATA else None,
            )

    result = DNSChecker(Adapter()).execute(request())
    assert result.status == ToolStatus.PARTIAL
    assert (result.data.completed_count, result.data.failed_count) == (2, 10)
    query = result.data.queries[1]
    evidence = {
        e.attribute: e for e in result.evidence if e.details.get("query_id") == str(query.query_id)
    }
    assert evidence["dns.query_status"].value == "inconclusive"
    assert evidence["dns.rcode"].value == 0
    assert evidence["dns.records"].value is None
    assert evidence["dns.records"].observed_at == query.observed_at


@pytest.mark.parametrize("stage", ["preflight", "adapter"])
@pytest.mark.parametrize("error", [KeyboardInterrupt, AsyncCancelled, FutureCancelled])
def test_interruptions_and_cancellation_propagate(stage, error):
    class Interrupted:
        def execute(self, _request):
            raise error

        def query(self, *_args, **_kwargs):
            raise error

    checker = DNSChecker(Interrupted(), preflight=Interrupted() if stage == "preflight" else None)
    with pytest.raises(error):
        checker.execute(request())


def test_complete_artifact_budget_accounts_for_long_names_aliases_and_evidence():
    from website_modernization.models.dns import NameData, record_json_size

    class LargeInventory:
        retained_bytes = 0

        def query(self, question, resolver, budget, *, allow_network):
            now = datetime.now(UTC)
            chain = ()
            records = ()
            if question.qtype == RecordType.A and question.qname == "example.com.":
                chain = tuple(f"{index}" + ".".join([r"\001" * 60] * 4) + "." for index in range(8))
                owners = (question.qname, *chain[:-1])
                records = tuple(
                    DNSRecord(
                        query_id=question.query_id,
                        owner=owner,
                        rrtype=RecordType.CNAME,
                        ttl=60,
                        observed_at=now,
                        payload=NameData(target=target),
                    )
                    for owner, target in zip(owners, chain, strict=True)
                ) + (
                    DNSRecord(
                        query_id=question.query_id,
                        owner=chain[-1],
                        rrtype=RecordType.A,
                        ttl=60,
                        observed_at=now,
                        payload=AddressData(ip="8.8.8.8"),
                    ),
                )
            elif question.qtype == RecordType.CAA:
                batch = []
                for i in range(128):
                    remaining = MAX_OUTPUT - 1000 - self.retained_bytes
                    chunks = min((remaining - 500) // 4, 20_000)
                    if chunks < 1:
                        break
                    record = DNSRecord(
                        query_id=question.query_id,
                        owner=question.qname,
                        rrtype=RecordType.CAA,
                        ttl=60,
                        observed_at=now,
                        payload=CAAData(flags=i, tag_base64="YQ==", value_base64="AAAA" * chunks),
                    )
                    self.retained_bytes += record_json_size(record)
                    batch.append(record)
                records = tuple(batch)
            if question.qtype != RecordType.CAA:
                self.retained_bytes += sum(map(record_json_size, records))
            return question.outcome(
                resolver,
                QueryStatus.ANSWER if records else QueryStatus.NODATA,
                now,
                0,
                rcode=0,
                observed_at=now,
                negative_ttl=None if records else 30,
                records=records,
                chain=chain,
                terminal=chain[-1] if chain else question.qname,
            )

    from website_modernization.models.tool import ToolResult

    adapter = LargeInventory()
    result = DNSChecker(adapter).execute(request())
    assert MAX_OUTPUT - 1500 < adapter.retained_bytes < MAX_OUTPUT
    document = result.model_dump_json()
    assert len(document.encode("utf-8")) + 1 <= MAX_OUTPUT
    assert ToolResult[DNSResult].model_validate_json(document) == result
    assert result.status == ToolStatus.PARTIAL
    assert (result.data.completed_count, result.data.failed_count) == (11, 1)
    first, limited = result.data.queries[0], result.data.queries[-2]
    assert len(first.cname_chain) == 8 and len(first.records) == 9
    assert limited.status == QueryStatus.LIMIT and not limited.records
    attributes = {
        e.attribute: e
        for e in result.evidence
        if e.details.get("query_id") == str(limited.query_id)
    }
    assert attributes["dns.records"].value is None
    assert attributes["dns.query_status"].value == "limit_exceeded"
    ids = {e.evidence_id for e in result.evidence}
    assert all(set(e.supporting_evidence_ids) <= ids for e in result.evidence)


def test_late_adapter_result_is_timed_out_with_known_rcode():
    clock = Clock()

    class LateAdapter:
        def query(self, question, resolver, budget, *, allow_network):
            clock.elapsed += budget.remaining()
            now = datetime.now(UTC)
            return question.outcome(
                resolver,
                QueryStatus.NODATA,
                now,
                0,
                rcode=0,
                observed_at=now,
                terminal=question.qname,
                negative_ttl=30,
            )

    result = DNSChecker(LateAdapter(), clock=clock).execute(request(timeout=2))
    assert result.status == ToolStatus.TIMEOUT
    first = result.data.queries[0]
    assert first.status == QueryStatus.TIMEOUT
    assert first.rcode == 0 and first.observed_at is not None
    assert not first.records and first.negative_ttl is None
    assert result.data.skipped_count == 11
