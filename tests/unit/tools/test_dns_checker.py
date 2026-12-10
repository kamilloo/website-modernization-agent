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
                    rcode=0,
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
                            value_base64="AAAA" * 3200,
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
                rcode=0,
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
                rcode=0,
                terminal=question.qname,
            )

    result = DNSChecker(Mismatch()).execute(request())
    assert result.status == ToolStatus.PARTIAL
    assert result.data.completed_count == 10
    assert result.data.queries[0].status == QueryStatus.MALFORMED
