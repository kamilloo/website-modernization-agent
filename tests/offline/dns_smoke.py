"""Shared synthetic CLI adapter and standalone installed-wheel smoke."""

import io
import sys
from contextlib import redirect_stdout
from datetime import UTC, datetime

from website_modernization.cli import main
from website_modernization.models.dns import (
    AddressData,
    DNSRecord,
    DNSResult,
    QueryStatus,
    RecordType,
)
from website_modernization.models.tool import ToolResult
from website_modernization.tools.dns_checker import DNSChecker


class SyntheticDNS:
    def __init__(self, mode):
        self.mode = mode
        self.calls = []

    def query(self, question, resolver, budget, *, allow_network=False):
        assert allow_network
        assert resolver.address == "9.9.9.9"
        assert resolver.port == 53
        assert question.qname.endswith(".")
        assert 0 < budget.remaining() <= 5
        self.calls.append(question)
        now = datetime.now(UTC)
        if self.mode == "timeout":
            raise TimeoutError("synthetic transport timeout")
        if self.mode == "failed":
            raise OSError("synthetic transport failure")
        if self.mode == "negative":
            return question.outcome(
                resolver,
                QueryStatus.NXDOMAIN,
                now,
                0,
                rcode=3,
                observed_at=now,
                terminal=question.qname,
            )
        if question.qtype == RecordType.A and question.qname == "example.com.":
            records = tuple(
                DNSRecord(
                    owner=question.qname,
                    query_id=question.query_id,
                    rrtype=RecordType.A,
                    ttl=300,
                    observed_at=now,
                    payload=AddressData(ip=address),
                )
                for address in ("8.8.8.8", "192.0.2.10")
            )
            return question.outcome(
                resolver,
                QueryStatus.ANSWER,
                now,
                0,
                records=records,
                rcode=0,
                observed_at=now,
                terminal=question.qname,
            )
        if question.qtype == RecordType.AAAA and self.mode == "partial":
            status = (
                QueryStatus.REFERRAL
                if question.qname == "example.com."
                else QueryStatus.INCONCLUSIVE
            )
            return question.outcome(
                resolver,
                status,
                now,
                0,
                rcode=0,
                observed_at=now,
                terminal=question.qname,
            )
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


def exercise(mode):
    adapter = SyntheticDNS(mode)
    stdout = io.StringIO()
    with redirect_stdout(stdout):
        exit_code = main(
            [
                "dns",
                "https://WWW.example.com/private?token=synthetic-secret#fragment",
                "--resolver",
                "9.9.9.9",
                "--allow-network",
            ],
            dns_checker=DNSChecker(adapter),
        )
    document = stdout.getvalue()
    result = ToolResult[DNSResult].model_validate_json(document)
    return exit_code, result, document, adapter.calls


if __name__ == "__main__":
    for status, expected_exit, completed in (
        ("success", 0, 12),
        ("partial", 3, 10),
        ("timeout", 1, 0),
        ("failed", 1, 0),
    ):
        code, result, document, calls = exercise(status)
        assert code == expected_exit and result.status.value == status
        assert len(calls) == 12 and result.data.completed_count == completed
        assert result.target == "www.example.com"
        assert "synthetic-secret" not in document and "/private" not in document
        if sys.argv[1:] == ["--examples"]:
            if status in {"success", "partial"}:
                print(document, end="")
        else:
            print(f"Installed DNS wheel: {status}, exit={code}, completed={completed}/12")
