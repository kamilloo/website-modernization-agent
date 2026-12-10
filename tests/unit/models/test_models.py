from datetime import UTC, datetime, timedelta, timezone
from uuid import uuid4

import pytest
from pydantic import BaseModel, ValidationError

from website_modernization.models.evidence import Evidence, EvidenceType, VerificationStatus
from website_modernization.models.tool import ToolError, ToolRequest, ToolResult, ToolStatus
from website_modernization.models.website import WebsiteSeed
from website_modernization.tools.base import Tool


@pytest.fixture
def seed_fields():
    return dict(
        seed_id=uuid4(),
        original_url=" HTTPS://EXAMPLE.COM ",
        source_id="S01",
        source_location="$.seeds[0]",
        collected_at=datetime(2026, 12, 10, tzinfo=UTC),
    )


def test_t01_valid_seed(seed_fields):
    seed = WebsiteSeed(**seed_fields)
    assert seed.original_url == " HTTPS://EXAMPLE.COM "
    assert WebsiteSeed.model_validate_json(seed.model_dump_json()) == seed


@pytest.mark.parametrize("value", [None, "", "  ", 42, False])
def test_t02_invalid_required_text(seed_fields, value):
    with pytest.raises(ValidationError):
        WebsiteSeed(**(seed_fields | {"original_url": value}))
    del seed_fields["original_url"]
    with pytest.raises(ValidationError):
        WebsiteSeed(**seed_fields)


def test_t03_optional_unknowns(seed_fields):
    seed = WebsiteSeed(**seed_fields)
    for field in ("hostname", "registrable_domain", "country", "city", "source_record_id"):
        assert seed.model_dump()[field] is None


def test_t04_utc(seed_fields):
    offset = timezone(timedelta(hours=2))
    seed_fields["collected_at"] = datetime(2026, 12, 10, 2, tzinfo=offset)
    seed = WebsiteSeed(**seed_fields)
    assert seed.collected_at == datetime(2026, 12, 10, tzinfo=UTC)
    assert seed.collected_at.tzinfo is UTC
    seed_fields["collected_at"] = datetime(2026, 12, 10)
    with pytest.raises(ValidationError):
        WebsiteSeed(**seed_fields)
    with pytest.raises(ValidationError):
        WebsiteSeed.model_validate_json(seed.model_dump_json().replace("00:00:00Z", "00:00:00"))


def test_t05_evidence_enums():
    fields = dict(
        evidence_id=uuid4(),
        subject="example.com",
        attribute="synthetic.value",
        source="synthetic",
        observed_at=datetime(2026, 12, 10, tzinfo=UTC),
    )
    for evidence_type in EvidenceType:
        for verification_status in VerificationStatus:
            evidence = Evidence(
                **fields, evidence_type=evidence_type, verification_status=verification_status
            )
            assert evidence.value is None
            assert Evidence.model_validate_json(evidence.model_dump_json()) == evidence
    for extra in (
        {"evidence_type": "bogus"},
        {"verification_status": "bogus"},
        {"value": object()},
        {"value": float("inf")},
    ):
        with pytest.raises(ValidationError):
            Evidence(
                **(fields | dict(evidence_type="observed", verification_status="verified") | extra)
            )


class SyntheticData(BaseModel):
    healthy: bool


class SyntheticTool:
    def execute(self, request: ToolRequest) -> ToolResult[SyntheticData]:
        return ToolResult[SyntheticData](
            tool_name="synthetic",
            tool_version="0",
            execution_id=uuid4(),
            target=request.target,
            status=ToolStatus.SUCCESS,
            started_at=datetime(2026, 12, 10, tzinfo=UTC),
            duration_ms=0,
            data=SyntheticData(healthy=False),
        )


@pytest.fixture
def tool_result():
    tool: Tool[ToolRequest, ToolResult[SyntheticData]] = SyntheticTool()
    return tool.execute(
        ToolRequest(target="example.com", timeout=1, policy_version="1", config_version="1")
    )


def test_t06_generic_result(tool_result):
    restored = ToolResult[SyntheticData].model_validate_json(tool_result.model_dump_json())
    assert restored == tool_result
    assert isinstance(restored.data, SyntheticData)
    for field, value in (("duration_ms", -1), ("status", "healthy"), ("schema_version", "2")):
        with pytest.raises(ValidationError):
            ToolResult[SyntheticData].model_validate(tool_result.model_dump() | {field: value})
    for timeout in (0, -1, float("inf"), "1"):
        with pytest.raises(ValidationError):
            ToolRequest(
                target="example.com", timeout=timeout, policy_version="1", config_version="1"
            )


def test_t07_target_condition(tool_result):
    assert tool_result.status is ToolStatus.SUCCESS
    assert tool_result.data.healthy is False


def test_t08_structured_error(tool_result):
    error = ToolError(code="synthetic", message="Synthetic failure.", retryable=True)
    failed = ToolResult[SyntheticData].model_validate(
        tool_result.model_dump() | dict(status="failed", data=None, errors=[error.model_dump()])
    )
    assert failed.errors == [error]
    assert failed.data is None
