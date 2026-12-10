import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from website_modernization.config import MAX_INPUT_BYTES
from website_modernization.models.import_result import ImportResult, RejectionCode
from website_modernization.supply.base import WebsiteSource
from website_modernization.supply.manual_importer import ImportFailure, ManualImporter, _Import

ROOT = Path(__file__).resolve().parents[3]
FIXTURES = ROOT / "tests" / "fixtures"


@pytest.fixture
def fetch(tmp_path):
    source: WebsiteSource = ManualImporter()

    def read(content, suffix=".json"):
        path = tmp_path / f"synthetic{suffix}"
        path.write_text(content, encoding="utf-8")
        return source.fetch(path)

    return read


def test_t09_grouped_and_flat():
    importer = ManualImporter()
    grouped = importer.fetch(ROOT / "input" / "website_groups.example.json")
    flat = importer.fetch(FIXTURES / "website-seeds.json")
    assert [group.group_id for group in grouped.groups] == ["G001", "G002"]
    assert [group.group_id for group in flat.groups] == ["G1", "G2"]
    assert len(flat.groups[0].websites) == 3
    assert len(flat.warnings) == 2
    assert flat.groups[1].websites[0].country == "DE"
    assert flat.groups[0].websites[0].source_record_id == "synthetic-1"


def test_t10_valid_csv():
    result = ManualImporter().fetch(FIXTURES / "website-seeds.csv")
    seed = result.groups[0].websites[0]
    assert result.counts.accepted_records == 3
    assert seed.business_name == "Próba, sp. z o.o."
    assert seed.pkd_code == "62.01.Z"
    assert seed.source_license == "Synthetic fixtures"
    assert seed.source_location == "CSV line 2"
    assert result.groups[0].websites[1].business_name is None


def test_t10_csv_multiline_and_row_width(fetch):
    result = fetch('group_id,group_name,website\nG1,"Sample\nGroup",example.com\nG1,bad\n', ".csv")
    assert result.groups[0].websites[0].source_location == "CSV line 2"
    assert result.rejected_records[0].source_location == "CSV line 4"


@pytest.mark.parametrize("content", ["", " \n ", "\ufeff"])
def test_t11_empty_physical_file(fetch, content):
    with pytest.raises(ImportFailure, match="empty"):
        fetch(content)


@pytest.mark.parametrize(
    ("content", "suffix", "groups"),
    [
        ('{"groups":[]}', ".json", 0),
        ('{"seeds":[]}', ".json", 0),
        ('{"groups":[{"group_id":"G1","name":"Empty","websites":[]}]}', ".json", 1),
        ("group_id,group_name,website\n", ".csv", 0),
    ],
)
def test_t11_explicit_empty_input(fetch, content, suffix, groups):
    result = fetch(content, suffix)
    assert result.counts.group_count == groups
    assert result.status == "success"
    assert result.counts.input_records == 0
    assert result.warnings


@pytest.mark.parametrize(
    "content",
    [
        "{",
        "[]",
        '{"groups": [], "seeds": []}',
        '{"groups": {}, "seeds_unrecognized": []}',
        "{}",
        '{"groups": [], "groups": []}',
        '{"seeds": [NaN]}',
        '{"groups": [{"group_id":"G1","name":"A"}]}',
        '{"groups": [' + "[" * 1100 + "]" * 1100 + "]}",
    ],
)
def test_t12_fatal_structure(fetch, content):
    with pytest.raises(ImportFailure):
        fetch(content)


def test_t12_partial_grouped_json(fetch):
    result = fetch(
        '{"groups":[{"group_id":"G1","name":"A","websites":[{"website":"example.org"},{}]},'
        '{"group_id":"G1","name":"A","websites":["example.com"]},'
        '{"group_id":"G1","name":"B","websites":["example.com"]},'
        '{"group_id":1,"name":"A","websites":["example.com"]}]}'
    )
    assert result.status == "partial"
    assert result.counts.input_records == 5
    assert result.counts.accepted_records == 2
    assert [item.code for item in result.rejected_records] == [
        RejectionCode.INVALID_RECORD,
        RejectionCode.CONFLICTING_GROUP,
        RejectionCode.INVALID_GROUP,
    ]
    assert [seed.original_url for seed in result.groups[0].websites] == [
        "example.org",
        "example.com",
    ]


@pytest.mark.parametrize(
    "content",
    [
        "group_id,website\nG1,example.com\n",
        "group_id,group_name,website,website\n",
        'group_id,group_name,website\nG1,A,"example.com',
    ],
)
def test_t13_fatal_csv(fetch, content):
    with pytest.raises(ImportFailure):
        fetch(content, ".csv")


@pytest.mark.parametrize("target", ["", " \t ", 1, None, False, "\ud800"])
def test_t14_invalid_target(fetch, target):
    result = fetch(json.dumps({"seeds": [dict(group_id="G1", group_name="A", website=target)]}))
    assert result.status == "partial"
    assert result.counts.rejected_records == 1
    assert result.counts.accepted_records == 0


def test_t15_exact_duplicates():
    result = ManualImporter().fetch(FIXTURES / "website-seeds.json")
    seeds = [seed for group in result.groups for seed in group.websites]
    assert result.counts.duplicate_occurrences == 2
    assert len({seed.seed_id for seed in seeds}) == len(seeds) == 7


def test_t16_memberships_and_raw_spelling():
    result = ManualImporter().fetch(FIXTURES / "website-seeds.json")
    assert [[seed.original_url for seed in group.websites] for group in result.groups] == [
        [" Example.com ", " Example.com ", "https://example.com"],
        ["example.com", "www.example.com", "Example.com", "example.com"],
    ]
    assert result.counts.distinct_raw_targets == 5


@pytest.mark.parametrize(
    ("name", "city"), [("website-seeds.csv", "Łódź"), ("website-seeds.json", "Łódź")]
)
def test_t17_utf8_bom(tmp_path, name, city):
    path = tmp_path / name.upper()
    path.write_text((FIXTURES / name).read_text(encoding="utf-8"), encoding="utf-8-sig")
    assert ManualImporter().fetch(path).groups[0].websites[0].city == city


def test_t18_missing_and_unsupported(tmp_path):
    for name in ("missing.csv", "unsupported.txt"):
        with pytest.raises(ImportFailure):
            ManualImporter().fetch(tmp_path / name)


def test_t18_bounded_utf8_regular_file(tmp_path):
    path = tmp_path / "synthetic.json"
    path.mkdir()
    with pytest.raises(ImportFailure):
        ManualImporter().fetch(path)
    path.rmdir()
    for payload in (b"\xff", b" " * (MAX_INPUT_BYTES + 1)):
        path.write_bytes(payload)
        with pytest.raises(ImportFailure):
            ManualImporter().fetch(path)


def test_t19_reconciled_round_trip():
    result = ManualImporter().fetch(FIXTURES / "website-seeds.csv")
    seed = result.groups[0].websites[1]
    assert seed.source_record_id == seed.source_location == "CSV line 3"
    assert seed.source_id == result.source_id == "S01"
    assert seed.collected_at == result.started_at
    assert ImportResult.model_validate_json(result.model_dump_json()) == result
    bad = result.model_dump()
    bad["counts"]["input_records"] += 1
    with pytest.raises(ValidationError):
        ImportResult.model_validate(bad)
    with pytest.raises(ValidationError):
        ImportResult.model_validate(result.model_dump() | {"status": "partial"})


@pytest.mark.parametrize(
    ("payload", "suffix"),
    [
        ('{"seeds":[{},{}]}', ".json"),
        ('{"groups":[{"group_id":"G1","name":"A","websites":["a","b"]}]}', ".json"),
        ("group_id,group_name,website\nG1,A,a\n\nG1,A,b\n", ".csv"),
    ],
)
def test_record_limit(fetch, monkeypatch, payload, suffix):
    monkeypatch.setattr("website_modernization.supply.manual_importer.MAX_WEBSITE_RECORDS", 1)
    with pytest.raises(ImportFailure, match="website record limit"):
        fetch(payload, suffix)


def test_group_envelope_limit(fetch, monkeypatch):
    monkeypatch.setattr("website_modernization.supply.manual_importer.MAX_GROUP_ENVELOPES", 0)
    with pytest.raises(ImportFailure, match="group envelope limit"):
        fetch('{"groups":[{"group_id":"G1","name":"A","websites":[]}]}')


def test_invalid_empty_group(fetch):
    with pytest.raises(ImportFailure, match="Group identity is invalid"):
        fetch('{"groups":[{"name":"Sample","websites":[]}]}')


def test_flat_group_conflict(fetch):
    result = fetch(
        '{"seeds":[{"group_id":"G1","group_name":"A","website":"example.com"},'
        '{"group_id":"G1","group_name":"B","website":"example.com"}]}'
    )
    assert result.counts.accepted_records == 1
    assert result.rejected_records[0].code == RejectionCode.CONFLICTING_GROUP


@pytest.mark.parametrize(
    ("payload", "suffix"),
    [
        ('{"seeds":[{"group_id":"G1","group_name":"A","website":"example.com"}]}', ".json"),
        ('{"groups":[{"group_id":"G1","name":"A","websites":["example.com"]}]}', ".json"),
        ("group_id,group_name,website\nG1,A,example.com\n", ".csv"),
    ],
)
@pytest.mark.parametrize("processed_copies", [0, 2])
def test_independent_record_count_detects_parser_loss_or_duplication(
    fetch, monkeypatch, payload, suffix, processed_copies
):
    add_website = _Import.add_website

    def process_incorrectly(self, *args, **kwargs):
        for _ in range(processed_copies):
            add_website(self, *args, **kwargs)

    monkeypatch.setattr(_Import, "add_website", process_incorrectly)
    with pytest.raises(ImportFailure, match="Input record count") as error:
        fetch(payload, suffix)
    assert error.value.code == "record_count_mismatch"
