import csv
import io
import json
import os
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, NoReturn
from uuid import uuid4

from pydantic import BaseModel, BeforeValidator, ValidationError

from ..config import MAX_GROUP_ENVELOPES, MAX_INPUT_BYTES, MAX_WEBSITE_RECORDS
from ..models.common import RequiredText
from ..models.import_result import (
    ImportCounts,
    ImportFormat,
    ImportResult,
    ImportStatus,
    RejectedRecord,
    RejectionCode,
)
from ..models.website import WebsiteGroup, WebsiteSeed

SOURCE_ID = "S01"


class ImportFailure(Exception):
    """Fatal local input failure with a message safe to display."""

    def __init__(self, message: str, *, code: str = "import_failed") -> None:
        super().__init__(message)
        self.code = code


def read_input(path: Path) -> bytes:
    try:
        # Nonblocking open prevents a FIFO substituted for the input from blocking.
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ImportFailure("Input must be a regular file.")
            raw = stream.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            raise ImportFailure("Input exceeds the 5 MiB limit.")
    except (OSError, ValueError):
        raise ImportFailure("Input could not be read as a local UTF-8 file.") from None
    return raw


def _blank_to_none(value: object) -> object:
    return None if isinstance(value, str) and not value.strip() else value


type OptionalMetadata = Annotated[RequiredText | None, BeforeValidator(_blank_to_none)]


class _Metadata(BaseModel):
    business_name: OptionalMetadata = None
    business_category: OptionalMetadata = None
    pkd_code: OptionalMetadata = None
    country: OptionalMetadata = None
    region: OptionalMetadata = None
    city: OptionalMetadata = None
    source_record_id: OptionalMetadata = None
    source_license: OptionalMetadata = None


class _WebsiteRow(_Metadata):
    website: RequiredText


class _GroupIdentity(BaseModel):
    group_id: RequiredText
    group_name: RequiredText


class _Import:
    def __init__(self) -> None:
        self.started_at = datetime.now(UTC)
        self.groups: dict[str, WebsiteGroup] = {}
        self.rejections: list[RejectedRecord] = []
        self.warnings: dict[str, None] = {}
        self.record_count = 0

    def count_records(self, count: int) -> None:
        self.record_count += count
        if self.record_count > MAX_WEBSITE_RECORDS:
            raise ImportFailure("Input exceeds the website record limit.")

    def reject(self, location: str, code: RejectionCode, message: str) -> None:
        self.rejections.append(RejectedRecord(source_location=location, code=code, message=message))

    def unknown_fields(self, fields: set[str], known: set[str]) -> None:
        if fields - known:
            self.warnings["Unrecognized input fields were ignored."] = None

    def group(self, identity: _GroupIdentity) -> WebsiteGroup:
        group = self.groups.get(identity.group_id)
        if group is None:
            group = WebsiteGroup(group_id=identity.group_id, name=identity.group_name, websites=[])
            self.groups[identity.group_id] = group
        return group

    def conflict(self, identity: _GroupIdentity) -> bool:
        group = self.groups.get(identity.group_id)
        return group is not None and group.name != identity.group_name

    def add_website(
        self, raw: object, location: str, identity: _GroupIdentity, *, grouped: bool
    ) -> None:
        if self.conflict(identity):
            self.reject(location, RejectionCode.CONFLICTING_GROUP, "Group name conflicts.")
            return
        if grouped and isinstance(raw, str):
            raw = {"website": raw}
        if isinstance(raw, dict):
            known = set(_WebsiteRow.model_fields)
            if not grouped:
                known.update(_GroupIdentity.model_fields)
            self.unknown_fields(set(raw), known)
        try:
            row = _WebsiteRow.model_validate(raw)
        except ValidationError:
            self.reject(location, RejectionCode.INVALID_RECORD, "Website record is invalid.")
            return
        if row.country is not None and row.country.strip().upper() != "PL":
            warning = "Explicit non-PL country metadata requires scope review."
            self.warnings[warning] = None
        self.group(identity).websites.append(
            WebsiteSeed(
                seed_id=uuid4(),
                original_url=row.website,
                business_name=row.business_name,
                business_category=row.business_category,
                pkd_code=row.pkd_code,
                country=row.country,
                region=row.region,
                city=row.city,
                source_license=row.source_license,
                source_record_id=row.source_record_id or location,
                source_id=SOURCE_ID,
                source_location=location,
                collected_at=self.started_at,
            )
        )

    def flat_row(self, raw: object, location: str) -> None:
        try:
            identity = _GroupIdentity.model_validate(raw)
        except ValidationError:
            self.reject(location, RejectionCode.INVALID_GROUP, "Group identity is invalid.")
            return
        self.add_website(raw, location, identity, grouped=False)

    def grouped(self, raw: object, location: str) -> None:
        if not isinstance(raw, dict) or not isinstance(raw.get("websites"), list):
            raise ImportFailure("JSON group must contain a websites array.")
        self.unknown_fields(set(raw), {"group_id", "name", "websites"})
        websites = raw["websites"]
        self.count_records(len(websites))
        try:
            identity = _GroupIdentity.model_validate(
                {"group_id": raw.get("group_id"), "group_name": raw.get("name")}
            )
        except ValidationError:
            code = RejectionCode.INVALID_GROUP
            message = "Group identity is invalid."
        else:
            if not self.conflict(identity):
                self.group(identity)
                for index, website in enumerate(websites):
                    self.add_website(
                        website, f"{location}.websites[{index}]", identity, grouped=True
                    )
                return
            code = RejectionCode.CONFLICTING_GROUP
            message = "Group name conflicts."
        if not websites:
            raise ImportFailure(message)
        for index in range(len(websites)):
            self.reject(f"{location}.websites[{index}]", code, message)

    def result(self, input_format: ImportFormat) -> ImportResult:
        groups = list(self.groups.values())
        counts = ImportCounts.from_records(groups, len(self.rejections))
        if self.record_count != counts.accepted_records + counts.rejected_records:
            raise ImportFailure(
                "Input record count does not match the accepted and rejected records.",
                code="record_count_mismatch",
            )
        if not self.record_count:
            self.warnings["Input contains no website records."] = None
        return ImportResult(
            run_id=uuid4(),
            source_id=SOURCE_ID,
            format=input_format,
            started_at=self.started_at,
            status=ImportStatus.PARTIAL if self.rejections else ImportStatus.SUCCESS,
            groups=groups,
            rejected_records=self.rejections,
            warnings=list(self.warnings),
            counts=counts,
        )


def _json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _invalid_constant(_: str) -> NoReturn:
    raise ValueError("Nonstandard JSON constant")


def _parse_json(content: str, state: _Import) -> None:
    try:
        root = json.loads(content, object_pairs_hook=_json_object, parse_constant=_invalid_constant)
    except (ValueError, RecursionError):
        raise ImportFailure("Input contains malformed JSON.") from None
    if not isinstance(root, dict):
        raise ImportFailure("JSON root must be an object.")
    collections = {"groups", "seeds"} & root.keys()
    if len(collections) != 1:
        raise ImportFailure("JSON root must contain exactly one of groups or seeds.")
    collection = collections.pop()
    rows = root[collection]
    if not isinstance(rows, list):
        raise ImportFailure("JSON root collection must be an array.")
    state.unknown_fields(set(root), {collection})
    if collection == "groups":
        if len(rows) > MAX_GROUP_ENVELOPES:
            raise ImportFailure("Input exceeds the group envelope limit.")
        parse_row = state.grouped
    else:
        state.count_records(len(rows))
        parse_row = state.flat_row
    for index, row in enumerate(rows):
        parse_row(row, f"$.{collection}[{index}]")


def _parse_csv(content: str, state: _Import) -> None:
    reader = csv.reader(io.StringIO(content, newline=""), strict=True)
    required = {"group_id", "group_name", "website"}
    try:
        header = next(reader, [])
        if not required.issubset(header) or len(set(header)) != len(header):
            raise ImportFailure("CSV requires unique group_id, group_name and website headers.")
        state.unknown_fields(set(header), required | set(_Metadata.model_fields))
        while True:
            location = f"CSV line {reader.line_num + 1}"
            try:
                row = next(reader)
            except StopIteration:
                break
            if not row:
                continue
            state.count_records(1)
            if len(row) != len(header):
                state.reject(location, RejectionCode.INVALID_RECORD, "CSV row width is invalid.")
                continue
            state.flat_row(dict(zip(header, row, strict=True)), location)
    except csv.Error:
        raise ImportFailure(
            "Input contains malformed CSV or exceeds the CSV field limit."
        ) from None


def _input_format(suffix: str) -> ImportFormat:
    try:
        return ImportFormat(suffix.lower().removeprefix("."))
    except ValueError:
        raise ImportFailure("Input must have a .json or .csv extension.") from None


class ManualImporter:
    def fetch(self, path: Path) -> ImportResult:
        input_format = _input_format(path.suffix)
        return self._parse(read_input(path), input_format)

    def parse(self, raw: bytes, suffix: str) -> ImportResult:
        return self._parse(raw, _input_format(suffix))

    def _parse(self, raw: bytes, input_format: ImportFormat) -> ImportResult:
        if len(raw) > MAX_INPUT_BYTES:
            raise ImportFailure("Input exceeds the 5 MiB limit.")
        state = _Import()
        try:
            content = raw.decode("utf-8-sig")
        except UnicodeError:
            raise ImportFailure("Input could not be read as a local UTF-8 file.") from None
        if not content.strip():
            raise ImportFailure("Input file is empty.")
        if input_format == ImportFormat.JSON:
            _parse_json(content, state)
        else:
            _parse_csv(content, state)
        return state.result(input_format)
