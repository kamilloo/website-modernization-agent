import argparse
import sys
from importlib.metadata import version
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Never

from pydantic import ValidationError

from .models.domain import ValidatedDomain
from .models.import_result import ImportStatus
from .models.tool import ToolRequest, ToolResult, ToolStatus
from .supply.base import WebsiteSource
from .supply.manual_importer import ImportFailure, ManualImporter
from .tools.base import Tool
from .tools.domain_validator import (
    CONFIG_VERSION,
    MAX_PSL_TIMEOUT_SECONDS,
    POLICY_VERSION,
    DomainValidator,
)


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        super().error("Invalid domain arguments." if self.prog == "wma domain" else message)


def _persist_json(document: str, output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=output_path.parent, delete=False
        ) as stream:
            temporary_path = Path(stream.name)
            stream.write(document)
            stream.write("\n")
        temporary_path.replace(output_path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def _run_domain(target: str, output_path: Path | None) -> int:
    try:
        request = ToolRequest(
            target=target,
            timeout=MAX_PSL_TIMEOUT_SECONDS,
            policy_version=POLICY_VERSION,
            config_version=CONFIG_VERSION,
        )
    except ValidationError:
        print("Domain request requires a nonblank UTF-8 target.", file=sys.stderr)
        return 2

    validator: Tool[ToolRequest, ToolResult[ValidatedDomain]] = DomainValidator()
    result = validator.execute(request)
    document = result.model_dump_json(indent=2)
    valid = result.data.is_valid if result.data else None
    try:
        if output_path is None:
            print(document)
        else:
            _persist_json(document, output_path)
            validity = str(valid).lower() if valid is not None else "unknown"
            print(f"{result.status.value}: valid={validity}")
            print(f"Output: {str(output_path)!r}")
    except (OSError, RuntimeError, UnicodeError):
        print("Domain validation failed: could not write the result.", file=sys.stderr)
        return 1
    if result.status == ToolStatus.FAILED:
        print(f"Domain validation failed ({result.errors[0].code}).", file=sys.stderr)
        return 1
    if result.status == ToolStatus.TIMEOUT:
        print(f"Domain validation timed out ({result.errors[0].code}).", file=sys.stderr)
        return 1
    if not valid:
        reason = result.data.reason_code if result.data else None
        print(f"Domain rejected ({reason}).", file=sys.stderr)
        return 3
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _ArgumentParser(prog="wma", description="Website modernization tools")
    parser.add_argument(
        "--version", action="version", version=version("website-modernization-agent")
    )
    commands = parser.add_subparsers(dest="command", required=True)
    importer = commands.add_parser("import", help="Import a local JSON or CSV file")
    importer.add_argument("--input", type=Path, required=True)
    importer.add_argument("--output", type=Path, required=True)
    domain = commands.add_parser("domain", help="Validate a domain or URL offline")
    domain.add_argument("target", metavar="TARGET")
    domain.add_argument("--output", type=Path)
    args, extra = parser.parse_known_args(argv)
    if extra:
        if args.command == "domain":
            domain.error("Invalid domain arguments.")
        parser.error(f"unrecognized arguments: {' '.join(extra)}")
    if args.command == "domain":
        return _run_domain(args.target, args.output)

    source: WebsiteSource = ManualImporter()
    try:
        result = source.fetch(args.input)
        if args.output.resolve() == args.input.resolve() or (
            args.output.exists() and args.output.samefile(args.input)
        ):
            raise ImportFailure("Output must not refer to the input file.")
        _persist_json(result.model_dump_json(indent=2), args.output)
    except ImportFailure as error:
        print(f"Import failed: {error}", file=sys.stderr)
        return 1
    except (OSError, RuntimeError):
        print("Import failed: could not persist the output.", file=sys.stderr)
        return 1

    counts = result.counts
    print(
        f"{result.status.value}: groups={counts.group_count}, input={counts.input_records}, "
        f"accepted={counts.accepted_records}, distinct_raw_targets={counts.distinct_raw_targets}, "
        f"duplicate_occurrences={counts.duplicate_occurrences}, rejected={counts.rejected_records}"
    )
    print(f"Output: {str(args.output)!r}")
    return 3 if result.status == ImportStatus.PARTIAL else 0
