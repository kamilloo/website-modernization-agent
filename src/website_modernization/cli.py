import argparse
import sys
from importlib.metadata import version
from pathlib import Path
from tempfile import NamedTemporaryFile

from .models.import_result import ImportResult, ImportStatus
from .supply.base import WebsiteSource
from .supply.manual_importer import ImportFailure, ManualImporter


def _persist(result: ImportResult, input_path: Path, output_path: Path) -> None:
    if output_path.resolve() == input_path.resolve() or (
        output_path.exists() and output_path.samefile(input_path)
    ):
        raise ImportFailure("Output must not refer to the input file.")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=output_path.parent, delete=False
        ) as stream:
            temporary_path = Path(stream.name)
            stream.write(result.model_dump_json(indent=2))
            stream.write("\n")
        temporary_path.replace(output_path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="wma", description="Website modernization data import")
    parser.add_argument(
        "--version", action="version", version=version("website-modernization-agent")
    )
    commands = parser.add_subparsers(dest="command", required=True)
    importer = commands.add_parser("import", help="Import a local JSON or CSV file")
    importer.add_argument("--input", type=Path, required=True)
    importer.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)

    source: WebsiteSource = ManualImporter()
    try:
        result = source.fetch(args.input)
        _persist(result, args.input, args.output)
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
