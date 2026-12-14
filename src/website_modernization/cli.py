import argparse
import sys
from concurrent.futures import CancelledError
from importlib.metadata import version
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Never
from uuid import UUID

from pydantic import ValidationError

from .discovery.contracts import RunSettings
from .discovery.workflow import discover
from .models.dns import DNSRequest, DNSResult
from .models.domain import ValidatedDomain
from .models.http import MAX_HTTP_OUTPUT, HTTPRequest, HTTPResult
from .models.import_result import ImportStatus
from .models.registration import MAX_REGISTRATION_OUTPUT, RegistrationRequest, RegistrationResult
from .models.technology import MAX_TECHNOLOGY_OUTPUT, TechnologyResult
from .models.tls import MAX_TLS_OUTPUT, TLSRequest, TLSResult
from .models.tool import ToolRequest, ToolResult, ToolStatus
from .network.policy import MAX_OUTPUT, ResolverConfig
from .supply.base import WebsiteSource
from .supply.manual_importer import ImportFailure, ManualImporter
from .tools.base import Tool
from .tools.dns_checker import DNSChecker
from .tools.domain_validator import (
    CONFIG_VERSION,
    MAX_PSL_TIMEOUT_SECONDS,
    POLICY_VERSION,
    DomainValidator,
)
from .tools.http_checker import HTTPChecker
from .tools.registration_checker import RegistrationChecker
from .tools.technology_detector import TechnologyDetector
from .tools.tls_checker import TLSChecker


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        if self.prog in {
            "wma domain",
            "wma dns",
            "wma http",
            "wma tls",
            "wma registration",
            "wma technology",
            "wma discover",
        }:
            message = f"Invalid {self.prog.split()[-1]} arguments."
        super().error(message)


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


def _run_dns(
    target: str,
    address: str | None,
    allow_network: bool,
    timeout: float,
    output_path: Path | None,
    checker: Tool[DNSRequest, ToolResult[DNSResult]],
) -> int:
    try:
        request = DNSRequest(
            target=target,
            allow_network=allow_network,
            timeout=timeout,
            resolver=ResolverConfig(address=address) if address is not None else None,
        )
    except ValidationError:
        print("Invalid DNS request.", file=sys.stderr)
        return 2
    try:
        result = checker.execute(request)
        document = result.model_dump_json()
    except CancelledError:
        raise
    except Exception:
        print("DNS check failed: could not construct the result.", file=sys.stderr)
        return 1
    try:
        if len(document.encode("utf-8")) + 1 > MAX_OUTPUT:
            raise OSError("DNS output limit exceeded.")
        if output_path is None:
            print(document)
        else:
            _persist_json(document, output_path)
            if result.data is None:
                print(result.status.value)
            else:
                print(
                    f"{result.status.value}: completed={result.data.completed_count}/"
                    f"{result.data.planned_count}"
                )
            print(f"Output: {str(output_path)!r}")
    except (OSError, RuntimeError, UnicodeError):
        print("DNS check failed: could not write the result.", file=sys.stderr)
        return 1
    if result.status == ToolStatus.SUCCESS:
        return 0
    return 3 if result.status in {ToolStatus.PARTIAL, ToolStatus.BLOCKED} else 1


def _run_web(
    command: str,
    target: str,
    resolver: str | None,
    allow_network: bool,
    timeout: float,
    output_path: Path | None,
    diagnostic: bool,
) -> int:
    try:
        config = ResolverConfig(address=resolver) if resolver is not None else None
        result: ToolResult[HTTPResult] | ToolResult[TLSResult]
        if command == "http":
            result = HTTPChecker().execute(
                HTTPRequest(
                    target=target, resolver=config, allow_network=allow_network, timeout=timeout
                )
            )
        else:
            result = TLSChecker().execute(
                TLSRequest(
                    target=target,
                    resolver=config,
                    allow_network=allow_network,
                    timeout=timeout,
                    diagnostic=diagnostic,
                )
            )
    except ValidationError:
        print(f"Invalid {command.upper()} request.", file=sys.stderr)
        return 2
    except CancelledError:
        raise
    except Exception:
        print(f"{command.upper()} check failed.", file=sys.stderr)
        return 1
    try:
        document = result.model_dump_json()
        limit = MAX_HTTP_OUTPUT if command == "http" else MAX_TLS_OUTPUT
        if len(document.encode("utf-8")) + 1 > limit:
            raise OSError("Output limit exceeded.")
        if output_path is None:
            print(document)
        else:
            _persist_json(document, output_path)
            if result.data is None:
                print(result.status.value)
            else:
                print(
                    f"{result.status.value}: completed={result.data.completed_count}/"
                    f"{result.data.planned_count}"
                )
    except (OSError, RuntimeError, UnicodeError, ValueError):
        print(f"{command.upper()} check failed: could not write the result.", file=sys.stderr)
        return 1
    if result.status == ToolStatus.SUCCESS:
        return 0
    return 3 if result.status in {ToolStatus.PARTIAL, ToolStatus.BLOCKED} else 1


def _run_m06(args: argparse.Namespace) -> int:
    result: ToolResult[RegistrationResult] | ToolResult[TechnologyResult]
    command = args.command
    try:
        if command == "registration":
            config = ResolverConfig(address=args.resolver) if args.resolver is not None else None
            result = RegistrationChecker().execute(
                RegistrationRequest(
                    target=args.target,
                    resolver=config,
                    allow_network=args.allow_network,
                    timeout=args.timeout,
                )
            )
            limit = MAX_REGISTRATION_OUTPUT
        else:
            if not 0 < args.timeout <= 60:
                raise ValueError
            result = TechnologyDetector().execute_file(args.input, args.timeout, args.output)
            limit = MAX_TECHNOLOGY_OUTPUT
    except (ValidationError, ValueError):
        print(f"Invalid {command} request.", file=sys.stderr)
        return 2
    except CancelledError:
        raise
    except Exception:
        print(f"{command.capitalize()} check failed.", file=sys.stderr)
        return 1
    try:
        document = result.model_dump_json()
        if len(document.encode("utf-8")) + 1 > limit:
            raise OSError("Output limit exceeded.")
        if args.output is None:
            print(document)
        elif (
            command == "technology"
            and result.errors
            and result.errors[0].code == "invalid_artifact_input"
        ):
            # Invalid input can include an alias of the input file.
            print("Technology check failed (invalid_artifact_input).", file=sys.stderr)
        else:
            _persist_json(document, args.output)
            print(result.status.value)
    except (OSError, RuntimeError, UnicodeError, ValueError):
        print(f"{command.capitalize()} check failed to write the result.", file=sys.stderr)
        return 1
    if result.status == ToolStatus.SUCCESS:
        return 0
    return 3 if result.status in {ToolStatus.PARTIAL, ToolStatus.BLOCKED, ToolStatus.SKIPPED} else 1


def main(
    argv: list[str] | None = None,
    *,
    dns_checker: Tool[DNSRequest, ToolResult[DNSResult]] | None = None,
) -> int:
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
    dns = commands.add_parser(
        "dns", help="Observe DNS via an explicitly configured resolver", allow_abbrev=False
    )
    dns.add_argument("target", metavar="TARGET")
    dns.add_argument("--resolver", metavar="IP")
    dns.add_argument("--allow-network", action="store_true")
    dns.add_argument("--timeout", type=float, default=60.0, metavar="SECONDS")
    dns.add_argument("--output", type=Path)
    web = {}
    for command, default in (("http", 60.0), ("tls", 30.0)):
        sub = commands.add_parser(
            command,
            help=f"Observe {command.upper()} via an explicit resolver",
            allow_abbrev=False,
        )
        web[command] = sub
        sub.add_argument("target", metavar="TARGET")
        sub.add_argument("--resolver", metavar="IP")
        sub.add_argument("--allow-network", action="store_true")
        sub.add_argument("--timeout", type=float, default=default, metavar="SECONDS")
        sub.add_argument("--output", type=Path)
        if command == "tls":
            sub.add_argument("--no-diagnostic", action="store_true")
    m06 = {}
    for command, default in (("registration", 30.0), ("technology", 15.0)):
        sub = commands.add_parser(command, allow_abbrev=False)
        m06[command] = sub
        if command == "registration":
            sub.add_argument("target", metavar="TARGET")
            sub.add_argument("--resolver", metavar="IP")
            sub.add_argument("--allow-network", action="store_true")
        else:
            sub.add_argument("--input", type=Path, required=True)
        sub.add_argument("--timeout", type=float, default=default, metavar="SECONDS")
        sub.add_argument("--output", type=Path)
    discovery = commands.add_parser(
        "discover", help="Run sequential candidate discovery", allow_abbrev=False
    )
    discovery.add_argument("--input", type=Path, required=True)
    discovery.add_argument("--output-dir", type=Path, required=True)
    discovery.add_argument("--resolver", metavar="IP")
    discovery.add_argument("--allow-network", action="store_true")
    discovery.add_argument("--batch-timeout", type=float, default=1800.0, metavar="SECONDS")
    discovery.add_argument("--website-timeout", type=float, default=180.0, metavar="SECONDS")
    pilot = commands.add_parser("verify-plan", help="Validate a restricted verification plan")
    pilot.add_argument("--plan", type=Path, required=True)
    pilot.add_argument("--approval", type=Path)
    pilot.add_argument("--output-dir", type=Path)
    pilot.add_argument("--allow-network", action="store_true")
    reader = commands.add_parser(
        "replay", help="Verify and replay a private discovery audit offline"
    )
    reader.add_argument("--run-dir", type=Path, required=True)
    reader.add_argument("--audit-id", type=UUID, required=True)
    args, extra = parser.parse_known_args(argv)
    if extra:
        if args.command == "discover":
            discovery.error("Invalid discovery arguments.")
        if args.command == "domain":
            domain.error("Invalid domain arguments.")
        if args.command == "dns":
            dns.error("Invalid DNS arguments.")
        if args.command in web:
            web[args.command].error("Invalid web checker arguments.")
        if args.command in m06:
            m06[args.command].error("Invalid assessment arguments.")
        parser.error(f"unrecognized arguments: {' '.join(extra)}")
    if args.command == "replay":
        from .discovery.replay import replay
        from .discovery.store import UnsupportedDiscoverySchema

        try:
            decision = replay(args.run_dir, args.audit_id)
        except UnsupportedDiscoverySchema as error:
            print(str(error), file=sys.stderr)
            return 1
        except (OSError, ValueError):
            print("Private run is incomplete, incompatible or damaged.", file=sys.stderr)
            return 1
        print(decision.status)
        return 0

    if args.command == "verify-plan":
        from .pilot import Approval, Plan, execute, implementation_sha256, load, validate_identities

        if args.allow_network != bool(args.approval and args.output_dir) or (
            not args.allow_network and (args.approval or args.output_dir)
        ):
            pilot.error("Live execution requires the network flag, approval and private output.")
        try:
            plan, digest = load(args.plan, Plan)
            if args.allow_network:
                approval, _ = load(args.approval, Approval, private=True)
                return 0 if execute(plan, digest, approval, args.output_dir) == "completed" else 3
            validate_identities(plan)
        except (OSError, ValueError):
            print(
                "Verification plan, approval or private evidence could not be validated.",
                file=sys.stderr,
            )
            return 1
        print(
            f"dry-run plan_sha256={digest} implementation_sha256={implementation_sha256()} "
            f"websites={len(plan.websites)} transactions=0"
        )
        return 0

    if args.command == "domain":
        return _run_domain(args.target, args.output)

    if args.command == "dns":
        return _run_dns(
            args.target,
            args.resolver,
            args.allow_network,
            args.timeout,
            args.output,
            dns_checker if dns_checker is not None else DNSChecker(),
        )

    if args.command in web:
        return _run_web(
            args.command,
            args.target,
            args.resolver,
            args.allow_network,
            args.timeout,
            args.output,
            not getattr(args, "no_diagnostic", False),
        )

    if args.command in m06:
        return _run_m06(args)

    if args.command == "discover":
        try:
            settings = RunSettings(
                resolver=ResolverConfig(address=args.resolver)
                if args.resolver is not None
                else None,
                allow_network=args.allow_network,
                website_timeout=args.website_timeout,
                batch_timeout=args.batch_timeout,
            )
        except ValueError:
            print("Invalid discovery settings.", file=sys.stderr)
            return 2
        try:
            batch = discover(args.input, args.output_dir, settings)
        except CancelledError:
            raise
        except Exception:
            print("Discovery failed before publishing a final run.", file=sys.stderr)
            return 1
        print(
            f"{batch.state} run={batch.run_id} accepted={batch.accepted} "
            f"rejected={batch.rejected} candidates={len(batch.candidates)} "
            f"candidate_qualified={batch.candidate_numerator} "
            f"candidate_publication_failed={batch.candidate_publication_failed}"
        )
        return 3 if batch.state == "partial" else 0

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
