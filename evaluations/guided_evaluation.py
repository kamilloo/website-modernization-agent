"""Guided M08 batch. Default mode is offline preparation and scope display."""

import argparse
import os
import sys
from datetime import timedelta
from pathlib import Path

from guided.reference import Stop
from guided.scope import PRIVATE, REPO, check_root, checked_scope, prepare
from guided.storage import digest, load, now, read
from guided.supervisor import ProcessSupervisor
from guided.workflow import (
    display_scope,
    guided_run,
    reference_worker,
    retention_review,
    score_worker,
)


def no_sockets(event, _args):
    if event.startswith("socket."):
        raise RuntimeError("offline guided stage blocked a socket operation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("batch", help="private batch folder name")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--run", action="store_true", help="review and explicitly authorize this batch"
    )
    mode.add_argument("--stop", action="store_true", help="durably stop an active batch")
    mode.add_argument("--reference-worker", help=argparse.SUPPRESS)
    mode.add_argument("--initial-score", action="store_true", help=argparse.SUPPRESS)
    mode.add_argument("--offline-score", action="store_true", help="rescore authorized evidence")
    mode.add_argument(
        "--retention-review", action="store_true", help="record a private retention decision"
    )
    parser.add_argument("--resolver", default="9.9.9.9", help="proposed numeric resolver")
    parser.add_argument(
        "--dns-aliases", type=Path, help="private case-to-alias JSON for a fresh proposal"
    )
    retention = parser.add_mutually_exclusive_group()
    retention.add_argument("--retention-days", type=int, help="fixed deletion period when required")
    retention.add_argument(
        "--retention-review-days", type=int, default=365, help="review interval (default: 365 days)"
    )
    parser.add_argument("--hours", type=int, default=8, help="exact approval validity in hours")
    args = parser.parse_args()
    if args.dns_aliases is not None and any(
        (
            args.run,
            args.stop,
            args.reference_worker,
            args.initial_score,
            args.offline_score,
            args.retention_review,
        )
    ):
        parser.error("--dns-aliases is only for offline preparation")
    if (
        not args.batch.isascii()
        or not args.batch.replace("-", "").isalnum()
        or len(args.batch) > 40
    ):
        parser.error("use a short alphanumeric batch name with optional hyphens")
    root = PRIVATE / args.batch
    os.umask(0o077)
    try:
        check_root(root)
        if args.initial_score or args.offline_score:
            sys.addaudithook(no_sockets)
            reports = score_worker(root, initial=args.initial_score)
            if reports is not None:
                print(f"Private scoring reports: {reports}")
        elif args.retention_review:
            sys.addaudithook(no_sockets)
            retention_review(root)
        elif args.reference_worker:
            reference_worker(root, args.reference_worker)
        elif args.stop:
            with ProcessSupervisor(root / "control") as control:
                control.request_cancel()
        elif args.run:
            return 0 if guided_run(root) else 3
        else:
            sys.addaudithook(no_sockets)
            if args.dns_aliases is not None and root.exists():
                raise ValueError("DNS-only aliases require a fresh batch")
            if not root.exists():
                (source,) = (REPO / "input").glob("*screened-candidates*.csv")
                start = now()
                prepare(
                    root,
                    source,
                    resolver=args.resolver,
                    retention=args.retention_days,
                    review_days=args.retention_review_days,
                    starts=start,
                    ends=start + timedelta(hours=args.hours),
                    dns_aliases=load(args.dns_aliases.absolute()) if args.dns_aliases else None,
                )
            snapshot = digest(read(root / "control/scope.json"))
            display_scope(root, checked_scope(root, snapshot), print, snapshot)
            print(f"Private batch: {root}")
    except Stop as stop:
        print(f"Reference lane stopped: {stop}", file=sys.stderr)
        return 3
    except (OSError, ValueError, RuntimeError) as error:
        print(
            f"Guided evaluation stopped: {type(error).__name__}. Check private batch records.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
