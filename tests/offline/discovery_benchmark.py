"""Measure accepted T01 PSL launches within guarded synthetic UC-001 runs."""

import argparse
import json
import platform
import resource
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter
from unittest.mock import patch

from web_smoke import Boundary, Clock, Resolver, Wire

from website_modernization.discovery.contracts import RunSettings
from website_modernization.discovery.workflow import discover
from website_modernization.network.policy import ResolverConfig
from website_modernization.tools._offline_psl import PSL_SHA256, PSL_VERSION
from website_modernization.tools.domain_validator import DomainValidator, _PslLookup

SEEDS = (
    "example.pl",
    "www.example.pl",
    "HTTPS://example.pl/oferta",
    "sklep.example.pl",
    "żółć.pl",
    "xn--kda4b0koi.pl",
    "shop.example.com",
    "www.example.com",
    "http://127.0.0.1",
    "https://user:synthetic@example.pl",
)
HTML = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 15\r\n\r\n<html>ok</html>"


class SyntheticWire(Wire):
    def connect(self, address):
        super().connect(address)
        if address[1] == 443:
            raise ConnectionRefusedError("Synthetic unavailable HTTPS.")


def trial(root, count, label, *, unique=False):
    websites = (
        [f"site-{index}.example.pl" for index in range(count)]
        if unique
        else [SEEDS[index % len(SEEDS)] for index in range(count)]
    )
    path = root / "benchmark.json"
    path.write_text(
        json.dumps(
            {
                "groups": [
                    {
                        "group_id": "benchmark",
                        "name": "Synthetic",
                        "websites": websites,
                    }
                ]
            }
        )
    )
    calls = []
    psl = []
    execute = DomainValidator.execute
    extract = _PslLookup.extract

    def measured_execute(self, request):
        calls.append(request.target)
        return execute(self, request)

    def measured_extract(self, hostname):
        start = perf_counter()
        try:
            return extract(self, hostname)
        finally:
            psl.append(perf_counter() - start)

    resolver = Resolver()
    clock = Clock()
    began = perf_counter()
    with (
        Boundary([SyntheticWire(HTML) for _ in range(3 * count if unique else 40)]),
        patch.object(DomainValidator, "execute", measured_execute),
        patch.object(_PslLookup, "extract", measured_extract),
        patch("website_modernization.tools.dns_checker.DnspythonResolver", return_value=resolver),
        patch("website_modernization.tools.http_checker.DnspythonResolver", return_value=resolver),
        patch("website_modernization.tools.tls_checker.DnspythonResolver", return_value=resolver),
        patch(
            "website_modernization.tools.registration_checker.DnspythonResolver",
            return_value=resolver,
        ),
    ):
        result = discover(
            path,
            root / label,
            RunSettings(allow_network=True, resolver=ResolverConfig(address="9.9.9.9")),
            clock=clock,
            wait=clock.advance,
        )
    wall = perf_counter() - began
    assert result.accepted == count
    if unique:
        assert 0 < result.unique_valid <= count
    else:
        assert result.unique_valid >= 5
    return {
        "label": label,
        "occurrences": count,
        "unique": result.unique_valid,
        "dispositions": result.dispositions,
        "complete_audits": sum(
            json.loads(path.read_bytes())["status"] == "complete"
            for path in (root / label / str(result.run_id) / "audits").glob("*.json")
        ),
        "tool_slots": result.slot_counts,
        "bytes": sum(path.stat().st_size for path in (root / label).rglob("*.json")),
        "parent_peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "worker_peak_rss_kib": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
        "t01_calls": len(calls),
        "psl_calls": len(psl),
        "wall_seconds": wall,
        "psl_seconds": sum(psl),
        "first_psl_seconds": psl[0],
        "later_psl_median_seconds": median(psl[1:]),
        "psl_share": sum(psl) / wall,
        "wall_per_occurrence_seconds": wall / count,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--unique", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory() as directory:
        root = Path(directory)
        results = [] if args.unique else [trial(root, 10, "first")]
        for size in (10, 30, 100) if args.unique else (10, 100):
            for repetition in range(3):
                results.append(trial(root, size, f"{size}-{repetition + 1}", unique=args.unique))
        print(
            json.dumps(
                {
                    "python": platform.python_version(),
                    "platform": platform.platform(),
                    "peak_parent_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                    "peak_child_rss_kib": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                    "psl_version": PSL_VERSION,
                    "psl_sha256": PSL_SHA256,
                    "trials": results,
                },
                indent=2,
            )
        )
