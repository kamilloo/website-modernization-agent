"""Measure parser allocations and elapsed time on original bounded synthetic HTML."""

import json
import platform
import resource
import ssl
import tracemalloc
from statistics import median
from time import perf_counter

from website_modernization.models.http import MAX_BODY
from website_modernization.network.budget import Budget
from website_modernization.tools import technology_detector as detector

MARKER = "<meta name=generator content=WordPress>"
CASES = (
    ("ordinary", "<article>", "</article>" + MARKER, 32768),
    ("style", "<style>", "</style>" + MARKER, MAX_BODY),
    ("quoted_script_src", "<script src='", "'></script>" + MARKER, MAX_BODY),
    ("unclosed_style", "<style>", MARKER, MAX_BODY),
)


def measure():
    catalogue = detector.load_catalogue()
    boundary = getattr(detector, "ParserBoundary", detector.ParserLimit)
    results = {}
    for case, prefix, suffix, length in CASES:
        text = prefix + "x" * (length - len(prefix + suffix)) + suffix
        trials = []
        for _ in range(3):
            tracemalloc.start()
            began = perf_counter()
            parser = detector.MarkerParser(
                Budget.start(15, perf_counter), "https://example.pl", catalogue
            )
            state = "scanned"
            try:
                parser.scan(text, complete=True)
            except (detector.ParserLimit, boundary, TimeoutError) as exc:
                state = type(exc).__name__
            elapsed = perf_counter() - began
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            trials.append(
                {
                    "elapsed_seconds": elapsed,
                    "peak_traced_bytes": peak,
                    "state": state,
                    "markers": len(parser.matches),
                    "style_recoveries": getattr(parser, "recovered_style_blocks", 0),
                    "oversized_values": getattr(parser, "oversized_values_omitted", 0),
                }
            )
        results[case] = {
            "input_chars": length,
            "elapsed_median_seconds": median(item["elapsed_seconds"] for item in trials),
            "peak_traced_bytes": max(item["peak_traced_bytes"] for item in trials),
            "trials": trials,
        }
    return {
        "platform": platform.platform(),
        "python": platform.python_version(),
        "openssl": ssl.OPENSSL_VERSION,
        "process_peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "cases": results,
    }


if __name__ == "__main__":
    print(json.dumps(measure(), indent=2))
