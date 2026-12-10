"""Isolated entry point for extraction with the pinned ICANN suffix rules."""

import json
import os
import socket
import sys
from hashlib import sha256
from pkgutil import get_data

PSL_VERSION = "2025-04-07_15-51-09_UTC"
PSL_COMMIT = "5fc8d12c1624ddbc56a80e944aca151a8ee466a1"
PSL_SHA256 = "b69315c085d53972724b8f2df111ffc329b0c84fe0a47d62c8c91655cc774a38"
PSL_SOURCE = "https://publicsuffix.org/list/public_suffix_list.dat"
TLDEXTRACT_VERSION = "5.4.0"


def _extract(hostname: str) -> tuple[str, str, str]:
    # This process is dedicated to PSL extraction. Suppress urllib3's import-time
    # loopback bind without touching the parent interpreter's socket settings.
    socket.has_ipv6 = False
    for setting in (
        "TLDEXTRACT_CACHE",
        "TLDEXTRACT_CACHE_TIMEOUT",
        "TLDEXTRACT_DEFAULT_FETCH_TIMEOUT",
        "TLDEXTRACT_PUBLIC_SUFFIX_LIST_URLS",
    ):
        os.environ.pop(setting, None)
    from tldextract import TLDExtract

    snapshot = get_data("tldextract", ".tld_set_snapshot")
    if snapshot is None or sha256(snapshot).hexdigest() != PSL_SHA256:
        raise ValueError("The packaged Public Suffix List does not match the pinned snapshot.")
    extracted = TLDExtract(
        suffix_list_urls=(),
        cache_dir=None,
        fallback_to_snapshot=True,
        include_psl_private_domains=False,
    ).extract_str(hostname)
    return extracted.top_domain_under_public_suffix, extracted.subdomain, extracted.suffix


if __name__ == "__main__":
    print(json.dumps(_extract(sys.stdin.read())))
