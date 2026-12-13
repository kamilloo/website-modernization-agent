# Dependency register

M02 and M03 selections and checks appear below. Later milestone dependencies are proposed.

| Dependency | Role | Status |
|---|---|---|
| pydantic | Typed models | Selected for M02 |
| tldextract / idna | T01 | Selected and accepted for M03 |
| dnspython | T02 | Pinned for M04 review |
| httpx | T03/T05 | Accepted T03 custom transport; T05 integration pending |
| ssl/socket | T04 standard library | Accepted M05 |
| cryptography | T04 X.509 | Accepted M05 |
| beautifulsoup4 | T06 fallback | Proposed adopt |
| whoisit | Optional general RDAP | Evaluate |
| wappalyzer-pure | Optional technology engine | Identity, licence and tests pending |
| pytest / pytest-cov / Ruff / mypy | Dev quality | Selected for M02 |
| OpenAI Agents SDK, Playwright, Lighthouse, SQLite, Streamlit | Successor capabilities | Deferred |

For each selected version record upstream URL, version/commit, code licence, data licence, maintenance/security review, transitive dependencies, network behavior, lockfile hash and fixture results. Do not treat this register as a verified licence inventory. No commercial API or paid infrastructure planned for v0.1; availability and free allowances unverified.

## M02 selections and verification

Validated on Linux x86_64 with CPython 3.12.16 and uv 0.13.13. uv resolved runtime and development packages from PyPI. The lock records package versions, artifact URLs and hashes. The Hatchling build backend and its dependencies are pinned separately in `pyproject.toml`.

SHA-256 of `uv.lock` is `aecd40822c449763f64685804ab2b86f5841510c43b2f7ae2f0314a36b24a134`.

| Role | Distribution | Resolved version | Code license |
| --- | --- | --- | --- |
| Runtime | [Pydantic](https://github.com/pydantic/pydantic) | 2.14.4 | MIT |
| Runtime transitive | [pydantic-core](https://github.com/pydantic/pydantic/tree/main/pydantic-core) | 2.50.5 | MIT |
| Runtime transitive | [annotated-types](https://github.com/annotated-types/annotated-types) | 0.8.0 | MIT |
| Runtime transitive | [typing-extensions](https://github.com/python/typing_extensions) | 4.16.0 | PSF-2.0 |
| Runtime transitive | [typing-inspection](https://github.com/pydantic/typing-inspection) | 0.4.5 | MIT |
| Development | [pytest](https://github.com/pytest-dev/pytest) | 9.2.0 | MIT |
| Development | [pytest-cov](https://github.com/pytest-dev/pytest-cov) | 7.1.0 | MIT |
| Development | [Ruff](https://github.com/astral-sh/ruff) | 0.17.6 | MIT |
| Development | [mypy](https://github.com/python/mypy) | 2.4.1 | MIT |
| Development transitive | [ast-serialize](https://github.com/mypyc/ast_serialize) | 0.13.1 | MIT |
| Development transitive, Windows | [colorama](https://github.com/tartley/colorama) | 0.4.6 | BSD-3-Clause |
| Development transitive | [coverage](https://github.com/coveragepy/coveragepy) | 7.18.0 | Apache-2.0 |
| Development transitive | [iniconfig](https://github.com/pytest-dev/iniconfig) | 2.3.1 | MIT |
| Development transitive | [librt](https://github.com/mypyc/librt) | 0.17.0 | MIT |
| Development transitive | [mypy-extensions](https://github.com/python/mypy_extensions) | 1.2.0 | MIT |
| Development and build transitive | [packaging](https://github.com/pypa/packaging) | 26.4 (dev), 26.0 (build) | Apache-2.0 or BSD-2-Clause |
| Development and build transitive | [pathspec](https://github.com/cpburnz/python-pathspec) | 1.1.1 (dev), 1.0.4 (build) | MPL-2.0 |
| Development and build transitive | [pluggy](https://github.com/pytest-dev/pluggy) | 1.7.0 (dev), 1.6.0 (build) | MIT |
| Development transitive | [Pygments](https://github.com/pygments/pygments) | 2.21.0 | BSD-2-Clause |
| Build | [Hatchling](https://github.com/pypa/hatch/tree/master/backend) | 1.29.0 | MIT |
| Build transitive | [trove-classifiers](https://github.com/pypa/trove-classifiers) | 2026.1.14.14 | Apache-2.0 |
| Environment manager | [uv](https://github.com/astral-sh/uv/tree/0.13.13) | 0.13.13 | MIT or Apache-2.0 |
| CI | [actions/checkout](https://github.com/actions/checkout/tree/de0fac2e4500dabe0009e67214ff5f5447ce83dd) | v6.0.2 | MIT |
| CI | [astral-sh/setup-uv](https://github.com/astral-sh/setup-uv/tree/08807647e7069bb48b6ef5acd8ec9567f424441b) | v8.1.0 | MIT |

License evidence came from installed distributions' license metadata and bundled files, plus upstream files or GitHub license metadata for uv and both actions. Verified that the selected PyPI releases had published artifacts, checked project links and queried PyPI's version advisory lists. All queried lists were empty. This review covers the listed distributions and CI tools. The repository has no declared project license, and no third-party dataset is distributed by M02.

Setup uses package registries. The importer and test fixtures use local files only, and the test harness blocks socket operations. Locked sync, Ruff formatting and linting, strict mypy and 96 tests passed locally after the independent review corrections with 100% statement coverage. The wheel built with Hatchling, installed into an isolated environment with hash-checked runtime dependencies, and passed the same synthetic import count check as the editable installation.

## M03 selections and verification

CPython 3.12.16 on Linux x86_64, uv 0.13.13, PyPI artifacts. The two direct dependencies are pinned in `pyproject.toml`, and `uv.lock` pins and hashes the resolved artifacts. All M02 package versions were preserved. The M03 lockfile SHA-256 is `52c3dbd6b87cf9869fbb69a12d652ed8d9609f3acdd552f1bd1021f2a1aed4b6`.

| Role | Distribution | Resolved version | Code licence |
| --- | --- | --- | --- |
| Direct | [idna](https://github.com/kjd/idna/tree/v3.21) | 3.21 | BSD-3-Clause |
| Direct | [tldextract](https://github.com/john-kurkowski/tldextract/tree/5.4.0) | 5.4.0 | BSD-3-Clause |
| Transitive | [filelock](https://github.com/tox-dev/filelock) | 4.4.2 | MIT |
| Transitive | [requests](https://github.com/psf/requests) | 2.34.2 | Apache-2.0 |
| Transitive | [requests-file](https://github.com/dashea/requests-file) | 3.0.1 | Apache-2.0 |
| Transitive | [certifi](https://github.com/certifi/python-certifi) | 2026.11.20 | MPL-2.0 |
| Transitive | [charset-normalizer](https://github.com/jawah/charset_normalizer) | 3.5.3 | MIT |
| Transitive | [urllib3](https://github.com/urllib3/urllib3) | 2.8.0 | MIT |

Code licences were checked against installed wheel metadata and bundled licence files. The corresponding upstream release licences were checked for both direct packages. The transitive certifi CA bundle ships under MPL-2.0 and is unused by T01. [idna licence](https://github.com/kjd/idna/blob/v3.21/LICENSE.md) · [tldextract licence](https://github.com/john-kurkowski/tldextract/blob/5.4.0/LICENSE).

`idna` supplies UTS #46 mapping with STD3 rules followed by IDNA2008 encoding. The synthetic fixtures verify Polish U-label/A-label equivalence, nontransitional handling of sharp S, and rejection of invalid IDNA and DNS label lengths. `tldextract` extracts structure from the validated hostname through its public API. The configured extractor uses `suffix_list_urls=()`, `cache_dir=None`, `fallback_to_snapshot=True` and `include_psl_private_domains=False`. A dedicated subprocess suppresses urllib3's import-time IPv6 loopback bind and ignores tldextract environment overrides without changing the caller's socket settings. Socket-audited fixtures verify first use without a cache, including when the cache path is unusable.

### Public Suffix List data

- Source distribution file `tldextract/.tld_set_snapshot` from release 5.4.0. The installed bytes match the upstream release file. SHA-256 `b69315c085d53972724b8f2df111ffc329b0c84fe0a47d62c8c91655cc774a38`. [Release snapshot](https://github.com/john-kurkowski/tldextract/blob/5.4.0/tldextract/.tld_set_snapshot).
- Snapshot header version `2025-04-07_15-51-09_UTC` and PSL commit `5fc8d12c1624ddbc56a80e944aca151a8ee466a1`. The upstream PSL at that commit differs only by the generated version and commit lines and their following blank line. The packaged data header and upstream licence both identify MPL-2.0. [PSL distribution source](https://publicsuffix.org/list/) · [Pinned PSL data](https://github.com/publicsuffix/list/blob/5fc8d12c1624ddbc56a80e944aca151a8ee466a1/public_suffix_list.dat) · [PSL licence](https://github.com/publicsuffix/list/blob/5fc8d12c1624ddbc56a80e944aca151a8ee466a1/LICENSE).
- The adapter verifies the packaged hash before extraction and fails closed on missing, corrupt or unusable data. Snapshot age can affect classification. Updating the dependency or snapshot requires explicitly reviewing the new data and licence, updating the fingerprint and rerunning the offline fixtures. The package wheel carries a dependency reference and installs the snapshot through the upstream distribution.

The exact direct-package upstream licence files matched the installed copies byte for byte. At verification time, PyPI's exact-version metadata returned no vulnerability entries and at least one non-yanked artifact for each of the eight new distributions. This check is limited to reported PyPI metadata for those releases. [PyPI idna metadata](https://pypi.org/pypi/idna/3.21/json) · [PyPI tldextract metadata](https://pypi.org/pypi/tldextract/5.4.0/json).
M03 accepted 2026-12-10; [review record](../evaluation/m03-acceptance.md). Dependency and PSL licence/advisory verification is implementer-reported, not independently repeated in review. CR-M03-006 controlled freshness/update procedure remains open for M08; no runtime PSL updates. CR-M03-005 adapter performance benchmark deferred to M07.


## M04 dnspython verification

Verified on 2026-12-10 with CPython 3.12.16 and uv 0.13.13 on Linux x86_64. The manifest selects dnspython **2.9.2**, ISC, without extras. Installed metadata shows zero unconditional dependencies. The release wheel's bundled licence matched the upstream v2.9.2 licence byte for byte (SHA-256 `c3ea3ff5654b329c19d3bc5f7481af623c3dded4a6145585499f843ad3d741cd`). This integration adds no external dataset. [Release metadata](https://pypi.org/pypi/dnspython/2.9.2/json) · [Upstream licence](https://github.com/rthalley/dnspython/blob/v2.9.2/LICENSE).

The PyPI release advisory list was empty and the GitHub Advisory Database query for `pip` and `dnspython@2.9.2` returned no matching entries. The upstream advisories list two older resource-consumption issues. The recorded affected ranges end before 2.9.2 and 2.9.0 respectively. These checks cover known published advisories on the verification date. [GitHub advisory fixed in 2.9.2](https://github.com/rthalley/dnspython/security/advisories/GHSA-vvf4-9x63-8xvv) · [GitHub advisory fixed in 2.9.0](https://github.com/rthalley/dnspython/security/advisories/GHSA-45c3-73f7-pv4m).

PyPI listed both artifacts as non-yanked and their hashes matched the lock. The wheel SHA-256 is `af15f7d385a6ae2fb35a796fde2138004c8c42c7389090e2addc83e3b3340fd8`. The source distribution SHA-256 is `8d4d39a513e649d634004ce4d39ade2352efcea472a0247535a5c2d18a9d7ba9`. The updated lock SHA-256 is `ca0e70d8674620617109b36310580455c64fb524ca92ab6d41929263e002ee9b`. The lock diff adds dnspython only.

T02 uses `dns.message.make_query` and `dns.query.udp` / `dns.query.tcp` with supplied numeric resolver sockets. Synthetic wire fixtures exercise response source and question checks, truncation fallback, class and RCODE handling, malformed responses, typed payloads and transport failures. Application deadlines use monotonic remaining time on each blocking socket operation. T02 performs no discovery of system resolver settings. [dnspython query API](https://dnspython.readthedocs.io/en/stable/query.html) · [M04 evaluation](../evaluation/m04-implementation.md).
M04 accepted 2026-12-11; [review record](../evaluation/m04-acceptance.md). dnspython 2.9.2 selected for M04, ISC, no unconditional new transitives according to implementer. Upstream licence/advisory checks not independently repeated during final review. Preserve CR-M03-006 PSL update and CR-M04-008 IP policy maintenance before V0.1/M08.

## M05 HTTP/TLS feasibility and dependency verification

| Role | Distribution | Resolved version | Installed licence metadata |
| --- | --- | --- | --- |
| Direct | [HTTPX](https://pypi.org/project/httpx/0.28.1/) | 0.28.1 | BSD-3-Clause |
| Direct | [h11](https://pypi.org/project/h11/0.16.0/) | 0.16.0 | MIT |
| Direct | [cryptography](https://pypi.org/project/cryptography/51.0.1/) | 51.0.1 | Apache-2.0 OR BSD-3-Clause |
| Direct, already locked via requests | [certifi](https://pypi.org/project/certifi/2026.11.20/) | 2026.11.20 | MPL-2.0 |
| Transitive via HTTPX | [HTTP Core](https://pypi.org/project/httpcore/1.0.9/) | 1.0.9 | BSD-3-Clause |
| Transitive via HTTPX | [anyio](https://pypi.org/project/anyio/4.16.0/) | 4.16.0 | MIT |
| Transitive via cryptography on CPython | [cffi](https://pypi.org/project/cffi/2.1.1/) | 2.1.1 | MIT-0 |
| Transitive via cffi on CPython | [pycparser](https://pypi.org/project/pycparser/3.12/) | 3.12 | BSD-3-Clause |

HTTPX also uses existing idna 3.21, and anyio shares the existing typing-extensions 4.16.0 on Python 3.12–3.14. The opt-in HTTPX compression, SOCKS and HTTP/2 extras are absent. The seven added packages and certifi were queried by exact version through OSV `v1/querybatch` on 2026-12-11. Each returned an empty vulnerability list. h11 0.16.0 includes the upstream fix for malformed chunked framing, and HTTP Core 1.0.9 requires at least that version. This is a point-in-time comparison with published advisories. [OSV query documentation](https://google.github.io/osv.dev/api/) · [h11 advisory](https://github.com/python-hyper/h11/security/advisories/GHSA-vqfr-h8mv-ghfj).

HTTPX exposes a public `BaseTransport.handle_request` extension point. The checker uses it directly with HTTPX request and response objects and a bounded h11 event parser. HTTP Core's public network backend can control dials, but its pool and HTTP/1.1 parser API cannot express the exact WMA header/interim limits before parsing without duplicating framing checks or relying on private connection internals. The custom HTTPX adapter owns the socket lifecycle and bounds parser input directly. No stock transport or default client is constructed. [HTTPX transports](https://www.python-httpx.org/advanced/transports/#custom-transports) · [HTTP Core network backends](https://www.encode.io/httpcore/network-backends/) · [h11 API](https://h11.readthedocs.io/en/latest/api.html).

CPython's `ssl` performs the handshake and verification with minimum TLS 1.2 and a context loaded only from certifi. CPython 3.12.16 used OpenSSL 3.5.10 in local verification. The cryptography wheel used OpenSSL 4.1.1 and supplies DER X.509 parsing with UTC validity accessors. Both OpenSSL releases appear on the upstream 2026-12-01 security release timeline. OpenSSL is Apache-2.0. The installed certifi bundle was SHA-256 `bb92c6ac31c92f4f553bffd6bf093db02c858c23e111b0b4df9bafa3fdbe00d1`. The app uses that distribution's bundle and does not copy it into its own wheel. [Cryptography release notes](https://cryptography.io/en/51.0.1/changelog/) · [OpenSSL release timeline](https://www.openssl-library.org/news/timeline/) · [OpenSSL licence](https://www.openssl-library.org/source/license/).

`uv.lock` SHA-256 `4f1497847b3c65dc588309f0254c1ebcc5be95e68d4aa08effb37f7ac0873550`. Locked sync and hash-checked installation used uv 0.13.13. Previously selected package versions were preserved.
M05 accepted 2026-12-11; [review record](../evaluation/m05-acceptance.md). HTTPX 0.28.1 custom transport, h11 0.16.0, HTTP Core 1.0.9 dependency, cryptography 51.0.1, certifi 2026.11.20; correction lock unchanged. Upstream licence/advisory verification implementer-reported, not independently repeated during review. M06 registry integration separate. Preserve controlled PSL/IP policy maintenance and evaluate CA/dependency freshness before release.

## M06 evaluation gate
NASK RDAP endpoint/terms/quotas and optional IANA-derived pinned mappings must be verified; whoisit optional only with safe transport separation. wappalyzer-pure identity unresolved; original rules/parser fallback if engine or signature rights/limits/evidence fail. Engine and signature data licences separately reviewed, no runtime downloads. No selection or current verification claimed by preparation.

## M06 registry and offline technology evaluation

Reviewed 2026-12-13 against PyPI release JSON, upstream project metadata and source documentation. No lockfile or runtime dependency changes. The registry reuses the accepted h11, HTTPX header representation, CPython socket/OpenSSL and certifi stack. See the [M06 implementation evaluation](../evaluation/m06-implementation.md) for registry access verification and the manifest pin.

| Candidate and exact identity | Engine and data evaluation | Decision |
| --- | --- | --- |
| [whoisit 4.1.0](https://pypi.org/project/whoisit/4.1.0/), [meeb/whoisit](https://github.com/meeb/whoisit/tree/v4.1.0) | BSD-3-Clause. The source separates parser, bootstrap and query modules. The supported lookup path performs its own HTTP and bootstrap activity. A stable parser-only integration enforcing this project's retention policy was not established. Dependencies include HTTPX, requests, urllib3 and python-dateutil. | Scoped JSON decoding and explicit approved-field extraction. |
| [wappalyzer-pure v0.2.32](https://github.com/jakubkoje/wappalyzerpy/tree/v0.2.32) | Upstream project metadata confirms distribution name, version and no required dependencies. PyPI project JSON returned 404. GPL-3.0 repository. Vendored fingerprints are credited to both WebAppAnalyzer and HTTP Archive Wappalyzer. Standalone distribution rights across the full fingerprint lineage were not established. | Neither engine nor data adopted. |
| [WebAppAnalyzer](https://github.com/enthec/webappanalyzer/tree/64231c071c49ece0314dfe2de86eea20befd00c2) | No tagged release observed. GPL-3.0 repository maintaining Wappalyzer-derived JSON fingerprints. The repository licence alone does not establish a separately permissive data grant. | No corpus import. |
| [wappalyzergo v0.3.14](https://github.com/projectdiscovery/wappalyzergo/tree/v0.3.14) | MIT Go engine with an offline header/body API and separately maintained upstream fingerprint sources. The engine's MIT licence does not establish the fingerprint data grant. | No Go runtime or data import. |
| [WhatWeb v0.6.4](https://github.com/urbanadventurer/WhatWeb/tree/v0.6.4) | GPL-2.0 Ruby scanner with code-bearing plugins. A separate permissible and bounded data-only integration was not established. | No execution or plugin import. |
| [wappalyzer-python3 0.0.11](https://pypi.org/project/wappalyzer-python3/0.0.11/), [omkarcloud](https://github.com/omkarcloud/wappalyzer-python) | GPLv3, requests/lxml/Beautiful Soup. Upstream credits the AliasIO fingerprint corpus. PyPI wappalyzer-python 0.1.2 resolves to a different upstream, gatufo. | Neither distribution selected. |
| [beautifulsoup4 4.15.0](https://pypi.org/project/beautifulsoup4/4.15.0/) | MIT parser with no fingerprints. Required Soup Sieve and typing-extensions were observed in PyPI metadata. Soup Sieve 4.1.5 declares MIT, typing-extensions 4.16.0 PSF-2.0. | Stdlib streaming callbacks avoid adding parser dependencies and a DOM. |
| [CPython 3.12.16 HTMLParser](https://docs.python.org/3.12/library/html.parser.html), [CPython licence](https://docs.python.org/3.12/license.html) | PSF-licensed stdlib engine. No third-party data or engine package required. Original catalogue under a scoped MIT notice. Reviewed parser DoS advisories CVE-2025-6069 and CVE-2026-15308, including the latter's 3.12 backport. The detector limits input, incomplete token buffering, callbacks and time, and uses no XML entity resolver. [CVE-2025-6069](https://github.com/advisories/GHSA-j5cc-6rx8-ff96) · [CPython incremental parser fix](https://github.com/python/cpython/issues/153030). | Selected and verified on CPython 3.12.16. |

Version-specific PyPI advisory lists were empty for whoisit, Beautiful Soup, Soup Sieve, typing-extensions and wappalyzer-python3. This is a package-registry observation. Rejected GitHub-only candidates and their trees did not undergo exhaustive code, transitive dependency or advisory review.
## M06 acceptance
[Final review](../evaluation/m06-acceptance.md). No new runtime dependencies; CPython HTMLParser and original MIT catalogue v1.1 SHA-256 1205cf4c8ee0401ef2c431c382d79bf097a1e95b4972467f38a306e323f4a304. External engines screened not benchmarked. Registry manifest v1.0 remains unverified for live access, official endpoint documentation reported by implementer, no independent current terms verification. Preserve CR-M06-008/009/010/011/012/013 and earlier deferrals.
