# GitHub tool research and evaluation findings

Documentation-level findings from prior discussion, not cloned, executed or benchmarked. Revalidate upstream versions, licences, maintenance and APIs before selecting. No empirical scores are available.

| Tool | Preferred foundation | Alternatives / references | Rationale and outstanding checks |
|---|---|---|---|
| T01 | [tldextract](https://github.com/john-kurkowski/tldextract), [idna](https://github.com/kjd/idna) | urllib.parse, PSL | Extraction/IDNA reuse; strict validation and offline PSL ours |
| T02 | [dnspython](https://github.com/rthalley/dnspython) | dig, [Internet.nl](https://github.com/internetstandards/Internet.nl) | Structured DNS, control timeouts; map response codes correctly |
| T03 | [Python HTTPX](https://github.com/encode/httpx) | [requests](https://github.com/psf/requests), [ProjectDiscovery HTTPX](https://github.com/projectdiscovery/httpx) | Native Python, stream/reuse HTML; safe transport and actual-IP validation not supplied automatically |
| T04 | [CPython ssl](https://github.com/python/cpython), [cryptography](https://github.com/pyca/cryptography) | [SSLyze](https://github.com/nabla-c0d3/sslyze), OpenSSL | Basic X.509/trust scope; verify error handling and trust stores |
| T05 | [NASK RDAP](https://rdap.dns.pl/domain/dns.pl), HTTPX | [whoisit](https://github.com/meeb/whoisit), [asyncwhois](https://github.com/pogzyb/asyncwhois), [WhoisDomain](https://github.com/mboot-github/WhoisDomain) | Structured registry data; confirm endpoint conditions, quotas, event semantics and fallback |
| T06 | wappalyzer-pure (evaluation candidate; exact repository/package identity to verify) | [WebAppAnalyzer](https://github.com/enthec/webappanalyzer), [wappalyzergo](https://github.com/projectdiscovery/wappalyzergo), [WhatWeb](https://github.com/urbanadventurer/WhatWeb), [wappalyzer-python](https://github.com/omkarcloud/wappalyzer-python), [wappalyzerpy](https://github.com/jakubkoje/wappalyzerpy), Beautiful Soup/original rules | Offline artifact detection, evidence quality, fingerprint provenance and licences; no confirmed winner |

Complete audit frameworks: Internet.nl and ProjectDiscovery HTTPX valuable independent references; not adopted as monolith because boundaries, tool-by-tool tests and future selective execution matter. T06 original rule set fallback if no candidate meets licensing/evidence/offline gates. GPL can permit commercial use but distribution obligations require review; engine licence does not necessarily cover signatures.

Evaluation status for every tool: **not run**. Acceptance: representative fixtures, error distinctions, provenance, no unexpected requests, predictable resource limits, reproducibility, independent comparison, documented licensing. T06 compare precision/recall, unsupported detections, evidence completeness and runtime on 40 proposed fixtures. No invented measured reuse percentages or results.
