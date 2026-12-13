# Tool specification — T01–T06

Each tool independently executable via typed request/result; no LLM. Network tools share controlled transport/policy. Audit conditions are separate from execution failures.

| ID | Inputs | Outputs | Foundation | Acceptance |
|---|---|---|---|---|
| T01 Domain Validator | Raw URL/domain | Original, normalized IDNA hostname, registrable domain, suffix, subdomain, validation outcome | urllib.parse, idna, tldextract | Offline PSL, reject IP literals, credentials, unsafe scheme/port/local names; preserve www and target identity |
| T02 DNS Checker | Validated host and registrable domain | A/AAAA/CNAME for hosts; NS/MX/TXT/SOA/CAA and _dmarc TXT for domain; query status, source | dnspython | Handle multiple records, NODATA/NXDOMAIN/TIMEOUT/SERVFAIL/REFUSED; missing MX does not prove no email |
| T03 HTTP Checker | Validated target, safe resolution | HTTP/HTTPS statuses, redirects, final URL, headers, timing, bounded HTML artifact | Python HTTPX | Probe apex/www variants for apex seeds, preserve explicit subdomain; verify TLS, validate actual destinations and redirects, stop loops/oversized bodies |
| T04 TLS Checker | Validated hostname, safe address, port 443 | TLS availability, trust/hostname match, cert issuer/SAN/validity/fingerprint, days remaining, negotiated protocol | ssl/socket, cryptography | Valid/expired/self-signed/mismatch/unavailable fixtures; diagnostic certificate inspection separate |
| T05 Registration Checker | Registrable domain | Registrar, status, events, nameservers, source, unknowns | NASK RDAP + HTTPX; whoisit candidate for other TLDs | Parse registry-specific data; handle 404/429/timeout; lookup failure not unregistered; no subscriber personal data |
| T06 Technology Detector | T03 artifact (HTML, headers, final URL) | Technologies, categories, confidence, matched signatures, detector/data versions, feature signals | Evaluate wappalyzer-pure; Beautiful Soup + original rules fallback | Offline, no new requests, unknown when inconclusive; no claim of hidden backend absence |

T03 headers must be redacted before persistence; no cookies/secrets retained unnecessarily. T04 must not infer all supported TLS versions from one negotiated version. T05 official example endpoint https://rdap.dns.pl/domain/dns.pl; verify terms and quotas before use. T06 scope: WordPress/Joomla/Drupal/TYPO3, Wix/Webflow/Squarespace/Website X5, WooCommerce/PrestaShop/Shopify/Magento, PHP indicators, React/Vue/Angular/Next.js, Astro/Hugo/Jekyll/Gatsby, web servers/CDN, form/booking/payment indicators. Confidence heuristic high/medium/low/unknown, not calibrated probability. Engine must expose evidence or be supplemented by independently authored rules.

Execution order T01→T02→T03→T04→T05→T06. T01 rejection skips remaining network calls; T03 failure does not block independent T04/T05; T06 skipped if no suitable artifact. Shared safety checks apply even when individual tool called directly.

Future extensions T07 crawler, T08 content analyzer, T09 screenshots, T10 performance, T11 accessibility, T12 SEO, T13 assets, T14 preservation, T15 cost, T16 ROI, T17 multidimensional scoring. Public snapshot is not a full hosting backup.

## Extended tool catalogue
See [future tool orchestration](../architecture/future-tool-orchestration.md#2-extended-tools-and-reuse-candidates) for proposed T07–T17 inputs, responsibilities, outputs, implementation research candidates and priorities. These are not approved implementations.

## M03 detailed specification
[T01 Domain Validator](tools/T01-domain-validator.md) defines offline parsing, IDNA/PSL policy, normalized identity, typed outcomes and security boundaries. T01 is not registration or certificate verification; actual address checks deferred M04.

## M04 accepted implementation
[T02 DNS Checker](tools/T02-dns-checker.md) and [safe network foundation](network-security.md) specify recursive resolver-only inventory, bounded execution, address policy and pinned dial/peer-check primitives. Actual HTTP/TLS integration and redirect enforcement M05; registry integration M06. No target connections in M04.
[M04 acceptance](../evaluation/m04-acceptance.md). Actual transport security integration and adversarial verification remain mandatory in M05 (CR-M04-009).

## M05 accepted implementation
[T03 HTTP Checker](tools/T03-http-checker.md), [T04 TLS Checker](tools/T04-tls-checker.md), [actual transport](http-tls-transport.md). Independently executable, fresh authorization for every connection, certificate expiry T04 distinct from domain expiry T05. Implementation pending.
[M05 acceptance](../evaluation/m05-acceptance.md). CR-M04-009 closed within verified M05 production transport-path scope; synthetic socket I/O with real h11 and OpenSSL BIO processing, not live verification or universal SSRF certification. M06 registry-specific endpoint/redirect policy remains mandatory. T06 consumes private bounded T03 artifacts; technology header values redacted. T05/T06 remain pending.

## M06 preparation
[T05](tools/T05-registration-checker.md) RDAP-first and [registry security](registry-security.md); [T06](tools/T06-technology-detector.md) offline T03 artifact consumer. No live source verification or dependency selection yet.
## M06 acceptance
All six P0 tools technically implemented and accepted. T05 offline technical scope only (CR-M06-008 open, .pl adapter only); T06 offline consumer accepted. [Final record](../evaluation/m06-acceptance.md). M07 orchestration must preserve unknowns, quota coordination and evidence references.
