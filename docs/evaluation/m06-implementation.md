# M06 implementation evaluation

Technically accepted and merged 2026-12-13 within verified offline scope. [Final acceptance](m06-acceptance.md). Baseline 47b4ee320611f7194ecfe33672b172751f52d2ab incorporates accepted M05. Linux x86-64, CPython 3.12.16 and uv 0.13.13. The existing suite passed 535 tests in 29.94 seconds before feature work. M06 branched from the verified remote main.

## Registry source and access conditions

| Source | Verification and decision |
| --- | --- |
| [NASK RDAP documentation](https://www.dns.pl/en/RDAP_in_NASK), [launch notice](https://www.dns.pl/en/news/RDAP-in-NASK) | Reviewed 2026-12-13. NASK documents HTTPS rdap.dns.pl:443/domain/{domain}, provides a registry-owned example, and documents 200 existing object, 400 invalid query, 404 missing object and 500 failure. The documented positive response includes identity, events, nameservers, entity roles and registrar jCard organization kind. A published notice describes a replication delay of up to 15 minutes. Endpoint and response shape verified against official documentation. No live lookup was sent, so deployed behavior, certificates and headers remain unobserved by this evaluation. |
| [NASK extension](https://www.dns.pl/en/NASK_extension_of_RDAP_Response), [privacy policy](https://www.dns.pl/en/privacy_policy), [WHOIS FAQ](https://dns.pl/whois/FAQ) | The nask0 extension distinguishes registered, reserved, expired and blocked lifecycle states. T05 preserves recognized lifecycle values separately from whether the registry returned a domain object. The documentation describes public access to individual objects. RDAP-specific automated commercial reuse and retention terms, numeric quotas and redirect rules were not established. The WHOIS FAQ describes a separate 100-query/day limit for each of the web and port 43 interfaces. The release manifest blocks live RDAP traffic before DNS. |
| [IANA DNS bootstrap JSON](https://data.iana.org/rdap/dns.json), [RFC 9224](https://www.rfc-editor.org/rfc/rfc9224.html) | Downloaded the metadata on 2026-12-13. Publication 2026-12-02T20:00:03Z. The pl base is https://rdap.dns.pl/ and the com base is https://rdap.verisign.com/com/v1/. The snapshot has no eu label. Bootstrap gives discovery information. Enabling a suffix requires a separately reviewed endpoint, access and reuse terms, and quotas. Verisign publishes restrictions on high-volume automated queries and reserves access controls. No optional suffix is enabled. [Verisign RDAP terms](https://www.verisign.com/legal-center/rdap-terms/) |

Manifest v1.0 SHA-256 04ebcf44333bb602b5d5630dfaa94aefeec54898e2a4e94942da410eeecabea4. Its source date refers to documentation review. The redirect allowlist is empty. Confirmation from NASK of permitted automated use, local retention/reuse and applicable quotas is outstanding. An access decision requires a separately reviewed manifest update. The registry security gate remains open.

## Registry control mapping

| Control | Implementation |
| --- | --- |
| Identity and authorization | RegistrationChecker uses T01 identity and the T01 registrable A-label as the lookup key. Explicit resolver and opt-in are required via the M05 plan. The registry adapter checks the pinned manifest, exact suffix, HTTPS origin and fixed domain path. |
| Connections and redirects | SecureTransport and DestinationAuthorizer authorize every connection, including approved redirects. Fresh DNS proofs, numeric dialing and peer checks run at the existing boundary. The registry uses verified OpenSSL, pinned certifi, canonical Host/SNI and no diagnostic fallback. Redirects require one exact allowed target for the same domain. Loops and a fourth follow are blocked. |
| Quota | One active lookup per registry per process, with a conservative one-second cooldown after the transaction or a longer bounded Retry-After (maximum one day). No sleep, automatic retry or resolver switching. Approved redirects, if added, are part of the same serialized transaction. Quota state is process-local. |
| Framing and parser | Shared bounded h11 reader with 8 KiB status, 64 KiB aggregate headers, 100 fields, three interim responses, bounded trailers and 2 MiB identity response plus 64 KiB overhead. Registry parsing requires a complete JSON response with declared media, strict UTF-8, unique keys, finite numbers, depth 32, 20,000 nodes and 16,384 characters per string. Ten seconds per hop includes DNS authorization. |
| Outcomes and retention | An approved matching 200 reports a registry object and leaves lifecycle unknown unless NASK reports a recognized value. A matching RDAP error code 404 is a registry-reported negative for object existence. Generic 404, mismatch, access failure and deadline leave state unknown. A past expiry remains an observed date with signed lifetime. Extraction retains recognized lifecycle state, bounded status strings, nameservers, approved registrar organization and selected event dates. Registry payloads, subscribers, arbitrary notices, links and contact data are discarded. |

## Offline technology evaluation

The [dependency register](../research/dependency-register.md#m06-registry-and-offline-technology-evaluation) records candidate identities, distribution and technical decisions. The selected engine is CPython's event-driven HTMLParser with original rules and no third-party fingerprint corpus or dependency changes. Catalogue v1.1 SHA-256 1205cf4c8ee0401ef2c431c382d79bf097a1e95b4972467f38a306e323f4a304. The bundled MIT notice covers the original catalogue only.

Eligible artifacts are final T03 captures from supported envelopes. The consumer revalidates type, T01 identity, retained bytes, SHA-256, origin, metadata and references. Validation establishes internal consistency. A private local file can still be fabricated. Analysis is confined to the capture, with incomplete coverage reported for malformed decoding, truncation, unavailable captures or bounded work. Presence of redacted technology headers carries no product/version information.

Matches cite an original rule, capture identity and a tag ordinal. An explicit generator or version marker can yield high confidence. Two medium signals can jointly yield high confidence when they come from different families and different opening-tag ordinals in the same artifact. One ambiguous distinctive rule yields medium confidence, and a generic indication such as a PHP path yields low confidence. Repeated matches of the same rule and observations spanning origins do not raise confidence. Contradictory versions are retained and downgrade high confidence. Feature findings describe markup or resource references. The Cloudflare rule describes a CDN resource reference. Direct server-product and hidden-backend identification are outside coverage.

### Synthetic measurement

The labelled corpus contains 46 captures. Integration scenarios also exercise truncated and multi-origin captures. TP/FP/FN compare sets of technology or feature IDs per labelled capture. Results were 30 TP, 1 FP and 1 FN, giving micro precision and recall of 96.77%. The false positive came from copied Jekyll generator markup and the false negative from WordPress with no visible markers. All 31 emitted findings contained supporting evidence with the matching artifact hash. The measured detector-plus-T01 time was 4.3789 seconds total, 104.72 ms slowest, on local Linux. This includes source model validation and excludes fixture construction and file I/O.

| IDs | TP / FP / FN | Precision | Recall |
| --- | --- | --- | --- |
| WordPress | 6 / 0 / 1 | 100% | 85.71% |
| Jekyll | 1 / 1 / 0 | 50% | 100% |
| Angular, Astro, booking, Cloudflare resource, Drupal, form, Gatsby, Hugo, Joomla, Magento, Next.js, payment, PHP, PrestaShop, React, Shopify, Squarespace, TYPO3, Vue, Webflow, Website X5, Wix, WooCommerce | 1 / 0 / 0 each | 100% each | 100% each |

Unsupported IDs have no denominator in this corpus. No unsupported IDs were emitted. The corpus is curated around known markers and a small set of counterexamples. These measurements do not estimate customer-site accuracy. Competing engines were screened at the selection gates and were not installed or scored. [Labelled fixtures](../../tests/offline/technology_fixtures.json) · [Synthetic ToolResult examples](m06-tool-examples.jsonl).

## Requirements and test traceability

| Scenarios | Tests / observations |
| --- | --- |
| M06-T01–T03 | test_m06_registry.py preflight, unsupported suffix, access gate and manifest integrity |
| M06-T04–T07 | Production numeric socket path, verified or rejected OpenSSL BIO handshakes, peer checks, DNS refusals, redirect proof renewal/rebinding, loop, raw Location policy. Existing M04/M05 regressions cover proof expiry/single use. |
| M06-T08–T10 | Bounded invalid responses, slow drip, strict JSON and matching IDNA domain |
| M06-T11–T16 | Field extraction, aware timestamps, conflicts, elapsed expiry, explicit RDAP negative, access/rate outcomes, Retry-After, retention, typed round-trip and cancellation |
| M06-T17–T21 | test_m06_technology.py file bounds, alias/FIFO/symlink, strict producer envelope, hashes, versions, references, eligibility and capture/charset handling, verified catalogue under socket guard |
| M06-T22–T26 | Labelled taxonomy and privacy/feature coverage, independent marker confidence, repeats, version conflicts, final-origin attribution |
| M06-T27–T30 | Offline hostile markup, parser and time limits, safe evidence, deterministic semantic output, failure and cancellation |
| M06-T31–T32 | Exit mapping, mode 0600 output and measured 46-capture corpus |
| M06-T33–T34 | Synthetic socket boundary and real h11/OpenSSL BIO in registry tests, accepted regressions, locked and hash-checked installed wheel and guarded T05/T06 smoke in CI |

FR-010 maps to T01–T16 and T33. FR-011 maps to T17–T30 and T32. T05/T06 FR-003 and FR-016 map to T16/T29/T31/T34 and the typed examples. The [M05 acceptance register](m05-acceptance.md#outstanding-findings-and-limitations-after-m05) remains the source for outstanding CR-M03-005/006, CR-M04-007/008/009, CR-M05-005/009/010/011 and cross-platform verification. The local-file descriptor traversal and atomic privacy checks were exercised on Linux. Independent review, wider platform verification and human acceptance remain open.

## Local verification

Locked synchronization, Ruff formatting and lint, and strict mypy passed. The first combined coverage run passed 639 tests with 93% statement coverage (3,667 of 3,930 statements, 132.81 seconds). The focused rerun after final metadata and evidence changes passed all 104 M06 tests in 13.22 seconds. The corpus rerun measured 4.478 seconds total and 117.87 ms slowest with the same classification and evidence counts. Wheel build, hash-checked isolated dependency and wheel installation, and guarded installed-wheel DNS, HTTP, TLS and M06 smoke were exercised outside the source directory. The draft PR links the CI run for the submitted revision. No live registry or customer-domain checks ran.

## Independent review corrections

Review baseline 562c048ca9a1416043f575a09e6a08039656b32d. The changes below are submitted for independent review and human acceptance.

| Finding | Response and verification |
| --- | --- |
| CR-M06-001 | Object existence is distinct from the lifecycle field. Only a recognized NASK lifecycle value sets it. Positive, negative, expired, reserved, and missing-state fixtures exercise the distinction. |
| CR-M06-002 | Missing events serialize as null. Explicit empty collections serialize as an empty list with empty coverage. Malformed or limited collections report partial coverage and retain valid extracted entries. Partial events do not produce a definitive expiry summary. |
| CR-M06-003 | An iframe opening tag can supply a resource marker. Nested fallback and srcdoc remain inert. The fixture checks the positive iframe marker and suppression of other markers. |
| CR-M06-004 | Catalogue v1.1 declares generator, resource, markup, navigation and bootstrap signal families. Promotion from medium requires distinct families and distinct tag ordinals in the same artifact. Tests cover two correlated WordPress paths, two Next.js rules on one tag, and independent Next.js tags. |
| CR-M06-005 | Recoverable construction retries revalidate captured fields without replaying network or parser work. Terminal hop failures preserve earlier hops. Artifact and finding failures are isolated. Evidence assembly retains independent facts, and final envelope construction can recover a validated partial. Fault injection checks retained observations, socket counts, and safe diagnostics. |
| CR-M06-006 | Both tools measure the full serialized envelope including the newline. T05 removes evidence from the end so derived items leave before their supports. T06 removes complete finding/evidence groups and reconciles coverage. If a valid bounded partial cannot be represented, a bounded failure is emitted. Tests set lower limits and validate retained references. |
| CR-M06-007 | Concrete envelopes verify schema and source provenance, exact pinned identities, artifact and evidence references, typed observations, and derived values. T05 reports expiry date separately from inferred elapsed state, seconds and days. Each derived value cites the reported date and the HTTP status observation that establishes lookup time. T06 checks T03 evidence scope and verifies catalogue rule identity, locator and confidence on output round-trip. |
| CR-M06-008 | Operational blocker remains. The shipped manifest and its hash are unchanged. The production gate blocks before DNS. Offline technical review and operational enablement are separate decisions. Verified registry access conditions and separate human acceptance are required for enablement. |

The guarded corpus rerun measured 4.503 seconds total and 113.06 ms slowest, including validation and T01 preflight. It reproduced 30 true positives, one false positive, one false negative, 96.77% micro precision and recall, and complete source evidence for 31 of 31 findings.

### P3 findings

These dispositions are non-blocking for M06 technical acceptance. CR-M06-008 remains an open operational blocker, and NASK access stays disabled before DNS.

| Finding | Disposition |
| --- | --- |
| CR-M06-009 — Registry rate limiting | Deferred to M07. Preserve the process-local limiter. M07 orchestration must coordinate registry quotas across the whole batch, including concurrency and pacing, and honor rate-limit responses without circumvention. |
| CR-M06-010 — Registry suffix coverage | Accepted V0.1 limitation. The `.pl` mapping is the only implemented mapping. Unsupported suffixes return skipped/unsupported and leave registration state unknown. Additional suffixes can be evaluated later. |
| CR-M06-011 — Technology detection evaluation | Deferred to M08. Preserve the synthetic baseline, which closely reflects the authored rules. Its fixture-based precision and recall do not establish real-world accuracy. M08 requires an independent holdout and real-world evaluation. |
| CR-M06-012 — Cross-platform file handling | Deferred. Descriptor-based file security uses POSIX-specific features and was verified on Linux x86-64. Wider distribution still requires cross-platform verification that preserves the existing file security controls. |
| CR-M06-013 — Comparative detector evaluation | Accepted documented limitation. External engines were screened at the selection gates. The original catalogue and standard-library HTMLParser remain selected. Comparative performance is unmeasured, and future benchmarking is optional if measured detection shortcomings justify it. |

The technical corrections in e9bdb3c passed 676 tests with 95% statement coverage. Locked sync, Ruff, strict mypy, CLI smoke and hash-checked guarded installed-wheel smoke passed. [GitHub Actions job](https://github.com/kamilloo/website-modernization-agent/actions/runs/49109423057/job/151065523084).
## Final acceptance
M06 technical implementation accepted on 2026-12-13 within verified offline scope. Registry-specific transport controls accepted in synthetic socket/h11/OpenSSL BIO tests only. CR-M06-008 remains OPEN: NASK access=unverified, blocked before DNS; automated-use, retention/reuse and quotas unresolved. Separate evidence and human acceptance required before live enablement. No universal SSRF guarantee, live verification or V0.1 release.
Final approved HEAD f4668b8579be3dd9fda67f9fd8c19a40e3abb3c8; merge dcba5c149e8a6cc1cfd5c1f076fc0962395031af. [Final CI](https://github.com/kamilloo/website-modernization-agent/actions/runs/49111537197/job/151072218762): 676 tests, 221.84s, 95% statements. CR-M06-007 enclosing resolver/hop references mandatory M07. All P3 dispositions retained above.
