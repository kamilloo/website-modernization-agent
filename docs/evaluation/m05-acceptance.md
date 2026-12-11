# M05 final review and acceptance
2026-12-11 — PASS, human accepted, merged.

## Evidence
- [PR #4](https://github.com/kamilloo/website-modernization-agent/pull/4), initial [a2209e9](https://github.com/kamilloo/website-modernization-agent/commit/a2209e98a1dc900131319e07fdd32590e2de6b3f), accepted [7f01bd2](https://github.com/kamilloo/website-modernization-agent/commit/7f01bd27806075260c158c40b111fafcfb01079f).
- [Final review and human approval](https://github.com/kamilloo/website-modernization-agent/pull/4#issuecomment-7622402629) recorded as PR conversation comment, not formal GitHub APPROVE review.
- [Merge decb3f1](https://github.com/kamilloo/website-modernization-agent/commit/decb3f1cd48b82e4450b7f525246abef78eb68f5), 2026-12-11 13:44:43 UTC. PR closed/merged, draft false, main head and both parents verified (base fd2ba3e7aeea5b1416d7ebee9fe5deecd34f2d69 and exact accepted revision).
- [Initial CI](https://github.com/kamilloo/website-modernization-agent/actions/runs/48755898845/job/149883158766): 489 tests, 2604/2717 statements (96%).
- [Correction CI](https://github.com/kamilloo/website-modernization-agent/actions/runs/48760800673/job/149899905571): locked sync, Ruff format (47 files), lint, strict mypy (33 source files), 535 tests in 84.44s, 2776/2903 statements (96%), S01/T01/T02/T03/T04 smoke, wheel build, hash-checked isolated installation and guarded installed-wheel smoke passed. Implementer reports 382 prior regressions plus 153 M05 cases, all 34 M05 scenarios mapped. Statement coverage is not proof of no defects. Reviewer inspected correction diff, models, HTTP logic, evidence, tests and actual CI logs; no independent complete local rerun, live assessment or upstream licence/advisory revalidation.

## Review disposition
| Finding | Status | Evidence |
|---|---|---|
| CR-M05-001 | Closed | Stronger deterministic plans, model invariants, artifact and attempt/proof relationships; construction and deserialization negative tests. |
| CR-M05-002 | Closed | Unknown/invalid/duplicate Content-Type distinct from known non-HTML; observed status retained, no sniffing. |
| CR-M05-003 | Closed | Probe/attempt/inventory/evidence failure boundaries, no I/O replay, prior observations preserved where representable, interruption propagated. |
| CR-M05-004 | Closed | Applied versions, resolver, peer, trust-store and observation references; inferred evidence supports derived assessments, positive verification marker scoped. |
| CR-M05-005 | Accepted design | Constant redaction of Server and X-Powered-By values; presence only. T06 reduced signals. |
| CR-M05-006 | Closed | Monotonic HTTP processing and final acceptance checks, late artifact omission, retained status. |
| CR-M05-007 | Closed | T03/T04 identifiers aligned. |
| CR-M05-008 | Closed | Diagnostic eligibility, disabled/skipped/construction failure/attempted outcomes distinguished. |
| CR-M05-009 | Documented | Identity-only HTTP encoding. |
| CR-M05-010 | Documented | Configured OpenSSL verification semantics; no exhaustive independent chain/revocation assessment. |
| CR-M05-011 | Open M08 | Controlled permitted live evaluation. |

## CR-M04-009 scoped closure
CR-M04-009 closed on 2026-12-11 within verified M05 production transport-path scope (synthetic socket boundary, real h11 parsing and OpenSSL memory-BIO handshakes). Not universal SSRF certification or live network verification. Registry-specific endpoint and redirect policy remains mandatory M06.
Accepted controls: explicit opt-in and numeric recursive resolver; fresh A/AAAA authorization per connection and redirect; single-use expiring proof and fail-closed unsafe/mixed/incomplete addresses; numeric socket dial without hostname re-resolution; actual peer IP/port check before ClientHello/HTTP and recheck after TLS; canonical Host/SNI and verified TLS hostname/trust, fixed certifi bundle, TLS >=1.2; no default transport/proxy/environment fallback or hidden retries; max five redirects, bounded 2 MiB identity HTML body and header limits, monotonic budgets; isolated T04 diagnostic with fresh proof and no application data; sanitized private artifacts and typed provenance. [Implementation control mapping](m05-implementation.md). Actual OS I/O was replaced by fixtures and synthetic CA trust input in tests, not live TCP/DNS. Residual DNS, OS routing, operator trust and plain HTTP risks remain.

## Accepted scope
M05.1–M05.7 complete; eight acceptance gates accepted. T03 and T04 v0.1.0, FR-008/009 and respective FR-003/016 portions delivered. HTTPX 0.28.1 public custom transport with h11 0.16.0, HTTP Core 1.0.9 dependency (not default connection pool), CPython ssl/socket, cryptography 51.0.1, certifi 2026.11.20; exact lock/licence/advisories reported by implementer in [dependency register](../research/dependency-register.md), unchanged in correction. ADR-014/015 accepted for M05; ADR-019 bounded artifact producer accepted, T06 consumer pending. T03/T04 independent; T04 diagnostic observations separate from failed verified session. Private HTTP artifacts <=2 MiB per body, 12 MiB aggregate; TLS result <=1 MiB. No T05/T06, crawling, authenticated requests, vulnerability scanning, DNS changes, AI, batch, qualification, migration or Track B. User explicitly accepts exact revision and authorizes merge/docs and scoped security closure. M06 next. 8–16h planning estimate unmeasured. No release, visibility or licence change.

## Outstanding findings and limitations after M05
| ID | Status / gate | Work |
|---|---|---|
| CR-M03-005 | Open M07 | Benchmark PSL subprocess overhead. |
| CR-M03-006 | Open M08 | Controlled PSL freshness/update procedure; pinned provenance and offline regression tests. |
| CR-M04-007 | Documented | Plain DNS lacks cryptographic authentication/encryption and DNSSEC validation. |
| CR-M04-008 | Open M08 | Controlled special-purpose IP policy maintenance. |
| CR-M04-009 | Closed within M05 scope | Actual transport path verified with synthetic I/O; no universal SSRF guarantee. M06 registry-specific policy remains mandatory. |
| CR-M05-005 | Accepted design; M06 constraint | Server and X-Powered-By values redacted; presence only. T06 must not infer product/version from redaction or compensate with uncontrolled requests. Curated vocabulary requires later privacy review. |
| CR-M05-009 | Documented / future improvement | Identity-only HTTP capture; bounded incremental decompression requires separate review. |
| CR-M05-010 | Documented | Chain/trust/hostname acceptance under configured OpenSSL policy, not exhaustive independent chain or revocation verification. |
| CR-M05-011 | Open M08 | Controlled permitted live TCP/DNS/site evaluation. |
Cross-platform verification remains open before wider distribution; Linux tested. No V0.1 release yet.
