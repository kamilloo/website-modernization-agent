# M07 implementation and verification

Draft for independent technical review and human acceptance. The implementation is based on specification commit `a45f38d2de5eb4990806d5f0785806c59a0aa410` and the accepted M06 baseline `ad83f36a22fd61d8f30600806f3fb9b89ba86147`. The branch is `feature/m07-sequential-discovery`. Verification used Linux and CPython 3.12.16 with the committed `uv.lock`. The baseline collected and passed all 676 accepted regression tests. Attribution for the original M06 technology catalogue is in its bundled license. [M06 acceptance](m06-acceptance.md).

## Controls and implementation

| Requirement | Implementation and evidence |
|---|---|
| FR-001/002/004/005 and ADR-022/024 | `discovery.workflow` consumes the bounded S01 input snapshot, follows group/occurrence order, validates eligible original inputs with T01 and deduplicates by canonical audited hostname. Its membership index retains rejections through the import reference and records invalid, unresolved, scope-excluded and capped occurrences. |
| FR-003/006–011 and NFR-002/003/004/005 | T02–T06 use accepted requests and result models. Destination tools receive a root hostname and use their own resolver/authorization paths. T06 only receives existing T03 captures. Execution and persistence are sequential, with monotonic deadlines, per-slot limits and global website pacing. A tool exception yields a failed slot and preserves independent work. |
| CR-M06-007/008/009 and NFR-010/011 | `discovery.quota` is run-local and keyed by registry ID. It reserves four transactions for approved dispatches (one request and up to three follows) and keeps uncertain sends charged. It checks active reservations, cooldown and verified quota before dispatch. A 403/401 or a 429 with unknown backoff stops later dispatches to that registry. A known Retry-After is bounded by the accepted T05 interpretation and combined with both minimum intervals. The pinned production manifest remains unverified, the repository contains no verified operational quota policy, and the T05 process limiter continues to guard the existing transport. A run with zero reservations reports zero registry requests. Synthetic approved flows record conservative reservations and leave the actual request count null. |
| FR-012/013/014 and ADR-023/024 | `discovery.qualification` computes all eight rules from scoped typed observations with an explicit unknown state. Review reasons precede candidate decisions. A negative decision requires affirmative HTTP and TLS coverage and eligible T06 analysis. The initial manifest leaves legacy-version and informational-content policies unavailable. |
| FR-015/016 and NFR-006/007/008/009 | `discovery.contracts`, `discovery.observations`, `discovery.store` and `discovery.replay` maintain separate tool, audit, qualification, candidate, occurrence and batch artifacts. File references carry the serialized byte count, SHA-256, type and identity. Replay validates the evidence and membership relationships and recomputes qualification under the pinned manifest. Output files include the trailing newline in size checks. Linux descriptor-based access rejects traversals, symlink components, nonregular files and file aliases. The final manifest publishes after cross-file validation. |
| ADR-025 | All public evidence in this report is synthetic. Raw imports, HTML and tool output remain private run artifacts. The synthetic report excerpts contain generated identities and safe summary fields. |

Rule configuration v1.0 is bundled as `discovery/rules-v1.json`. Its SHA-256 is `f82ed022878b0006f088767be5e47904a688536a8f88bb208deaa4ce19186fac`. Canonical compact sorted-key UTF-8 JSON supplies the run configuration SHA-256. This configuration pins the rule, PSL, registry and signature catalogue identities, along with tool versions, limits, resolver settings and the exact input snapshot hash. [Rule specification](../specifications/qualification-rules.md) · [Synthetic audit, candidate and batch summaries](m07-report-examples.json).

## Test traceability

The M07 integration tests enter through the workflow, CLI, replay API or accepted T05 tool. Socket fixtures use the existing numeric dial, peer checks, h11 parser and OpenSSL memory BIO paths. Resolver fixtures return typed DNS answers through the accepted resolver boundary. The socket guard also applies to subprocesses.

| Scenario | Verification |
|---|---|
| T01 | `test_t01_s01_cli` covers grouped/flat JSON, CSV, empty, partial and malformed imports. |
| T02–T03, T05 | `test_t02_t05_t28_t29_membership_and_privacy` exercises empty groups, order, cross-group deduplication, separate apex/www identities, IDNA and Poland scope. |
| T04 | `test_t04_validation_timeout_is_unresolved` and the five invalid cases in the synthetic corpus distinguish identity errors and rejections. |
| T06–T07 | `test_t06_t09_t14_t34_integrated_independence` checks call order including internal preflights, root hostname requests, T02 failure isolation and distinct query provenance. Accepted M05 test cases continue to verify fresh authorization at each connection boundary. |
| T08–T10 | The integrated independence case checks partial capture reuse and the registry gate, `test_t08_missing_capture_does_not_dispatch_technology` checks explicit skips, and `test_t10_options_preflight` checks offline opt-in and bounds. |
| T11–T13 | Cancellation, execution failure, deadlines and caps have dedicated tests. The cancellation cases inspect the incomplete checkpoint. |
| T14–T16 | The integrated and missing-capture tests cover the pinned registry block. Tests with synthetic approved access exercise the additional verified-quota gate, run-wide reservations across groups, duplicate bypass prevention, cooldown, denied access and unknown Retry-After. |
| T17–T21 | Labelled cases cover corroborated HTTPS transport errors, verified TLS rejections, contradictory trust, redirects, legacy unknowns and individual 5xx review. |
| T22 | `test_t22_expiry_actual_registry_artifact` uses real T05 parsing and evidence for exact/beyond 30 days, zero and elapsed expiry. Accepted M06 tests retain conflicting/unavailable event coverage. |
| T23–T26 | Labelled cases exercise static, form, payment and booking review, precedence, five outcomes and complete core coverage for negative decisions. |
| T27–T28 | Corrupt resolver provenance and inconsistent slots are rejected. The synthetic transport and replay cases exercise correct origins, hop and attempt mapping, T06 artifact IDs and unknowns. |
| T29–T31 | Membership, candidate uniqueness, private permissions, alias rejection, tamper detection, failed publication and deterministic replay are covered by the workflow and private storage tests. |
| T32–T33 | The standalone benchmark and labelled evaluation below exercise accepted tool paths with synthetic I/O. |
| T34 | Locked regression/quality checks and isolated, hash-checked wheel smoke retain the earlier checks and add discovery, deduplication, replay and the registry gate. |

## Preserved findings and review limits

| Finding | Disposition at draft |
|---|---|
| CR-M03-005 | Offline benchmark recorded below. Review and closure remain pending. |
| CR-M03-006 | Controlled PSL update process remains M08 work. |
| CR-M04-007/008/009 | Plain DNS limitation retained, IP policy maintenance remains M08 work, and the previous scoped HTTP/TLS security closure is preserved. |
| CR-M05-005/009/010/011 | Header redaction, identity-encoded-only HTTP capture, certificate chain/revocation limitations and M08 controlled live evaluation remain as recorded. |
| CR-M06-007 | Original T05 envelope preserves the enclosing resolver and typed hop provenance. Qualification cites evidence in that envelope. |
| CR-M06-008 | Open operational blocker. Live NASK requests remain blocked before DNS. |
| CR-M06-009 | Batch coordination exercised with approved synthetic fixtures. Review and closure remain pending. Cross-process and persistent daily enforcement would require verified registry terms and a separate design. |
| CR-M06-010/011/012/013 | Registry mapping remains .pl-only. Independent holdout and controlled live evaluation remain M08 work. Private storage was verified on Linux. Comparative technology-detector evaluation remains outstanding. |

The supported operator environment for the private store is POSIX/Linux. Report publication uses atomic files and a final manifest, so an interrupted run may contain private orphan artifacts. Replay requires the original current-version rule/configuration hashes. It verifies integrity relationships within an operator-owned directory. The report hashes are local integrity checks and do not authenticate files against a writer who can replace the entire run. The synthetic evaluation is authored against known rule cases and supports functional verification only.

[Batch execution policy](../specifications/batch-execution-policy.md) · [Private report contracts](../specifications/audit-batch-reports.md) · [Deferred findings in M06 acceptance](m06-acceptance.md).

## CR-M03-005 PSL benchmark

Run on an Intel Core i7-12700 with Linux 6.8.0-149-generic x86_64, glibc 2.35, CPython 3.12.16, T01 0.1.1 and tldextract 5.4.0. The accepted worker checked bundled PSL snapshot `2025-04-07_15-51-09_UTC` with SHA-256 `b69315c085d53972724b8f2df111ffc329b0c84fe0a47d62c8c91655cc774a38` on each extraction. Run with `PYTHONPATH=tests/offline uv run --locked python tests/offline/discovery_benchmark.py`.

The corpus repeats ten mixed entries, including duplicate URLs, apex/www, an A-label/IDN pair and invalid targets. Both datasets contain six unique valid audited hostnames. The benchmark instruments the accepted T01 entry point and the actual worker round trip. Synthetic resolver and socket fixtures permit normal preflights, capture processing and persistence. Simulated pacing omits sleeping from measured wall time. Each PSL worker starts a fresh process, including in the later trials. “First run” means the first run in the measuring process, with unspecified OS page-cache state.

| Trial | Seeds | T01 calls | PSL launches | Wall seconds | PSL seconds | PSL share | Wall ms/seed | First PSL ms | Later median PSL ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| first | 10 | 40 | 38 | 4.062 | 3.606 | 88.8% | 406.2 | 93.4 | 94.4 |
| 10-1 | 10 | 40 | 38 | 4.025 | 3.581 | 89.0% | 402.5 | 92.6 | 92.7 |
| 10-2 | 10 | 40 | 38 | 3.972 | 3.546 | 89.3% | 397.2 | 89.1 | 92.2 |
| 10-3 | 10 | 40 | 38 | 3.990 | 3.574 | 89.6% | 399.0 | 92.0 | 93.8 |
| 100-1 | 100 | 130 | 110 | 11.405 | 10.462 | 91.7% | 114.1 | 90.9 | 94.2 |
| 100-2 | 100 | 130 | 110 | 11.258 | 10.283 | 91.3% | 112.6 | 98.0 | 92.6 |
| 100-3 | 100 | 130 | 110 | 11.274 | 10.335 | 91.7% | 112.7 | 92.6 | 93.3 |

The 10-seed repeat median wall time was 3.990s (range 3.972–4.025s). The median cumulative worker time was 3.574s (range 3.546–3.581s).

The 100-seed repeat median wall time was 11.274s (range 11.258–11.405s). The median cumulative worker time was 10.335s (range 10.283–10.462s).

The median residual wall time outside the worker was 0.427s for 10 seeds and 0.943s for 100. Linux reported process high-water RSS of 63,976 KiB for the measuring process and 63,976 KiB for its largest waited-for child. These high-water marks are separate and do not measure simultaneous memory use.

Retain the accepted subprocess path. PSL launch and extraction dominate this offline workload, but the measured absolute overhead and duplicate-heavy corpus provide no latency requirement that justifies changing authorization-adjacent preflights in M07. Each call retains the existing bundled snapshot integrity check. This benchmark does not measure customer-site latency.

## Synthetic qualification evaluation

Run with `PYTHONPATH=tests/offline uv run --locked python tests/offline/discovery_cases.py`. Each label is defined with the fixture before execution. Timings include S01 import, actual T01–T06 entry points where eligible, private persistence and a separate offline replay. Fixed synthetic DNS, socket and certificate fixtures set the network observations. The offline guard was active throughout.

36/36 labels matched. All 90 decisive or review scoped subresults carried evidence references (90/90). There were 165 unknown aggregate rule results among 288 evaluated rule slots (57.3%), including slots for invalid targets in the denominator. The sum of per-case wall times was 19.322s (median 0.641s, maximum 0.766s). These results describe the labelled synthetic fixtures.

| Expected ↓ / actual → | CANDIDATE | REQUIRES_REVIEW | NOT_QUALIFIED | INSUFFICIENT_DATA | INVALID_TARGET |
|---|---:|---:|---:|---:|---:|
| CANDIDATE | 9 | 0 | 0 | 0 | 0 |
| REQUIRES_REVIEW | 0 | 11 | 0 | 0 | 0 |
| NOT_QUALIFIED | 0 | 0 | 5 | 0 | 0 |
| INSUFFICIENT_DATA | 0 | 0 | 0 | 6 | 0 |
| INVALID_TARGET | 0 | 0 | 0 | 0 | 5 |

| Case | Expected | Actual | Unknown rules | Runtime s |
|---|---|---|---:|---:|
| `plain-home` | CANDIDATE | CANDIDATE | 4 | 0.690 |
| `plain-created` | CANDIDATE | CANDIDATE | 4 | 0.641 |
| `plain-accepted` | CANDIDATE | CANDIDATE | 4 | 0.630 |
| `plain-hsts-irrelevant` | CANDIDATE | CANDIDATE | 4 | 0.628 |
| `plain-wordpress-marker` | CANDIDATE | CANDIDATE | 4 | 0.659 |
| `expired-leaf` | CANDIDATE | CANDIDATE | 7 | 0.645 |
| `untrusted-leaf` | CANDIDATE | CANDIDATE | 7 | 0.689 |
| `hostname-mismatch` | CANDIDATE | CANDIDATE | 7 | 0.630 |
| `future-leaf` | CANDIDATE | CANDIDATE | 7 | 0.656 |
| `server-500` | REQUIRES_REVIEW | REQUIRES_REVIEW | 5 | 0.643 |
| `server-502` | REQUIRES_REVIEW | REQUIRES_REVIEW | 5 | 0.617 |
| `server-503` | REQUIRES_REVIEW | REQUIRES_REVIEW | 5 | 0.650 |
| `form-over-candidate` | REQUIRES_REVIEW | REQUIRES_REVIEW | 4 | 0.615 |
| `payment-over-candidate` | REQUIRES_REVIEW | REQUIRES_REVIEW | 3 | 0.640 |
| `booking-over-candidate` | REQUIRES_REVIEW | REQUIRES_REVIEW | 3 | 0.633 |
| `static-over-candidate` | REQUIRES_REVIEW | REQUIRES_REVIEW | 4 | 0.637 |
| `https-transport-corroboration` | REQUIRES_REVIEW | REQUIRES_REVIEW | 7 | 0.669 |
| `https-downgrade` | REQUIRES_REVIEW | REQUIRES_REVIEW | 5 | 0.757 |
| `external-redirect` | REQUIRES_REVIEW | REQUIRES_REVIEW | 8 | 0.736 |
| `trust-conflict` | REQUIRES_REVIEW | REQUIRES_REVIEW | 6 | 0.642 |
| `secure-basic` | NOT_QUALIFIED | NOT_QUALIFIED | 4 | 0.766 |
| `secure-created` | NOT_QUALIFIED | NOT_QUALIFIED | 4 | 0.766 |
| `secure-accepted` | NOT_QUALIFIED | NOT_QUALIFIED | 4 | 0.761 |
| `secure-alternate-title` | NOT_QUALIFIED | NOT_QUALIFIED | 4 | 0.718 |
| `secure-cms-unknown-age` | NOT_QUALIFIED | NOT_QUALIFIED | 4 | 0.719 |
| `offline-pl` | INSUFFICIENT_DATA | INSUFFICIENT_DATA | 8 | 0.121 |
| `offline-com` | INSUFFICIENT_DATA | INSUFFICIENT_DATA | 8 | 0.126 |
| `offline-idn` | INSUFFICIENT_DATA | INSUFFICIENT_DATA | 8 | 0.127 |
| `missing-http` | INSUFFICIENT_DATA | INSUFFICIENT_DATA | 6 | 0.642 |
| `http-no-content` | INSUFFICIENT_DATA | INSUFFICIENT_DATA | 6 | 0.635 |
| `secure-no-html` | INSUFFICIENT_DATA | INSUFFICIENT_DATA | 6 | 0.618 |
| `ipv4-target` | INVALID_TARGET | INVALID_TARGET | 0 | 0.036 |
| `localhost` | INVALID_TARGET | INVALID_TARGET | 0 | 0.042 |
| `userinfo` | INVALID_TARGET | INVALID_TARGET | 0 | 0.047 |
| `unsupported-scheme` | INVALID_TARGET | INVALID_TARGET | 0 | 0.044 |
| `nonstandard-port` | INVALID_TARGET | INVALID_TARGET | 0 | 0.046 |

## Verification record

- Locked dependency synchronization, Ruff formatting and lint, and strict mypy passed locally.
- The full local integration and regression run passed 745 tests in 230.01 seconds with 5,163 of 5,477 statements covered (94%). This run included 69 M07 cases and all 676 accepted regressions. Three additional focused scenarios were added after collection, for 748 tests at the draft head.
- The isolated installed wheel passed guarded import, domain, DNS, HTTP, TLS, registration, technology and discover smoke tests after hash-checked dependency and wheel installation. The local verification wheel SHA-256 was `b47f9e01602baf6e328c699159608e1d95a3724a0401f5656e343c0b377c3c7e`. CI rebuilds and hash-checks the draft head independently.
- GitHub Actions uses pinned actions, read-only repository permissions and the offline socket guard for tool smoke. [Feature branch CI runs](https://github.com/kamilloo/website-modernization-agent/actions?query=branch%3Afeature%2Fm07-sequential-discovery).
