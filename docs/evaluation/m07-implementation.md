# M07 implementation and verification

Technically accepted and merged 2026-12-13 within verified offline/synthetic scope; [final acceptance](m07-acceptance.md). The implementation is based on specification commit `a45f38d2de5eb4990806d5f0785806c59a0aa410` and the accepted M06 baseline `ad83f36a22fd61d8f30600806f3fb9b89ba86147`. The branch is `feature/m07-sequential-discovery`. Verification used Linux and CPython 3.12.16 with the committed `uv.lock`. The baseline collected and passed all 676 accepted regression tests. Attribution for the original M06 technology catalogue is in its bundled license. [M06 acceptance](m06-acceptance.md).

## Controls and implementation

| Requirement | Implementation and evidence |
|---|---|
| FR-001/002/004/005 and ADR-022/024 | `discovery.workflow` consumes the bounded S01 input snapshot, follows group/occurrence order, validates eligible original inputs with T01 and deduplicates by canonical audited hostname. Its membership index retains rejections through the import reference and records invalid, unresolved, scope-excluded and capped occurrences. |
| FR-003/006–011 and NFR-002/003/004/005 | T02–T06 use accepted requests and result models. Destination tools receive a root hostname and use their own resolver/authorization paths. T06 only receives existing T03 captures. Execution and persistence are sequential, with monotonic deadlines, per-slot limits and global website pacing. A tool exception yields a failed slot and preserves independent work. |
| CR-M06-007/008/009 and NFR-010/011 | `discovery.quota` is run-local and keyed by registry ID. It reserves four transactions for approved dispatches (one request and up to three follows) and keeps uncertain sends charged. It checks active reservations, cooldown and verified quota before dispatch. A 403/401 or a 429 with unknown backoff stops later dispatches to that registry. A known Retry-After is bounded by the accepted T05 interpretation and combined with both minimum intervals. The pinned production manifest remains unverified, the repository contains no verified operational quota policy, and the T05 process limiter continues to guard the existing transport. A run with zero reservations reports zero registry requests. Synthetic approved flows record conservative reservations and leave the actual request count null. |
| FR-012/013/014 and ADR-023/024 | `discovery.qualification` computes all eight rules from scoped typed observations with an explicit unknown state. Review reasons precede candidate decisions. A negative decision requires affirmative HTTP and TLS coverage and eligible T06 analysis. The initial manifest leaves legacy-version and informational-content policies unavailable. |
| FR-015/016 and NFR-006/007/008/009 | `discovery.contracts`, `discovery.observations`, `discovery.store` and `discovery.replay` maintain separate tool, audit, qualification, candidate, occurrence and batch artifacts. File references carry the serialized byte count, SHA-256, type and identity. Replay validates the evidence and membership relationships and recomputes qualification under the pinned manifest. Output files include the trailing newline in size checks. Linux descriptor-based access rejects traversals, symlink components, nonregular files and file aliases. The final manifest publishes after cross-file validation. |
| ADR-025 | All public evidence in this report is synthetic. Raw imports, HTML and tool output remain private run artifacts. The synthetic report excerpts contain generated identities and safe summary fields. |

The corrected rule configuration v1.1 is bundled as `discovery/rules-v1.1.json`. Its SHA-256 is `f99e01a0deda02d7ff98316c69ea4075f67e12eab3cd61aaf2e8a76d3b32349e`. Discovery reports use schema 1.1. The reviewed v1.0 rule manifest remains in the reviewed commit with SHA-256 `f82ed022878b0006f088767be5e47904a688536a8f88bb208deaa4ce19186fac`. Canonical compact sorted-key UTF-8 JSON supplies the run configuration SHA-256. This configuration pins the rule, PSL, registry and signature catalogue identities, along with tool versions, limits, resolver settings and the exact input snapshot hash. [Rule specification](../specifications/qualification-rules.md) · [Synthetic audit, candidate and batch summaries](m07-report-examples.json).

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
| CR-M03-005 | Closed within measured synthetic scope; benchmark recorded below. |
| CR-M03-006 | Controlled PSL update process remains M08 work. |
| CR-M04-007/008/009 | Plain DNS limitation retained, IP policy maintenance remains M08 work, and the previous scoped HTTP/TLS security closure is preserved. |
| CR-M05-005/009/010/011 | Header redaction, identity-encoded-only HTTP capture, certificate chain/revocation limitations and M08 controlled live evaluation remain as recorded. |
| CR-M06-007 | Original T05 envelope preserves the enclosing resolver and typed hop provenance. Qualification cites evidence in that envelope. |
| CR-M06-008 | Open operational blocker. Live NASK requests remain blocked before DNS. |
| CR-M06-009 | Closed within verified run-local scope; approved synthetic fixtures only. Cross-process and persistent daily enforcement would require verified registry terms and a separate design. |
| CR-M06-010/011/012/013 | Registry mapping remains .pl-only. Independent holdout and controlled live evaluation remain M08 work. Private storage was verified on Linux. Comparative technology-detector evaluation remains outstanding. |

The supported operator environment for the private store is POSIX/Linux. Report publication uses atomic files and a final manifest, so an interrupted run may contain private orphan artifacts. Replay requires the original current-version rule/configuration hashes. It verifies integrity relationships within an operator-owned directory. The report hashes are local integrity checks and do not authenticate files against a writer who can replace the entire run. The synthetic evaluation is authored against known rule cases and supports functional verification only.

[Batch execution policy](../specifications/batch-execution-policy.md) · [Private report contracts](../specifications/audit-batch-reports.md) · [Deferred findings in M06 acceptance](m06-acceptance.md).

## CR-M03-005 PSL benchmark at the reviewed revision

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

## Synthetic qualification evaluation at the reviewed revision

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

## Historical verification

The first full local run passed 745 tests in 230.01 seconds with 5,163 of 5,477 statements covered (94%). It included 69 M07 cases and all 676 accepted M02–M06 regressions. Its guarded local wheel SHA-256 was `b47f9e01602baf6e328c699159608e1d95a3724a0401f5656e343c0b377c3c7e`.

Reviewed revision `6697d997bbcd0c7bd4516b26ba70bc4d0ae1f430` passed 748 tests locally in 232.78 seconds and in CI in 356.56 seconds. Both covered 5,173 of 5,481 statements (94%). The locally verified wheel for that exact revision had SHA-256 `67adf19529e98f016eaefe63154d80d074b8c93b23874911f1dfb02c8f466b78`. [Reviewed revision CI](https://github.com/kamilloo/website-modernization-agent/actions/runs/49139879829).

## Independent review corrections

| Finding | Disposition in the correction revision |
|---|---|
| CR-M07-001 | Trust comparison collects eligible HTTPS hops across the planned T03 probes and the corresponding verified T04 attempt. It keeps the hop and attempt references separate, including verified intermediate redirect connections. Conflicting verification routes to review even without T04. There is no inference of shared certificate identity. |
| CR-M07-002 | R03 emits independent scoped observations for HTTP-only success and downgrade. Aggregation retains both and applies review precedence to the final outcome. |
| CR-M07-003 | Qualification checks the typed T03 probe, requested origin, followed redirect path, terminal hop, final origin and planned hosts before using T06 evidence. It attributes eligible findings to the final origin, including same-host upgrades and planned apex/www transitions. A chain leaving the plan is excluded from technical attribution and the external redirect separately triggers review. |
| CR-M07-004 | Typed quota decisions bind manifest access and version, verified quota source and limit, monotonic reservation/completion times, remaining balance, response, Retry-After, cooldown and stop reason. Replay reconstructs the run-local state in audit order from the pinned manifest, configured verified policy and original T05 slot and ToolResult. It reconciles batch transaction totals and rejects rehashed changes to policy, response or history. The production verified quota mapping remains empty and the T05 process limiter is unchanged. |
| CR-M07-005 | Audit summaries use per-tool evidence counts alongside the original hashed tool references. Technology qualification cites each validated T06 finding once. The finding's original supporting marker IDs and their T03 artifact provenance remain resolvable. A conservative envelope test covers bounded hostnames, audit errors and counts, web hop/attempt references, both T06 finding collections and maximum candidate opportunity count. Measured full serialized upper-bound fixtures, including newline, were 5,533 bytes for an audit, 394,862 for qualification and 85,690 for a candidate, below 524,288 bytes each. A future oversized qualification degrades explicitly and preserves all tool observations. |
| CR-M07-006 | All executed nonsuccess states appear in audit incomplete_assessments. A slot's observations_retained distinguishes partial or failed work with preserved observations from unavailable data. The latter is also counted in missing_prerequisites. Replay checks these against the tool artifact. |
| CR-M07-007 | Qualification failures and size limits produce a bounded deterministic incomplete decision. Evidence count and audit model construction failures record a processing issue and use validated fallback construction. Original serialized tools remain available and independent websites continue. Cancellation and write failures still stop the run. Fault tests inject failures after the original tools have run. |
| CR-M07-008 | The accepted benchmark remains scoped to a duplicate-heavy corpus with six unique hostnames. The PSL worker and snapshot integrity check are unchanged. Broader unique-host evaluation remains M08 work. |
| CR-M07-009 | The 36-case developer-authored corpus and its historical results remain recorded. Independent holdout evaluation remains an M08 requirement. Results describe the synthetic fixtures only. |
| CR-M07-010 | The verification record distinguishes the first local 745-test run, the exact reviewed 748-test run and the correction-run results. Separate verified wheel hashes identify each local wheel. |
| CR-M07-011 | Local hashes verify internal byte, identity and provenance relationships. A writer capable of replacing the whole run can replace its hashes. M07 introduces no signing infrastructure. |
| CR-M07-012 | Registry accounting is run-local and stores no quota shared by multiple processes or runs. Verified registry terms may require a separate operational design for cross-process or daily accounting. Private artifact storage was verified on Linux. Cross-platform verification remains open. |

Focused tests for CR-M07-001 through CR-M07-007 are in `tests/offline/test_m07_review.py`. They exercise synthetic network boundaries, tampering with recomputed hashes, complete report bounds, retained observations, cancellation and persistence failure. Schema 1.1 replay validates corrected runs. Historical draft 1.0 artifacts remain associated with the reviewed revision.

## Correction revision measurements

The report and replay changes warranted a repeat of the same offline PSL benchmark. The worker, snapshot hash, six unique hostnames, synthetic inputs and measuring environment remained the same. Simulated pacing again excluded sleeping. The measurement did not change the decision to retain the accepted worker.

| Trial | Seeds | T01 calls | PSL launches | Wall seconds | PSL seconds | PSL share |
|---|---:|---:|---:|---:|---:|---:|
| first | 10 | 40 | 38 | 4.057 | 3.627 | 89.4% |
| 10-1 | 10 | 40 | 38 | 4.084 | 3.658 | 89.6% |
| 10-2 | 10 | 40 | 38 | 4.115 | 3.685 | 89.6% |
| 10-3 | 10 | 40 | 38 | 4.040 | 3.608 | 89.3% |
| 100-1 | 100 | 130 | 110 | 11.414 | 10.455 | 91.6% |
| 100-2 | 100 | 130 | 110 | 11.276 | 10.328 | 91.6% |
| 100-3 | 100 | 130 | 110 | 11.183 | 10.248 | 91.6% |

The 10-seed repeat median wall time was 4.084s (range 4.040–4.115s). The median cumulative worker time was 3.658s.

The 100-seed repeat median wall time was 11.276s (range 11.183–11.414s). The median cumulative worker time was 10.328s.

The parent and largest waited-for child process each recorded a Linux high-water RSS of 63,564 KiB. These are separate high-water marks.

The same 36 synthetic cases produced the same classifications as the reviewed revision. The confusion matrix above therefore applies to both runs. The corrected evaluation retained 92 decisive or review subresults, each with a resolvable evidence reference. There were 162/288 unknown rule outcomes (56.25%). The sum of per-case wall times was 19.575s (median 0.652s, maximum 0.762s). The additional focused cases exercise trust conflicts, redirects and recovery beyond this unchanged corpus.

## Correction revision verification

- Locked dependency synchronization, Ruff formatting and lint, and strict mypy passed locally.
- Corrected source commit `5b9bbd6e91bdace4cd86d799dce9267407503dc5` passed 772 tests in 286.96 seconds, including the 748 existing scenarios and 24 focused review regressions. Coverage was 5,305 of 5,621 statements (94%).
- The 36-case evaluation also reproduced its classifications and evidence counts from the guarded installed wheel.
- Guarded CLI and isolated hash-checked installed-wheel smoke tests passed. The preparatory correction wheel SHA-256 was `16be2df933c121a325c49c4647191ba51eeb97457e41f5eaa4f34b17cc0867a1`. After adding the final quota timing checks, the corrected source wheel SHA-256 was `51651be877a4f6b1d98ad5ca191db166b57c7b1e0a982ba3852bf91c1becb982`. Both wheels passed guarded smoke tests.
- The draft PR records the exact-head CI result. [Draft PR #6](https://github.com/kamilloo/website-modernization-agent/pull/6).
## Final acceptance
M07 accepted and merged on 2026-12-13 within verified offline/synthetic technical scope. CR-M03-005 closed within measured six-host duplicate-heavy synthetic benchmark scope; retain the PSL worker and integrity checks. CR-M06-009 closed within verified single-run registry coordination scope; no cross-process/daily enforcement guarantee. CR-M06-008 remains OPEN: NASK access=unverified, production quota mapping empty, blocked before DNS. No live authorization or V0.1 release.
Exact accepted HEAD e805f8e267cd2a83338dd397dc74bea4952e452c; merge ae2c4aaf6f7d03f82aa5887b0ecd447f6131d501. [Final CI](https://github.com/kamilloo/website-modernization-agent/actions/runs/49150001322/job/151194481744): 772 tests, 447.24s, 5306/5621 statements. CR-M07-007 accepted with residual candidate-construction fault-injection/bounded recovery M08. See [final acceptance](m07-acceptance.md) for all twelve dispositions.
