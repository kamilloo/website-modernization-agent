# M04 final review and acceptance
2026-12-11 — PASS, human accepted, merged.

## Evidence
- [PR #3](https://github.com/kamilloo/website-modernization-agent/pull/3), initial [ec0a25c](https://github.com/kamilloo/website-modernization-agent/commit/ec0a25c945d85fbd83b9a0839edb9ad119ff770a), accepted [719ad89](https://github.com/kamilloo/website-modernization-agent/commit/719ad896ad71175407719c23ecef0744361d0f6e).
- [Final review and human approval](https://github.com/kamilloo/website-modernization-agent/pull/3#issuecomment-7614380285) recorded as PR conversation comment, not formal GitHub APPROVE review.
- [Merge b834e6c](https://github.com/kamilloo/website-modernization-agent/commit/b834e6c76e96cae5812b1584b1c4585a1275b1c1), 2026-12-11 08:17:32 UTC. PR closed/merged, draft false, main head and both parents verified (base 11222087563f60cfe9b62ae8d08a7e9921e163fa and exact accepted revision). Regular merge preserves implementation history. Specification-to-base comparison: two intervening commits affected README and five commercial documents, no application source changes.
- [Initial CI](https://github.com/kamilloo/website-modernization-agent/actions/runs/48652116202/job/149530018132): 340 tests, 1461/1498 statements (98%).
- [Correction CI](https://github.com/kamilloo/website-modernization-agent/actions/runs/48741892632/job/149835885260): locked sync, Ruff format (37 files), lint, strict mypy (25 source files), 382 tests in 36.68s, 1586/1626 statements (98%), S01/T01/T02 CLI smoke, wheel build, hash-checked isolated installation and synthetic installed DNS success/partial/timeout/failure passed. Implementer reports 218 M02/M03 regressions retained, 164 M04 cases. Reviewer inspected correction code, tests, comparison and actual CI logs; no independent complete local rerun, live DNS, upstream licence/advisory revalidation or real HTTP/TLS verification. Coverage is statement coverage, not proof of no defects.

## Review disposition
| Finding | Status | Evidence |
|---|---|---|
| CR-M04-001 | Closed | Direct CNAME semantics; chain, ownership, conflicts and terminal NXDOMAIN regression tests. |
| CR-M04-002 | Closed | SOA-backed NODATA; REFERRAL and INCONCLUSIVE not counted completed. |
| CR-M04-003 | Closed | Structured ordinary exception handling, preserved observations where possible, cancellation/interruption propagation. |
| CR-M04-004 | Closed | Proof lifetime includes min applicable SOA RR TTL and SOA MINIMUM, address and alias lifetimes, 60s cap and request deadline; missing/zero negative TTL blocks authorization. |
| CR-M04-005 | Closed | Complete serialized ToolResult plus newline <=2 MiB; bounded query-granularity trimming and rebuilt counts/evidence. |
| CR-M04-006 | Closed | Query start distinct from verified response observation time. |

## Accepted scope
M04.1–M04.7 complete; nine acceptance gates accepted. T02 version 0.1.0 uses dnspython 2.9.2, ISC licence, no unconditional new transitives; implementer reports lock/hash/licence/advisory evaluation in [dependency register](../research/dependency-register.md). Explicit numeric globally routable recursive resolver and network opt-in, T01 offline preflight, fixed absolute IN query plan (12 apex/www, 9 explicit subdomain), typed DNS inventory/evidence, bounded UDP/TCP fallback, monotonic budgets, separate authorization and observed addresses, pinned dial and peer check primitives. Synthetic installed-wheel success 12/12, partial 10/12, timeout 0/12, failed 0/12. No live DNS or direct target connection during verification. No HTTP/TLS/registration, batch orchestration, qualification, AI, migration or Track B. FR-007 delivered, T02 part of FR-003/016 delivered; NFR-003 shared primitives only, actual transport integration pending. FR-005 batch isolation not yet delivered. Human acceptance of exact revision 719ad896ad71175407719c23ecef0744361d0f6e expressly includes retaining deferred findings and M05 gates. M05 next. 5–10h planning estimate remains unmeasured; no V0.1 release, licence or visibility change.

## Outstanding review findings
| ID | Status / gate | Work |
|---|---|---|
| CR-M03-005 | Open M07 | PSL subprocess benchmark. |
| CR-M03-006 | Open M08 | Controlled PSL freshness/update procedure, pinned provenance and regression tests; no runtime downloads. |
| CR-M04-007 | Documented limitation | Plain DNS lacks cryptographic authentication/encryption and DNSSEC validation. |
| CR-M04-008 | Open M08 | Controlled special-purpose IP policy maintenance and regression verification before V0.1. |
| CR-M04-009 | Mandatory M05 | Actual HTTP/TLS transport integration and verification. |

Cross-platform testing remains non-blocking before wider distribution (Linux tested).

## Mandatory M05 security integration — CR-M04-009 (open)
Before arbitrary target connections, actual HTTP/TLS transport must enforce fresh trusted resolution for each connection and redirect (including same host), numeric-only pinning without implicit hostname re-resolution, proof expiry/single use, fail-closed private/non-global/mixed/incomplete answers, actual peer IP/port checks before application data, original Host/SNI, certificate hostname/trust verification, no proxy/environment/OS fallback, bounded HTTP/S ports 80/443, deadlines, max 5 redirects and 2 MiB decoded body, sanitized artifacts and adversarial offline tests. Isolated unverified certificate diagnostics must not send application data or weaken normal trust. M04 synthetic peer tests are not integrated SSRF protection. M06 registry transport policy remains separate.
