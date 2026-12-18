# Milestones

M01–M07 technically complete; M08 offline engineering accepted, full validation open. Operational registry blocker open. M09–M12 planned.

| ID | Deliverable | Exit gate |
|---|---|---|
| M01 (complete) | Repo and design baseline | Documentation committed, assumptions identified |
| M02 (complete) | Shared contracts and manual importer | Typed models and group fixtures |
| M03 (complete) | T01 | Offline domain validation tests |
| M04 (complete) | T02 + safe network foundation | DNS and security fixtures |
| M05 (complete) | T03/T04 | Bounded HTTP/TLS evidence and mandatory actual transport security integration (CR-M04-009) |
| M06 (technical complete) | T05/T06 | Offline registry adapter and detector accepted; live registry access blocked |
| M07 (technical complete) | Sequential UC-001 | Individual audit + candidate + batch; mandatory quota coordination and T05 blocked/skipped isolation |
| M08 (offline engineering accepted; validation OPEN) | V0.1 validation | Independent holdouts, manual comparison, permitted pilot, rights and release review pending |
| M09 | OSM/Overture supply | Source comparison and licence checks |
| M10 | UC-002 financial scenarios | Comparable verified/assumed inputs |
| M11 | Single agent and UC-003 | Evidence-linked recommendations |
| M12 | Multi-agent comparison | Go/no-go based on metrics |

Prior milestones were expressed differently across discussion; this consolidated order is a proposed reconciliation. No calendar dates or GitHub milestone objects created.

## Approved recovery gate
Before M02: recover package architecture, typed interfaces and proposed dependency manifest; related detail before respective milestones. See [documentation recovery backlog](documentation-recovery.md). M01 baseline committed; recovery is not complete. Track B milestones deferred; current milestones remain Track A. Reconcile M11 with V0.2 separately; no new timeline approved.

## M02 specification approved
[Milestone specification and implementation preparation](milestones/M02-foundation.md) approved for implementation. [Codex task](../tasks/M02-codex-task.md). Preparation is part of each milestone, not a separate recovery phase. M02 completed 2026-12-10 after human acceptance and verified merge of PR #1. See [acceptance evidence](../evaluation/m02-acceptance.md). M03 remained separate and was subsequently completed.

## M03 preparation
[M03 milestone specification](milestones/M03-domain-validator.md) and [Codex task](../tasks/M03-codex-task.md) prepared. M03 completed 2026-12-10 after human acceptance and verified merge of PR #2. [Acceptance evidence](../evaluation/m03-acceptance.md). M04 next; no V0.1 release.
## Deferred M03 review findings — open
| ID | Gate | Work |
|---|---|---|
| CR-M03-005 | M07 | Benchmark PSL subprocess overhead in batch; evaluate reuse/isolated worker if justified, preserve offline integrity. |
| CR-M03-006 | M08 before V0.1 | Controlled PSL freshness/update procedure; pinned source/version/hash/licence and regression tests, no runtime downloads. |

Cross-platform testing remains non-blocking before wider distribution; M04 safe actual-destination validation is mandatory before outbound target network operations. See [M03 acceptance](../evaluation/m03-acceptance.md).

## M04 preparation
[M04 milestone](milestones/M04-dns-network-foundation.md) · [Codex task](../tasks/M04-codex-task.md) completed 2026-12-11 after human acceptance and verified merge of PR #3. [Acceptance](../evaluation/m04-acceptance.md). M05 next. No V0.1 release.
## Outstanding review findings
| ID | Status / gate | Work |
|---|---|---|
| CR-M03-005 | Closed measured M07 scope | PSL subprocess benchmark. |
| CR-M03-006 | Closed scoped M08 maintenance review; periodic review mandatory | Controlled PSL freshness/update procedure, pinned provenance and regression tests; no runtime downloads. |
| CR-M04-007 | Documented limitation | Plain DNS lacks cryptographic authentication/encryption and DNSSEC validation. |
| CR-M04-008 | Closed scoped M08 maintenance review; periodic review mandatory | Controlled special-purpose IP policy maintenance and regression verification before V0.1. |
| CR-M04-009 | Closed within verified M05 scope | Actual HTTP/TLS transport integration verified; registry policy M06. |

Cross-platform testing remains non-blocking before wider distribution (Linux tested).

## Mandatory M05 security integration — CR-M04-009 (accepted within M05 scope)
Before arbitrary target connections, actual HTTP/TLS transport must enforce fresh trusted resolution for each connection and redirect (including same host), numeric-only pinning without implicit hostname re-resolution, proof expiry/single use, fail-closed private/non-global/mixed/incomplete answers, actual peer IP/port checks before application data, original Host/SNI, certificate hostname/trust verification, no proxy/environment/OS fallback, bounded HTTP/S ports 80/443, deadlines, max 5 redirects and 2 MiB decoded body, sanitized artifacts and adversarial offline tests. Isolated unverified certificate diagnostics must not send application data or weaken normal trust. M04 synthetic peer tests are not integrated SSRF protection. M06 registry transport policy remains separate.

## M05 preparation
[M05 specification](milestones/M05-http-tls.md) · [Codex task](../tasks/M05-codex-task.md). Completed 2026-12-11. [Acceptance](../evaluation/m05-acceptance.md). CR-M04-009 closed within verified M05 scope; M06 next.
CR-M04-009 closed on 2026-12-11 within verified M05 production transport-path scope (synthetic socket boundary, real h11 parsing and OpenSSL memory-BIO handshakes). Not universal SSRF certification or live network verification. Registry-specific endpoint and redirect policy remains mandatory M06.

## Outstanding findings and limitations after M05
| ID | Status / gate | Work |
|---|---|---|
| CR-M03-005 | Closed measured M07 scope | Benchmark PSL subprocess overhead. |
| CR-M03-006 | Closed scoped M08 maintenance review; periodic review mandatory | Controlled PSL freshness/update procedure; pinned provenance and offline regression tests. |
| CR-M04-007 | Documented | Plain DNS lacks cryptographic authentication/encryption and DNSSEC validation. |
| CR-M04-008 | Closed scoped M08 maintenance review; periodic review mandatory | Controlled special-purpose IP policy maintenance. |
| CR-M04-009 | Closed within M05 scope | Actual transport path verified with synthetic I/O; no universal SSRF guarantee. M06 registry-specific policy remains mandatory. |
| CR-M05-005 | Accepted design; M06 constraint | Server and X-Powered-By values redacted; presence only. T06 must not infer product/version from redaction or compensate with uncontrolled requests. Curated vocabulary requires later privacy review. |
| CR-M05-009 | Documented / future improvement | Identity-only HTTP capture; bounded incremental decompression requires separate review. |
| CR-M05-010 | Documented | Chain/trust/hostname acceptance under configured OpenSSL policy, not exhaustive independent chain or revocation verification. |
| CR-M05-011 | Open M08 | Controlled permitted live TCP/DNS/site evaluation. |
Cross-platform verification remains open before wider distribution; Linux tested. No V0.1 release yet.

## M06 preparation
[M06 specification](milestones/M06-registration-technology.md) · [Codex task](../tasks/M06-codex-task.md). Technically accepted 2026-12-13; [acceptance](../evaluation/m06-acceptance.md). Registry transport accepted offline only; live access gate open. M07 next.
M06 technical implementation accepted on 2026-12-13 within verified offline scope. Registry-specific transport controls accepted in synthetic socket/h11/OpenSSL BIO tests only. CR-M06-008 remains OPEN: NASK access=unverified, blocked before DNS; automated-use, retention/reuse and quotas unresolved. Separate evidence and human acceptance required before live enablement. No universal SSRF guarantee, live verification or V0.1 release.
## Outstanding M06 findings and dispositions
| ID | Disposition |
|---|---|
| CR-M06-007 | Accepted with M07 integration constraint: retain enclosing RegistrationResult.resolver and hop references when aggregating evidence. |
| CR-M06-008 | OPEN operational blocker; live NASK access disabled before DNS. |
| CR-M06-009 | Closed verified run-local M07 scope; process limiter preserved, quota coordination and replay verified. Cross-process/daily limits remain open if required. |
| CR-M06-010 | P3 accepted limitation. Only .pl mapping implemented. Preserve explicit unsupported outcomes; evaluate additional suffixes later. Unsupported is not registration absence. |
| CR-M06-011 | P3 OPEN M08. Synthetic corpus closely reflects authored signatures. Independent holdout and real-world evaluation under permitted access conditions in M08. |
| CR-M06-012 | P3 OPEN before wider distribution. Descriptor-based file security uses POSIX-specific features. Preserve cross-platform verification; Linux verified, no weakening controls. |
| CR-M06-013 | P3 accepted documented limitation. External detection engines screened but not benchmarked. Document selection limitation; comparative evaluation if justified. No empirical superiority claim. |

M07 must continue independent tools when T05 is blocked/skipped, preserve unknowns and never treat unavailable registry evidence as negative website condition. No quota circumvention. Preserve CR-M03-005 (M07 PSL benchmark), CR-M03-006 (M08 controlled PSL updates), CR-M04-007 (plain DNS limitation), CR-M04-008 (M08 IP policy maintenance), CR-M04-009 (closed within verified M05 scope only), CR-M05-005 (technology header redaction), CR-M05-009 (identity-only capture), CR-M05-010 (chain/revocation limitation), CR-M05-011 (M08 controlled live evaluation). [Earlier dispositions](../evaluation/m05-acceptance.md).

## M07 preparation
[Milestone](milestones/M07-sequential-discovery.md) · [Codex task](../tasks/M07-codex-task.md). Technically accepted and merged 2026-12-13; [acceptance](../evaluation/m07-acceptance.md). CR-M03-005 and CR-M06-009 closed within verified scopes. CR-M06-008 open. M08 next.
M07 accepted and merged on 2026-12-13 within verified offline/synthetic technical scope. CR-M03-005 closed within measured six-host duplicate-heavy synthetic benchmark scope; retain the PSL worker and integrity checks. CR-M06-009 closed within verified single-run registry coordination scope; no cross-process/daily enforcement guarantee. CR-M06-008 remains OPEN: NASK access=unverified, production quota mapping empty, blocked before DNS. No live authorization or V0.1 release.
## Final finding dispositions
| Finding | Disposition |
|---|---|
| CR-M07-001 | Closed: independent same-host trust observations across T03/T04; no common certificate assumption. |
| CR-M07-002 | Closed: supported HTTP-only opportunity and independent downgrade review retained. |
| CR-M07-003 | Closed: validated redirect path, actual final-origin attribution; external chains isolated. |
| CR-M07-004 | Closed: pinned manifest/policy, T05 result, monotonic reservation history, balances, response/cooldown and totals reconciled in replay. |
| CR-M07-005 | Closed within current contracts: compact per-tool evidence counts, original hashed artifacts, bounded qualification fallback; structural fixtures 5533/394862/85690 bytes audit/qualification/candidate under 524288 each. Maintain boundary tests as contracts evolve. |
| CR-M07-006 | Closed: incomplete executed slots and retained versus unavailable observations distinguished. |
| CR-M07-007 | Closed scoped M08 candidate recovery; actual persistence failure remains fatal. |
| CR-M07-008 | Closed scoped M08 10/30/100 unique-host synthetic benchmark; no live performance claim. |
| CR-M07-009 | Deferred M08 independent holdout; developer-authored synthetic corpus not real-world accuracy. |
| CR-M07-010 | Resolved: historical 745/748 and corrected 772 test/wheel records separated. |
| CR-M07-011 | Accepted limitation: local hashes validate internal integrity, not authenticity against complete run replacement; no signing infrastructure. |
| CR-M07-012 | Accepted restricted scope: run-local quota and Linux private storage; cross-process/daily enforcement if required by verified terms and cross-platform verification remain open. |
| CR-M03-005 | CLOSED measured synthetic scope: retain worker and integrity checks; medians 4.084s/11.276s for 10/100 seeds, 40/130 T01 calls, 38/110 PSL launches, six unique hosts, simulated pacing. |
| CR-M06-009 | CLOSED verified run-local scope: four-transaction reservation, shared group state, no refund uncertain sends, cooldown/stop, existing limiter and replay history. No cross-run/process/daily guarantee. |
| CR-M06-008 | OPEN operational blocker: live NASK access disabled before DNS. Separate verified automated-use, retention/reuse, quotas and human acceptance required. |

Preserve CR-M03-006 (M08 controlled PSL updates), CR-M04-007 (plain DNS), CR-M04-008 (M08 IP policy maintenance), CR-M04-009 (scoped M05 closure), CR-M05-005 (header redaction), CR-M05-009 (identity-only), CR-M05-010 (chain/revocation limitation), CR-M05-011 (controlled permitted live evaluation M08), CR-M06-007 (enclosing resolver/hop provenance retained), CR-M06-010 (.pl only), CR-M06-011 (M08 independent holdout), CR-M06-012 (cross-platform open), CR-M06-013 (comparative detector limitation). Continue independent tools on blocked/skipped T05, preserve unknowns, no quota circumvention. M08 compatibility policy for discovery schema/rules 1.1; historical draft 1.0 artifacts tied to original revision. No live customer/registry requests in CI.

## M08 preparation — 2026-12-14
[Milestone](milestones/M08-validation-release-readiness.md) · [Task](../tasks/M08-codex-task.md). Independent holdout, controlled live verification, PSL/IP maintenance, candidate recovery, compatibility and release readiness. Separate human approvals for actual live pilot and release; CR-M06-008 remains open. M07 scoped closures preserved. Offline engineering accepted 2026-12-14; full validation open.
## M08 scoped acceptance
M08 offline engineering accepted and merged 2026-12-14 within verified offline/synthetic scope. Full M08 validation remains OPEN. D02/D03 independent holdouts, D06 separately authorized actual live verification, D07 paired manual comparison, distribution rights/project license and final release review remain pending. CR-M06-008 OPEN: NASK manifest unverified, production quota mapping empty, no pilot T05 dispatch. No live execution, registry enablement, release, tag, publication or visibility change authorized.
[Acceptance record](../evaluation/m08-offline-acceptance.md).
## Final review dispositions
| Finding | Disposition |
|---|---|
| CR-M08-001 | Accepted: verified artifact-derived T06 and discovery replay predictions; exact source/policy pins and evidence, external predictions explicitly unverified. Trustworthy evidence custody required. |
| CR-M08-002 | Accepted: unresolved labels, missing predictions, explicit denominators, minimum evaluable cases and five qualification classes. |
| CR-M08-003 | Accepted: pilot plan 1.1 DNS/HTTP application response reservations, not total wire bytes; TLS/OS buffering limitations. |
| CR-M08-004 | Accepted synthetic scope: per-I/O timeout clamps, nonextending authorization deadline and post-I/O checks; already dispatched I/O/OS scheduling limitations. |
| CR-M08-005 | Accepted: bounded private pilot evidence, withheld values unknown, T05 explicitly not dispatched. Actual comparison pending. |
| CR-M08-006 | Accepted: offline exact-hash maintenance reproduction utility and retain decisions; source acquisition and reproduction implementer-reported, not independently rerun. |
| CR-M08-007 | Addressed; refreshed authoritative advisory review and distribution rights mandatory before release. Zero reported matches for 40 versions is not proof of vulnerability-free dependencies. |
| CR-M08-008 | Accepted limitation: local approval file matching is not external authorization authentication; written permission and trustworthy custody required. |
| CR-M08-009 | Accepted restricted root-only GET/redirect scope. |
| CR-M08-010 | Accepted limitation: human label independence, family and near-duplicate review mandatory. |
| CR-M08-011 | Accepted: discovery 1.2/rules 1.1; historical 1.0/1.1 rejected, pinned historical offline readers documented. |
| CR-M03-006 | CLOSED scoped maintenance review/procedure and retain decision; 108 additions/26 removals reported, .pl unchanged; older snapshot can affect other suffix identities. Periodic review mandatory. |
| CR-M04-008 | CLOSED scoped IANA comparison/procedure and retained conservative policy; 51 prefix rows, first/last boundary checks not exhaustive. Periodic review mandatory. |
| CR-M07-007 | CLOSED scoped candidate construction retry/bounded recovery and publication reconciliation without network replay; actual persistence failure/cancellation fatal. |
| CR-M07-008 | CLOSED broader synthetic benchmark: 10/30/100 unique hosts, three trials each, medians 6.289/18.669/62.367s, 60/180/600 T01/PSL launches; all audits partial, simulated pacing, not live performance. |

Preserve CR-M03-005 measured six-host closure; CR-M04-007 plain DNS and scoped CR-M04-009; CR-M05-005 redaction, 009 identity-only, 010 trust limitations; CR-M05-011 OPEN actual permitted live verification. CR-M06-007 provenance, CR-M06-008 OPEN operational blocker, CR-M06-009 scoped run-local closure, 010 .pl-only, 011 independent T06 evaluation OPEN, 012 cross-platform OPEN, 013 comparative detector limitation. Preserve CR-M07-001–006/010 closures, 009 independent qualification holdout OPEN, 011 integrity not authenticity, 012 run-local/Linux limitations. No automatic waiver of any pending gate.

## Experience-driven development (proposal)
[Track A development roadmap](experience-driven-development.md) · [ED-001 scoped exploratory investigation acceptance](../evaluation/ed-001-acceptance.md) · [BAT-003 offline comparison](../evaluation/bat-003-comparative-protocol.md). This work does not change M08 milestone acceptance or the release gates. ED-002 and ED-003 require separate implementation approval and review; no live tests or registry enablement authorized.

## ED-002 scoped acceptance — 2026-12-18
ED-002 accepted at `1abb9c11f9a7999ae197266c3779a9e04eb062df` and merged via PR #9 at `a4321c142b7fe5942cef6cd53236e18c6ee09470`. CR-ED002-001/002/003 closed within verified offline/synthetic scopes; ED-001-F01 engineering remediation accepted. Discovery 1.3/rules 1.2; BAT-003 A/B implementer-reported; Stage C was pending at ED-002 acceptance and has since been reported under ED-003. Independent discrepancy adjudication remains pending. [Acceptance](../evaluation/ed-002-acceptance.md) · [ED-003 acceptance](../evaluation/ed-003-acceptance.md). No change to full M08 OPEN, D02/D03/D06/D07, CR-M06-008, disabled NASK, rights/licensing, operational and release restrictions. No live execution or release authorized.

## ED-003 scoped acceptance — 2026-12-18
ED-003 accepted at `c2fd29afa4f8f894166e91c7a4674b1d412d44ff` and merged via PR #10 at `56b75b81393d8abf5eb1c1944ffc4f0041e3f7d9`. CR-ED003-001/002/003 closed within verified offline/synthetic scopes; ED-001-F02 scoped engineering remediation accepted, residual coverage limitations retained. T06 tool/detector 0.1.1, envelope 1.1, discovery 1.4/rules 1.2. BAT-003 Stage C implementer-reported; private discrepancy adjudication and trusted historical root digest pending. [Acceptance](../evaluation/ed-003-acceptance.md) · [Roadmap](experience-driven-development.md). Full M08 OPEN; D02/D03/D06/D07, CR-M06-008, disabled NASK, rights/licensing, security/operational and V0.1 restrictions unchanged. No live execution or release authorized.
