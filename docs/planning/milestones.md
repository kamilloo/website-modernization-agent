# Milestones

M01–M05 complete. M06–M12 planned; M06 next.

| ID | Deliverable | Exit gate |
|---|---|---|
| M01 (complete) | Repo and design baseline | Documentation committed, assumptions identified |
| M02 (complete) | Shared contracts and manual importer | Typed models and group fixtures |
| M03 (complete) | T01 | Offline domain validation tests |
| M04 (complete) | T02 + safe network foundation | DNS and security fixtures |
| M05 (complete) | T03/T04 | Bounded HTTP/TLS evidence and mandatory actual transport security integration (CR-M04-009) |
| M06 | T05/T06 | Registry adapter and detector evaluation |
| M07 | Sequential UC-001 | Individual audit + candidate + batch |
| M08 | V0.1 validation | CI, manual comparison, release review |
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
| CR-M03-005 | Open M07 | PSL subprocess benchmark. |
| CR-M03-006 | Open M08 | Controlled PSL freshness/update procedure, pinned provenance and regression tests; no runtime downloads. |
| CR-M04-007 | Documented limitation | Plain DNS lacks cryptographic authentication/encryption and DNSSEC validation. |
| CR-M04-008 | Open M08 | Controlled special-purpose IP policy maintenance and regression verification before V0.1. |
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

## M06 preparation
[M06 specification](milestones/M06-registration-technology.md) · [Codex task](../tasks/M06-codex-task.md). Implementation pending. Registry-specific security gate open; M05 scoped closure and all outstanding findings unchanged. M07 next after acceptance.
