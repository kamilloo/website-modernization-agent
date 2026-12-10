# Milestones

M01–M03 complete. M04–M12 planned; M04 next.

| ID | Deliverable | Exit gate |
|---|---|---|
| M01 (complete) | Repo and design baseline | Documentation committed, assumptions identified |
| M02 (complete) | Shared contracts and manual importer | Typed models and group fixtures |
| M03 (complete) | T01 | Offline domain validation tests |
| M04 | T02 + safe network foundation | DNS and security fixtures |
| M05 | T03/T04 | Bounded HTTP and TLS evidence |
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
[M04 milestone](milestones/M04-dns-network-foundation.md) · [Codex task](../tasks/M04-codex-task.md) prepared; implementation pending. M01–M03 complete. CR-M03-005 M07 and CR-M03-006 M08 remain open. No V0.1 release.
