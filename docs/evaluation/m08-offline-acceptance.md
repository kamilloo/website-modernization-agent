# M08 scoped offline engineering acceptance
2026-12-14 — technical PASS within verified offline/synthetic scope; full validation and release remain open.

## Evidence
- [PR #7](https://github.com/kamilloo/website-modernization-agent/pull/7); initial 49cfa54dfde87d934c6c3a09d1b6ed026f7b588d, accepted exact head d543f90fc387e9f3d56ddb8bf254186d090087f1.
- [Final independent review and human acceptance](https://github.com/kamilloo/website-modernization-agent/pull/7#issuecomment-7697133491), PR conversation comment, not formal APPROVE event.
- [Merge 427a460](https://github.com/kamilloo/website-modernization-agent/commit/427a460acf737c9aa61fc40da3bbc70d191976c1), 2026-12-14 11:24:21 UTC. Verified main, PR merged/closed, draft false, parents ec7f2a6b8f7f4f30559fdac5f9c900c6d58f379d and d543f90fc387e9f3d56ddb8bf254186d090087f1.
- [Initial CI](https://github.com/kamilloo/website-modernization-agent/actions/runs/49266432208/job/151573273417): 824 tests, 5774/6171 statements. [Final CI](https://github.com/kamilloo/website-modernization-agent/actions/runs/49272464440/job/151593984232): 841 tests in 376.47s, 6050/6453 statements (94%), Ruff 79 files, strict mypy 53 source files, locked sync, guarded hash-checked wheel and smoke, dry-run zero transactions. CI tested synthetic merge 96ca1ddc7e6277591396b0afbe444c015e3b27cc. Wheel SHA-256 613596547f36e5f9af3bf37c4ce2dd4ac8c934aab4fbca9817ac895eed4ede61 matches reported local build. Build-input manifest acf6b721c77d8505152d7c1af89cce379b65c31cb9cca8548661e0472621790b; runtime requirements bd6af3cce46d80c5cb5a0e3e2fcf60420bd834ec658dc5b46b491efa91395785; maintenance JSON d64e05e5b5da6f50df3054d9f7ce8ba329211b9afa19bf7316e0efa9c2b9f5a0 (implementer-reported). No general reproducible-build certification.
- Reviewer inspected corrected evaluation/replay, pilot boundaries, maintenance utility, selected tests, manifest and actual CI logs; no independent local suite, upstream acquisition/reproduction, benchmark, holdout or live rerun. Statement coverage not proof of absence of defects.

## Accepted scope
M08 offline engineering accepted and merged 2026-12-14 within verified offline/synthetic scope. Full M08 validation remains OPEN. D02/D03 independent holdouts, D06 separately authorized actual live verification, D07 paired manual comparison, distribution rights/project license and final release review remain pending. CR-M06-008 OPEN: NASK manifest unverified, production quota mapping empty, no pilot T05 dispatch. No live execution, registry enablement, release, tag, publication or visibility change authorized.
Discovery schema 1.2, rules 1.1, pilot plan 1.1, existing tool/policy pins unchanged. Candidate decision independent from publication; original evidence preserved. Historical schema 1.1 reader at 86b61c2, draft 1.0 at 6697d99. Linux CPython 3.12 verified; no wider platform guarantee. See [implementation](m08-implementation.md), [maintenance](m08-maintenance.md), [traceability](m08-traceability.md), [operator guide](../release/v0.1-readiness.md).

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

## Remaining gates
- D02 independent >=40 T06 captures and D03 >=30 independently labelled qualification cases; frozen independent reference labels, adjudication, denominators and discrepancy review. No independent accuracy measured yet.
- D07 >=10 paired manual comparisons; no measured manual savings yet.
- D06 actual permitted pilot only after separate exact-plan approval and reviewed harness; CR-M05-011 remains open. No NASK traffic even in pilot.
- Distribution rights/project licensing unresolved, refreshed advisory/maintenance review before release, final artifact and privacy review.
- Separate explicit human release decision; no tag, release, upload or deployment. M08 remains open; M09 not started.
