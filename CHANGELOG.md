# Changelog

## 0.1.0-design — 2026-12-07
- Consolidated project concept and subsequent design discussion.
- Defined UC-000 through UC-003, six tool boundaries, evidence contracts and sequential qualification.
- Recorded architectural decisions, source and dependency research, evaluation criteria, risks and successor plan.
- No implementation, benchmark, dependency lock, live audit or release tag yet.

## Design extension — 2026-12-07
- Documented future selective orchestration, T07–T17 proposed tool extensions, research candidates and successor evaluation gates.
- Preserved sequential V0.1 scope and linked the new design from the existing architecture, roadmap and tool specification.

## Approved scope and case study — 2026-12-10
- Recorded D01–D08 accepted, D09 open; Poland-only scope and language policy.
- Refined architecture to Track A first and separate deferred Track B; proposed versioned project brief.
- Published approved PoC-001 and evaluation; added reference case and documentation recovery backlog.
- Preserved V0.1 scope; no implementation or repository visibility change.

## M02 specification — 2026-12-10
- Approved milestone preparation approach and M02 foundation scope; added implementation specifications, tests and Codex task.
- No application code, dependency lock, CI result or release added yet.
## M02 implementation accepted — 2026-12-10
- PR #1 merged at 06bff50, accepted revision 95353ae; independent review corrections verified and human acceptance recorded.
- Installable Python foundation, typed contracts, S01 manual importer, CLI and CI operational; 96 tests passed, 100% statement coverage in correction CI.
- M02 complete; M03 next. No V0.1 release or production changes.

## M03 preparation — 2026-12-10
- Prepared offline T01 detailed specification, typed result extension, CLI contract, test catalogue and Codex task.
- M02 accepted foundation unchanged; no M03 implementation or dependency selection yet.
## M03 implementation accepted — 2026-12-10
- PR #2 merged at 13fa5b3; accepted revision f0fce73, T01 version 0.1.1.
- Offline IDNA/PSL domain validation, typed normalized result, evidence provenance, timeout and independent CLI accepted; 218 tests passed, 99% statement coverage in correction CI.
- CR-M03-005 benchmark deferred M07; CR-M03-006 controlled PSL updates deferred M08. M03 complete; M04 next. No V0.1 release.

## M04 preparation — 2026-12-10
- Prepared T02 DNS inventory, typed query/result contracts, reusable safe network foundation, CLI and adversarial test catalogue, Codex task.
- No M04 code, dependency selection or tests yet; preserve M03 deferrals and V0.1 scope.
## M04 implementation accepted — 2026-12-11
- PR #3 merged at b834e6c, accepted revision 719ad89; T02 DNS inventory and reusable network primitives accepted.
- 382 tests passed, 98% statement coverage in correction CI. CR-M04-001–006 closed; plain DNS limitation retained, controlled IP policy review M08, actual transport security integration mandatory M05.
- M04 complete; M05 next. Preserve M03 deferrals. No V0.1 release or target transport implementation.

## M05 preparation — 2026-12-11
- Prepared T03/T04 specifications, actual transport security gate, typed contracts, CLI and 34 test scenarios, Codex task. No application changes, new dependency selection, live target checks or M05 acceptance yet.
## M05 implementation accepted — 2026-12-11
- PR #4 merged at decb3f1, accepted revision 7f01bd2; T03/T04 and actual secure transport accepted.
- 535 tests, 96% statement coverage in correction CI. CR-M04-009 closed within verified M05 scope, not universal SSRF certification. Registry policy M06 remains mandatory.
- CR-M05-001–004 and 006–008 closed; 005 accepted privacy decision, 009/010 documented limitations, 011 live evaluation M08. Earlier deferrals retained. M06 next; no V0.1 release.

## M06 preparation — 2026-12-13
- Prepared registration, registry transport security, offline technology detection, typed contracts, 34 test scenarios and Codex task. No application changes, live lookups, dependency selection or acceptance. Preserve all M05 findings.
## M06 technical implementation accepted — 2026-12-13
- PR #5 merged at dcba5c1; implementation e9bdb3c and documentation follow-up f4668b8 accepted. 676 tests, 95% statement coverage final CI.
- T05/T06 accepted within offline scope; registry access remains unverified and disabled before DNS (CR-M06-008 OPEN). No live enablement.
- CR-M06-001–006 closed; 007 accepted with M07 provenance constraint; 009 M07 quota coordination, 010 .pl-only limitation, 011 M08 holdout, 012 cross-platform, 013 comparative evaluation limitation retained. Earlier deferrals preserved. M07 next; no release.

## M07 preparation — 2026-12-13
- Prepared sequential UC-001 workflow, R01–R08 qualification, private audit/batch contracts, mandatory quota and budget policy, PSL benchmark, 34 scenarios and Codex task. No application changes, live access or acceptance.
## M07 technical implementation accepted — 2026-12-13
- PR #6 merged at ae2c4aa; accepted revision e805f8e. 772 tests, 94% statement coverage exact-head CI.
- Sequential UC-001, private reporting, integrity replay, qualification rules/report schema 1.1 accepted within offline/synthetic scope. CR-M07-001–006 closed, 007 accepted with residual candidate-construction refinement M08, 008–012 dispositions retained.
- CR-M03-005 closed measured benchmark scope; CR-M06-009 closed run-local quota scope. CR-M06-008 remains open, live NASK access disabled. All earlier deferrals preserved. M08 next; no release.

## M08 preparation — 2026-12-14
- Prepared validation/readiness milestone, independent evaluation protocol, controlled live policy, security maintenance, candidate recovery/compatibility, release gates and Codex task. No implementation, measured results, live access or release.
## M08 offline engineering accepted — 2026-12-14
- PR #7 merged at 427a460, accepted head d543f90; 841 tests and 94% statement coverage in final CI.
- Discovery schema 1.2 candidate recovery, verified evaluation infrastructure, pilot plan 1.1 offline harness, maintenance procedures and synthetic performance accepted. CR-M03-006, CR-M04-008, CR-M07-007 and CR-M07-008 closed within recorded scopes.
- Full M08 validation OPEN. D02/D03/D06/D07, licensing/rights and release review pending. CR-M06-008 remains open, registry access disabled. No live execution, release or M09 implementation.
