# Decision history and approvals
## 2026-12-10 — user approval
| Decision | Status | Meaning |
|---|---|---|
| D01 | Accepted | Implement Track A first |
| D02 | Accepted | Separate repositories; defer creation of Track B repository |
| D03 | Accepted | Preserve V0.1 scope: S01 + T01–T06, sequential group/website audit, qualification and reports |
| D04 | Accepted | Reuse Codex for future migration implementation; no proprietary coding agent required |
| D05 | Accepted | Versioned Modernization Project Brief between tracks; exact schema pending |
| D06 | Accepted | User authorizes publication of named Floors Durka case study |
| D07 | Accepted | Recover missing project documentation before related implementation milestones |
| D08 | Accepted | English technical documentation, Polish customer-facing outputs |
| D09 | Open | Prefer private repository; no visibility change authorized |

Previously confirmed: Poland exclusive market; evidence-based decision support; consultant recommends and customer decides; deterministic tools first; modular sequential UC-001. Earlier one-repository direction refined to one per coherent system, not one per agent. Technical choices, successor tool details and roadmap experiments remain proposals unless explicitly accepted.

## Historical progression
Original concept → feasibility review → decision-support vision → modular toolkit → grouped sequential discovery → reuse of aggregators and technical libraries → future selective orchestration → pilot evidence → split into Track A and deferred Track B. Preserve superseded proposals in historical records, not active requirements.

## Milestone preparation refinement
User agreed to Milestone Specification and Implementation Preparation: recover relevant requirements per milestone, commit specification, Codex implements, independent review and human acceptance. M02 plan approved for specification commit and Codex task; no new Track A scope or permission to merge implementation.
## M02 human acceptance — 2026-12-10
User explicitly accepted 95353ae749a0a60e52586958a4750285b965d5ab and authorized recording final review, marking PR #1 ready, merging and updating milestone documentation. Verified merge 06bff5002a575fcf45d9496a4fae71de2d566643. [Acceptance record](../evaluation/m02-acceptance.md). M02 engineering choices accepted for this milestone; D09 and project licence remain open. No V0.1 release or Track B authorization.
## M03 human acceptance — 2026-12-10
User explicitly accepted f0fce7329b648f0c949b3eb14843626792ffc624, authorized final review recording, ready transition, merge and documentation update, and required deferred findings preserved. Verified merge 13fa5b3f49f9e4fb530879793f06ff29e8b751ee. [Acceptance evidence](../evaluation/m03-acceptance.md). ADR-012 accepted for M03 implementation; CR-M03-005 deferred M07 and CR-M03-006 deferred M08. No later tool or release approval.
## M04 human acceptance — 2026-12-11
User explicitly accepted 719ad896ad71175407719c23ecef0744361d0f6e and authorized final review recording, ready transition, merge and documentation updates preserving deferred review findings and mandatory M05 security gates. Verified merge b834e6c76e96cae5812b1584b1c4585a1275b1c1. [Acceptance](../evaluation/m04-acceptance.md). ADR-013 accepted for M04 implementation; no later transport acceptance, release or visibility change. CR-M03-005/006 remain open, CR-M04-007 limitation retained, CR-M04-008 M08 and CR-M04-009 mandatory M05.
## M05 human acceptance — 2026-12-11
User explicitly accepted 7f01bd27806075260c158c40b111fafcfb01079f and authorized final review recording, ready transition, merge, verification, documentation updates and scoped CR-M04-009 closure while preserving all deferred findings and documented limitations. Verified merge decb3f1cd48b82e4450b7f525246abef78eb68f5. [Acceptance](../evaluation/m05-acceptance.md). ADR-014/015 accepted, ADR-019 producer accepted; T06 consumer pending. CR-M04-009 closed within verified M05 production transport-path scope; synthetic socket I/O with real h11 and OpenSSL BIO processing, not live verification or universal SSRF certification. M06 registry-specific endpoint/redirect policy remains mandatory. No release, visibility or licence change.
## M06 scoped human acceptance — 2026-12-13
Accepted implementation e9bdb3c56ce90479dcb21beef597f0bdede4dcba and separately accepted documentation-only HEAD f4668b8579be3dd9fda67f9fd8c19a40e3abb3c8. Verified merge dcba5c149e8a6cc1cfd5c1f076fc0962395031af. Technical scope only; CR-M06-008 stays open, live NASK access blocked before DNS. All thirteen finding dispositions and earlier deferrals preserved in [acceptance](../evaluation/m06-acceptance.md). M07 next; no operational enablement or release.
## M07 human acceptance — 2026-12-13
User accepted exact e805f8e267cd2a83338dd397dc74bea4952e452c; verified merge ae2c4aaf6f7d03f82aa5887b0ecd447f6131d501. M07 accepted within verified offline/synthetic scope; [acceptance](../evaluation/m07-acceptance.md). CR-M03-005 closed measured scope; CR-M06-009 closed run-local scope; CR-M06-008 OPEN, live NASK access blocked before DNS. M08 next. Preserve all earlier findings, candidate-construction refinement CR-M07-007, independent holdout and broader unique-host performance evaluation, compatibility policy and operational restrictions.

## M08 scoped human acceptance — 2026-12-14
Accepted exact d543f90fc387e9f3d56ddb8bf254186d090087f1; verified merge 427a460acf737c9aa61fc40da3bbc70d191976c1. CR-M03-006, CR-M04-008, CR-M07-007 and CR-M07-008 closed within documented scopes. M08 offline engineering accepted 2026-12-14; [acceptance](../evaluation/m08-offline-acceptance.md). Full validation OPEN: D02/D03 independent holdouts, D06 separately authorized actual live verification, D07 paired manual comparison, distribution rights and release review pending. CR-M06-008 remains OPEN; NASK access blocked before DNS, empty verified quota map. No live execution or release.
