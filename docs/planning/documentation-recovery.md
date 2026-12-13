# Documentation recovery backlog
D07 accepted: recover project knowledge before related implementation milestones. This is a backlog, not a claim that all historical material has been recovered. Preserve original language, distinctions between accepted/proposed/superseded, dated sources, assumptions and publication restrictions. No scope expansion.

| Gap | Work | Gate |
|---|---|---|
| GAP-001 | Anonymized original concept, original phases and baseline evolution; private archive location unverified | Historical recovery |
| GAP-002 | Feasibility, SWOT, independent development tracks | Business validation |
| GAP-003–006 | Acquisition funnel, unit economics, cost scenarios, alternative business models | UC-002/003 |
| GAP-007–008 | Package hierarchy, typed interfaces and contracts | M02 |
| GAP-009 | Detailed T01–T06 per-tool specs and examples | Before respective tools |
| GAP-010 | CLI commands, exit codes, output conventions | M02/M07 |
| GAP-011–012 | Report schemas, synthetic examples, qualification decision table | M07 |
| GAP-013–014 | Historical score and multidimensional T17 rationale | UC-002/003 |
| GAP-015–017 | Full supply register, dated supplier claims and extraction examples | M09 |
| GAP-018–020 | Complete library alternatives, T06 identity, subjective reuse estimates clearly labelled or excluded | Respective tools |
| GAP-021–022 | Expanded ADR rationale and decision chronology | Before affected decisions |
| GAP-023–024 | Detailed risks, migration method and customer publishing patterns | Track B planning |
| GAP-025 | KPI register and requirements/test traceability | M08 |
| GAP-026–027 | Historical effort estimates and proposed dependency manifest | M02 planning |

Audit inconsistencies: INC-001/009 independent capability/orchestration/business maturity; INC-002 S01 only required at V0.1 (D03 resolves); INC-003 successor priorities need definition; INC-004 T06 unselected; INC-005/006 price and evidence repositories; INC-007 D06 named case authorized, future financial disclosure case-specific; INC-008 private archive not verified; INC-010 risk ownership unassigned; INC-011 remove misleading corrected-sum wording; INC-012 D09 remains open. Do not silently convert prior suggestions into decisions. Detailed recovery is still pending except documents explicitly added/updated.

## Milestone specification and implementation preparation — accepted approach
The user agreed to incorporate documentation preparation into each milestone rather than complete all historical recovery first. [M02 specification](milestones/M02-foundation.md) addresses immediate package/contracts/importer/CLI/manifest preparation; remaining gaps follow relevant milestones. Historical backlog retained for traceability. No claim that all gaps are closed.
## M02 closure
GAP-007–008 package/interfaces and M02 portion of GAP-010 CLI and GAP-027 dependency manifest prepared and implemented; see [M02 acceptance](../evaluation/m02-acceptance.md). Historical estimates (GAP-026), later CLI/report specs and other remaining gaps are not claimed closed. Next preparation: M03 T01.

## M03 preparation
GAP-009 T01 detail, GAP-010 domain CLI extension and T01 dependency selection criteria prepared in [M03 specification](milestones/M03-domain-validator.md). T01 dependency evaluation/licensing documented by implementer and implementation accepted. Later tool detail remains at respective milestones.
## M03 closure
T01 portions of GAP-009/010 and related dependency evaluation completed; [M03 acceptance](../evaluation/m03-acceptance.md). Remaining tool specifications and later reports remain open. Next preparation: M04 safe network foundation and T02.

## M04 preparation
GAP-009 T02 detail and network safety, GAP-010 DNS CLI, related dependency evaluation criteria prepared in [M04 specification](milestones/M04-dns-network-foundation.md); implementation and documented dependency evaluation now accepted. Preserve M03 deferrals.
## M04 closure
T02 portions of GAP-009/010 and related network policy and dependency documentation accepted; [M04 review](../evaluation/m04-acceptance.md). Remaining T03/T04 detail and actual transport enforcement mandatory M05. Later tool/report specifications and historical gaps remain open.
## M05 closure
T03/T04 portions of GAP-009/010, secure transport and related dependency documentation accepted; [M05 review](../evaluation/m05-acceptance.md). CR-M04-009 closed within verified M05 production transport-path scope; synthetic socket I/O with real h11 and OpenSSL BIO processing, not live verification or universal SSRF certification. M06 registry-specific endpoint/redirect policy remains mandatory. Remaining T05/T06 and reporting specifications and historical gaps open.
## M06 closure
T05/T06 tool, registry security, detector/signature and typed evidence documentation accepted within offline scope. [Acceptance](../evaluation/m06-acceptance.md). CR-M06-008 remains operational blocker. Remaining M07 orchestration/reporting and M08 evaluation/release specifications pending.
