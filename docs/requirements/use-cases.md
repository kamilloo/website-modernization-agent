# Use cases

## UC-000 — Website Supply
Actor: consultant. Input: permitted sources or curated groups. Steps: import, normalize, deduplicate by audited target while preserving original records and group membership, record source licence/provenance, export groups. P0 manual input, automated source adapters P1. Failure: report invalid rows and missing URLs; do not silently discard.

## UC-001 — Candidate Discovery (first use case)
Actor: consultant. Preconditions: valid group input, network policy and tool configuration. Main flow: iterate groups; iterate websites; T01–T06 in order; build audit; evaluate rules; record candidate if qualified, otherwise record other outcome; continue until all groups exhausted; produce batch report. Invalid target: no outbound requests. Missing HTML: skip T06. Other independent tools continue after failures. Distinguish insufficient evidence from negative qualification. Output: full audit, candidate reason/evidence, batch counts and missing information. No LLM, financial claims or production changes.

Initial rule hypotheses: R01 HTTP works but valid HTTPS unavailable; R02 invalid/expired certificate; R03 HTTP does not redirect to HTTPS; R04 supported legacy signature (technology alone is not obsolete); R05 persistent server error (recheck required); R06 domain expiry approaching (proposed 30 days, not measured); R07 informational signals suggest further static feasibility review; R08 complex/e-commerce signals require specialized review. Each uses explicit prerequisites and records unknown; missing signals do not prove absence. A single supported opportunity may qualify a technical candidate; incomplete/conflicting critical evidence routes to review. Thresholds/rule precedence must be validated. No static migration or outreach authorization implied.

## UC-002 — Financial Opportunity Assessment (successor)
Input: candidate evidence, verified customer invoices, required services, comparable provider quotes, migration fee, support and email costs. Annual savings = existing recurring cost - new recurring cost. Payback months = migration fee / positive annual savings * 12; otherwise no payback. Cumulative savings at year n = n * annual savings - migration fee, constant-price scenario. Include currency, VAT basis, dates, source, assumptions and exclusions. Distinguish hypothetical and verified values. Compare retain/optimize/rebuild.

## UC-003 — Modernization Recommendation (successor)
Input: UC-001 and UC-002, customer requirements and confirmed dependencies. Output: options, tradeoffs, evidence, uncertainties, estimated costs and recommendation in owner-friendly language. Human review before communication; owner accepts, rejects or defers. Migration separate authorized project: preserve content/source/database/DNS/email, verify recovery or reconstruction, staging and acceptance, explicit cutover approval, rollback, production verification and handover. Never decommission until dependencies and recovery are verified.

## Track boundary clarification
UC-000–003 belong to Track A. Execution lifecycle described in UC-003 is a separate authorized Track B project, not Track A functionality. Proposed UC-004–010 decomposition (preparation, preservation, specification, implementation, quality, deployment, handover) is not yet approved numbering. Poland exclusive, Polish customer recommendations. See [track boundaries](../architecture/track-boundaries.md).

## UC-001 M07 detailed specification
[Workflow](../specifications/workflows/UC-001-sequential-candidate-discovery.md), [qualification](../specifications/qualification-rules.md), [reports](../specifications/audit-batch-reports.md), [batch policy](../specifications/batch-execution-policy.md). Proposed v1.0 thresholds and precedence; R04/R07 conservative disabled automatic match, R05 review only. No financial or migration claims.
## UC-001 implementation acceptance
M07 accepted within verified offline/synthetic scope; [acceptance](../evaluation/m07-acceptance.md). CR-M03-005 closed measured scope; CR-M06-009 closed run-local scope; CR-M06-008 OPEN, live NASK access blocked before DNS. M08 next. Preserve all earlier findings, candidate-construction refinement CR-M07-007, independent holdout and broader unique-host performance evaluation, compatibility policy and operational restrictions.
R01–R08 rules 1.1; R04/R07 no automatic match, R05 review only. No financial or migration claims.
