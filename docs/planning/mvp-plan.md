# MVP plan — deterministic candidate discovery

## Scope and backlog
P0: initialize package and models; S01 manual importer; T01–T06 adapters; safe network policy; sequential group/website loops; versioned qualification; JSON reports; fixtures, CI and documentation. P1: automated supply, richer technical checks. P2: financial engine, advisor, dashboard, agent experiments. No autonomous migration.

## Estimate
Earlier tool-review line items: shared models 2–3h; T01 1–2; T02 1–2; T03 2–3; T04 2–3; T05 1–3; T06 2–5; security 3–6; orchestration 2–3; qualification 2–3; reports 2–3; tests/docs 4–6. Correct sum: **24–42h**. Manual importer effort not separately estimated; allow proposed additional 1–3h if not covered by shared models (25–45h total scenario). Not a measured commitment. Excludes extensive hardening, automated suppliers, AI, migration and market validation. Zero LLM cost; other costs depend on actual infrastructure/terms.

## Definition of done
- [ ] Install and lock dependencies; verify licences and T06 identity.
- [ ] All six tools independently executable; typed errors and evidence.
- [ ] Public target security controls pass adversarial tests.
- [ ] Process multiple groups, deduplicate and preserve membership.
- [ ] Sequential execution, safe skips, independent failures continue.
- [ ] Audit every attempted website; candidate and batch reports reconcile.
- [ ] Qualification decisions cite evidence and distinguish unknown/negative.
- [ ] No LLM calls; no privileged actions or outreach.
- [ ] Offline tests and CI pass; permitted representative live audit manually checked.
- [ ] Document limitations and measured quality, runtime and cost.
- [ ] Review release and tag v0.1 only after gates pass.

First implementation: package skeleton, shared Pydantic contracts, T01 offline fixtures, then T02 and network security before HTTP.

## Accepted scope confirmation
D03 preserves S01 + T01–T06, sequential execution, reports. Track A only; no Codex runtime, migration, production credentials or Track B dependency. D07 requires related documentation recovery before implementation. The 24–42h sum was already correct in the prior estimate, not a correction. No new effort commitment.
## M02 progress
Package foundation, S01 and shared contracts accepted and merged; [M02 results](../evaluation/m02-acceptance.md). V0.1 Definition of Done remains open; dependency selection for later tools, network security, qualification and live evaluation not completed. Next M03.
## M03 progress
T01 offline Domain Validator accepted and merged; [results](../evaluation/m03-acceptance.md). M04 next. Deferred CR-M03-005 (batch adapter benchmark at M07) and CR-M03-006 (controlled PSL update procedure before V0.1/M08) remain open. No live network, report qualification or V0.1 release gate satisfied by T01 alone.
## M04 progress
T02 and safe network primitives accepted and merged; [results](../evaluation/m04-acceptance.md). M05 next. Integrated security gate remains unchecked until actual HTTP/TLS transport and redirects verified. Preserve earlier M03 deferrals, CR-M04-007 limitation and CR-M04-008 M08 controlled IP policy review; CR-M04-009 mandatory M05. No V0.1 release.
## M05 progress
T03/T04 accepted and merged; [results](../evaluation/m05-acceptance.md). CR-M04-009 closed within verified M05 production transport-path scope; synthetic socket I/O with real h11 and OpenSSL BIO processing, not live verification or universal SSRF certification. M06 registry-specific endpoint/redirect policy remains mandatory. V0.1 overall security and live evaluation gates remain pending M06/M08. M06 next. All earlier deferrals preserved; CR-M05-005 redaction constraint M06, 009 identity-only and 010 chain/revocation limitations, 011 permitted live evaluation M08.
## M06 progress
T05/T06 technically accepted, M07 next. [Acceptance](../evaluation/m06-acceptance.md). Registry live access remains blocked; do not infer missing registration or fail entire audit. M07 quota coordination and enclosing resolver/hop provenance mandatory. M08 independent holdout/live evaluation subject to permitted access. Earlier deferrals unchanged. No V0.1 release.
## M07 progress
M07 accepted within verified offline/synthetic scope; [acceptance](../evaluation/m07-acceptance.md). CR-M03-005 closed measured scope; CR-M06-009 closed run-local scope; CR-M06-008 OPEN, live NASK access blocked before DNS. M08 next. Preserve all earlier findings, candidate-construction refinement CR-M07-007, independent holdout and broader unique-host performance evaluation, compatibility policy and operational restrictions.
Seven of eight technical milestones complete; no release or operational readiness claim.

## M08 status
M08 offline engineering accepted 2026-12-14; [acceptance](../evaluation/m08-offline-acceptance.md). Full validation OPEN: D02/D03 independent holdouts, D06 separately authorized actual live verification, D07 paired manual comparison, distribution rights and release review pending. CR-M06-008 remains OPEN; NASK access blocked before DNS, empty verified quota map. No live execution or release.
Seven of eight full technical milestones remain complete; M08 offline engineering accepted but full validation incomplete. No M09 implementation.
