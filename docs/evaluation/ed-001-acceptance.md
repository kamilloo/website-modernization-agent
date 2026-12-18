# ED-001 / BAT-002 — Scoped exploratory investigation acceptance

Status: ACCEPTED — owner approval 2026-12-17 in project conversation, within reported exploratory investigation scope only. Owner authorized documentation-only draft PR and approved ED-002/ED-003 specification proposals; implementation, independent evaluation, live access and release are not authorized.

## Evidence and scope

Source: [sanitized investigator report](ed-001-bat-002-coverage-investigation.md), relating to one operator-run exploratory batch of 30 Polish construction-related sites. The investigator inspected private local artifacts only, under a socket audit guard; this documentation review inspected the report and repository source, not the private run. Repository documentation review baseline: main 5119cf9011b929dc725e1aaeb3584541b2885a95; the original batch's exact source Git SHA/runtime and independently trusted manifest digest were not supplied. Do not equate these revisions.

| Check | Investigator-reported result |
|---|---|
| Local inventory and references | 249 JSON files, 248 referenced artifacts; strict JSON, bytes and SHA-256 checked; 110 retained HTML hashes and lengths checked |
| Deterministic replay | 30/30 qualifications reproduced; all five candidate publications reconciled with typed evidence |
| Input and outcome reconciliation | 30 valid unique audits, 0 rejections/reuses/publication failures; 5 candidate, 8 review, 2 scoped negative, 15 insufficient |
| T03 | 25 success, 5 partial; 110/120 probes finished with final 200, eight certificate rejections, two timeouts |
| T04 | 60 verified attempts; 52 passes, eight hostname mismatches |
| T05 | 27 blocked, three skipped; zero recorded requests/reservations |
| T06 | 15 success, 15 partial; 68/110 artifacts analyzed; 42 limited (38 style buffer, four script attribute) |
| Candidate evidence | Four hostname mismatch cases with working HTTP; one HTTP-only root response with working HTTPS; one further supported R03 opportunity under review |
| Restrictions | Report states no new network requests or implementation/policy changes |

Local consistency is not authentication of the root manifest. No equivalent negative-site independent adjudication, general accuracy, persistence, representative prevalence, commercial conversion, or D07 timing demonstrated. The 30-site sample is development/regression only; prior exploratory use and tuning preclude claiming independent D02/D03 data. The supplied aggregate report may be published after privacy review; site identities, capture bytes/hashes, private paths/IDs, contact details, cookies/certs and individual results remain private.

## Finding disposition

| ID | Classification / priority | Disposition |
|---|---|---|
| ED-001-F01 | High coverage gap / P1 | OPEN → [ED-002](../specifications/ed-002-canonical-redirect-qualification.md). 14 complete web audits hit R03 and final HTTPS gate; five no additional HTML blocker. R05 direct-response scope separately addressed. |
| ED-001-F02 | High implementation coverage defect / P1 | OPEN → [ED-003](../specifications/ed-003-bounded-html-recovery.md). 42 reproduced guards across 11 audits; 9 overlap F01 insufficient cases. |
| ED-001-F03 | Medium reporting gap / P2 | OPEN → ED-004; aggregate typed partial causes; ED-003 limited parser reasons only. |
| ED-001-F04 | Medium triage limitation / P2 | OPEN → ED-005; distinguish form questions from downgrade and retain supported opportunity. |
| ED-001-F05 | Low diagnostic limitation / P3 | OPEN → ED-006; phase diagnostics, no global timeout increase or retries. |
| ED-001-F06 | Medium hypothesis prerequisites / P3 | OPEN → ED-007; owner review, approved legacy policy/classifier needed; registry still blocked. |

## Acceptance and gates

Disposition: completed investigation within reported local exploratory scope (owner accepted 2026-12-17); all six findings remain open until individually verified and dispositioned. BAT-003 comparison is pending. No new live verification, NASK enablement, release, upload, tag or deployment authorized. Historical [M08 acceptance](m08-offline-acceptance.md) and scoped closures unchanged; full M08 OPEN, D02/D03 independent holdouts, D06 separately approved actual pilot, D07 paired manual comparison, rights/licensing, renewed security/advisory review and release approval pending. CR-M06-008 OPEN; NASK access unverified, production quota mapping empty, no dispatch. CR-M05-011, CR-M06-011/012 and CR-M07-009 remain open. No automatic closure of other findings or gate waiver.

## Subsequent scoped disposition — 2026-12-18
ED-001-F01: ED-002 engineering remediation accepted and merged via [PR #9](https://github.com/kamilloo/website-modernization-agent/pull/9), [scoped acceptance](ed-002-acceptance.md). The preceding table records the initial investigation-time dispositions. BAT-003 stage B implementer-reported; private discrepancy ledger not independently adjudicated. At ED-002 acceptance F02–F06 remained open; see the subsequent ED-003 disposition below. No M08 or operational gate waiver.

## Subsequent scoped disposition — ED-003, 2026-12-18
ED-001-F02: bounded style and oversized-attribute continuation engineering remediation accepted and merged via [PR #10](https://github.com/kamilloo/website-modernization-agent/pull/10), [scoped acceptance](ed-003-acceptance.md). Corrected BAT-003 Stage C implementer-reported: 26/42 formerly limited captures recovered; 16 remain partial (four oversized-value omissions, 12 non-style raw-text bounds); 68 previously analyzed retained. No full coverage or independent adjudication claim. F03–F06 remain OPEN. The earlier dated dispositions are historical. All M08 and release gates unchanged.
