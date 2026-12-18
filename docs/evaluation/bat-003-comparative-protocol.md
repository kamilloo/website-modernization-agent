# BAT-003 — Offline comparative development evaluation

Protocol approved 2026-12-17; offline A/B/C comparisons completed on the original development cohort under separately authorized ED-002/ED-003 tasks. [ED-002 acceptance](ed-002-acceptance.md) · [ED-003 acceptance](ed-003-acceptance.md). Implementer-reported results; independent discrepancy adjudication and trusted historical root digest pending. No new execution authorized. This is a development/regression comparison, never independent M08 D02/D03 or D06/D07 evidence. No network. Sample: the existing 30-audit ED-001 batch, private immutable records, no new captures or independent labels asserted.

## Procedure

1. Preserve input/run/artifact access-controlled copy and local integrity checks; record original root trust limitation, exact historical reader SHA, runtime and configuration versions/hashes when known. Verify old qualification replay 30/30, 5/8/2/15 outcomes and candidate reference integrity. If unavailable or invalid, stop comparison and record BLOCKED. Do not invent predictions from aggregate report.
2. Stage A baseline: original T06 and rules 1.1 historical replay. Stage B ED-002: same validated original T01–T06 results, new rules only; separate derived qualification and report with original observation identities and new rules hash. Stage C ED-003: rescan exact same eligible original T03 result/capture bytes under new detector and compare to old T06; derive new qualification under ED-002 rules. Record A/B/C exact source revisions, tool/config/schema hashes, input custody, software environment and all actual durations. Preserve old run unchanged. If old/new APIs cannot interoperate, design explicit bounded offline comparison adapter that validates source pins and records original/reference provenance, not fabricated version labels or an unsupported historical replay. No requests, retries or changed observation time.
3. Use unchanged actual 30 denominators; report counts of all five outcomes, transition matrices A→B and B→C; per audit R01–R08 states, review counts, candidate evidence/publication integrity, coverage gates, missing reasons and newly detected feature/technology markers. Track 110 artifact states (68 analyzed/42 limited baseline), reason distributions, elapsed/memory metrics with environment and number of repeats if measured. Distinguish upstream loss from own parser loss. If execution fails, disclose denominator and reason; never silently drop records.
4. Private case-level discrepancy ledger: anonymous stable local case ID, change category, original/new rule or artifact refs, effect, rationale, adjudication and reviewer. Public export aggregate only, no site IDs, names, URL/path/hash/cert/contact/HTML or secret. No independent accuracy or commercial savings inference.

## Proposed acceptance gates

| ID | Gate |
|---|---|
| BAT3-T01 | Stage A reconciles 30/30 and all five candidate publications; zero new network transactions/registry reservations. |
| BAT3-T02 | In stage B, all 14 originally complete in-plan cases evaluated against the new chain predicate; credit only validated prerequisites. Five had no other recorded blocker, nine still need T06 work. Missing probes in timeout case remain missing. Explain every deviation; no target candidate count. |
| BAT3-T03 | Stage C accounts for all 42 former parser limits and 68 previously analyzed artifacts; report genuinely recovered vs still partial, retained/lost/new markers and reasons. Oversized relevant src may legitimately remain partial. No promise of 110 fully analyzed or 14 fewer insufficient audits. |
| BAT3-T04 | Verify existing five candidates' supported evidence facts and all previously supported R01/R02/R03 matches retained unless documented independent evidence correction approved. Keep supported opportunity in review and two downgrade reviews; new legitimate review signals can change final classification and must be adjudicated. Do not force same candidate publication count if precedence changes. |
| BAT3-T05 | No unsupported decisive claims, lost provenance, weakened safety, version mismatch acceptance, unreported partial or output inconsistency. Full regression and exact-head review gates in ED specs pass. |
| BAT3-T06 | Report explicit limits and blockers. Independent reviewer checks change ledger and proposed finding dispositions; owner accepts separately. |

Coverage estimate only: up to five cases have no additional recorded blocker after canonical repair; nine overlap parser limitations; one lacks observed HTTP responses. The actual disposition can change with newly recovered review evidence. M08 remains open regardless of BAT-003 outcome; see [M08 acceptance](m08-offline-acceptance.md).

## Stage C implementation procedure

From the committed ED-003 checkout with both historical Git objects available locally, run `PYTHONPATH=tests/offline uv run --offline --locked python evaluations/compare_ed003.py --historical-run PRIVATE_RUN --source-input PRIVATE_INPUT --ledger NEW_PRIVATE_LEDGER`. The path enables the socket audit guard in Python subprocesses. The adapter uses the pinned ED-002 checkout to reproduce Stage A/B before reading the same manifest-bound artifacts for Stage C. It rescans the original eligible T03 envelopes with the current T06 and applies unchanged rules 1.2. The derived ledger is exclusive, mode 0600, and published only after the full 30-audit and 110-capture comparison reconciles. Keep the ledger outside the source run and publish aggregates only.

## Reported Stage C and scoped acceptance

The implementer completed Stage C against the historical captures with the corrected adapter. The owner's acceptance covers the offline and synthetic engineering scope. The private discrepancy ledger still awaits independent adjudication. [ED-003 implementation report](ed-003-implementation.md) · [Scoped acceptance](ed-003-acceptance.md).
