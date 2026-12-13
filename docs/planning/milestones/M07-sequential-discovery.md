# M07 — UC-001 sequential candidate discovery
TECHNICAL COMPLETE — accepted and merged 2026-12-13 within verified offline/synthetic scope. M08 next; operational registry blocker open. FR-002/004/005/012–016, all NFR applicable. Preserve ADR-022 sequential direction, ADR-023 separation, ADR-024 all outcomes, ADR-025 synthetic public repo and all prior accepted decisions. No M08 release or live customer tests.
Deliverables M07.1 typed workflow and run config; M07.2 S01/T01 membership/dedup and sequential orchestration; M07.3 registry quota coordination; M07.4 pure deterministic qualification; M07.5 private audit/candidate/group/batch persistence and replay; M07.6 PSL benchmark, synthetic evaluation, regression/CI; M07.7 documentation, independent review and human acceptance.
Read [workflow](../../specifications/workflows/UC-001-sequential-candidate-discovery.md), [rules](../../specifications/qualification-rules.md), [reports](../../specifications/audit-batch-reports.md), [batch policy](../../specifications/batch-execution-policy.md), [Codex task](../../tasks/M07-codex-task.md).
## Test catalogue
| ID | Scenario |
|---|---|
| M07-T01 | S01 grouped/flat/CSV, partial/fatal/empty, rejected records |
| M07-T02 | Ordered group/seed loops, empty groups, duplicate memberships |
| M07-T03 | Canonical hostname dedup, scheme/path/case/IDNA, apex/www distinct |
| M07-T04 | Invalid vs T01 failure/timeout, no outbound, every attempted audit |
| M07-T05 | Explicit non-PL metadata excluded, unknown country preserved |
| M07-T06 | Fixed T01–T06 order and root hostname inputs |
| M07-T07 | T02 failure independent T03/T04/T05; fresh proofs |
| M07-T08 | T03 partial eligible artifacts, missing artifact T06 skip, no refetch |
| M07-T09 | T05 blocked/unsupported/rate limit, T06 continues, no false negative |
| M07-T10 | Offline default, invalid resolver/opt-in, no sockets |
| M07-T11 | Individual exceptions/cancellation, no replay, next website continues |
| M07-T12 | Monotonic tool/website/batch budgets, exhausted remaining occurrences |
| M07-T13 | Input/unique/storage/output caps and explicit limit dispositions |
| M07-T14 | Registry gate unchanged, blocked before DNS, no production override |
| M07-T15 | Batch quota across groups/duplicate seeds, reservations and cooldown |
| M07-T16 | 429 Retry-After/missing, 403 stop, no retry/circumvention |
| M07-T17 | R01 HTTP works + explicit HTTPS rejection, ambiguous failures unknown |
| M07-T18 | R02 verified cert rejection vs diagnostic leaf, conflict |
| M07-T19 | R03 HTTP no redirect vs verified HTTPS, external/downgrade |
| M07-T20 | R04 no approved legacy policy, no obsolete inference |
| M07-T21 | R05 5xx review only, no persistent error/retry |
| M07-T22 | R06 30-day boundary, elapsed/reserved/unknown/conflicting |
| M07-T23 | R07 static feasibility review only, no hidden backend absence |
| M07-T24 | R08 ecommerce/feature review, low confidence/unknown |
| M07-T25 | Five qualification outcomes and precedence, partial candidate |
| M07-T26 | NOT_QUALIFIED requires affirmative core coverage; unknown T05 explicit |
| M07-T27 | Evidence scope, wrong origin/attempt/ID, partial and conflicting facts |
| M07-T28 | Typed audit/slot and occurrence invariants, no fabricated ToolResult |
| M07-T29 | Candidate only for CANDIDATE; group/global reconciliation |
| M07-T30 | Private files, safe paths, alias/symlink, hash tampering, atomic failure |
| M07-T31 | Offline replay deterministic, version/config mismatch rejected |
| M07-T32 | PSL 10/100 benchmark, actual metrics and decision |
| M07-T33 | >=30 labelled synthetic end-to-end decisions, all five outcomes, confusion matrix/unknowns and evidence completeness |
| M07-T34 | Production tool paths under offline guard; 676 accepted regressions, locked CI and installed-wheel discover smoke |
## Acceptance
- [x] S01 membership and canonical hostname dedup reconcile; every attempted target retained.
- [x] Fixed sequence, independent failures, offline default, bounded budgets and no network bypass.
- [x] Registry coordinator verified across batch; CR-M06-008 remains open, CR-M06-009 closure only scoped after acceptance.
- [x] Versioned R01–R08 evaluator, five outcomes, explicit unknowns, evidence and precedence validated.
- [x] Private typed audit/candidate/group/batch reports, integrity/replay and reconciled counts.
- [x] CR-M03-005 actual benchmark and optimization decision; no integrity weakening.
- [x] >=30 labelled synthetic end-to-end fixtures with expected vs actual decisions, confusion matrix, per-status counts, evidence completeness and runtime; no real-world claims.
- [x] All 34 scenarios and 676 accepted regression scenarios, Ruff, strict mypy, guarded wheel and CI.
- [x] Independent review and human acceptance; no release.
Preserve CR-M03-006 M08, CR-M04-007 plain DNS, CR-M04-008 M08, scoped CR-M04-009, CR-M05-005 redaction/009 identity-only/010 trust limitation/011 M08, CR-M06-007 provenance, 008 operational blocker, 009 quota gate, 010 .pl-only, 011 M08 holdout, 012 cross-platform, 013 comparative limitation. Proposed effort 8–16h unmeasured, overlaps V0.1 estimate.
## Final acceptance
[Acceptance](../../evaluation/m07-acceptance.md); 772 tests, 5306/5621 statements (94%) exact-head CI. M07 accepted and merged on 2026-12-13 within verified offline/synthetic technical scope. CR-M03-005 closed within measured six-host duplicate-heavy synthetic benchmark scope; retain the PSL worker and integrity checks. CR-M06-009 closed within verified single-run registry coordination scope; no cross-process/daily enforcement guarantee. CR-M06-008 remains OPEN: NASK access=unverified, production quota mapping empty, blocked before DNS. No live authorization or V0.1 release.
All twelve dispositions in acceptance record, including candidate-construction refinement M08 and schema/rules 1.1 compatibility policy. No release.
