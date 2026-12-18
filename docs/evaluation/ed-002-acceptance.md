# ED-002 — Scoped offline engineering acceptance

2026-12-18 — owner accepts exact reviewed head within offline and synthetic technical scope. Full M08 validation and release remain open.

## Verified revision and review evidence

- [PR #9](https://github.com/kamilloo/website-modernization-agent/pull/9), accepted exact head `1abb9c11f9a7999ae197266c3779a9e04eb062df`; corrections `53cba3afec13927f0bd682b355472321ec50ef45`.
- [Initial independent review](https://github.com/kamilloo/website-modernization-agent/pull/9#pullrequestreview-6408343583) and [final independent review](https://github.com/kamilloo/website-modernization-agent/pull/9#pullrequestreview-6409143987). [Owner acceptance recorded](https://github.com/kamilloo/website-modernization-agent/pull/9#issuecomment-7838279719) on 2026-12-18 in project conversation; comment records explicit acceptance and merge authorization, not a formal APPROVE event.
- [Merge](https://github.com/kamilloo/website-modernization-agent/commit/a4321c142b7fe5942cef6cd53236e18c6ee09470), 2026-12-18 10:55:43 UTC; PR marked ready, merged/closed, main verified at merge SHA before documentation follow-ups.
- [Actual final CI](https://github.com/kamilloo/website-modernization-agent/actions/runs/50276884485/job/155072957356): synthetic PR merge `e41271f19f5b371c376151c1738fd01a75570c11`; 901 passing tests in 510.43 s, 6074/6478 statements (94%), Ruff 82 files, strict mypy 53 files, isolated wheel smoke including zero-transaction pilot dry-run. 841 baseline plus 60 added cases. No independent local rerun or live tests by reviewer.
- Production qualification.py, contracts.py and rules-v1.2.json blobs unchanged between first reviewed and corrected heads. [Implementation report](ed-002-implementation.md) records accepted version design: discovery 1.3, rules 1.2 / SHA-256 `3c9fbde134a96f796693948fb0b22e3ab6995fe5ac23613dcf33c6870fc5dc3b`. Exact historical discovery 1.2/rules 1.1 reader at `c0d4de71a9ecdcc1ba306c538ee14ce2a4382d05`; strict current-reader rejection, immutable originals.

## Finding dispositions

| Finding | Final disposition |
|---|---|
| CR-ED002-001 | CLOSED scoped local-custody comparator provenance: pinned historical reader validates full manifest-bound run, old decisions, membership, tool/technology lineage and candidate references; stage B shares root digest and reads original bound records with hash/size checks; verified checkout source revision, no freely supplied record stream. Tests include inconsistent rehashed source and mutation after receipt. Original producer SHA and independently trusted root digest unavailable; no independent authenticity claim. |
| CR-ED002-002 | CLOSED scoped bounded comparison adapter: regular input reader, strict JSON, file and aggregate caps, at most 30 audits, child timeout, bounded receipt, exclusive mode-0600 atomic ledger publication on successful reconciliation, failure cleanup. Use trusted fully populated checkout with local Git objects and private ledger outside immutable source run. Python socket guard is not OS-level containment of external Git; no general local adversarial filesystem or resource guarantee. |
| CR-ED002-003 | CLOSED scoped comparator regression coverage: 25 guarded adapter cases with real historical synthetic stores, candidate preservation, invalid source/receipt/size and failed publication; additional R05 partial-body terminal 503 case. Exact-head CI verified. |
| ED-001-F01 | ED-002 engineering remediation accepted within reviewed scope: planned canonical completion, final HTTPS gate and terminal 5xx attribution. BAT-003 result implementer-reported, not independent site-level adjudication. Retain all other ED-001 findings open. |

## Comparative evaluation and limitations

BAT-003 A/B on the existing 30-site development sample: candidate 5→5, review 8→8, scoped negative 2→7, insufficient 15→10, invalid 0→0. All 249 original JSON file digests reportedly unchanged; 30 audits and five candidate publications reconciled, zero new transactions or registry reservations. Nine of ten remaining insufficient cases have T06 coverage blockers, one missing HTTP observations. Reviewer inspected source/tests and CI logs, not private run or ledger; independent discrepancy adjudication remains pending. No general accuracy, prevalence, persistence, cost savings or commercialization claim. Stage C pending ED-003; no forced candidate count or completeness target.

## Scope retained

ED-003 separate implementation task. Full M08 OPEN, D02/D03 independent holdouts, D06 separately approved actual pilot, D07 paired manual comparison, rights/licensing and refreshed security/advisory/operational review remain pending. CR-M06-008 OPEN; NASK access unverified/disabled, production quota mapping empty. CR-M05-011, CR-M06-011/012 and CR-M07-009 preserved open. All earlier scoped closures retained. No live verification, registry enablement, release, upload, tag or deployment authorized. [M08 scoped acceptance](m08-offline-acceptance.md).

## Subsequent ED-003 — 2026-12-18
Stage C completed as an implementer-reported development comparison; see [ED-003 scoped acceptance](ed-003-acceptance.md). ED-002 predicates/rules 1.2 unchanged; independent discrepancy adjudication remains pending. The original Stage B acceptance is unchanged.
