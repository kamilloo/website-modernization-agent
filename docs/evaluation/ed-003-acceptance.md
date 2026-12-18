# ED-003 — Scoped offline engineering acceptance

2026-12-18 — owner accepted the exact reviewed head within offline and synthetic technical scope and merged it into main. This is not full M08 validation or release authorization.

## Verified revision and review evidence

- Approved base and pinned Stage B reader: `0c456096414a9394751601600404429aaac85695`; [PR #10](https://github.com/kamilloo/website-modernization-agent/pull/10).
- Initial reviewed head `56085acb254f3e8b98798bd6e043b640df8ea95f`; correction `67cec604ab8a3a594e9e55a0e4f6142735f5b2ab`; accepted exact head `c2fd29afa4f8f894166e91c7a4674b1d412d44ff`. The latter changes only the implementation report relative to the correction.
- [Initial independent review](https://github.com/kamilloo/website-modernization-agent/pull/10#pullrequestreview-6412355567) · [Final independent review](https://github.com/kamilloo/website-modernization-agent/pull/10#pullrequestreview-6413097893) · [Owner acceptance](https://github.com/kamilloo/website-modernization-agent/pull/10#issuecomment-7845349109). The acceptance comment authorizes the merge only; it is not a formal APPROVE event.
- [Verified merge](https://github.com/kamilloo/website-modernization-agent/commit/56b75b81393d8abf5eb1c1944ffc4f0041e3f7d9), 2026-12-18 15:42:40 UTC. PR closed/merged, draft false, base main. GitHub comparison verified main at merge SHA immediately after merge and no file differences from accepted head.
- [Final CI](https://github.com/kamilloo/website-modernization-agent/actions/runs/50322896922/job/155230108593) tested synthetic merge `5f61da24d5ecfa5a2b2ce62668a77535f97e8e57`: 949 top-level cases passed in 440.34 s; 6,238/6,658 statements (94%); Ruff 87 files, strict mypy 54 source files, locked sync, hash-checked installed wheel and smokes, zero-transaction pilot dry-run. Wheel SHA-256 `9a00d91e4e3f787b39ad525147aee560e8bec75d0573afff20cb29578851a4ca`. The 25 pinned historical ED-002 adapter cases are run by one wrapper; all 901 accepted baseline scenarios retained. Temporary historical source-export coverage warnings noted; statement coverage is not an accuracy or security guarantee.

## Accepted scope and finding dispositions

| Finding | Final disposition |
|---|---|
| CR-ED003-001 | CLOSED scoped parser final-feed correction. Drain the bounded pending queue before checking unfinished style state; preserve budget, caps, partial/truncated status, later observed markers and exact ordinals. Sixteen typed regressions cover the original counterexamples and guard behavior. Reviewer independently reran the three original synthetic counterexamples with stub catalogue/budget, complete and truncated scanning, under CPython 3.12.16; two valid openings retain later form events (one omission in oversized case), hidden unclosed style raises ParserBoundary. |
| CR-ED003-002 | CLOSED scoped clean-checkout provenance. Stage C adapter is included in Git status and must be tracked; actual Git fixtures cover committed, staged, unstaged, untracked and ignored states. Pinned historical A/B readers preserved. No general adversarial filesystem or external root-authenticity guarantee. |
| CR-ED003-003 | CLOSED scoped comparator preservation. Reject omitted assessments, analyzed coverage regression, historical marker facts/ordinal loss, signature/version support loss and unexplained confidence reduction. Newly supported conflicting versions explicitly classified under unchanged confidence policy. Negative and additive evidence regressions verified. |
| ED-001-F02 | Scoped engineering remediation accepted, not full elimination of HTML coverage limits: bounded style recovery and safe continuation after oversized attributes. Omitted values remain partial; non-style raw-text guard, malformed/ambiguous, truncated and upstream incomplete coverage remain conservative. Independent private discrepancy adjudication remains pending. |

T06 tool/detector 0.1.1, technology envelope 1.1 and discovery 1.4 accepted; rules 1.2, ED-002 qualification predicates, signature catalogue and confidence policy unchanged. No increased resource ceilings, new network behavior or dependencies authorized. Historical Stage A reader `c0d4de71a9ecdcc1ba306c538ee14ce2a4382d05` and Stage B reader above remain pinned; corrected Stage C reader `67cec604ab8a3a594e9e55a0e4f6142735f5b2ab`. Strict rejection of unsupported versions, original artifacts immutable. [Implementation and traceability](ed-003-implementation.md) · [Compatibility](../specifications/discovery-recovery-compatibility.md) · [T06 contract](../specifications/tools/T06-technology-detector.md).

## BAT-003 comparative development evidence

| Outcome | Stage A | Stage B | Stage C |
|---|---:|---:|---:|
| Candidate | 5 | 5 | 4 |
| Requires review | 8 | 8 | 10 |
| Scoped negative | 2 | 7 | 12 |
| Insufficient data | 15 | 10 | 4 |
| Invalid | 0 | 0 | 0 |
| Total | 30 | 30 | 30 |

Corrected offline replay is implementer-reported: 30/30 original qualifications and five original candidate publications reconciled; 249 original file digests unchanged; 68/68 previously analyzed captures retained analyzed status and marker evidence, 26/42 formerly limited captures recovered (four remain partial after oversized-value omission, 12 hit the non-style raw-text buffer ceiling). The corrected comparator preserved historical marker locators, signature/version support and supported candidate/review evidence. New form evidence moved one candidate and one insufficient audit to review; the supported opportunity in the former candidate remains. Three of the four remaining insufficient audits have T06 coverage blockers; one lacks HTTP coverage. No forced candidate count. No new target or registry transactions. Private ledger remains local and protected.

Reviewer inspected source, tests, exact-head CI and ran focused synthetic parser checks, not the private ledger or full cohort. Original producer SHA and independently trusted historical root digest unavailable; local integrity is not authenticity. Independent discrepancy adjudication remains pending. The 30-site development cohort is not D02/D03 independent holdout; no independent accuracy, prevalence, persistence, end-to-end speed, cost savings or commercialization claim. [BAT-003](bat-003-comparative-protocol.md).

## Scope retained

ED-001-F03–F06 remain open/backlog; no further implementation authorized by this acceptance. Full M08 OPEN: D02/D03 independent holdouts, D06 separately approved actual pilot, D07 paired manual comparison, rights/licensing, refreshed security/advisory/operational review and explicit release approval remain pending. CR-M06-008 OPEN; NASK access unverified/disabled, production quota mapping empty, no dispatch. CR-M05-011, CR-M06-011/012 and CR-M07-009 preserved open. Earlier scoped closures unchanged. No live verification, registry enablement, outreach, release, upload, tag or deployment authorized. Private prospect information must remain outside Git. [M08 scoped acceptance](m08-offline-acceptance.md).
