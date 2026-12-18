# ED-003 — Scoped offline engineering acceptance

On 2026-12-18, the owner accepted the exact independently reviewed ED-003 head within its offline and synthetic engineering scope and authorized the merge of PR #10. Full M08 validation and release remain open.

## Verified revision and review evidence

- The accepted head is `c2fd29afa4f8f894166e91c7a4674b1d412d44ff`. The correction commit is `67cec604ab8a3a594e9e55a0e4f6142735f5b2ab`. [PR #10](https://github.com/kamilloo/website-modernization-agent/pull/10).
- The reviewer verified all three dispositions on the exact accepted head and independently reproduced the three final-feed counterexamples on CPython 3.12.16 with a stub catalogue and budget. The owner accepted the scoped implementation and authorized the merge in a separate conversation entry. [Initial review](https://github.com/kamilloo/website-modernization-agent/pull/10#pullrequestreview-6412355567) · [Final independent review](https://github.com/kamilloo/website-modernization-agent/pull/10#pullrequestreview-6413097893) · [Owner acceptance](https://github.com/kamilloo/website-modernization-agent/pull/10#issuecomment-7845349109).
- GitHub marked PR #10 ready and merged it into `main` at 15:42:40 UTC. The verified merge SHA is `56b75b81393d8abf5eb1c1944ffc4f0041e3f7d9`, with parents `0c456096414a9394751601600404429aaac85695` and the accepted head. GitHub and a local fetch both showed `main` at the merge. [Merge commit](https://github.com/kamilloo/website-modernization-agent/commit/56b75b81393d8abf5eb1c1944ffc4f0041e3f7d9).
- Final CI checked synthetic merge `5f61da24d5ecfa5a2b2ce62668a77535f97e8e57`. It passed 949 top-level cases in 440.34 s, including the wrapper for 25 pinned historical adapter cases, and covered 6,238 of 6,658 current-source statements (94%). Locked checks, Ruff, strict mypy on 54 files, isolated wheel smokes and zero-transaction pilot dry-run passed. Wheel SHA-256 `9a00d91e4e3f787b39ad525147aee560e8bec75d0573afff20cb29578851a4ca`. [Final CI job](https://github.com/kamilloo/website-modernization-agent/actions/runs/50322896922/job/155230108593).

## Final finding dispositions

| Finding | Disposition |
| --- | --- |
| CR-ED003-001 | Closed within the reviewed parser scope. The parser drains the bounded pending queue before checking for an unfinished style token, then checks style state after EOF processing. Typed regressions verify later marker evidence, original ordinals, oversized-value omission, truncation and the retained buffer guard. |
| CR-ED003-002 | Closed within the clean-checkout scope. Stage C checks its own adapter path for staged, unstaged and untracked changes and requires the path to be tracked. The historical readers remain pinned. |
| CR-ED003-003 | Closed within the comparator scope. Stage C rejects loss of prior analyzed coverage, marker facts and locators, signature or version support, and unexplained confidence reduction. Newly supported conflicting versions are classified explicitly under the existing policy. |
| ED-001-F02 | Scoped engineering remediation accepted. Bounded style recovery and continuation after oversized attributes preserve later supported markers. Malformed or incomplete captures and omitted relevant values retain partial coverage. Oversized non-style raw text still hits its buffer guard. |

T06 tool and detector 0.1.1, T06 envelope 1.1 and discovery 1.4 are accepted within this scope. ED-002 qualification predicates, rules 1.2, the signature catalogue and confidence policy retain their pins and code. [Implementation report](ed-003-implementation.md) · [Version compatibility](../specifications/discovery-recovery-compatibility.md).

## Comparative evidence and remaining limits

The corrected Stage C run was implementer-reported on the 30-audit development cohort. It preserved all 249 original file digests and recovered 26 of 42 limited captures. Four remain partial after oversized-value omission and 12 hit the non-style raw-text buffer ceiling. All 68 previously analyzed captures retained their analyzed state and marker evidence. Stage C recorded four candidates, ten reviews, twelve scoped negatives and four insufficient audits. Existing opportunity evidence remained supported, including for the candidate whose decision moved to review. The reviewer did not access the private corpus or ledger or independently rerun the comparison. Independent discrepancy adjudication and an independently trusted historical root digest remain pending. The results describe regression and coverage on this cohort. [BAT-003](bat-003-comparative-protocol.md).

Full M08 remains open, including D02 and D03 independent holdouts, D06 separately approved actual pilot, D07 paired manual timing, licensing and distribution rights, refreshed security and operational review, and separate release approval. CR-M06-008 remains open, NASK remains disabled and unverified, and the production quota mapping remains empty. CR-M05-011, CR-M06-011/012 and CR-M07-009 retain their open dispositions. Private prospect data stays outside Git. Live tests and V0.1 release remain unauthorized. [M08 scoped acceptance](m08-offline-acceptance.md).
