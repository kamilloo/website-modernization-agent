# M08 implementation evidence

**Offline engineering accepted 2026-12-14. Full M08 validation and V0.1 release remain blocked.**

Specification base `ec7f2a6b8f7f4f30559fdac5f9c900c6d58f379d`. Accepted M07 main baseline `86b61c2cd594805434d2acb302fc771f687fa41e`. Accepted M07 PR head `e805f8e267cd2a83338dd397dc74bea4952e452c`. Review the recorded acceptance and scope for each prerequisite milestone. [M02](m02-acceptance.md) · [M03](m03-acceptance.md) · [M04](m04-acceptance.md) · [M05](m05-acceptance.md) · [M06](m06-acceptance.md) · [M07](m07-acceptance.md)

## Compatibility and recovery

| Axis | Supported reader / installed build | Historical decision |
|---|---|---|
| Package | 0.1.0 development wheel tested on Linux x86_64 with CPython 3.12.16 and OpenSSL 3.5.10 | No published version or tag |
| Discovery | Schema 1.2, strict models and private bounded store | Schema 1.1 uses accepted reader at `86b61c2`. Draft schema 1.0 uses `6697d997bbcd0c7bd4516b26ba70bc4d0ae1f430`. Current replay rejects both before loading artifacts. |
| Rules | 1.1, SHA-256 `f99e01a0deda02d7ff98316c69ea4075f67e12eab3cd61aaf2e8a76d3b32349e` | Same semantics |
| Tool results | T01 0.1.1, T02–T06 0.1.0, pinned result contracts and tool versions | Same schemas |
| Network policy/config | 1.0 / 1.0, accepted address policy and numeric peer controls | Same semantics |
| PSL | tldextract 5.4.0, ICANN-only, exact package hash | Retained |
| Signatures and registry | Signature schema 1.1 and registry schema 1.0, exact embedded hashes | Retained. Live registry usage and quota approval require separate evidence. |

The audit records publication as `not_applicable`, `published` or `failed`. Two pure attempts share the audit, qualification reference and candidate ID. The workflow validates prepared bytes and the 512 KiB limit before publishing dependent immutable files. A permanent construction, validation or size failure preserves the CANDIDATE qualification, original ToolResults, and supporting evidence. The audit and batch become partial. Each group counts its linked audits once, and duplicate occurrences link to the original audit. The candidate numerator measures candidate-qualified audits over unique valid audits. Published candidates plus `candidate_publication_failed` equal that numerator. Replay recomputes qualification, validates references and reconciles the recorded publication state. It cannot reconstruct an injected transient exception. Actual write errors and cancellation stop the run, with the initial incomplete manifest visible where persistence allowed it.

Replay uses exact policy, rules, PSL, signature, registry, tool settings and artifact pins. Unsupported versions are rejected without updating evidence. Local hashes are integrity checks. Authenticity requires trustworthy custody of the original evidence.

## Evaluation availability

M08-D02, M08-D03 and M08-D07 are **blocked** pending independent captures, labels and paired assessments. M08-D06 is **blocked** pending separately approved live verification. T06 precision/recall, qualification accuracy, factual/coverage rates and manual time savings have no independently measured result. The scorer, freeze templates and discrepancy format are available for private evaluation. [Dataset register and templates](m08-templates/README.md)

## Synthetic performance (M08-D05)

Linux x86_64, CPython 3.12.16, uv 0.13.13. Ran `tests/offline/discovery_benchmark.py --unique` with the offline socket guard, actual T01 subprocesses, synthetic DNS and sockets and simulated website pacing. Ran three trials per dataset. All attempted hostnames received persisted partial audits. T01/T02 succeeded; T03 and T06 were partial; T04 observed unavailable synthetic TLS; T05 was blocked. No occurrences skipped. Per trial, each of the six top-level tool slots ran once per hostname, with internal T01 preflights reflected in the worker columns. Durations include persistence and final replay validation together. Peak RSS is a running high-water mark from `getrusage`, not a per-trial allocation. Local validation shared the machine during benchmarking.

| Unique hosts | Wall seconds, three trials (median) | T01 / PSL per trial | Audits persisted / complete | Artifact bytes, range | Peak parent / child RSS, KiB |
|---:|---|---:|---:|---:|---:|
| 10 | 6.342 / 6.289 / 6.165 (6.289) | 60 / 60 | 10 / 0 | 693,875–693,891 | 61,692 / 61,532 |
| 30 | 18.657 / 18.669 / 18.730 (18.669) | 180 / 180 | 30 / 0 | 2,075,364–2,075,366 | 63,772 / 63,772 |
| 100 | 61.793 / 62.367 / 63.078 (62.367) | 600 / 600 | 100 / 0 | 6,910,591–6,910,642 | 67,932 / 67,932 |

Default website and batch budgets were 180 seconds and 1,800 seconds on the synthetic clock. The 100-host acquisition limit and all per-tool/file/storage caps remained active. First-use and worker timing are recorded in the accompanying benchmark JSON. The earlier duplicate-heavy median 4.084 / 11.276 seconds for 10 / 100 occurrences used six distinct hosts and remains scoped historical evidence. [M07 benchmark](m07-acceptance.md#evaluation)

## Finding dispositions

| Finding | M08 disposition |
|---|---|
| CR-M03-005 | Retain closure for the accepted six-host benchmark. |
| CR-M03-006 | Closed scoped maintenance comparison/procedure; package retained. Periodic review mandatory. |
| CR-M04-007 | Plain configured DNS limitation remains. |
| CR-M04-008 | Closed scoped maintenance comparison/procedure; conservative policy retained. Periodic review mandatory. |
| CR-M04-009 | Preserve scoped M05 synthetic actual-transport closure. |
| CR-M05-005 / 009 / 010 | Header redaction, identity-only capture and configured-chain/hostname validation limitations remain. |
| CR-M05-011 | Open. Pilot dry-run and synthetic checks only. |
| CR-M06-007 | Resolver and hop provenance limitations remain. |
| CR-M06-008 | Open. Production registry remains blocked before DNS. |
| CR-M06-009 | Preserve closure for one run only. |
| CR-M06-010 | .pl registry mapping only. |
| CR-M06-011 | Open. Independent T06 evaluation blocked. |
| CR-M06-012 | Open. Linux CPython 3.12 only tested. |
| CR-M06-013 | Comparative detector limitation remains. |
| CR-M07-001–006 / 010 | Preserve the scoped accepted closures. |
| CR-M07-007 | Closed scoped candidate construction recovery and reconciliation. |
| CR-M07-008 | Closed scoped broader synthetic benchmark. |
| CR-M07-009 | Open. Qualification holdout blocked. |
| CR-M07-011 | Local integrity and authenticity limitation remains. |
| CR-M07-012 | Run-local and Linux platform limitations remain. |

Sources, extracted prefix results, hashes and rationale are in the [maintenance report](m08-maintenance.md). Release decisions and instructions are in the [operator and readiness guide](../release/v0.1-readiness.md).

## Required independent review corrections

| Finding | Correction and disposition |
|---|---|
| CR-M08-001 | Added verified original T03/T06 validation and offline re-detection, and full discovery replay for selected audits. Evaluation binds frozen inputs, original execution/version, policy pins and evidence. External summaries are explicitly unverified. |
| CR-M08-002 | Accept unresolved references and missing predictions, report selected/adjudicated/evaluable denominators and preserve all five outcomes. Incomplete cases cannot meet minimum evaluable quotas. |
| CR-M08-003 | Pilot plan 1.1 caps DNS and HTTP application response reservations. TLS and total wire traffic are outside that reservation. |
| CR-M08-004 | Per-I/O timeout clamps, post-I/O authorization checks and monotonic deadline shortening. Already-dispatched I/O and OS scheduling limits are documented. |
| CR-M08-005 | Added bounded private DNS values, DNS/proof/peer linkage, scoped redirect facts and T06 supporting evidence, with withheld fields marked unknown. The journal explicitly records T05 as not dispatched. |
| CR-M08-006 | Offline source hash, ICANN rule/identity and IANA prefix comparison reproduces the evidence. Retain decisions accepted within documented maintenance scope. |
| CR-M08-007 | OSV and GitHub reviewed advisory results added. Broader before-release advisory and distribution-rights review remains mandatory. |
| CR-M08-008 | Approval matching checks exact local plan binding. Independent written approval and trustworthy custody remain operator responsibilities. |
| CR-M08-009 | HTTP/HTTPS GET and redirects stay within the approved root-only scope. |
| CR-M08-010 | Reviewer still adjudicates label independence, families and near-duplicate leakage. |
| CR-M08-011 | Strict historical discovery schema rejection and pinned historical replay instructions preserved. |

All corrections accepted within scoped offline engineering; release-specific obligations retained. D02, D03, D06 and D07 and rights/licensing remain blocked. The existing synthetic benchmark is retained. The corrected evaluation and pilot paths do not change discovery's measured processing or worker counts.
## Final acceptance
M08 offline engineering accepted and merged 2026-12-14 within verified offline/synthetic scope. Full M08 validation remains OPEN. D02/D03 independent holdouts, D06 separately authorized actual live verification, D07 paired manual comparison, distribution rights/project license and final release review remain pending. CR-M06-008 OPEN: NASK manifest unverified, production quota mapping empty, no pilot T05 dispatch. No live execution, registry enablement, release, tag, publication or visibility change authorized.
[Acceptance](m08-offline-acceptance.md). Exact HEAD d543f90fc387e9f3d56ddb8bf254186d090087f1; merge 427a460acf737c9aa61fc40da3bbc70d191976c1. 841 tests, 376.47s, 6050/6453 statements. No independent holdout or live execution.
