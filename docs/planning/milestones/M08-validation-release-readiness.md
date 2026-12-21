# M08 — V0.1 validation and release readiness
OFFLINE ENGINEERING ACCEPTED 2026-12-14; full validation OPEN. Baseline M01–M07 accepted within recorded scopes; [M07 acceptance](../../evaluation/m07-acceptance.md). Track A, Poland-only market, deterministic UC-001. No release or live registry enablement authorized. M08 is readiness work, not authorization to publish or operate unrestricted.
## Deliverables
1. Freeze accepted baseline, trace FR-001–016/NFR-001–013 and existing test scenarios; independent evaluation protocol and datasets.
2. CR-M03-006 controlled PSL maintenance and CR-M04-008 special-purpose address policy maintenance.
3. CR-M07-007 candidate construction recovery and report invariants; compatibility policy.
4. Offline evaluation and broader unique-host performance benchmark; manual comparison.
5. Controlled live verification harness and operator protocol; separately approved execution only.
6. Dependency, license, privacy, packaging, security and release candidate readiness evidence.
7. Independent review, explicit human decision on technical readiness; separate decisions on live operations and release.
Read [evaluation protocol](../../evaluation/m08-independent-evaluation.md), [live policy](../../specifications/controlled-live-verification.md), [maintenance](../../specifications/security-maintenance.md), [recovery and compatibility](../../specifications/discovery-recovery-compatibility.md), [release gates](../../specifications/v0.1-release-readiness.md), [Codex task](../../tasks/M08-codex-task.md).
## Verification catalogue
| ID | Scenario |
|---|---|
| M08-T01 | Exact baseline, lock, versions, provenance, all 772 prior regression scenarios |
| M08-T02 | FR/NFR and M02–M07 test traceability with explicit gaps |
| M08-T03 | Independent label freeze, dataset split, conflict/unknown adjudication and no leakage |
| M08-T04 | T06 holdout evaluation, misleading/copied markers, origin, version uncertainty |
| M08-T05 | UC-001 holdout, all five outcomes, unknowns, evidence and review precedence |
| M08-T06 | Core factual comparisons and coverage denominators, manual timed baseline |
| M08-T07 | Independent evaluation reproducibility and discrepancy ledger |
| M08-T08 | PSL upstream provenance, license and exact hash, no runtime retrieval |
| M08-T09 | PSL changes, IDN, wildcard/exception, ICANN/private boundary and old identity replay |
| M08-T10 | PSL corrupted/missing snapshot and environment/cache/network guard |
| M08-T11 | IANA IPv4/IPv6 source comparison, special-purpose changes and retained stricter denials |
| M08-T12 | Address boundary fixtures and Python classification differences, mapped/scoped/translation |
| M08-T13 | Resolver and destination policy actual path regressions, proof/peer/redirect checks |
| M08-T14 | Candidate pure construction transient exception recovery, no repeated tools |
| M08-T15 | Permanent candidate construction/size failure, explicit degraded publication, reconciled counts and replay |
| M08-T16 | Cancellation and actual storage failure stop further outbound work, incomplete manifest |
| M08-T17 | Mixed groups/duplicates and candidate recovery, next website continues |
| M08-T18 | Historical 1.0 rejection, accepted 1.1 fixture replay or explicit supported-version rejection |
| M08-T19 | Changed PSL/IP/rules/tool pin mismatch, tamper, unsupported schema, no silent migration |
| M08-T20 | Current schema roundtrip, complete report bounds, CLI/API stability and offline replay |
| M08-T21 | Unique-host 10/30/100 benchmark, duplicate-heavy baseline, timing/resource/limit evidence |
| M08-T22 | Live plan validation, explicit authorization record, exact scope and resolver, default no sockets |
| M08-T23 | Out-of-scope redirect/alias destination blocked before connection, no private destination |
| M08-T24 | Request budget, elapsed budget, pacing, stop on denial/429 and cancellation |
| M08-T25 | Real network comparison procedure and safe evidence recording (offline fixtures in CI) |
| M08-T26 | T05 unverified manifest and empty production quota remain; no live RDAP |
| M08-T27 | Dependency/advisory/license inventory, package rights and unresolved gates |
| M08-T28 | Privacy, private output, secret scanning and synthetic public examples |
| M08-T29 | Linux supported environment, unsupported platforms safe failure/documentation |
| M08-T30 | Locked checks, offline guard, wheel build, isolated hash-checked installation |
| M08-T31 | Release candidate identity, artifact manifest, reproducible inputs, rollback instructions |
| M08-T32 | No tag/publish/deploy/registry enablement in task; explicit independent release decision |
## Acceptance (all initially unchecked)
- [x] Baseline and complete traceability, regression and installed-wheel checks pass.
- [ ] Independently labelled T06 and qualification holdouts frozen and evaluated; gaps and discrepancies reviewed.
- [ ] Core factual/coverage metrics, manual comparison and broader benchmark reported honestly.
- [x] PSL maintenance reviewed and tested; CR-M03-006 disposition supported.
- [x] IP policy maintenance reviewed and tested; CR-M04-008 disposition supported.
- [x] Candidate recovery and replay verified; CR-M07-007 residual disposition supported.
- [x] Compatibility and supported platform policy verified.
- [x] Live verification protocol tested offline; blocked actual execution explicitly recorded.
- [ ] Actual permitted live verification and independent review; CR-M05-011 remains OPEN.
- [ ] Dependency/security/license/privacy and release candidate evidence reviewed; unresolved mandatory gates block release recommendation.
- [x] Independent human technical acceptance at exact revision; separate release authorization still required.
M08 may deliver offline readiness while live/rights/holdout gates remain open; do not mark full validation complete if mandatory evidence absent. Do not waive gates silently. No calendar or effort commitment. Preserve all earlier scope limitations and closed-scope findings.
## Scoped acceptance
M08 offline engineering accepted and merged 2026-12-14 within verified offline/synthetic scope. Full M08 validation remains OPEN. D02/D03 independent holdouts, D06 separately authorized actual live verification, D07 paired manual comparison, distribution rights/project license and final release review remain pending. CR-M06-008 OPEN: NASK manifest unverified, production quota mapping empty, no pilot T05 dispatch. No live execution, registry enablement, release, tag, publication or visibility change authorized.
[Acceptance record](../../evaluation/m08-offline-acceptance.md). Seven of ten original gates met within offline scope (live protocol only); actual live verification now tracked separately. Independent holdout, factual/manual evaluation and distribution-rights/release readiness gates remain unchecked. 841 tests, 94% statements exact-head CI. All eleven dispositions and four scoped closures in acceptance record.

## Public-source dataset policy refinement (proposed)
D02/D03 may recruit eligible public observations without individual website-owner letters or outreach, with independently recorded source/access basis, rights, privacy and provenance. [Public website assessment policy](../../specifications/public-website-assessment-policy.md). D06 remains a separate project-approved exact-plan engineering pilot; no expansion of its five-host limits or change to the existing harness. All validation and release gates remain open.

## M08-B-04 purpose-based retention acceptance

The project owner accepted [PR #15](https://github.com/kamilloo/website-modernization-agent/pull/15), merged on 2026-12-21 at `5b2202d3f8b2871e59a9ef62c8835697ee5e9c7d`. The [final independent review](https://github.com/kamilloo/website-modernization-agent/pull/15#pullrequestreview-6438630713) covered correction head `1bb76714b8cc2d1a45431557e6d72f9c1472f117` within the offline and synthetic scope. [Exact-head CI](https://github.com/kamilloo/website-modernization-agent/actions/runs/50773187718) passed.

- **CR-M08RET-001 resolved.** Subsequent guided scoring requires a current, eligible private decision bound to the approved schedule and scoring artifacts. Missing, invalid, excluded or overdue decisions deny reuse. Renewal preserves the sealed evidence and any binding deletion deadline. Initial scoring is single-use within the active approved attempt.
- **CR-M08RET-002 resolved.** Exact-scope review shows both intervals when both apply. The schedule derives from the approved plans and the binding deletion deadline takes precedence over renewal.

The [guided activation procedure](../../evaluation/m08-guided-procedure.md#activation-after-independent-acceptance) uses the PR #15 merge as the source revision anchor. The separate activation review covers the runtime switch and pins. The guided workflow retains scope approval, reference findings and discrepancy review with the same operator. The initial private batch uses a 365-day review interval and requires a fresh exact-batch decision during its validity window.

All M08 validation blockers, CR-M06-008, CR-M05-011, disabled NASK and registry calls, private evidence controls, separate D06 approval and V0.1 restrictions remain in force.

## M08-B-04 DNS-only alias acceptance

The project owner accepted the guided DNS-only alias change within its offline and synthetic scope. GitHub records the merge of PR #17 on 2026-12-21 at `57c71f04ea656b5402017b3bd2dfe7088e78a374`. The final independent review found no blockers at `63c4d1c90e34f1b49e35a335781a3e8ed442db74` and recorded passing CI for that revision. [Merged PR](https://github.com/kamilloo/website-modernization-agent/pull/17) · [Final independent review](https://github.com/kamilloo/website-modernization-agent/pull/17#pullrequestreview-6443652880) · [CI run](https://github.com/kamilloo/website-modernization-agent/actions/runs/50824051363)

The accepted change binds case-specific DNS-only aliases to both lane plans for `A`, `AAAA` and `CNAME`, with the existing outbound questions, web origins, redirects, TLS identity checks and batch-wide stop rule preserved. The packaged runtime and policy pins still match the accepted retention activation. A second three-case proposal was prepared offline with an eight-hour window and a 365-day retention review interval. Its execution ledgers are empty. The first pilot and its consumed approval remain in private custody. The new proposal requires its own exact-scope operator decision. [DNS-only alias scope and verification](../../evaluation/m08-b04-dns-only-aliases.md)

Full M08 validation remains open. All M08 blockers, including CR-M06-008 and CR-M05-011, remain open. NASK access and registry calls remain disabled. Separate D06 approval, private evidence and retention controls, and V0.1 release restrictions remain in force.

The project owner accepted the second pilot investigation within its verified offline scope. The second reference lane passed the DNS-only alias check and later timed out during HTTPS setup on another approved origin. Its saved records cannot distinguish TCP connect from TLS handshake. Case-local continuation is a separate change for independent review. [Second-pilot investigation](../../evaluation/m08-b04-second-pilot-investigation.md) · [Continuation specification](../../evaluation/m08-b04-case-local-continuation.md)
