# M08-B-03 offline readiness for independent review

**Status** — Ready for independent review of the proposed ordinary public collection procedure and adapter. Operator approval and any live acquisition are separate. No target traffic, live test, registry request, reference observation or holdout label was generated.

| Measure | Count |
| --- | ---: |
| Screened recruitment candidates | 54 |
| Historical construction inventory websites | 30 |
| Historical domain overlaps and domain-based exclusions | 0 |
| Proposed shared recruitment pool | 54 |
| Independently adjudicated usable D02 captures | 0 |
| Independently adjudicated usable D03 public cases | 0 |
| Minimum overlap needed if both minimums are met from this pool at perfect yield | 16 |

T01 screened exact hostname, apex/www and other registrable-domain identity offline. Additional local development inventory references produced no new overlap. Identity separation does not establish family, template or holdout independence. Those checks, technical strata and qualification outcomes require independent evidence. The private worksheets contain pending process states only. Production identities, candidate rows, hashes, captures, manual observations and labels remain private and Git-ignored.

## Baseline and verification

- Repository baseline `e1fb2bc1b931aa19c0fb283f1c82df39435f14d7`, fetched from the verified standalone repository's `main` and tested in an isolated worktree. No matching local tag. The original workspace and its untracked material were kept out of the worktree. No new dependency or attribution changes. The tracked technology signature license was preserved.
- Linux x86_64, CPython 3.12.16 and the existing lockfile. The test runner uses its socket guard for the test process and its subprocesses. Existing transport fixtures stub sockets or the resolver boundary. No external service was required. Baseline command `PYTHONPATH="$PWD/src" ../.venv/bin/python -m pytest -q -p no:cacheprovider --no-cov` from the worktree passed 949 tests before source edits.
- Offline build initially could not find Hatchling in the first cache. A temporary copy of the pre-existing ED-003 uv cache supplied locked tooling and dependencies. Offline wheel build, isolated hash-checked runtime synchronization and local wheel install succeeded. Installed CLI version and synthetic default-offline preflight passed under the socket audit guard. Coverage reporting and live checks were outside this local verification run.
- Ruff lint and format checks and strict mypy passed. The full guarded suite passed 977 tests, including 28 adapter tests. The focused adapter tests verified approval and no-I/O preflight, DNS/peer and address restrictions, bounded redirects, status stops, DNS/connection/byte/time limits, pacing, single-use intake, no T05 dispatch, strict private modes, persistence errors and native artifact integrity.
- The initial focused run rejected modified T06 file length at the bounded-file check before reaching hash comparison. The tamper fixture was changed to a same-length byte alteration to exercise SHA-256 rejection directly. Both the bounded-file policy and integrity policy remain in the existing scorer.

## Synthetic artifact interoperability

The socket-guarded fixtures executed the actual discovery, HTTP, TLS and technology implementations through the ordinary adapter with an in-memory web transport and controlled synthetic DNS responses. Each dataset path independently passed `evaluation_replay.assess_verified()` and reported verified-artifact provenance. The D02 test feeds the original stored T03 and T06 files with native execution/evidence identities. The D03 test feeds the native UUID run with exact import and final manifest bytes and a case-bound audit UUID. Same-length tamper tests were rejected. These are isolated contract checks, not cohort validation or evidence that the minima were met.

Discovery schema 1.4, rules 1.2, the signature catalogue, confidence policy and tool versions are retained. The whole-implementation digest changes with the adapter. Acquisition and scoring must use the same reviewed revision. The older ED-003 reader predating this patch does not accept the adapter's intentional T05 undispatched form. This patch accepts only the native unverified-policy decision for that skip, without recording a T05 envelope or any reserved registry traffic.

## Decisions for independent review

- Review the [policy traceability matrix](m08-b03-policy-traceability.md) and [ordinary collection procedure](m08-b03-collection-procedure.md), including chosen per-lane and aggregate limits, rights and retention, stop logic and reference transport verification. Merged policy text records a proposed refinement for independent review and owner acceptance. This report does not imply either approval.
- Review shared-cohort allocation, actual family/template leakage checks and sample feasibility under the verified scorer's aggregate byte cap. Approve an independent offline INVALID_TARGET supplement protocol and its separate denominator before assuming the all-five D03 class gate can be met. Keep the 30-case public minimum in the proposal. Generic approved public targets that passed T01 supply no genuine invalid-target input.
- Keep CR-M06-008 and CR-M05-011 open, NASK disabled, D06 separately approved and controlled, and all M08 and V0.1 release gates intact.
