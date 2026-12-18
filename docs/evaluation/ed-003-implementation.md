# ED-003 implementation evaluation

Historical implementation submission and correction report. Final independent review and owner acceptance completed 2026-12-18; see [scoped acceptance](ed-003-acceptance.md) for verified merge and final dispositions. The dated draft statements below record the submission-time status.

| Revision | Commit |
| --- | --- |
| Approved ED-003 main and exact Stage B reader | `0c456096414a9394751601600404429aaac85695` |
| Accepted ED-002 head and merge | `1abb9c11f9a7999ae197266c3779a9e04eb062df` / `a4321c142b7fe5942cef6cd53236e18c6ee09470` |
| Historical Stage A reader | `c0d4de71a9ecdcc1ba306c538ee14ce2a4382d05` |
| ED-003 implementation and Stage C reader | `28b605d2e765c3d6bbdedeb2a75c5b05d7f9aa56` |

## Implementation and compatibility

The normal path uses the existing HTML parser. Once it identifies a style opening tag, the over-buffer recovery checks bounded regions for the first parser-recognizable closing candidate. Only a definite closing token with optional ASCII whitespace resumes scanning. Skipped raw text contributes a data event and the closing tag contributes its own event. The rest of the capture resumes at the exact source position. A malformed or unclosed style stays partial. Other oversized raw-text and comment constructs keep their existing stop behavior.

Oversized opening tags use offsets into the decoded capture and a conservative grammar with bounded quote and delimiter searches. An affected tag contributes no marker and retains its raw-text and inert transitions. Later visible tags retain their own evidence. Ambiguous boundaries stop scanning. Typed counters and resource codes describe recovery and omissions without storing input snippets.

The parser keeps the 4 KiB feed and 8 KiB unfinished-buffer guard, including the stdlib pending queue. Recovery uses bounded look-ahead and checks the monotonic deadline throughout. It reuses the already decoded capture and avoids allocating a second full copy. The 100,000-event, 128-attribute, 128-character name, 4,096-character marker value, 64 inert levels, 96 distinct matches, four-capture, 2 MiB per artifact, 8 MiB aggregate, 12 MiB input and 1 MiB output ceilings still apply.

T06 tool and detector are 0.1.1 and envelope 1.1. Discovery 1.4 pins the changed tool results and qualification inputs. Rules 1.2, the signature catalogue, confidence policy and qualification predicates retain their existing code and hashes. The pilot plan and evaluation interchange schemas retain their own versions. Their implementation and policy digests include the current package and tool pins. The strict current reader rejects old discovery and T06 versions. Historical reads use their exact compatible checkout. [Compatibility matrix](../specifications/discovery-recovery-compatibility.md) · [T06 contract](../specifications/tools/T06-technology-detector.md).

## Verification and traceability

Linux x86_64, CPython 3.12.16, OpenSSL 3.5.10 and uv 0.13.13. No external services were required.

| Check | Result |
| --- | --- |
| Approved baseline | All 901 tests passed under the socket guard in 154.32 s before implementation. [ED-002 acceptance](ed-002-acceptance.md). |
| ED-003 implementation CI | 916 top-level cases passed in 557.29 s with 6,230/6,652 statements covered (94%). Locked sync, Ruff format/check, strict mypy on 54 files and installed-wheel verification passed. [Exact implementation CI](https://github.com/kamilloo/website-modernization-agent/actions/runs/50284918697/job/155100292221). |
| Baseline case retention | The 25 adapter cases run in a guarded child using the exact ED-002 Git export. Top-level pytest counts their wrapper once. The existing oversized-value case now expects its narrower reason. The ED-002 incomplete-T06 gate uses a long comment instead of a recoverable style, and the historical rejection test now expects discovery 1.3 to be rejected by 1.4. The 46 labelled technology development captures remain in the suite. |
| Isolated wheel | A local guarded hash-required install and the existing import/domain, DNS, HTTP/TLS, T05/T06 and discovery replay smokes passed. The synthetic pilot dry-run reported zero transactions. Local and CI wheel SHA-256 `e90cc1235c62b82ad8b78f1b3cfc3bc4207d526afa28a8d32f9b57dc45427a5f`. |
| Draft head checks | [PR #10 checks](https://github.com/kamilloo/website-modernization-agent/pull/10/checks). |

| ED-003 test group | Evidence | Project trace |
| --- | --- | --- |
| T01 | Existing 46 labelled captures and all 68 previously analyzed BAT-003 artifacts preserve semantic markers. | R1/R2, FR-011/014, NFR-007/008 |
| T02–T04 | Large mixed-case style closes across chunks, nested inert and fake-marker contexts, unclosed style, malformed delimiter and quoted opener, long comments. | R2/R4/R5, FR-011/013/014, NFR-001/004/007/008 |
| T05–T06 | Overlong quoted and unquoted attributes, fake tags and entities, duplicate keys, unsafe self-closes, attribute name and count caps. | R3/R4/R5, FR-011/013/014, NFR-004/007/008 |
| T07–T08 | Exact value and 2 MiB body caps, repeated recovery, event/nesting/match caps, synthetic clock timeout and cancellation, existing invalid digest, encoding and aggregate cases. | R1/R4/R5, FR-003/005/011, NFR-001/004/008/010/011 |
| T09–T10 | Upstream partial source, independent positive findings, deterministic ordinal and origin references, separate origins and curated confidence from existing cases. | R1/R2/R3/R5, FR-011/013–015, NFR-007–009 |
| T11–T12 | Strict old/new pins, atomic private CLI, envelope/output limits, exact historical replay, guarded wheel, synthetic qualification and review precedence, bounded Stage C transfer. | R1/R5/R6, FR-012–016, NFR-001/004/007–011/013 |

## Synthetic parser resources

Three trials per case for each implementation with `tests/offline/ed003_parser_benchmark.py`. Times are medians under `tracemalloc`; peak allocations are the largest traced peak. Input allocation and signature loading occur before tracing.

| Synthetic input | ED-002 time / peak traced bytes | ED-003 time / peak traced bytes | Outcome |
| --- | ---: | ---: | --- |
| Ordinary 32 KiB | 0.244 ms / 9,991 | 0.261 ms / 9,979 | One marker in both |
| Style with later marker, 2 MiB | 0.083 ms / 42,496 | 2.139 ms / 17,337 | One late marker with recovered style |
| Quoted script source with later marker, 2 MiB | 0.057 ms / 41,857 | 6.424 ms / 17,191 | One late marker; full T06 assessment remains partial |
| Unclosed style, 2 MiB | 0.069 ms / 41,991 | 2.034 ms / 17,313 | No marker; explicit ambiguity |

Peak process RSS was 50,448 KiB for ED-002 and 46,204 KiB for ED-003, including interpreter, imports and decoded inputs. ED-002 stopped before scanning the full large cases. The timings measure different amounts of parser work and do not establish end-to-end performance or OS resource guarantees.

## BAT-003 Stage C

The corrected ED-002 adapter reproduced 30/30 historical decisions and all five original candidate publications. Stage B reproduced the accepted A→B results. Stage C used the same manifest-bound T03 capture envelopes and original audit decision time. All 249 original JSON files retained their digests. The 30-case derived ledger was written outside the original run at mode 0600. No new target or registry transactions occurred.

| Stage B → C | Candidate | Review | Scoped negative | Insufficient | Invalid |
| --- | ---: | ---: | ---: | ---: | ---: |
| Candidate | 4 | 1 | 0 | 0 | 0 |
| Review | 0 | 8 | 0 | 0 | 0 |
| Scoped negative | 0 | 0 | 7 | 0 | 0 |
| Insufficient | 0 | 1 | 5 | 4 | 0 |
| Invalid | 0 | 0 | 0 | 0 | 0 |
| **Stage C totals** | **4** | **10** | **12** | **4** | **0** |

| Artifacts | Count |
| --- | ---: |
| Already analyzed; marker evidence identical | 68 |
| Partial → analyzed with completed style recovery | 26 |
| Still partial, oversized attribute omitted | 4 |
| Still partial, non-style raw-text buffer ceiling | 12 |
| **Total** | **110** |

The detector recovered 144 style blocks, including 40 inside captures that stayed partial. It omitted eight oversized values across four captures. Three new form findings yielded three additional form-review rows, including one in an audit that was already under review. One candidate and one insufficient audit became review. The previous candidate's supported opportunity and source evidence remain in its decision. Five of the insufficient audits met the scoped negative coverage gate. Three of the four remaining insufficient audits have T06 coverage blockers, and the fourth has missing HTTP coverage. The rescan added five WordPress findings and updated four existing WordPress findings as later markers added support. No original marker or finding identity was lost. All R01–R08 aggregate states and prior review signals persisted. The A/B/C evaluation times were 0.738 s, 0.759 s and 4.650 s in one guarded rerun, excluding reader startup and Git export.

## Disposition and limitations

ED-001-F02 has a proposed scoped engineering disposition for verified style recovery and continuation after oversized attributes. The remaining coverage limits and private discrepancies await independent review. This 30-case development sample provides no independent accuracy, prevalence or commercial estimate. The original producer commit and independently trusted root digest remain unavailable. Local digests bind the stages to the verified inventory. The parser stays conservative around malformed tokens and oversized non-style raw text. Support and resource observations apply to the tested Linux CPython environment.

ED-002 predicates were preserved byte-for-byte. CR-M06-008 remains open, NASK remains disabled and the production quota mapping remains empty. M08 D02/D03 independent holdouts, D06 separately approved live verification, D07 paired manual timing, licensing and rights, refreshed security/operational review and release approval remain open. No V0.1 release, tag, deployment, outreach or merge is part of this draft. [Draft PR #10](https://github.com/kamilloo/website-modernization-agent/pull/10).

## Independent review corrections on PR #10

Reviewed draft head `56085acb254f3e8b98798bd6e043b640df8ea95f`. Correction commit `67cec604ab8a3a594e9e55a0e4f6142735f5b2ab`. The dispositions below are submitted for independent review. The qualification predicates, rules 1.2, signature catalogue, confidence policy and existing tool and discovery version pins retain their reviewed values.

| Finding | Disposition and regression evidence |
| --- | --- |
| CR-ED003-001 | Addressed. At the final feed boundary the parser drains the already bounded pending queue through its ordinary incremental path. It checks budget and unfinished style state before EOF can consume unparsed input and checks style state again after EOF. The same drain applies to truncated captures so fully observed markers can survive, with coverage remaining partial. The 4 KiB feed and 8 KiB unfinished-buffer ceilings still apply. Sixteen typed T06 cases cover bounded and oversized final style tags, later form evidence and exact ordinals, malformed closes, incomplete quoted openings and closes, finalized and truncated captures, and the unchanged unfinished-buffer guard. |
| CR-ED003-002 | Addressed. The revision check now includes the caller-supplied Stage C adapter path in Git cleanliness checks and requires the explicit path to be tracked. Tests use an actual Git repository and cover clean committed, staged, unstaged, untracked and ignored untracked versions of the adapter. Historical A/B still executes from the same pinned commits. |
| CR-ED003-003 | Addressed. The comparison rejects missing assessments and analyzed-to-incomplete transitions, including empty marker sets. Every historical marker keeps its original source facts and tag ordinal, including markers in formerly partial artifacts. Findings must retain all prior signatures and versions. The existing policy accounts for a confidence decrease caused by newly observed conflicting versions, which the adapter reports separately. Other decreases fail reconciliation. Negative tests cover coverage, locator, finding support and unexplained confidence losses, with positive tests for additive evidence and version conflicts. |

### Correction verification

| Check | Result |
| --- | --- |
| Reviewed baseline | `56085acb254f3e8b98798bd6e043b640df8ea95f` passed 916 top-level cases with 94% coverage and the installed-wheel and pilot checks. [Reviewed baseline CI](https://github.com/kamilloo/website-modernization-agent/actions/runs/50312234546). |
| Local corrected regression | The socket-guarded full suite passed 949 top-level cases in 153.59 s, including the 33 new cases. The 25 historical ED-002 adapter cases run in a guarded pinned child suite, counted once by the top-level runner. All 901 accepted baseline scenarios remain in the verification scope. |
| Locked environment and isolated wheel | Offline locked sync, Ruff format/check and strict mypy on 54 files passed. Hash-required wheel installation and import/domain, DNS, HTTP/TLS, T05/T06 and discovery replay smoke checks passed. The synthetic pilot dry-run used zero transactions. Corrected wheel SHA-256 `9a00d91e4e3f787b39ad525147aee560e8bec75d0573afff20cb29578851a4ca`. |
| CI on the correction commit and final draft head | [Correction workflow](https://github.com/kamilloo/website-modernization-agent/actions/runs/50322171392) · [Draft PR #10 checks](https://github.com/kamilloo/website-modernization-agent/pull/10/checks). |

A fresh guarded three-trial parser measurement of the corrected implementation gave median elapsed time and peak traced allocations of 0.274 ms / 9,979 bytes for ordinary input, 2.163 ms / 17,337 bytes for the 2 MiB closed style, 6.383 ms / 17,191 bytes for the 2 MiB quoted attribute, and 2.033 ms / 17,313 bytes for the 2 MiB unclosed style. Peak process RSS for this run was 46,628 KiB. Measurement scope and comparative limitations are as described above.

### Corrected BAT-003 replay

The guarded rerun on `67cec604ab8a3a594e9e55a0e4f6142735f5b2ab` reproduced every reported Stage A/B and Stage C aggregate above, including the outcome matrix, 26 recovered captures, 16 still partial captures and all findings changes. All 68 previously analyzed captures retained their analyzed state. The stricter checks preserved every historical marker locator, signature and version support and all supported prior candidate and review evidence. All 249 original file digests matched before and after the replay. The 30-case private ledger is stored in protected, Git-ignored local storage outside the original run. Stage A/B/C evaluation took 0.749 s, 0.790 s and 4.419 s in this run, excluding reader startup and Git export. No new target or registry transactions occurred.

Independent discrepancy adjudication and final owner acceptance remain pending. The historical producer SHA and an independently trusted manifest digest remain unavailable. The comparison establishes local custody and preservation on this development cohort. CR-M06-008, the disabled NASK access and empty production quota mapping, all M08 independent and operational blockers, licensing and V0.1 release restrictions retain their recorded dispositions.
