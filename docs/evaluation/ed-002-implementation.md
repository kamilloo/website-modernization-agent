# ED-002 implementation evaluation

Draft for independent review and separate owner acceptance.

## Revisions and scope

| Item | Exact revision or pin |
| --- | --- |
| Approved PR #8 base and BAT-003 historical reader | `c0d4de71a9ecdcc1ba306c538ee14ce2a4382d05` |
| Accepted M08 merge | `427a460acf737c9aa61fc40da3bbc70d191976c1` |
| ED-002 implementation and BAT-003 comparative evaluator | `caf6f8efb7a92632a8511e346786eeafd7c91bb4` |
| Historical discovery / rules | 1.2 / 1.1, SHA-256 `f99e01a0deda02d7ff98316c69ea4075f67e12eab3cd61aaf2e8a76d3b32349e` |
| ED-002 discovery / rules | 1.3 / 1.2, SHA-256 `3c9fbde134a96f796693948fb0b22e3ab6995fe5ac23613dcf33c6870fc5dc3b` |

Verified on Linux x86_64, CPython 3.12.16, OpenSSL 3.5.10 and uv 0.13.13 using the existing lockfile. Package 0.1.0 is a development build. Project licensing and distribution rights remain open. No services were required. [M08 scoped acceptance](m08-offline-acceptance.md) · [Compatibility matrix](../specifications/discovery-recovery-compatibility.md).

## Verification

| Check | Result |
| --- | --- |
| Exact baseline | Clean export from the approved SHA. Locked dependency cache, Ruff format/check, strict mypy on 53 files, development wheel build and CLI startup passed. Guarded installed-wheel synthetic DNS, HTTP/TLS, T05/T06, discovery and pilot dry-run passed. Guarded pytest passed 841 cases in 324.46 s, with 93% coverage for the exported baseline source. |
| ED-002 locked environment and statics | Offline `uv sync --locked`, Ruff format/check and strict `mypy src` passed. |
| ED-002 regression | Guarded full suite passed 873 cases in 433.75 s (all 841 baseline cases plus the first 32 ED-002 cases), with 94% total coverage and 94% qualification module coverage. The exact implementation commit then passed all 34 focused ED-002 cases in 33.84 s, including the two added after the full run collected its tests. The exact implementation commit collects 875 cases. |
| Isolated wheel | Offline build, package inventory check, hash-required runtime dependency sync and hash-required wheel installation passed. Wheel SHA-256 `3e365fd476104c00809bd63eeb78450d39c04ebe0ae8f3416e82e74435a7aef1`. |
| Installed smoke and pilot | CLI import/domain, DNS and web synthetic fixtures, T05/T06 and discovery smoke including historical schema rejection, candidate/report replay and synthetic pilot dry-run passed. Pilot reported one synthetic website and zero transactions. |
| GitHub Actions | See the [implementation workflow](https://github.com/kamilloo/website-modernization-agent/actions/runs/50268230615) and the current head checks on [draft PR #9](https://github.com/kamilloo/website-modernization-agent/pull/9). |

The guarded coverage launcher supplies `os.uname().nodename` for pytest-cov's own hostname lookup. The baseline invocation without that launcher stopped at the socket audit hook before running tests. The baseline coverage process also discovered the editable working tree and reported 64% over both source trees. Filtering to the baseline export gave 93%. The retry preserved the repository guard and used its `sitecustomize.py` for the process and inherited Python subprocesses. The pre-existing 841 cases retain their expectations. The packaging test now requires `rules-v1.2.json`; the shared synthetic certificate fixture accepts optional additional SANs for the new tests.

## Requirements and regression traceability

| ED-002 requirement | Regression evidence | Project trace |
| --- | --- | --- |
| R1 Exact audit and origin plan | T02 both apex/www directions, T05 external siblings and singleton, T13 exact hostname dedup and disabled network | FR-008/009, FR-012/013; NFR-001–004 |
| R2 Linked verified completion | T01–T07 direct, multi-hop, missing status/trust, unverified intermediate and terminal HTTPS, invalid order, duplicate references and tampered summary | FR-008/009, FR-013/014; NFR-001–006, NFR-008 |
| R3 Candidate scope and evidence | T01–T08 same-host and canonical nonmatch, plain cross-host unknown, direct and followed plain HTTP candidates, explicit certificate rejection | FR-012/014/015; NFR-005–008 |
| R4 Final gate and precedence | T01–T04, T08, T10–T11 and T13 incomplete inventories, invalid terminal status, review over supported match, registry treatment, disabled rules and T06 coverage | FR-012/014–016; NFR-005–008, NFR-010–013 |
| R5 Terminal review attribution | T05–T10 actual terminal host/status, external attribution, preserved same-host and downgrade/conflict review | FR-013–016; NFR-005–008 |
| R6 Deterministic replay and compatibility | T12–T13 exact pins, explicit historical rejection, strict evidence, replay and report reconciliation; installed-wheel replay and BAT stage A historical replay | FR-012–016; NFR-001–008, NFR-010–013 |

Synthetic fixtures exercise engineering behavior. FR-001–016 baseline regression remains in scope.

## BAT-003 stages A and B

The pinned historical reader validated the 30 original audits and reconciled all five candidate publications. All 249 JSON files had identical digests before and after the comparison. The exact raw input digest and original tool artifact identities, lengths and hashes were verified. The imported source run declares Linux CPython 3.12.16. Its producer commit and independently trusted root manifest digest were unavailable. Both stages ran under the socket audit guard with zero new transactions or registry reservations.

| Stage A → B | Candidate | Review | Scoped negative | Insufficient | Invalid |
| --- | ---: | ---: | ---: | ---: | ---: |
| Candidate | 5 | 0 | 0 | 0 | 0 |
| Review | 0 | 8 | 0 | 0 | 0 |
| Scoped negative | 0 | 0 | 2 | 0 | 0 |
| Insufficient | 0 | 0 | 5 | 10 | 0 |
| Invalid | 0 | 0 | 0 | 0 | 0 |
| **Stage B totals** | **5** | **8** | **7** | **10** | **0** |

All 14 originally insufficient audits with complete web inventories received in-plan canonical credit. Five met the full negative gate. The other nine still had a T06 coverage blocker. The audit with timed-out probes remained insufficient despite credit for a separate completed probe. R03 changed from unknown to affirmative nonmatch in 19 audits overall, and the scoped `redirect_outcome_unresolved` count fell from 27 to 4. All six R03 matches, four R01 matches and four R02 matches kept their source evidence. All other aggregate rule states stayed the same. Nine form-review rows and two downgrade-review rows were retained. R05 direct-response unknown rows stayed at 32 and no new terminal 5xx review occurred in this sample. Synthetic T09 covers the new R05 rule.

The same T06 results covered 110 artifacts in both stages, 68 analyzed and 42 partial. There was no rescan or new feature or technology detection. Stage A replay took 0.76 s and Stage B took 1.70 s in one local run. These are elapsed measurements of different work and do not establish comparative performance.

The comparison adapter uses the pinned reader to stream locally verified source envelopes to the current reader. Stage B constructs a distinct derived config and deterministic analysis IDs. It rechecks tool bytes and links, matches retained opportunity facts and writes a private discrepancy ledger using original artifact references. Only these aggregates are published. To reproduce, run `evaluations/compare_ed002.py --historical-run PRIVATE_RUN` with the approved historical source on `PYTHONPATH`, piping into the same script with the ED-002 source on `PYTHONPATH` and `--source-input PRIVATE_INPUT --ledger PRIVATE_LEDGER --revision IMPLEMENTATION_SHA`. Put the corresponding `tests/offline` on both paths for the inherited socket guard and keep stderr and the ledger local.

## Review and disposition

The implementation adopts strict current-reader rejection and exact historical replay. Terminal 5xx reports preserve direct same-host evidence and use planned-path status evidence for the cross-host reason. An observed terminal status remains eligible for review when its body capture is incomplete. Verified positive completion still requires a complete probe. Candidate counts reflect qualification and remain separate from publication.

Independent review of the rule/pin design and private discrepancy ledger is pending. BAT-003 stage C and ED-003 were outside this implementation. The comparison is exploratory regression evidence and provides no independent accuracy, prevalence, persistence or commercial claims. M08 D02/D03 independent holdouts, D06 separately approved live pilot, D07 paired manual timing, licensing and rights, renewed security/advisory review and release approval remain open. CR-M05-011, CR-M06-011/012 and CR-M07-009 retain their recorded open dispositions. CR-M06-008 remains open, NASK access stays unverified and disabled, and the production quota mapping remains empty. No V0.1 release, tag or merge is part of this draft. [BAT-003 protocol](bat-003-comparative-protocol.md) · [ED-001 acceptance](ed-001-acceptance.md).
