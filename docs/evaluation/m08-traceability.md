# M08 requirements and scenario traceability

Read with the accepted traceability and finding dispositions in the [M02–M07 acceptance records](m08-implementation.md). The requirements below refer to actual synthetic and offline verification. Live and rights gates are identified separately.

| FR | Verification evidence |
|---|---|
| 001 | M02 importer and CLI fixture suites, M07 group import and installed-wheel smoke |
| 002 | T01 IDNA/PSL tests, M07 occurrence and membership tests, M08-T09/T17 |
| 003 | M03–M06 CLI tests, installed-wheel smoke for T01–T06 |
| 004 | M07 integrated tool-order and dependency trace, M08 no repeated tools after candidate error |
| 005 | M07 failed tool and quota continuation, M08-T14–T17 |
| 006 | T01 canonical, wildcard, exception, private exclusion, corrupted worker and M08 maintenance cases |
| 007 | T02 unit/CLI/transport test suites, resolver denial and query taxonomy |
| 008 | M05 HTTP transport/redirect/artifact tests, M08-T23/T24 |
| 009 | M05 TLS cert/peer/handshake fixtures and installed-wheel smoke |
| 010 | M06 synthetic RDAP and quota tests, live NASK blocked, M08-T26 |
| 011 | M06 offline captures and T06 smoke, independent holdout blocked |
| 012 | M07 per-attempt audit and retained slots, M08-T14–T17 |
| 013 | R01–R08 evidence and replay in M07 and M08 recovery |
| 014 | M07 batch/group contracts, M08 published/failed reconciliation |
| 015 | 36 synthetic M07 qualification cases, independent M08 holdout blocked |
| 016 | M07 artifact hash/tamper tests, M08-T18–T20 compatibility |
| 017–020 | Future scope |

| NFR | Verification evidence |
|---|---|
| 001 | Guarded offline suite, deterministic qualification and no LLM dependency |
| 002 | M04–M06 accepted transport and registry preflight; M08 restricted pilot tests |
| 003 | Actual synthetic network boundary tests, IANA classification review, peer/proof tests |
| 004 | Accepted DNS per-query, HTTP hop/redirect/body limits, tool and batch caps; M08 synthetic measurements |
| 005 | M07 sequential quota tests, M08 pacing and bounds; daily or cross-process registry controls remain outside accepted scope |
| 006 | M05 verification and isolated diagnostic tests; CR-M05-010 remains |
| 007 | Report models and replay pins, explicit discovery 1.2 |
| 008 | Redaction tests, private filesystem modes, release inspection |
| 009 | Locked installation, source-maintenance and advisory inventories, distribution-rights gate open |
| 010 | Existing socket and subprocess guards, installed-wheel dry run; live pilot pending |
| 011 | Recovery and fatal persistence/cancellation tests. Historical automatic resume remains outside accepted scope. |
| 012 | Controlled live and registry policy, positive owner permission needed, outreach outside scope |
| 013 | Evidence-bearing deterministic rules, unknown signals and lack of financial claims, independent accuracy pending |

| M08 test | Evidence / remaining gate |
|---|---|
| T01 | Exact baseline SHAs in implementation report; clean archive verification; lock and source manifest in CI |
| T02 | This mapping and accepted M02–M07 test catalogues |
| T03 | Private freeze/manifest validation and reviewer templates. External adjudication pending. |
| T04 | M06 T06 copied marker and version-regression tests, synthetic scorer check. Independent labels pending. |
| T05 | M07 all-five-outcome qualification fixture, recovery replay. Independent labels pending. |
| T06 | Synthetic scorer denominator regression; manual time measurement blocked |
| T07 | Frozen manifests, bounded local scorer and discrepancy template. Independent run pending. |
| T08 | PSL provenance and licensing review in maintenance report |
| T09 | Retained affected-domain, IDNA, wildcard, exception and private exclusion cases in `test_m08.py` |
| T10 | M03 packaged snapshot missing/corrupt and isolated worker smoke retained |
| T11 | IANA XML hashes, prefix comparison and retained policy rationale |
| T12 | Focused canonical address and boundary fixtures in `test_m08.py`, tested on Python 3.12.16 |
| T13 | Existing IPv4/IPv6 resolver and actual proof/peer/redirect regression tests retained |
| T14 | Transient candidate retry with stable ID and unchanged observations |
| T15 | Permanent construction, serialized oversize and validation failure with candidate outcome preserved |
| T16 | Candidate cancellation and actual storage failure propagate. Initial manifest stays incomplete. |
| T17 | Mixed groups and duplicate references, continuation, published/failed count assertions |
| T18 | Explicit 1.0/1.1 rejection cases and installed CLI compatibility smoke |
| T19 | Accepted configuration pin mismatch, integrity and replay tests plus unsupported schema rejection |
| T20 | Candidate recovery roundtrip, existing report bounds, replay CLI smoke |
| T21 | Nine benchmark trials with synthetic boundaries, real PSL worker and measured counts |
| T22 | Explicit plan/window/scope, dry-run and approval mismatch checks |
| T23 | Out-of-scope redirect/root path denial and alias restriction; accepted preflight address policy |
| T24 | DNS wire fallback counting, 401/403/429, pacing and budget exhaustion |
| T25 | Private synthetic evidence journal and operator reference procedure. Real comparison blocked. |
| T26 | T05 unverified manifest and empty production quota preserve accepted M06/M07 tests |
| T27 | 40 precise version/source/advisory checks and unresolved distribution rights |
| T28 | Private journal and discovery modes, package contents, static repository inspection |
| T29 | Verified Linux/Python scope and safe private storage platform gate |
| T30 | Pinned read-only CI, untouched socket guard, isolated hash-checked install and smoke |
| T31 | CI source/build hashes, artifact RECORD check and operator rollback guide |
| T32 | Draft review only, release and live registry approvals pending |

## Independent M08 review corrections

| Finding | Evidence |
|---|---|
| CR-M08-001 | Verified evaluation artifact/replay pipeline and original-capture, tamper, mismatched source/version and unresolved reference tests |
| CR-M08-002 | Qualified/unknown label and prediction denominator tests, explicit evaluated minimum and separate external mode |
| CR-M08-003 | Pilot schema 1.1 application reserve test and operator byte-bound description |
| CR-M08-004 | Offline expiry across pacing, UDP/TCP DNS, numeric connect, TLS handshake and HTTP read, with forward and backward clock checks |
| CR-M08-005 | Offline private journal checks for suppressed TXT, DNS/proof/peer relationships, connected redirect scope, certificate facts and T06 source/evidence references, with T05 skip recorded |
| CR-M08-006 | Local exact-hash guarded comparison utility, PSL semantics and corrupted source test |
| CR-M08-007 | OSV and GitHub advisory cross-check and outstanding ownership/distribution-rights decision |
| CR-M08-008 | Operator guide records approval custody and external authority responsibility |
| CR-M08-009 | Root-only scope preserved with offline redirect rejection tests |
| CR-M08-010 | Human freeze, independence and family/near-duplicate review retained |
| CR-M08-011 | Discovery 1.0/1.1 rejection retained, documentation supplies pinned historical readers |
