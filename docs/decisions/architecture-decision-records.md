# Architecture decision records (ADRs)

2026-12-07. Accepted direction means agreement in discussion, not proof of implementation. Proposed selections require review and validation.

| ID | Status | Decision / context | Consequence / alternative |
|---|---|---|---|
| ADR-001 | Accepted direction | Deterministic tools before agents | Establish baseline; defer autonomous orchestration |
| ADR-002 | Accepted direction | One reusable platform repo; separate customer sites | Shared contracts; no repository per agent |
| ADR-003 | Proposed | Pydantic typed data contracts | Schema validation; avoid untyped dictionaries at boundaries |
| ADR-004 | Accepted direction | Field-level evidence, provenance, uncertainty | Observed/reported/inferred/assumed/unknown distinguished |
| ADR-005 | Accepted direction | Read-only public assessment | No privileged operations or credential collection |
| ADR-006 | Proposed | CLI-first | No dashboard dependency; test independently |
| ADR-007 | Proposed | JSON before database | Simple storage; SQLite when history/concurrency justify it |
| ADR-008 | Accepted direction | Evaluation from first tool | Controlled fixtures plus manual ground truth |
| ADR-009 | Accepted direction | Framework-independent business logic | Future SDK integration without rewriting tools |
| ADR-010 | Accepted direction | Consultant recommends; owner decides | No automatic customer decisions or cutover |
| ADR-011 | Accepted direction | Reuse existing aggregators | Build import/normalization, not national database |
| ADR-012 | Accepted for M03 | tldextract + idna | Offline pinned ICANN PSL, strict validation, isolated extraction; see M03 acceptance |
| ADR-013 | Accepted for M04 | dnspython | Explicit resolver, typed DNS failure distinctions, bounded queries; see M04 acceptance |
| ADR-014 | Accepted for M05 | Python HTTPX + safe transport | No Go runtime initially; SSRF validation mandatory |
| ADR-015 | Accepted for M05 | ssl/socket + cryptography | Basic certificate assessment; SSLyze deferred |
| ADR-016 | Accepted offline M06 | RDAP-first, NASK .pl adapter | Live access blocked; quotas and terms unresolved; no automatic WHOIS fallback |
| ADR-017 | Accepted M06 | Offline CPython HTMLParser and original signatures | No third-party corpus; comparative performance unmeasured |
| ADR-018 | Accepted M06 | Track code and data licenses separately | Original catalogue MIT notice only; no incompatible fingerprint distribution |
| ADR-019 | Producer accepted M05; consumer accepted M06 | Reuse bounded HTTP artifacts | No duplicate fetching in T06 |
| ADR-020 | Proposed | Independent frameworks for comparisons | Compare against fixtures, not assume reference is truth |
| ADR-021 | Accepted direction | Hide external library details from workflows | Replaceable adapters where justified |
| ADR-022 | Accepted M07 | Sequential group/website/tool loops initially | Selective rules and AI later; candidate does not stop loop |
| ADR-023 | Accepted M07 (audit/qualification; finance future) | Separate audit, qualification and financial assessment | Technical candidate is not verified financial opportunity |
| ADR-024 | Accepted M07 | Keep all audit outcomes | Avoid selection bias; distinguish unknown from no opportunity |
| ADR-025 | Proposed | Public repo contains synthetic examples only | Customer records and original pilot document retained privately |

Review triggers: first implementation, dependency/licence changes, security test failure, source restrictions, evidence quality failure, measured business performance. Record superseding decisions rather than silently rewriting accepted history.

## 2026-12-10 additions and refinements
| ID | Status | Decision / context | Consequence |
|---|---|---|---|
| ADR-026 | Accepted | Poland exclusive target market | No foreign market expansion |
| ADR-027 | Accepted | Polish customer-facing outputs; English technical docs (D08) | Locale boundary |
| ADR-028 | Proposed | PLN financial calculation default | Confirm detailed VAT and currency policy |
| ADR-029 | Proposed | Prefer Polish registers and PKD | Source validation required |
| ADR-030 | Proposed | Reuse international libraries within Polish scope | No foreign market requirement |
| ADR-031 | Accepted for PoC-001 | Publish named case study (D06) | Not blanket permission for future clients |
| ADR-032 | Accepted | Separate decision support and execution (D02); refines ADR-002 | One repository per coherent system |
| ADR-033 | Proposed | Pilot reference case EC-001 | Historical/live evidence separate |
| ADR-034 | Proposed | Distinguish human orchestration from autonomous agents | No unsupported autonomy claims |
| ADR-035 | Accepted | Reuse Codex for future execution (D04) | No runtime requirement for Track A |
| ADR-036–038 | Proposed | Reuse checks, verified recovery, preserve failed operations | Detailed execution gates pending |
| ADR-039 | Accepted | Track A first (D01) | Track B deferred |
| ADR-040 | Accepted | Separate Track B repository later (D02) | No creation now |
| ADR-041 | Accepted | Versioned project brief (D05) | Exact schema proposed |
| ADR-042–044 | Proposed | Independent releases, shared tools, privilege isolation | Implementation details pending |

D03 preserves V0.1; D07 approves documentation recovery. ADR-025 refined by D06: named PoC-001 approved, other customer records remain protected; private archive location not verified. D09 open: visibility remains public. See [decision history](decision-history.md) for precise approvals.
M03 acceptance: [review and deferred findings](../evaluation/m03-acceptance.md). No change to ADRs governing later network tools.
M04 accepted shared policy, resolution proofs and peer-check primitives; ADR-014/015 later actual HTTP/TLS implementation remains pending. [Acceptance and mandatory security gate](../evaluation/m04-acceptance.md).

### M05 implementation candidate for ADR-014/015/019

ADR-014 uses the public HTTPX custom transport interface with an h11 parser and an application-owned socket boundary. This keeps pooling and parser defaults outside the production path while preserving a library-based HTTP implementation. ADR-015 uses CPython SSL for the verified and diagnostic sessions, pinned certifi for trust and cryptography for leaf metadata. ADR-019 retains a separately typed and bounded private HTML artifact. These selections were accepted on 2026-12-11 for M05; T06 artifact consumption remains pending. [Dependency feasibility](../research/dependency-register.md#m05-httptls-feasibility-and-dependency-verification) · [M05 report](../evaluation/m05-implementation.md).
[M05 acceptance](../evaluation/m05-acceptance.md). CR-M04-009 closed within verified M05 production transport-path scope; synthetic socket I/O with real h11 and OpenSSL BIO processing, not live verification or universal SSRF certification. M06 registry-specific endpoint/redirect policy remains mandatory. Technology header value redaction accepted; T06 presence only.
## M06 acceptance — 2026-12-13
ADR-016 offline adapter accepted; operational enablement remains blocked (CR-M06-008). ADR-017/018 accepted M06 selections, ADR-019 offline consumer accepted. [Acceptance](../evaluation/m06-acceptance.md). M07 quota coordination and resolver/hop provenance mandatory; preserve earlier decisions.
## M07 acceptance
M07 accepted within verified offline/synthetic scope; [acceptance](../evaluation/m07-acceptance.md). CR-M03-005 closed measured scope; CR-M06-009 closed run-local scope; CR-M06-008 OPEN, live NASK access blocked before DNS. M08 next. Preserve all earlier findings, candidate-construction refinement CR-M07-007, independent holdout and broader unique-host performance evaluation, compatibility policy and operational restrictions.
ADR-025 privacy restriction preserved.
