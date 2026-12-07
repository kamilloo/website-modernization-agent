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
| ADR-012 | Proposed | tldextract + idna | Extraction is not validation; offline PSL snapshot |
| ADR-013 | Proposed | dnspython | Preserve DNS failure distinctions |
| ADR-014 | Proposed | Python HTTPX + safe transport | No Go runtime initially; SSRF validation mandatory |
| ADR-015 | Proposed | ssl/socket + cryptography | Basic certificate assessment; SSLyze deferred |
| ADR-016 | Proposed | RDAP-first, NASK for .pl | Registry quotas, caching and optional WHOIS fallback |
| ADR-017 | Proposed | Evaluate offline technology detector | wappalyzer-pure candidate, original signatures fallback |
| ADR-018 | Proposed | Track code and data licenses separately | Block incompatible distribution |
| ADR-019 | Proposed | Reuse bounded HTTP artifacts | No duplicate fetching in T06 |
| ADR-020 | Proposed | Independent frameworks for comparisons | Compare against fixtures, not assume reference is truth |
| ADR-021 | Accepted direction | Hide external library details from workflows | Replaceable adapters where justified |
| ADR-022 | Accepted direction | Sequential group/website/tool loops initially | Selective rules and AI later; candidate does not stop loop |
| ADR-023 | Proposed | Separate audit, qualification and financial assessment | Technical candidate is not verified financial opportunity |
| ADR-024 | Proposed | Keep all audit outcomes | Avoid selection bias; distinguish unknown from no opportunity |
| ADR-025 | Proposed | Public repo contains synthetic examples only | Customer records and original pilot document retained privately |

Review triggers: first implementation, dependency/licence changes, security test failure, source restrictions, evidence quality failure, measured business performance. Record superseding decisions rather than silently rewriting accepted history.
