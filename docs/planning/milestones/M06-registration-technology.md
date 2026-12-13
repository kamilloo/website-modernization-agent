# M06 — T05 registration and T06 technology
Status: TECHNICAL COMPLETE — accepted and merged 2026-12-13 within verified offline scope. Live registry access blocked; M07 next. Track A V0.1, Polish market, English technical docs/CLI.
FR-010/011, T05/T06 FR-003/016, NFR-001–013 as applicable. Preserve accepted ADR-012–015, ADR-019 producer and all review dispositions. ADR-016 accepted offline only; ADR-017/018 and ADR-019 consumer accepted.
Deliverables: M06.1 registry source/terms and dependency evaluation; M06.2 approved registry manifest and production secure RDAP transport; M06.3 typed T05; M06.4 detector/data licence evaluation and pinned signatures; M06.5 typed offline T06 and labelled fixture evaluation; M06.6 CLI, regression/security tests and wheel CI; M06.7 documentation, independent review and human acceptance.
Read [T05](../../specifications/tools/T05-registration-checker.md), [registry security](../../specifications/registry-security.md), [T06](../../specifications/tools/T06-technology-detector.md), [Codex task](../../tasks/M06-codex-task.md).
## Test catalogue
| ID | Scenario |
|---|---|
| M06-T01 | T01 preflight, domain vs hostname, redaction, invalid/blocked/timeout |
| M06-T02 | .pl manifest mapping and unsupported suffix, no arbitrary endpoint |
| M06-T03 | Manifest integrity, terms/quotas gate, no runtime bootstrap |
| M06-T04 | Production numeric dial, peer checks, SNI/Host, TLS trust, no fallback |
| M06-T05 | Private/mixed/incomplete DNS, rebinding, expired single-use proof |
| M06-T06 | Approved redirects fresh authorization including same host |
| M06-T07 | Unapproved host/path/domain, downgrade, query, credentials, encoded separators, loops |
| M06-T08 | Status/header/body/encoding/framing/deadline limits, slow drip |
| M06-T09 | Strict JSON malformed/duplicate/nonfinite/depth/node limits |
| M06-T10 | Matching domain identity, IDNA, object class, mismatch |
| M06-T11 | Registration/expiry/registrar/status/nameserver extraction and missing values |
| M06-T12 | UTC event semantics, conflicting expiry, elapsed expiry still registered |
| M06-T13 | Registry 404 vs generic HTTP 404, no availability inference |
| M06-T14 | 429 Retry-After, 403, 5xx, rate limiter, no retry/circumvention |
| M06-T15 | Personal data redaction, no raw RDAP/links, bounded output |
| M06-T16 | T05 typed invariants, evidence/trust/source versions, failure isolation |
| M06-T17 | T06 bounded input regular file, same-file aliases, strict envelope |
| M06-T18 | Hash/reference/version/identity validation and invalid artifact rejection |
| M06-T19 | Partial T03, missing/omitted/truncated/non-HTML artifacts, skip/unknown |
| M06-T20 | Complete/truncated HTML, encoding/BOM/invalid bytes, no sniffed technology |
| M06-T21 | Signature manifest integrity, licences, deterministic matching, offline first use |
| M06-T22 | CMS/site builder/ecommerce/framework/static generator labelled fixtures |
| M06-T23 | Redacted Server/X-Powered-By, misleading tokens and no unsupported claims |
| M06-T24 | Feature indicators vs actual functional service, no hidden backend absence |
| M06-T25 | Independent signals vs repeats, conflicting versions, heuristic confidence |
| M06-T26 | Multiple artifacts/origins, redirect attribution, no cross-origin confidence |
| M06-T27 | Malicious markup, scripts, external resources/entities, parser/regex limits |
| M06-T28 | Deadline, evidence/output limits, safe locators, no secrets |
| M06-T29 | Typed invariants, observation/inference supporting IDs, reproducibility |
| M06-T30 | Fault injection, earlier results retained, cancellation, no I/O replay |
| M06-T31 | CLI exit mapping, private atomic outputs, no network args T06 |
| M06-T32 | >=40 labelled fixtures and transparent precision/recall/runtime metrics |
| M06-T33 | Actual RDAP production path with synthetic socket/h11/OpenSSL BIO, offline guard |
| M06-T34 | All 535 accepted regressions, isolated installed-wheel T05/T06 smoke, CI |
## Acceptance
- [x] Technical source gate: documented endpoint, pinned manifest and verified fail-closed behavior when conditions unresolved.
- [ ] Operational enablement (separate gate): establish permitted automated use, retention/reuse and quotas; separately review manifest update and obtain human acceptance. CR-M06-008 OPEN.
- [x] Registry-specific transport and redirect gate verified on production path; M05 controls unchanged.
- [x] T05 independent typed registration observations, expiry and unknowns, privacy.
- [x] Detector candidate evaluation, engine/data licences and manifest integrity verified.
- [x] T06 offline artifact consumer, provenance, confidence and unknowns; no secondary requests.
- [x] >=40 labelled fixtures with actual metrics and limitations.
- [x] All 34 scenarios and 535 accepted regression scenarios, Ruff, strict mypy, guarded wheel and CI.
- [x] Independent review and human acceptance; no release.
Preserve CR-M03-005 M07, CR-M03-006 M08, CR-M04-007 limitation, CR-M04-008 M08, scoped CR-M04-009 closure, CR-M05-005 redaction, CR-M05-009 identity-only, CR-M05-010 trust/revocation limitation, CR-M05-011 M08 live evaluation, cross-platform verification. M07 orchestration/qualification/reporting and M08 release remain separate. No migration, financial engine, AI or outreach. Proposed effort 6–12h unmeasured, overlaps V0.1 estimate.
## Acceptance record
[Final review and merge](../../evaluation/m06-acceptance.md). 676 tests, 4011/4233 statements (95%) final CI. Technical gates accepted; operational gate remains unchecked. M06 technical implementation accepted on 2026-12-13 within verified offline scope. Registry-specific transport controls accepted in synthetic socket/h11/OpenSSL BIO tests only. CR-M06-008 remains OPEN: NASK access=unverified, blocked before DNS; automated-use, retention/reuse and quotas unresolved. Separate evidence and human acceptance required before live enablement. No universal SSRF guarantee, live verification or V0.1 release.
