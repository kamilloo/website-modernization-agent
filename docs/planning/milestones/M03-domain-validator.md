# M03 — T01 Domain Validator
Status: COMPLETE — implemented, independently reviewed, human accepted and merged 2026-12-10. Track A, V0.1. M02 accepted; M04 DNS and safe network foundation next. Poland exclusive business scope, not TLD restriction. English engineering docs/CLI.

## Objectives and boundaries
Implement the first independently executable technical tool using accepted M02 ToolRequest, ToolResult and Evidence. Offline syntactic validation and normalized host identity only. No DNS, WHOIS/RDAP, HTTP, TLS/certificate/expiration, registration existence, website accessibility, candidate qualification, batch orchestration, AI, migration or Track B. No guarantee that accepted hostname resolves to a public address: M04+ must validate actual destinations and redirects, including rebinding protection. No automatic rewriting of WebsiteSeed or removal of duplicates in M03.

## Work breakdown
| Task | Deliverable |
|---|---|
| M03.1 | Evaluate and lock idna and tldextract; offline PSL provenance and licence |
| M03.2 | Typed ValidatedDomain and stable validation outcomes |
| M03.3 | DomainValidator implementation and evidence |
| M03.4 | Independent CLI command and private JSON output |
| M03.5 | Synthetic fixtures, regression tests, CI and documentation |

Specification: [T01](../../specifications/tools/T01-domain-validator.md). [Codex task](../../tasks/M03-codex-task.md). Proposed package additions models/domain.py, tools/domain_validator.py, tests/unit/tools/test_domain_validator.py and synthetic fixtures. Reuse M02 protocols and quality gates; no unrelated restructuring.

## Test catalogue
| ID | Scenario |
|---|---|
| M03-T01 | Bare domain and explicit HTTP/HTTPS; case and surrounding spaces |
| M03-T02 | Apex versus www and explicit nested subdomain |
| M03-T03 | Polish multi-label public suffix, non-PL TLD and suffix-only rejection |
| M03-T04 | Polish Unicode IDN and equivalent punycode, invalid IDNA and labels |
| M03-T05 | Trailing root dot; label and total DNS length boundaries |
| M03-T06 | Path/query/fragment handling and normalized origin |
| M03-T07 | Explicit default ports, nondefault/invalid/ambiguous ports |
| M03-T08 | IP literals IPv4/IPv6, alternative numeric forms and malformed hosts |
| M03-T09 | Credentials/userinfo, unsafe schemes, protocol-relative and backslashes |
| M03-T10 | Local/reserved names and unknown public suffix |
| M03-T11 | Embedded controls, whitespace, percent-encoded host, malformed authority |
| M03-T12 | Input length limit, malformed text/request boundary |
| M03-T13 | Offline PSL, private suffix policy, missing/corrupt snapshot or adapter failure |
| M03-T14 | Success/invalid/blocked/failed mapping; evidence type and IDs |
| M03-T15 | Typed result and evidence JSON round-trip, unknowns not false facts |
| M03-T16 | CLI success, rejection, failure, argument codes and private output |
| M03-T17 | No DNS/HTTP/other network calls, including first extraction and no cache |
| M03-T18 | M02 importer regression, seed unchanged, existing CLI behavior |
| M03-T19 | Installed wheel offline execution and expected normalization |

## Acceptance checklist
- [x] Actual locked dependency selections and PSL source/version/hash/licences recorded.
- [x] All T01 rules implemented, typed contract and evidence validated.
- [x] Hostname and registrable domain distinct; raw input preserved in valid/non-sensitive cases.
- [x] Invalid and blocked outcomes do not authorize outbound operations; sensitive inputs redacted in tool result/logs.
- [x] Offline tests cover catalogue and M02 regressions; no network or cache fetch.
- [x] CLI JSON/exit behavior and wheel verification pass.
- [x] Ruff, strict mypy, pytest and GitHub Actions pass; actual test/coverage results reported.
- [x] Independent review and human approval before merge.
Estimated planning effort 2–5h including dependencies, edge cases, CLI/tests/review; unmeasured, overlaps earlier V0.1 estimate (earlier T01-only 1–2h). No release tag or M04 implementation.
## Acceptance record
[Final review and merge evidence](../../evaluation/m03-acceptance.md). 218 tests, 770/774 statements (99%) in correction CI. All eight gates accepted; no independent complete local rerun. CR-M03-005 deferred to M07 benchmark; CR-M03-006 deferred to M08 controlled snapshot update/freshness procedure. Both remain open in milestone register. M04 next; no network foundation implemented yet.
