# M02 — Shared data contracts and manual website importer
Status: COMPLETE — specification approved, implemented, independently reviewed, human accepted and merged 2026-12-10. Track A, V0.1. M01 complete; M03 T01 next. Poland only; English technical documentation/CLI, Polish customer-facing reports later.

## Scope and work breakdown
| Task | Deliverable | Acceptance |
|---|---|---|
| M02.1 | Installable Python package, uv environment and lock | Clean locked install, wma entry point |
| M02.2 | Shared Pydantic contracts | Typed JSON round-trip, timezone and enum validation |
| M02.3 | Tool and source protocols | Independently testable, no agent SDK |
| M02.4 | S01 local JSON/CSV importer | Preserve raw rows/groups, reject malformed rows, provenance and counts |
| M02.5 | CLI | Help/version/import, explicit output and exit codes |
| M02.6 | Tests and CI | Offline application tests, format/lint/type checks and smoke test |

Detailed specifications: [package architecture](../../architecture/package-architecture.md), [data contracts](../../specifications/evidence-and-data-contracts.md), [S01](../../specifications/supply/S01-manual-importer.md), [CLI](../../specifications/cli-specification.md). [Codex task](../../tasks/M02-codex-task.md).

No T01–T17 implementation, DNS/HTTP/other network requests, automated suppliers, LLM, financial scoring, qualification, dashboard, database, migration, Track B, customer credentials or production changes. T01 owns technical validation/canonical identity; M02 does not normalize URLs or deduplicate audited hosts.

## Test catalogue
| ID | Scenario |
|---|---|
| M02-T01 | Valid WebsiteSeed |
| M02-T02 | Missing required field |
| M02-T03 | Optional unknowns |
| M02-T04 | Reject naive timestamps, normalize aware times to UTC |
| M02-T05 | Evidence enums and unknown values |
| M02-T06 | Generic ToolResult typed JSON round-trip |
| M02-T07 | Tool status distinct from website condition |
| M02-T08 | Structured ToolError |
| M02-T09 | Valid grouped JSON and flat JSON seeds |
| M02-T10 | Valid CSV |
| M02-T11 | Empty file and explicit empty groups |
| M02-T12 | Malformed JSON/root and mixed valid/invalid records |
| M02-T13 | Missing required CSV columns |
| M02-T14 | Empty/non-string website |
| M02-T15 | Exact duplicates retained and counted |
| M02-T16 | Cross-group membership; distinct www, schemes, case retained |
| M02-T17 | Polish UTF-8 characters and optional BOM |
| M02-T18 | Missing file |
| M02-T19 | JSON output and provenance/count reconciliation |
| M02-T20 | CLI exit codes 0/1/2/3 |
| M02-T21 | End-to-end CLI with committed synthetic example |
| M02-T22 | Output failure, no input overwrite or false success |
| M02-T23 | No network calls during application/tests |

Traceability: FR-001 delivered; FR-002 raw records/memberships only (T01 normalization later); FR-003 interface only; FR-016 initial source IDs/timestamps/schema; NFR-001/007/008/009/010/011/013 applicable. Network policy implementation deferred M04; no network operations here.

## Effort assumption
Package 0.5–1h; models 1–2h; interfaces 0.5–1h; importer 1–2h; CLI 0.5–1h; tests/CI 1–2h; review/docs 0.5–1h. Total 5–10h, unmeasured, overlaps earlier V0.1 estimate, not additive. No new budget commitment.

## Definition of done
- [x] Installable package and resolved lockfile; dependency provenance/licence review recorded.
- [x] Typed shared models and protocols implemented.
- [x] JSON and CSV importer works; original input, source provenance and memberships preserved.
- [x] Invalid records structured; duplicates retained, raw counts reconciled.
- [x] CLI import and JSON persistence work, failure codes correct.
- [x] Unit/integration tests cover catalogue; no application network or LLM calls.
- [x] Formatting, lint, strict type checking, tests, smoke and GitHub Actions pass.
- [x] Technical README updated with actual commands and limitations.
- [x] Independent PR review and human acceptance before merge.
All gates accepted for M02. [Final review, CI evidence and merge record](../../evaluation/m02-acceptance.md). 96 tests, 100% statement coverage (419/419) in correction CI; no independent local rerun. M03 not implemented.
