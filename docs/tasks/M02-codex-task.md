# Codex implementation task — M02 Foundation
Implement only Track A M02 in kamilloo/website-modernization-agent. Base latest main containing approved M02 specification. Create feature/m02-foundation (or use existing task branch if your environment requires; report branch), submit draft PR against main. Do not merge or deploy. Do not create Track B, change visibility or implement M03.

## Read first
- [M02 specification](../planning/milestones/M02-foundation.md)
- [Package architecture](../architecture/package-architecture.md)
- [Data contracts](../specifications/evidence-and-data-contracts.md)
- [S01 importer](../specifications/supply/S01-manual-importer.md)
- [CLI](../specifications/cli-specification.md)
- [Accepted decisions](../decisions/decision-history.md), [FR](../requirements/functional-requirements.md), [NFR](../requirements/non-functional-requirements.md)
- Existing synthetic input/website_groups.example.json.

## Implementation
1. Create installable src-layout Python package, Python 3.12, uv lock, minimal Pydantic runtime and Hatchling build, dev tools. Validate versions/licences and record actual checks. Preserve docs and existing input.
2. Implement typed shared models, enums, UTC validation, JSON round-trip and generic tool result. Implement Tool and WebsiteSource protocols. No concrete T01–T06.
3. Implement S01 grouped JSON, flat JSON and CSV, safe local file handling, row rejections, source provenance and reconciled raw counts. Do not normalize/resolve URLs or drop duplicates.
4. Implement wma CLI and module entry point, atomic JSON persistence and defined exit codes.
5. Add synthetic fixtures, tests mapped to M02-T01–T23, offline guards and CI with least privilege contents:read; pin action versions appropriately and report selections. Dependency setup can access package registries; application/test execution must not access network. Test actual wheel/install and CLI. Do not use real customer data.
6. Update README usage and dependency register with actual versions/results. Keep implementation status pending until review. Record deviations and open issues; do not silently change the approved scope.

## Validation commands
```bash
uv sync --locked
uv run --locked ruff format --check .
uv run --locked ruff check .
uv run --locked mypy src
uv run --locked pytest --cov=website_modernization --cov-report=term-missing
uv run --locked wma --help
uv run --locked wma --version
uv run --locked wma import --input input/website_groups.example.json --output output/import-result.json
```
Verify import artifact counts 2/4/4/3/0 (groups/input/accepted/distinct/rejected), duplicate occurrences 1. Include failure/partial tests. Coverage reported, no invented threshold or skipped checks. CI runs same quality gates and smoke test. Do not fake lockfile, test results or CI status if environment blocks execution.

## PR handover
List changed files, implemented requirements, test mapping and actual command results, coverage, dependency versions/licence evidence, CI link/status if available, example output, deviations, blockers and remaining risks. Explicitly confirm no network/LLM during application execution and no customer data. Request independent review and human acceptance. No main merge or release tag.
