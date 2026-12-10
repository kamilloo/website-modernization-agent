# Codex task — M04 T02 DNS Checker and safe network foundation
Repository kamilloo/website-modernization-agent; base latest main with M04 specification and accepted M03 (d111d76). Branch feature/m04-dns-network-foundation or actual task branch, report name. Draft PR against main, do not merge.

## Read first
- [M04 milestone](../planning/milestones/M04-dns-network-foundation.md)
- [T02 specification](../specifications/tools/T02-dns-checker.md)
- [Safe network foundation](../specifications/network-security.md)
- [Shared contracts](../specifications/evidence-and-data-contracts.md), [CLI](../specifications/cli-specification.md)
- [FR](../requirements/functional-requirements.md), [NFR](../requirements/non-functional-requirements.md), ADR-013, [dependencies](../research/dependency-register.md)
- [M03 acceptance](../evaluation/m03-acceptance.md), T01 source and regression tests.

## Deliverables
1. Evaluate dnspython upstream API/version/licence/security advisories and lock; retain existing dependencies unless unavoidable and explained. Record actual verification, no fabricated claims.
2. Implement reusable versioned network policy, monotonic budgets, explicit trusted resolver configuration, fail-closed IP classification, resolution proof and injected pinned dial/peer-check primitive. No HTTP/TLS implementation. Test actual selected numeric dial arguments and peer mismatch, mixed unsafe answers, rebinding and redirect revalidation contracts. Do not claim integrated SSRF protection before M05.
3. Implement typed DNSRequest/DNSRecord/DNSQueryResult/DNSResult, strict cross-field/count invariants, T01 preflight consuming budget, deterministic query plan, dnspython adapter with explicit numeric resolver/absolute IN queries and bounded UDP/TCP fallback, stable outcome/evidence mapping, independent failures. Preserve negative answers vs unknown, raw DNS records private. No target connections, no OS fallback, no uncontrolled DNS endpoints or retries.
4. Implement wma dns TARGET --resolver IP --allow-network [--output PATH] [--timeout SECONDS], module equivalent; safe private atomic JSON, explicit opt-in, existing import/domain CLI unchanged. No live DNS in CI or routine implementation tests. Use injectable resolver fixture for CLI and isolated wheel verification; do not add a production bypass/test flag or silently select a fake resolver in production.
5. Implement M04-T01–T25 tests and all 218 M02/M03 regression cases. Exercise actual adapter with mocked transport and offline socket guard, deterministic deadlines, malicious inputs, malformed DNS responses, bounds, pinned numeric dial and peer check. Use only synthetic records. No direct target requests or live customer data. Optional permitted live verification is separately operator-controlled, not part of acceptance.
6. Update README, dependency register, architecture and implementation evaluation report, CI smoke and traceability. Keep M04 pending independent review/human acceptance; preserve CR-M03-005 and CR-M03-006.

## Quality gates
uv sync --locked; uv run --locked ruff format --check .; uv run --locked ruff check .; uv run --locked mypy src; uv run --locked pytest --cov=website_modernization --cov-report=term-missing. Preserve all existing M02/M03 CLI and wheel smoke. Add wma dns --help and an offline rejected/no-opt-in smoke; assert exit 3 and no network. Run DNS success/partial/timeout/failure through installed wheel via injected synthetic adapter from outside source tree under socket guard. Build and hash-check isolated runtime wheel installation as M03. CI permissions read-only, pinned actions, no external network during execution/tests (setup may access registries).

## PR handover
List changed files, requirement/test mapping, actual versions/licences/lock, actual CI logs/test counts/coverage, synthetic successful and partial DNS ToolResult, resolver policy, record/byte/time limits, status/exit semantics, destination proof and peer-check test evidence, residual security limits and deviations/blockers. Confirm no target connections, live customer data, AI, HTTP/TLS/registration, batch orchestration or Track B. No merge, M04 complete marking or V0.1 release. M05 actual HTTP/TLS transport integration with Host/SNI, trust and redirects remains mandatory.
