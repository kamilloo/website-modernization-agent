# Codex task — M03 T01 Domain Validator
Repository kamilloo/website-modernization-agent. Base latest main containing M03 specification and accepted M02 (20774ef). Branch feature/m03-domain-validator (or task branch, report actual). Draft PR against main, do not merge. No M04 or later implementation.

## Read first
- [M03 milestone](../planning/milestones/M03-domain-validator.md)
- [T01 detailed specification](../specifications/tools/T01-domain-validator.md)
- [Shared contracts](../specifications/evidence-and-data-contracts.md)
- [CLI specification](../specifications/cli-specification.md)
- [Tool catalogue](../specifications/tool-specification.md)
- [M02 acceptance](../evaluation/m02-acceptance.md)
- [Dependency register](../research/dependency-register.md), FR/NFR, ADR-012.
Inspect existing code/tests/CI before edits.

## Deliverables
1. Evaluate idna/tldextract upstream API, versions, licence and bundled PSL data licence/provenance; record exact selected versions, snapshot hash, offline behavior and lockfile. Use minimal dependencies; avoid unrelated upgrades, explain any unavoidable changes. If provenance/licence cannot be established, report blocker rather than invent.
2. Implement typed ValidatedDomain and DomainValidator using existing ToolRequest, ToolResult, Evidence and protocol. Preserve hostname vs registrable domain and raw accepted inputs; implement rejection reasons, safe redaction, offline PSL and IDNA, explicit status mapping, evidence. Do not redefine M02 invariants.
3. Add independent wma domain TARGET [--output PATH] command and module equivalent; existing import behavior unchanged. Safe JSON output, no secrets in rejection diagnostics. Follow CLI spec including exit codes.
4. Implement M03-T01–T19 fixtures/tests with synthetic inputs; no live checks. Exercise first-call offline PSL with empty/unavailable cache; prove no socket operation, no runtime suffix download. Test dependency failure, sensitive input redaction, malformed authority and IDNA, installed wheel. Preserve M02 96-test baseline and run full suite.
5. Update README, dependency register, tests/CI smoke and traceability. Keep M03 pending acceptance. Document choices/deviations and all unresolved issues.

## Quality gates
```bash
uv sync --locked
uv run --locked ruff format --check .
uv run --locked ruff check .
uv run --locked mypy src
uv run --locked pytest --cov=website_modernization --cov-report=term-missing
uv run --locked wma import --input input/website_groups.example.json --output output/import-result.json
uv run --locked wma domain https://WWW.example.com/oferta --output output/domain-result.json
uv run --locked wma domain example.com
uv run --locked python -m website_modernization domain example.com
```
Build/install wheel in isolated environment as M02; add domain smoke assertions hostname www.example.com, registrable_domain example.com, success/valid, no network. Run CLI invalid/blocked cases expecting exit 3, dependency failure exit 1, argument error exit 2. CI read-only permissions and pinned actions retained. Application/tests offline; dependency resolution/setup can access package registries.

## PR handover
List changed files, dependency and PSL evidence, mapping M03-T01–T19 and FR/NFR, actual tests/coverage/CI link, example ToolResult and CLI output, security limits, deviations, blockers and remaining risks. Do not claim domain registration, operational availability, certificate verification or actual destination safety. No fabricated test/license results. Request independent review and human acceptance; do not merge, mark M03 complete or tag V0.1.
