# website-modernization-agent
Website Modernization Intelligence Platform

Evidence-based decision support for Polish SME website modernization. The system investigates; the consultant recommends; the owner decides.

**Status** — M01–M07 technically complete; M08 offline engineering accepted and merged 2026-12-14. Full M08 validation and V0.1 release remain open; live NASK access blocked (CR-M06-008). [M07 acceptance](docs/evaluation/m07-acceptance.md) · [M08 offline acceptance](docs/evaluation/m08-offline-acceptance.md).

## Documentation
- [Project baseline](docs/baseline/project-baseline-v0.1.md)
- [Architecture and diagrams](docs/architecture/system-architecture.md)
- [Architecture decision records](docs/decisions/architecture-decision-records.md)
- [Functional requirements](docs/requirements/functional-requirements.md) · [Non-functional requirements](docs/requirements/non-functional-requirements.md) · [Use cases](docs/requirements/use-cases.md)
- [T01–T06 specification](docs/specifications/tool-specification.md) · [Data contracts](docs/specifications/evidence-and-data-contracts.md)
- [Website supply research](docs/research/website-supply-sources.md) · [Tool research](docs/research/github-tool-evaluation.md) · [Dependencies](docs/research/dependency-register.md)
- [Evaluation plan](docs/evaluation/evaluation-plan.md) · [Risks](docs/risk-register.md)
- [Evolution roadmap](docs/planning/evolution-roadmap.md) · [Milestones](docs/planning/milestones.md) · [MVP plan](docs/planning/mvp-plan.md)

First use case: sequentially audit groups of websites with six independently executable tools, qualify potential candidates using evidence-backed rules, and emit individual and batch reports. No LLM required.

Example data are synthetic. Keep customer data, raw audit artifacts and credentials out of Git.

## Proposed successor design
- [Future tool orchestration and proposed evolution (T07–T17)](docs/architecture/future-tool-orchestration.md)

## Approved architecture update — 2026-12-10
- [Decision approvals D01–D09](docs/decisions/decision-history.md) · [Open decisions](docs/decisions/open-decisions.md)
- [Track A / Track B boundaries](docs/architecture/track-boundaries.md) · [Modernization Project Brief](docs/specifications/modernization-project-brief.md)
- [PoC-001 case study and evaluation](docs/case-studies/README.md) · [Reference cases](docs/evaluation/reference-cases.md)
- [Documentation recovery backlog](docs/planning/documentation-recovery.md)

Poland exclusively; English technical documentation, Polish customer-facing outputs. Track A first; Track B separate future repository. V0.1 unchanged. D09 remains open; repository currently public.

## Completed milestone — M02
- [M02 specification](docs/planning/milestones/M02-foundation.md)
- [Package architecture](docs/architecture/package-architecture.md) · [S01 importer](docs/specifications/supply/S01-manual-importer.md) · [CLI](docs/specifications/cli-specification.md)
- [Codex implementation task](docs/tasks/M02-codex-task.md)

M02 provides shared data contracts and S01 local imports. The importer runs entirely offline.

### Run locally

Install uv and use the repository's Python 3.12 baseline.

```bash
uv sync --locked
uv run --locked wma --help
uv run --locked wma --version
uv run --locked wma import --input input/website_groups.example.json --output output/import-result.json
uv run --locked python -m website_modernization --help
```

The example imports two groups and four records with three distinct raw targets, one duplicate occurrence and zero rejections. Accepted targets retain their original spelling and group membership. The JSON contains a run ID, UTC timestamps, and a JSON path or starting CSV line for each record. Keep the original file alongside the result if you need to trace those locations later.

Grouped and flat JSON and CSV accept UTF-8 with an optional BOM. CSV requires `group_id`, `group_name` and `website` headers. The importer accepts local regular files up to 5 MiB, at most 10,000 website records and at most 10,000 JSON group envelopes. CSV uses Python's default field limit of 131,072 characters. An invalid or conflicting group with an empty website array fails the import because there are no rows to reject. Explicit non-PL country metadata produces a scope-review warning.

The CLI writes UTF-8 JSON by atomic replacement. Keep import artifacts private. Git ignores the `output/` directory.

| Exit code | Meaning |
| --- | --- |
| 0 | Success, including explicit empty input collections |
| 1 | Fatal read, parse or persistence failure |
| 2 | Invalid CLI arguments |
| 3 | Partial import with structured row rejections and a saved result |

### Validate

```bash
uv run --locked ruff format --check .
uv run --locked ruff check .
uv run --locked mypy src
uv run --locked pytest --cov=website_modernization --cov-report=term-missing
```

The tests and CI cover M02-T01 through M02-T23 and M03-T01 through M03-T19 and M04-T01 through M04-T25 with synthetic data. CI installs the lock, runs these checks and verifies a wheel installed into a separate environment.

## Domain validation — M03

```bash
uv run --locked wma domain https://WWW.example.com/oferta --output output/domain-result.json
uv run --locked wma domain example.com
uv run --locked python -m website_modernization domain example.com
```

The first example returns hostname `www.example.com`, registrable domain `example.com`, and origin `https://www.example.com`. Bare domains default to HTTPS unless they use explicit port 80. The validator uses IDNA and a locked snapshot of the ICANN Public Suffix List offline. Private PSL entries are excluded, so `tenant.blogspot.com` has registrable domain `blogspot.com`.

Without `--output`, stdout contains the full ToolResult JSON, including the original accepted target and its path, query and fragment. With `--output`, the CLI writes private JSON atomically and prints status, validity and the output path. Use this option for targets that contain private URL components. Rejected targets with potentially sensitive content are replaced by `[redacted]`.

| Exit code | Domain command outcome |
| --- | --- |
| 0 | Target passed syntax and policy checks |
| 1 | Timeout, dependency, internal or output failure |
| 2 | Invalid CLI arguments or invalid tool request |
| 3 | Target rejected with a typed result |

The CLI uses policy and configuration version `1.0` with a ten-second validation budget. Validation runs without DNS, HTTP, TLS, registration or AI calls. A syntactically valid hostname can resolve to a nonpublic or changing address. Any future network tool must independently check the actual destination and each redirect.

[T01 milestone](docs/planning/milestones/M03-domain-validator.md) · [T01 detailed specification](docs/specifications/tools/T01-domain-validator.md) · [Implementation and test traceability](docs/evaluation/m03-implementation.md).
CR-M03-005 closed measured M07 scope; CR-M03-006 closed scoped M08 maintenance review. Periodic maintenance mandatory.

## DNS inventory — M04

```bash
uv run --locked wma dns --help
uv run --locked wma dns example.com --resolver "$APPROVED_RESOLVER_IP" --allow-network --output output/dns-result.json
```

Set `APPROVED_RESOLVER_IP` to the canonical numeric address of a globally routable recursive resolver you operate or explicitly approve. The second command sends DNS queries to that resolver on port 53. `python -m website_modernization dns` supports the same arguments. T02 runs T01 offline first and uses the resulting canonical hostname to build a fixed query plan. T02 contacts the configured resolver only. Each query has up to five seconds, including any TCP fallback, within the default 60-second total budget. Set `--timeout` to a positive number of seconds up to 120.

With `--output`, the CLI writes private JSON atomically and prints status, counts and the output path. Without it, stdout is the full private ToolResult JSON, including retained DNS records. Keep either artifact private. An applicable negative SOA is required to complete an empty NOERROR reply as NODATA. Referrals and inconclusive empty replies leave the inventory incomplete. Explicit NXDOMAIN records a negative observation from the configured resolver.

| Exit code | DNS command outcome |
| --- | --- |
| 0 | All planned observations completed |
| 1 | Execution failed, timed out or the artifact could not be written |
| 2 | Invalid CLI arguments or tool request |
| 3 | Partial inventory or execution blocked by policy |

DNS inventory records are observations. HTTP and TLS establish fresh destination authorization through the configured resolver for every target connection.

[Milestone specification](docs/planning/milestones/M04-dns-network-foundation.md) · [T02 DNS](docs/specifications/tools/T02-dns-checker.md) · [Safe network foundation](docs/specifications/network-security.md) · [Implementation and test traceability](docs/evaluation/m04-implementation.md).

## Commercial planning — WMS
[Website Modernization Service campaign](docs/commercial/README.md): planned Polish customer-facing landing page at wms.kamilpietka.dev, independent of technical milestones. Named marketing case study requires customer permission; implementation repository decision deferred.

## HTTP and certificate assessment — M05

```bash
uv run --locked wma http example.com --resolver RESOLVER_IP --allow-network --output output/http.json
uv run --locked wma tls example.com --resolver RESOLVER_IP --allow-network --output output/tls.json
```

Replace `RESOLVER_IP` with the numeric address of your operator-configured recursive resolver. Without a resolver or explicit opt-in the commands return a blocked result (exit 3). The default overall timeout is 60 seconds for HTTP and 30 seconds for TLS. Use `--timeout SECONDS` for a budget up to 120 seconds. Output is JSON on stdout by default. Use `--output PATH` for atomic private file output. Exit 0 means the assessment completed, 3 means partial or blocked, 1 means failed or timed out, and 2 means invalid arguments.

HTTP starts at the roots of the apex and www hosts or stays on an explicit subdomain. It observes HTTP/1.1 status and redirects and captures up to 2 MiB of identity-encoded HTML per final response. JSON may contain untrusted HTML or certificate data. Keep it private and treat artifact bytes as data. TLS verifies the original hostname against the pinned CA bundle, then gathers certificate and negotiation details. After certificate-verification failure, a separate diagnostic connection can observe the leaf certificate without sending application data. Use `--no-diagnostic` to skip that connection.

[Implementation and verification](docs/evaluation/m05-implementation.md) · [Synthetic results](docs/evaluation/m05-web-examples.jsonl) · [Transport specification](docs/specifications/http-tls-transport.md) · [CLI specification](docs/specifications/cli-specification.md). CR-M04-009 closed on 2026-12-11 within verified M05 production transport-path scope (synthetic socket boundary, real h11 parsing and OpenSSL memory-BIO handshakes). Not universal SSRF certification or live network verification. Registry-specific endpoint and redirect policy remains mandatory M06.

## M06 — accepted offline technical implementation
[Milestone](docs/planning/milestones/M06-registration-technology.md) · [T05](docs/specifications/tools/T05-registration-checker.md) · [Registry security](docs/specifications/registry-security.md) · [T06](docs/specifications/tools/T06-technology-detector.md) · [Codex task](docs/tasks/M06-codex-task.md). Accepted within verified offline scope; live registry enablement pending.

### Registration and technology

```bash
uv run wma registration example.pl --resolver 9.9.9.9 --allow-network
uv run wma technology --input output/http-result.json --output output/technology-result.json
```

Registration uses the registrable domain from T01. The shipped .pl mapping returns `registry_access_unverified` before DNS until NASK automated access and reuse conditions are verified. Other suffixes return `unsupported_registry`. A registry-reported result describes the observation at lookup time. Availability for purchase is outside its scope.

Technology analyzes a previously saved private `wma http` result offline. Findings cite the final origin and retained artifact. Confidence is heuristic and unknown means insufficient supported evidence. Both commands accept `--timeout` and `--output`. The defaults are 30 seconds for registration and 15 seconds for technology. Exit codes are 0 for success, 3 for partial/blocked/skipped, 1 for failed/timeout/persistence and 2 for invalid arguments.

[M06 evaluation and limitations](docs/evaluation/m06-implementation.md) · [Synthetic ToolResult examples](docs/evaluation/m06-tool-examples.jsonl).

## Sequential candidate discovery — M07 accepted

```bash
uv run wma discover --input input/website_groups.example.json --output-dir output/discovery
```

Discovery runs offline by default. It imports grouped or flat JSON or CSV, validates each eligible occurrence and retains its group membership. It writes one private run directory, including decisions for invalid, unresolved, duplicate and out-of-scope occurrences. For eligible ordinary public read-only assessment, individual website-owner authorization is not a project prerequisite; the operator must explicitly supply both `--allow-network` and `--resolver IP` and follow the [public website assessment policy](docs/specifications/public-website-assessment-policy.md). The shipped NASK mapping remains unverified and blocks registry access before DNS.

Use a new or empty operator-owned output directory. Reports are private and may reference sensitive source URLs and HTTP captures stored within the run. The defaults are 180 seconds per website and 1800 seconds per batch. Only a `CANDIDATE` decision produces a candidate report. The batch also retains review, negative and insufficient-data outcomes.

[CLI and exit codes](docs/specifications/cli-specification.md) · [UC-001 workflow](docs/specifications/workflows/UC-001-sequential-candidate-discovery.md) · [Evaluation and review status](docs/evaluation/m07-implementation.md).
M07 accepted and merged on 2026-12-13 within verified offline/synthetic technical scope. CR-M03-005 closed within measured six-host duplicate-heavy synthetic benchmark scope; retain the PSL worker and integrity checks. CR-M06-009 closed within verified single-run registry coordination scope; no cross-process/daily enforcement guarantee. CR-M06-008 remains OPEN: NASK access=unverified, production quota mapping empty, blocked before DNS. No live authorization or V0.1 release.

## M08 — offline engineering accepted; validation open
Prepared validation and release readiness: [milestone](docs/planning/milestones/M08-validation-release-readiness.md), [evaluation protocol](docs/evaluation/m08-independent-evaluation.md), [Codex task](docs/tasks/M08-codex-task.md). Offline implementation accepted; independent evaluation, actual permitted pilot, rights and release decisions pending. No live pilot, NASK enablement or release authorized.

## Experience-driven development — ED-001 to ED-003
[Investigation and scoped acceptance](docs/evaluation/ed-001-acceptance.md) · [ED-002 acceptance](docs/evaluation/ed-002-acceptance.md) · [ED-003 acceptance](docs/evaluation/ed-003-acceptance.md) · [Development roadmap and task links](docs/planning/experience-driven-development.md) · [Offline comparative protocol](docs/evaluation/bat-003-comparative-protocol.md). ED-002 and ED-003 accepted and merged 2026-12-18 within reviewed offline/synthetic scopes. Exploratory coverage findings inform development; full M08 validation and release remain open. No live verification or NASK access authorized.
