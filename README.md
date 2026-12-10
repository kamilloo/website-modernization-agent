# website-modernization-agent
Website Modernization Intelligence Platform

Evidence-based decision support for Polish SME website modernization. The system investigates; the consultant recommends; the owner decides.

**Status:** v0.1 design baseline (2026-12-07); implementation and live evaluation not started.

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

This is a documentation-only baseline. Example data are synthetic. Do not commit customer data, raw audit artifacts or credentials.

## Proposed successor design
- [Future tool orchestration and proposed evolution (T07–T17)](docs/architecture/future-tool-orchestration.md)

## Approved architecture update — 2026-12-10
- [Decision approvals D01–D09](docs/decisions/decision-history.md) · [Open decisions](docs/decisions/open-decisions.md)
- [Track A / Track B boundaries](docs/architecture/track-boundaries.md) · [Modernization Project Brief](docs/specifications/modernization-project-brief.md)
- [PoC-001 case study and evaluation](docs/case-studies/README.md) · [Reference cases](docs/evaluation/reference-cases.md)
- [Documentation recovery backlog](docs/planning/documentation-recovery.md)

Poland exclusively; English technical documentation, Polish customer-facing outputs. Track A first; Track B separate future repository. V0.1 unchanged. D09 remains open; repository currently public.

## Current milestone — M02
- [M02 specification](docs/planning/milestones/M02-foundation.md)
- [Package architecture](docs/architecture/package-architecture.md) · [S01 importer](docs/specifications/supply/S01-manual-importer.md) · [CLI](docs/specifications/cli-specification.md)
- [Codex implementation task](docs/tasks/M02-codex-task.md)

Specification approved; implementation pending. No T01 or network/AI runtime in M02.
