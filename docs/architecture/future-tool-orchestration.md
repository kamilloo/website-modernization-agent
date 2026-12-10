# Future tool orchestration and proposed evolution

Status: proposed successor design, 2026-12-07. V0.1 remains a deterministic sequential T01–T06 audit of website groups. This document does not expand the MVP, approve any dependency, or claim implementation or measured results.

## 1. Complete capability catalogue

| Group | IDs | Responsibility | Priority |
|---|---|---|---|
| A — Infrastructure | T01–T06 | Initial technical screening | P0 |
| B — Website analysis | T07–T12 | Detailed assessment | P1 |
| C — Preservation | T13–T14 | Authorized migration preparation | P2 |
| D — Financial and commercial | T15–T17 | Costs, ROI, prioritization | P1/P2 |
| Supply | S01–S10 | Import and enrichment from existing sources | P0–P3 |

17 assessment/business tools and 10 supply tools are proposed reusable capabilities, not 27 independent agents. T01–T06 specifications remain in [tool specification](../specifications/tool-specification.md); supply adapters are in [website supply research](../research/website-supply-sources.md).

## 2. Extended tools and reuse candidates

All technologies below are proposed research candidates, not evaluated selections.

| ID | Tool | Input and responsibility | Output | Candidate implementation | Priority |
|---|---|---|---|---|---|
| T07 | Website Crawler | Seed URL, scope, crawl budget | Pages, links, status codes, structure | HTTPX, [Scrapy](https://github.com/scrapy/scrapy), [Crawlee Python](https://github.com/apify/crawlee-python) | P1 |
| T08 | Content Analyzer | Stored HTML/crawl artifacts | Text, headings, forms, content inventory | Beautiful Soup, [Trafilatura](https://github.com/adbar/trafilatura) | P1 |
| T09 | Screenshot Capture | Approved public URL, viewport | Desktop/mobile screenshot and metadata | [Playwright Python](https://github.com/microsoft/playwright-python) | P1 |
| T10 | Performance Checker | URL, controlled device/network profile | Lab metrics, bottlenecks, execution conditions | [Lighthouse](https://github.com/GoogleChrome/lighthouse) | P1 |
| T11 | Accessibility Checker | Rendered page, selected rule set | Detectable accessibility findings | [axe-core](https://github.com/dequelabs/axe-core), Lighthouse | P1 |
| T12 | SEO Checker | HTML, headers and crawl artifacts | Metadata, canonical/indexing signals, broken links | Beautiful Soup, [SEOnaut](https://github.com/StJudeWasHere/seonaut) | P1 |
| T13 | Asset Inventory | Collected pages and authorized scope | Images, fonts, scripts, stylesheets, external resources | Beautiful Soup, HTTPX, Scrapy, Playwright | P2 |
| T14 | Website Preservation | Authorized URL scope and inventory | Public snapshot, checksums, preservation manifest and gaps | HTTPX, Playwright, [ArchiveBox](https://github.com/ArchiveBox/ArchiveBox), [Browsertrix Crawler](https://github.com/webrecorder/browsertrix-crawler) | P2 |
| T15 | Cost Calculator | Current/alternative costs with source and VAT basis | Comparable annual recurring expenditure and exclusions | Python Decimal, Pydantic | P1 |
| T16 | ROI Calculator | Migration fee, recurring savings, horizon | Payback, cumulative savings and scenario assumptions | Python Decimal | P1 |
| T17 | Opportunity Scoring | Evidence, confirmed costs, customer requirements and versioned rules | Separate need, feasibility, commercial attractiveness and confidence assessments | Configurable deterministic rules | P2 |

T07/T09/T10/T11/T14 browser or network execution must enforce destination policy across navigation, redirects and subresources, crawl budgets and permission/retention restrictions. T08/T12/T13 reuse artifacts where possible. T10 lab observations are not field measurements. Automated T11 findings are not certification of accessibility compliance. T14 public snapshot is not a full hosting backup. T15/T16 cannot invent actual costs; unknowns remain unknown. T17 is a later richer scoring capability, not a dependency of the simple V0.1 candidate evaluator.

## 3. Progressive selective orchestration

Rather than execute all 17 tools on every website, use progressively deeper assessment only when justified. Preserve the group and website loops; qualification is a decision inside each iteration, not a termination condition.

```mermaid
flowchart TD
  S["UC-000: S01–S10 supply adapters"] --> G["Load normalized groups"]
  G --> W{"Next website?"}
  W -- No --> B["Write batch discovery report"]
  W -- Yes --> A["T01–T06: initial screening"]
  A --> Q{"Evidence-based qualification"}
  Q -- Candidate --> D["T07–T12: selective detailed assessment"]
  Q -- Requires review / insufficient data --> R["Record uncertainty; targeted review if justified"]
  R --> W
  Q -- Not qualified / invalid --> N["Record negative or rejected outcome"]
  N --> W
  D --> P["Persist candidate report"]
  P --> W
  P -. "Separate follow-up" .-> C["Consultant and owner: confirm costs and requirements"]
  C --> F["UC-002: T15–T17 financial assessment and scoring"]
  F --> M["UC-003: modernization alternatives and recommendation"]
  M --> O{"Owner approves?"}
  O -- No / deferred --> X["Record decision; no infrastructure changes"]
  O -- Yes --> Y["Separate authorized migration project"]
  Y --> H["T13–T14: inventory and preservation"]
  H --> V{"Verified recovery and dependencies?"}
  V -- No --> J["Resolve gaps; block cutover"]
  V -- Yes --> K["Staging, acceptance, explicit cutover approval, rollback and verification"]
```

The discovery batch does not wait for customer consultation. Candidate follow-up is separate from the batch loop. Uncertain outcomes are not treated as negative results and may justify controlled additional investigation. Each tool produces evidence, status and provenance; every selection/skip records its reason, prerequisites and rule/policy version. Mandatory safety and migration gates cannot be overridden by a score or agent. Preservation may also be separately authorized earlier where content loss is imminent; never perform destructive changes before verified recovery.

## 4. Evolution of orchestration

| Version | Proposed orchestration approach | Progression gate |
|---|---|---|
| V0.1 | Fixed sequential T01–T06, deterministic candidate condition, all outcomes recorded | Reliable reference baseline |
| V0.2 | Evaluate rule-based selective execution and single-agent interpretation on the same tools | Evidence completeness maintained; measurable improvement |
| V0.3 | Selective tool calling, extended technical assessment and financial advisor capabilities | Validated decisions, bounded requests, grounded outputs |
| V0.4 | Hybrid deterministic workflow and AI reasoning; human-reviewed UC-003 | Useful consultant recommendations with explicit uncertainty |
| V0.5 | Specialized multi-agent experiments | Demonstrated incremental benefit over single agent |
| V0.6 | Supervisor-led orchestration experiment | Better reliability, quality or cost than simpler design |
| V1.0 | Evaluated decision-support platform | Commercial and operational validation |

Tool extensions and supply adapters evolve independently of the AI architecture. T15/T16 may be prioritized before T07–T14 when verified financial data are available; numbering does not prescribe delivery order. T13/T14 are not prerequisites for initial sales qualification. A supervisor is optional, not a mandatory product feature.

## 5. Evaluation and next research

Review candidate GitHub implementations for T07–T14 using the same build-versus-reuse criteria as T01–T06: licence of code/data, maintenance, integration, artifact reuse, network control, security, evidence attribution, testability and performance. Prefer lightweight deterministic business logic for T15–T17. Compare fixed sequential screening against selective rules and agents on the same frozen evaluation cases; measure candidate precision/recall, evidence completeness, missed opportunities, runtime, network requests, API cost and reviewer effort. No empirical tests, library installations or licence validation have been completed for these successor tools.

See [evolution roadmap](../planning/evolution-roadmap.md), [MVP plan](../planning/mvp-plan.md), [evaluation plan](../evaluation/evaluation-plan.md) and [risk register](../risk-register.md).

## Accepted track separation (2026-12-10)
The diagram represents an umbrella lifecycle, not a single executable repository. The approved project brief and human authorization separate Track A from deferred Track B. T13–T14 ownership proposed for Track B; assessment tool reuse via stable interfaces. See [track boundaries](track-boundaries.md).
