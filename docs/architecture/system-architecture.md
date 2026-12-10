# System architecture

Status: v0.1 design baseline, not an implemented system.

## Logical architecture and successor boundaries
```mermaid
flowchart TD
  A["External sources: CSV, OSM, Overture, existing aggregators"] --> B["UC-000: import, normalize, deduplicate, group"]
  B --> C["UC-001: sequential orchestrator"]
  C --> T1["T01 Domain validator"]
  T1 --> T2["T02 DNS"]
  T2 --> T3["T03 HTTP"]
  T3 --> T4["T04 TLS"]
  T4 --> T5["T05 Registration"]
  T5 --> T6["T06 Technology"]
  T3 --> H["Bounded HTTP artifact"]
  H --> T6
  T2 -.-> N["Shared network policy"]
  N -.-> T3
  N -.-> T4
  N -.-> T5
  T1 --> E["Typed evidence and results"]
  T2 --> E
  T3 --> E
  T4 --> E
  T5 --> E
  T6 --> E
  E --> R["Audit report"]
  R --> Q["Deterministic qualification"]
  Q --> P["Candidate and batch reports"]
  P -. future .-> F["UC-002: verified costs, scenarios, ROI"]
  F -. future .-> M["UC-003: alternatives and recommendation"]
  M --> U["Consultant review / owner decision"]
```

Arrows between tools represent execution order, not unconditional data dependencies. T04/T05 may proceed after HTTP failure; T06 consumes T03 artifact only. Security applies to every network operation including DNS and registry redirects. Independent tools expose typed execute(request) interfaces; external APIs stay behind adapters. No agent in v0.1.

## Batch control flow
```mermaid
flowchart TD
  S([Start]) --> L[Load and validate groups]
  L --> G{Next group?}
  G -- No --> B[Write batch report]
  B --> Z([End])
  G -- Yes --> W{Next website?}
  W -- No --> G
  W -- Yes --> A[Audit T01 through T06 in order]
  A --> R[Persist audit or structured failure]
  R --> Q{Qualification outcome}
  Q -- Candidate --> C[Register candidate and evidence]
  Q -- Other --> O[Record review, negative, unknown or invalid]
  C --> W
  O --> W
```
Normalize and deduplicate by audited target identity, not merely registrable domain; preserve group membership and distinct relevant hostnames. Cache repeat lookups, not assumptions. Invalid targets skip network tools. Independent failures do not abort the batch; failed writes are visible and resumable.

## Deployment
Local Python CLI, JSON files, pytest and CI. Proposed Python 3.12+, uv lock, Ruff, optional mypy. No customer-facing deployment. SQLite, Streamlit, browser rendering, agents and production migration deferred. Public repository contains synthetic fixtures only. Future advisor reads evidence rather than holding privileged infrastructure credentials.

## Future selective orchestration
See [future tool orchestration and proposed evolution](future-tool-orchestration.md) for the progressive assessment workflow, branching decisions and successor tool catalogue. This is outside the V0.1 delivery boundary.

## Accepted repository boundary refinement
[Track boundaries](track-boundaries.md) supersede earlier single-repository assumptions for execution. Track A UC-000–003 is active; approved project brief is the handover to deferred Track B. The V0.1 diagram and scope remain unchanged. Production operations are outside Track A.
