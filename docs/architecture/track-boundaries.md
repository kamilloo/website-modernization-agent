# System boundaries and repository strategy
Accepted D01–D05, 2026-12-10.

```mermaid
flowchart TD
 A["Track A: website-modernization-agent"] --> B["UC-000–UC-003: supply, discovery, finance, recommendations"]
 B --> C["Versioned Modernization Project Brief"]
 C --> D{"Human and owner approval"}
 D -- approved scope --> E["Track B: website-modernization-execution (future repository)"]
 D -- declined / deferred --> F["Record decision"]
 E --> G["Authorized recovery, specification, Codex implementation, tests"]
 G --> H["Explicit release approval and verification"]
 H --> I["Separate customer website repository"]
```

Track A is active, read-only, no privileged production operations; owns S01–S10, T01–T12 and T15–T17 as proposed catalogue. V0.1 only S01 and T01–T06. Track B is deferred and not created; proposed T13–T14 ownership, approved recovery, coding-agent integration, release and rollback. Track B reuses Track A checks via versioned package/CLI/contracts rather than duplication; no shared third repository now. Independent release lifecycles. Long-term umbrella: Website Modernization Intelligence Platform. Poland only, English engineering docs and Polish customer-facing reports. No autonomous migration MVP.

Codex implementation is a future execution capability and can be manually orchestrated initially; not a Track A runtime dependency. Customer repositories remain independent. Repository separation provides responsibility and privilege isolation but requires explicit credential boundaries, schema versioning and compatibility tests.
