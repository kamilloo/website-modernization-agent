# Non-functional requirements

All numeric limits are proposed starting assumptions.

| ID | Requirement / acceptance |
|---|---|
| NFR-001 | No LLM calls for v0.1; fixture runs offline |
| NFR-002 | All network operations read-only and bounded; HTTP/S ports 80/443, DNS via configured resolver, approved registry endpoint policy |
| NFR-003 | SSRF prevention: reject private, loopback, link-local, reserved/non-global IPv4/IPv6; validate actual connected IP, pin safe resolution, preserve Host/SNI, recheck every redirect; reject rebinding and unsafe proxy use |
| NFR-004 | Default HTTP 10s, DNS 5s/query, redirect max 5, max decoded body 2 MB; impose total tool and batch budgets, bounded retries |
| NFR-005 | Sequential HTTP requests initially; rate-limit per host and registry; obey access conditions, no circumventing blocks |
| NFR-006 | TLS trust validation on by default; isolated unverified certificate diagnostics only, no application data |
| NFR-007 | Data schema version, source, timestamps, tool version, evidence references; deterministic processing of fixed observations |
| NFR-008 | No sensitive credentials, personal contact data, raw customer reports or secrets in public Git; redact logs and minimize retention |
| NFR-009 | Pin dependencies and fingerprint snapshots after tests; review engine and data licences independently |
| NFR-010 | Offline unit/integration fixtures and optional permitted live tests; CI runs tests without external network by default |
| NFR-011 | Structured errors and partial results; resumable/idempotent runs proposed; explicit persistence failures |
| NFR-012 | Public-source reuse and audit authorization policies documented; Polish privacy/direct marketing rules require independent legal verification before outreach |
| NFR-013 | Separate observed facts, inference, assumptions and unknowns; no unsupported financial promises |

Security test gate before processing arbitrary external inputs. Public visibility is not consent for unlimited collection or commercial contact.
