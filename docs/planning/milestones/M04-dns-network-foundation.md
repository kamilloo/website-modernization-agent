# M04 — T02 DNS Checker and safe network foundation
Status: COMPLETE — implemented, independently reviewed, human accepted and merged 2026-12-11. Track A V0.1. M01–M03 accepted; M05 HTTP/TLS next. Poland-only market, not TLD restriction. English engineering documentation and CLI.

## Scope
Implement FR-007, T02 part of FR-003/016, NFR-001–005/007–011/013 as applicable. Read-only DNS inventory using dnspython and a reusable fail-closed destination policy, deadline and pinned-connection foundation. M04 must demonstrate the security primitives with synthetic adapters; actual HTTP/TLS peer enforcement and every redirect integration are M05 acceptance gates (not claimed complete by M04). No HTTP/TLS/registration tools, DNS changes, AXFR, enumeration, port scans, AI, qualification, batch orchestration, customer data or Track B.

## Deliverables
| Task | Deliverable |
|---|---|
| M04.1 | Evaluate dnspython, exact lock and licence/security evidence |
| M04.2 | Reusable network policy, monotonic budgets, approved resolver configuration |
| M04.3 | Typed DNSRecord, DNSQueryResult, DNSResult and pinned destination contracts |
| M04.4 | T02 deterministic query planning, resolver adapter, outcome mapping and evidence |
| M04.5 | Independent CLI, atomic private JSON and explicit network opt-in |
| M04.6 | Offline unit/integration/adversarial tests, installed wheel and CI |
| M04.7 | Documentation, traceability, independent review and human acceptance |

Read [T02 specification](../../specifications/tools/T02-dns-checker.md), [network foundation](../../specifications/network-security.md), [Codex task](../../tasks/M04-codex-task.md). Proposed package additions models/dns.py, network/{policy,budget,resolver,destination}.py, tools/dns_checker.py, tests/unit/network, tests/unit/tools, tests/integration. Equivalent smaller layout acceptable; isolate external dependencies. Reuse M02/M03 contracts and accepted regression baseline (218 tests). Preserve CR-M03-005 M07 benchmark and CR-M03-006 M08 PSL freshness work.

## Test catalogue
| ID | Scenario |
|---|---|
| M04-T01 | T01 preflight, raw URL/private component redaction, invalid/blocked/failure/timeout, no resolver calls |
| M04-T02 | Apex/www and explicit hostname query plans, deduplication and deterministic ordering |
| M04-T03 | Absolute A/AAAA/CNAME and NS/MX/TXT/SOA/CAA/DMARC queries; no search suffix |
| M04-T04 | Multiple records, TTL, typed per-RR payloads, stable ordering and Unicode/bytes safety |
| M04-T05 | NOERROR data versus NODATA versus NXDOMAIN, alias target NXDOMAIN |
| M04-T06 | SERVFAIL, REFUSED, timeout, malformed response, transport errors and unknown outcome |
| M04-T07 | Independent failures, all negative answers, all failure, partial results and reconciled plan |
| M04-T08 | Total and per-query deadlines, exhausted budget, bounded retries and truncation/TCP fallback |
| M04-T09 | Configured recursive resolver allowlist, no target-controlled nameserver/search/proxy/system fallback |
| M04-T10 | Private, loopback, link-local, multicast, unspecified, reserved, CGNAT, documentation and non-global IPv4/IPv6 |
| M04-T11 | IPv4-mapped IPv6, transition/scoped IP and ambiguous textual addresses |
| M04-T12 | Mixed public/nonpublic answers fail closed for connection; inventory preserved |
| M04-T13 | CNAME chain, loops, excessive depth, unsafe names, unexpected answer owners |
| M04-T14 | Resolution proof bound to host/port, expired proof, missing family/incomplete lookup |
| M04-T15 | Rebinding simulated, exact pinned IP passed to dial adapter, no hostname re-resolution |
| M04-T16 | Peer mismatch or prohibited actual peer rejected, connection closed before application data |
| M04-T17 | Redirect target revalidation contract; blocked redirect destination; no HTTP implementation |
| M04-T18 | Limits on record count, wire size, TXT size, alias depth, queries and evidence/output |
| M04-T19 | Typed model construction/JSON round-trip and contradictory statuses/counts rejected |
| M04-T20 | Applied policy/config version, resolver source, observation time, safe evidence, null unknowns |
| M04-T21 | Null MX, absent MX, TXT/DMARC raw observations without email/security verdict |
| M04-T22 | CLI explicit network opt-in, structured status, exit codes, atomic output and privacy |
| M04-T23 | Offline transport fixture/guard; no external socket operations in tests or CI |
| M04-T24 | M02/M03 regressions, offline installed wheel with synthetic DNS injection |
| M04-T25 | Resolver failure and transport injection cannot silently fall back to external network |

## Acceptance checklist
- [x] Exact dependency versions/lock/licence and upstream API verified and recorded.
- [x] T02 independently executable with typed DNS inventory and per-query outcomes.
- [x] Distinct negative DNS answers versus failures, partial results and bounded processing.
- [x] Fail-closed IP/destination/resolver policy, deadlines, pinned dial and peer check primitives tested adversarially.
- [x] No target socket connections from T02; approved recursive resolver only; no external traffic in CI.
- [x] CLI explicit opt-in, safe JSON, exit codes and privacy tests.
- [x] All M04 catalogue scenarios and M02/M03 regressions; installed wheel verified offline.
- [x] Ruff, strict mypy, pytest, CI and documentation traceability pass.
- [x] Independent review and human acceptance before merge.

Planning estimate 5–10h including shared security and review; unmeasured, overlaps earlier T02/security estimates, not additive. M05 must integrate and test real HTTP/TLS pinning, Host/SNI, TLS trust and redirect behavior before arbitrary target connections; M06 registry endpoint policy separately integrated. No release tag.
## Acceptance record
[Final review and merge evidence](../../evaluation/m04-acceptance.md). 382 tests, 1586/1626 statements (98%) in correction CI. All nine gates accepted; no independent complete local rerun. M05 next. Preserve CR-M03-005/006 and CR-M04-007/008/009; see milestone register.

## Mandatory M05 security integration — CR-M04-009 (open)
Before arbitrary target connections, actual HTTP/TLS transport must enforce fresh trusted resolution for each connection and redirect (including same host), numeric-only pinning without implicit hostname re-resolution, proof expiry/single use, fail-closed private/non-global/mixed/incomplete answers, actual peer IP/port checks before application data, original Host/SNI, certificate hostname/trust verification, no proxy/environment/OS fallback, bounded HTTP/S ports 80/443, deadlines, max 5 redirects and 2 MiB decoded body, sanitized artifacts and adversarial offline tests. Isolated unverified certificate diagnostics must not send application data or weaken normal trust. M04 synthetic peer tests are not integrated SSRF protection. M06 registry transport policy remains separate.
