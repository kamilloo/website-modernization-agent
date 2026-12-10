# M04 implementation evaluation

Implementation candidate on `feature/m04-dns-network-foundation`, based on verified `main` at `3b16faa39b0a2b985079d0800180dcb656da8ca1`. The requested specification commit `35e5abe9646d29a6980bd8797d3f4bfc11105cf7` is an ancestor. Independent review and human acceptance are pending.

## Implementation and changed files

| Area | Files and behavior |
| --- | --- |
| DNS contracts | `models/dns.py` validates typed RDATA, absolute names, per-query states, ownership, alias chains, plan identity, provenance, counts and artifact limits on construction and JSON round-trip. |
| Resolver and authorization | `network/{budget,policy,resolver,destination}.py` controls resolver routing and deadlines, parses bounded DNS responses, classifies addresses, creates fresh destination proofs and verifies numeric dial and peer identity. |
| Tool and CLI | `tools/dns_checker.py` runs T01, collects the fixed plan and emits evidence. `cli.py` adds `wma dns` with an operator-configured resolver, explicit opt-in and private atomic JSON. |
| Packaging | `pyproject.toml` and `uv.lock` add dnspython 2.9.2, ISC, with no extras or new transitives. Existing package versions are preserved. [Dependency and advisory evidence](../research/dependency-register.md) |
| Verification | `tests/conftest.py` applies the socket guard to T01 worker subprocesses. New DNS transport/policy, tool and CLI cases live in `tests/unit/network`, `tests/unit/tools` and `tests/integration`. `tests/offline/dns_smoke.py` checks the CLI through an installed wheel. `.github/workflows/ci.yml` adds guarded DNS smoke checks and preserves S01/T01 and pinned read-only CI setup. |
| Documentation | README and the architecture, CLI, evidence and dependency documentation describe the implementation. This evaluation records verification and handover. |

## Requirements and test traceability

| Requirement | Implemented portion | Tests |
| --- | --- | --- |
| FR-003, FR-007 | Independent T02 CLI and typed read-only DNS inventory | T02–T07, T21–T25 |
| FR-016, NFR-007, NFR-013 | T01 execution linkage, query IDs, timestamps, resolver identity, actual applied versions, evidence and explicit unknowns | T01, T04, T05, T19, T20 |
| NFR-001, NFR-002, NFR-004, NFR-005 | Offline preflight, one explicit resolver, fixed absolute IN questions, sequential bounded queries and TCP only on truncation | T01–T03, T08, T09, T18, T23, T25 |
| NFR-003 | Classifier, address resolution proof, numeric pinning, actual-peer interface and redirect reauthorization contract | T10–T17 |
| NFR-008, NFR-011 | Redacted target failures, private atomic output, distinct negatives, failures and partial inventory | T01, T05–T07, T20–T22 |
| NFR-009, NFR-010 | Pinned dependency and verified licence, synthetic fixtures and guarded isolated wheel | T23–T25 |

Test IDs below refer to the [M04 catalogue](../planning/milestones/M04-dns-network-foundation.md).

| ID | Offline verification |
| --- | --- |
| M04-T01 | `test_preflight_safe_redaction` exercises credentials and invalid targets, T01 internal failure/timeout and a no-resolver sentinel. |
| M04-T02 | `test_injected_cli` and `test_private_atomic_output` assert the ordered 12-query apex/www plan and 9-query explicit-host plan. |
| M04-T03 | `test_wire_records` and `test_injected_cli` verify absolute IN questions and the domain record and DMARC plan. |
| M04-T04 | `test_wire_records` tests all RDATA types, multiple records, TTL, stable order and lossless UTF-8/invalid bytes. |
| M04-T05 | `test_rcode_and_alias` distinguishes positive records, NODATA, NXDOMAIN and alias-target NXDOMAIN. |
| M04-T06 | `test_rcode_and_alias` and `test_failed_transport_never_falls_back` test DNS error RCODEs, malformed packets, transport failure, timeouts and unknown RCODE. |
| M04-T07 | `test_injected_cli` and `test_mismatched_adapter_response_is_malformed_and_other_queries_continue` exercise completed, partial, all-negative and failed plans. |
| M04-T08 | `test_preflight_and_queries_share_total_budget`, `test_preflight_can_exhaust_budget` and `test_truncated_fallback_shares_monotonic_deadline` check time accounting and the single TCP fallback. |
| M04-T09 | `test_transport_requires_opt_in_and_numeric_public_resolver` and `test_truncated_fallback_shares_monotonic_deadline` assert the policy and exact numeric endpoint despite proxy and search environment settings. |
| M04-T10 | `test_special_addresses` covers both families and special-purpose exclusions. |
| M04-T11 | `test_special_addresses` and `test_ambiguous_ip` cover mapped, scoped, translated and ambiguous forms. |
| M04-T12 | `test_destination_requires_safe_complete_resolution` rejects mixed answers and `test_injected_cli` retains those same categories as observations. |
| M04-T13 | `test_rcode_and_alias`, `test_wire_limits` and `test_destination_requires_safe_complete_resolution` cover relevant aliases, loops, depth, unrelated owners and unsafe alias names. |
| M04-T14 | `test_numeric_pinning_and_peer_verification`, `test_proof_expiry_cannot_be_extended_with_another_budget` and `test_destination_requires_safe_complete_resolution` cover host/port binding, TTL and family completeness. |
| M04-T15 | `test_numeric_pinning_and_peer_verification` changes the resolver answer after issuing a proof, checks exact numeric dial arguments, and verifies that the dial performed no lookup. |
| M04-T16 | `test_numeric_pinning_and_peer_verification` checks peer mismatch, prohibited addresses, wrong port and closure before control returns to a caller. |
| M04-T17 | `test_blocked_redirect_destination` checks disallowed new destinations. `test_numeric_pinning_and_peer_verification` exercises fresh resolution for a same-host redirect. |
| M04-T18 | `test_wire_limits` and `test_inventory_retention_limits` exercise message, query, TXT, alias, artifact and aggregate record bounds. |
| M04-T19 | `test_typed_record_and_query_invariants`, `test_wire_records` and `test_inventory_retention_limits` exercise construction and JSON validation of typed payloads, outcomes and counts. |
| M04-T20 | `test_bad_version_fails_before_preflight`, `test_injected_cli` and `test_preflight_and_queries_share_total_budget` check version, source, status, unknown fields and omitted observations for skipped work. |
| M04-T21 | `test_wire_records`, `test_rcode_and_alias` and `test_injected_cli` check null MX, absent MX, raw TXT and the fixed DMARC TXT query with no email/security verdict. |
| M04-T22 | Guarded module subprocesses and injected CLI tests check opt-in, exit codes, redaction, file permissions and atomic replacement failure. |
| M04-T23 | `tests/offline/sitecustomize.py` blocks socket audit events during test execution, subprocesses and wheel smoke. Wire-series tests replace the socket with a synthetic peer while exercising dnspython. |
| M04-T24 | Accepted 218 M02/M03 cases and guarded S01, T01 and T02 installed-wheel smoke. |
| M04-T25 | `test_failed_transport_never_falls_back` checks source mismatch, bad question, transport exception and timeout with one attempted endpoint and no TCP fallback. |

## Network security verification

- The resolver is canonical numeric global unicast on port 53. Tests inspect the actual destination passed to the UDP send and TCP connect operations. dnspython checks UDP reply source. T02 verifies reply ID, QR, opcode and the complete question including class/type before using it. TCP uses the same endpoint after a verified truncated UDP response and shares its sub-deadline.
- The total monotonic budget includes T01 and is 60 seconds by default, with a 120-second maximum. Each query has up to five seconds shared across operations. A plan uses at most 12 sequential queries and each query uses at most one UDP exchange and one TCP fallback. TCP connect and each blocking read/write use the monotonic remaining time. Process launch, parsing and cleanup have finite work bounds but no hard real-time guarantee.
- The wire limit is 65,535 bytes per message. The answer limit is 128 RRs per query, the TXT limit is 4,096 content bytes per RR and the alias depth limit is eight. T02 retains at most 512 records and reserves 1.5 MiB of the 2 MiB serialized artifact limit for record JSON. If an aggregate retention limit would be exceeded, the affected query is marked limited and earlier observations are retained. The parser retains individually usable TXT records when other TXT records exceed their bounds. Invalid or unverified owner chains are discarded.
- Address policy combines explicit special-use exclusions with `ipaddress` checks. It excludes Python 3.12 edge cases in `192.0.0.0/24`, shared IPv4 space, Azure's platform VIP, IPv6 allocations outside `2000::/3`, transition ranges and reserved/documentation space. Strict canonical text is required at resolver and dial boundaries. The classifier cannot prove Internet routing or prevent operator-controlled interception.
- The proof issuer requires both address families to agree on the alias chain, at least one approved address, and a negative SOA for an absent family. Mixed answers fail closed. Alias names are independently validated. Maximum proof life is the shortest positive address/alias TTL, capped at 60 seconds from resolution start and further bounded by the request deadline. TTL zero is refused. Proofs are issued and consumed in-process, bound to host/scheme/port and one dial attempt. The actual peer must equal the selected numeric address and port before the connection is returned.
- T02 contacts the configured resolver only. Recursive DNS is an observation from that operator-approved endpoint. Plain DNS here provides no cryptographic response authentication or DNSSEC validation. Actual production HTTP/TLS transport integration, Host/SNI, certificate verification and redirects are mandatory M05 work. The validated primitives do not establish end-to-end SSRF protection.

## Quality gates and synthetic results

Baseline ran from a clean archive of the verified main commit using the existing lock and offline cache. Ruff formatting and linting, strict mypy and 218 tests passed. Baseline statement coverage was 770/774 (99%). The M04 candidate ran on the same Linux x86_64 / CPython 3.12.16 / uv 0.13.13 environment.

| Gate | Candidate result |
| --- | --- |
| Locked environment synchronization | Passed with the local cache and offline mode. |
| Ruff formatting and lint, strict mypy | Passed. 37 files formatted and 25 source files checked by mypy. |
| Complete pytest with coverage | 340 passed in 26.67 s, including all 218 regressions and 122 M04 cases. Statement coverage 1461/1498 (98%). |
| Editable CLI smoke | S01 and T01 passed. DNS help and guarded no-opt-in exit 3 passed. |
| Isolated installed wheel | Wheel built and installed with hash-checked runtime dependencies. S01 count checks and T01 offline first use passed. The T02 fixture ran from outside the source tree with the socket guard. |
| GitHub Actions | See the draft pull request's Checks tab and handover for the run on the submitted revision. CI repeats locked gates, CLI smoke and wheel verification. |

The full synthetic successful and partial ToolResults are in [m04-dns-examples.jsonl](m04-dns-examples.jsonl). To reproduce them under the socket guard, run `PYTHONPATH=tests/offline uv run --locked python tests/offline/dns_smoke.py --examples`. The fixture emits a full JSON object per line. All identifiers, timestamps and records belong to synthetic executions.

| ToolResult status | Exit | Planned | Completed | Representative observation |
| --- | --- | --- | --- | --- |
| success | 0 | 12 | 12 | `example.com. A` retains two observations, including documentation address `192.0.2.10` with prohibited policy disposition. |
| partial | 3 | 12 | 10 | Both AAAA questions return REFUSED with RCODE 5; other observations are retained and inventory is incomplete. |
| timeout | 1 | 12 | 0 | All adapter calls time out and RCODE remains unknown. |
| failed | 1 | 12 | 0 | All adapter calls fail with a structured transport error. |

The fixtures make no live DNS queries, direct target connections, HTTP/TLS/registration requests, DNS modifications or AI calls. Batch orchestration, qualification and Track B remain outside scope. CR-M03-005 remains deferred to M07 for the PSL subprocess benchmark. CR-M03-006 remains deferred to M08 for the controlled PSL freshness/update procedure.
