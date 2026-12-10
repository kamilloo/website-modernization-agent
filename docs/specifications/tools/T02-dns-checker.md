# T02 — DNS Checker
Prepared M04 specification; FR-007, T02 portion of FR-003/016. Use dnspython behind a replaceable resolver adapter, exact dependency selected after review. Read-only recursive DNS observations, not authoritative zone export, DNSSEC validation, email service verification, registration or availability test. No HTTP, TLS, WHOIS/RDAP, direct target connections, zone transfers or subdomain enumeration.

## Request and query plan
DNSChecker implements Tool[DNSRequest, ToolResult[DNSResult]], DNSRequest extends ToolRequest with typed trusted resolver configuration (numeric IP, fixed port 53, explicit allow_network boolean default false); alternatively constructor-injected trusted configuration with same semantics. Versioned actual policy/config IDs, reject unsupported versions before I/O, never claim caller-supplied version applied. CLI raw target; execute T01 preflight with remaining overall budget and supported T01 versions; do not trust a serialized ValidatedDomain as proof. Reject invalid or blocked target with T02 blocked outcome, no network; upstream T01 failure/timeout maps to corresponding T02 failure/timeout. Record T01 execution ID, normalized hostname/domain and supporting evidence IDs where included; do not emit raw path/query/fragment/userinfo. ToolResult.target canonical hostname on successful preflight, otherwise fixed redacted placeholder. Configuration validation/opt-in before I/O. See [network security](../network-security.md).

Query plan: for apex seed (hostname == registrable_domain) or exact www seed, query A, AAAA, CNAME for apex and www (dedupe); for other explicit subdomain query A, AAAA, CNAME only for that explicit host. In all cases query registrable domain NS, MX, TXT, SOA, CAA and _dmarc.<registrable_domain> TXT. Order host queries first, apex then www where applicable; types A/AAAA/CNAME; then domain NS/MX/TXT/SOA/CAA, then DMARC. 12 planned queries for apex/www; 9 for other host. Deduplicate (absolute qname, type, IN); do not infer missing records from skipped queries. Construct absolute qnames; do not accept arbitrary qtype/qname from CLI or follow user-supplied resolver. Do not query NS/MX hosts, SRV, DKIM selectors or wildcard discovery. Recursive resolver may follow CNAMEs; capture bounded relevant chain and distinguish alias target NXDOMAIN. Validate question/response ID, QR/opcode/class/type/source using dnspython transport verification; TCP only on truncation. No unrelated additional data; only relevant requested records and alias chain, retain owner and TTL.

## Typed contracts
DNSRecord uses discriminated typed payloads (not untyped dict) plus owner (absolute canonical DNS name), rrtype, TTL uint32, observed_at aware UTC, query_id UUID. Names in RDATA preserve canonical absolute representation including root '.' where valid; not assumed safe destinations. TXT segments represented losslessly as bounded bytes encoded base64 (or equivalent reversible encoding) and optional decoded UTF-8 text when valid; never silently replace invalid bytes; do not print raw records in summary/log. Define:
| RR | Payload |
|---|---|
| A / AAAA | canonical IP, family consistent; optional address policy disposition/reason |
| CNAME / NS | target name |
| MX | preference uint16, exchange (root for null MX) |
| TXT | ordered segments, optional joined UTF-8 text; preserve segmentation |
| SOA | mname, rname (potential personal information; private artifact only), serial/refresh/retry/expire/minimum uint32 |
| CAA | flags uint8, tag, value (reversible bytes where needed) |

DNSQueryResult: query_id, qname, qtype enum, status enum, rcode nullable, queried_at UTC nullable for unattempted, duration_ms >=0, resolver numeric endpoint/source, records list, cname_chain list, terminal_name nullable, truncated/limit flag, error code/message/retryable or null. Status: answer, nodata (NOERROR no relevant RR after alias processing), nxdomain (explicit NXDOMAIN; terminal name recorded if known), servfail, refused, timeout, transport_error, malformed_response, other_rcode, limit_exceeded, skipped_budget, blocked. Preserve actual RCODE when available; no invented RCODE on timeout. No answer classification based only on empty list. Negative response is observed from configured resolver, not authoritative proof of absence worldwide. CNAME at requested owner does not make A/AAAA answer unless requested final RR exists. Unexpected owner, unrelated records, malformed or looping chain must not be used; classify failure/limit. Preserve relevant bounded records on limit if safe; mark incomplete.

DNSResult: hostname, registrable_domain, t01_execution_id, resolver identity, applied policy/config versions, planned_count, attempted_count, completed_count (answer/nodata/nxdomain), failed_count (attempted noncompleted), skipped_count (unattempted), queries ordered list, inventory_complete boolean, optional address-policy summary of observed IPs (not a connection proof). Ensure planned=attempted+skipped, attempted=completed+failed, one unique planned query ID/key, counts match actual results, complete only if all planned completed and not truncated. Enforce typed payloads, status/rcode/record/timestamps and bounds at construction and JSON round-trip, not merely happy-path tool output. Stable ordering of RRsets and records; preserve TXT segment ordering; no schema version change to M02 envelope.

## Tool outcome mapping
| Condition | ToolStatus |
|---|---|
| All planned queries complete (including all negative DNS answers) | success |
| Some queries complete, others fail/timeout/skip or limit | partial |
| No completed queries, budget exhausted or all attempted timed out | timeout |
| No completed queries, other execution failures | failed |
| Invalid/prohibited target, resolver policy denied or network opt-in absent | blocked |
| Invalid policy/config version or T01 internal failure | failed (timeout propagated separately) |
Return DNSResult for attempted plans even when all failed; no data if no valid plan/preflight. Independent query failures continue while budget allows. Structured per-query errors plus bounded summary errors; retryability documented, no automatic retries beyond truncation fallback. NXDOMAIN/NODATA are not tool failure. No verified registration/nonregistration conclusion. No MX is not proof of no email; null MX explicitly record root exchange/preference, do not infer email use, SPF/DMARC effectiveness, DNSSEC security or hosting provider.

## Evidence
Use M02 Evidence UUIDs, aware UTC and actual applied versions. Per-query evidence: dns.query_status, dns.rcode when known, dns.records or bounded summary/record IDs with source resolver, qname/qtype and timestamp; address classification separate from record observation, distinguish inferred policy result and observed DNS data. No evidence of successful lookup for unattempted query; UNKNOWN null for unknowns, no invented absence. Record completed/partial inventory and counts, preserve CNAME/terminal semantics. Evidence must not duplicate unbounded raw data; record references must be resolvable within artifact. Raw TXT/SOA/MX data private; never print to logs; no customer fixtures. No claim that T02 grants a safe dial proof. Destination resolution uses separate trusted adapter and safety checks.

## CLI
See [CLI specification](../cli-specification.md). Synthetic example: www.example.com -> apex/www A/AAAA/CNAME plus domain six queries; 12 planned. An A answer 192.0.2.10 is synthetic documentation data, retained as observed but prohibited for actual connections; no live query. Full output private.
