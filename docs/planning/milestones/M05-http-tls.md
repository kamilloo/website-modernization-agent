# M05 — T03 HTTP Checker, T04 TLS Checker and secure transport integration
Status: COMPLETE — independently reviewed, human accepted and merged 2026-12-11. Track A V0.1. M01–M04 accepted. M06 registration and technology next. Polish market; English engineering CLI/docs.

## Scope
FR-008/009, T03/T04 portions FR-003/016, NFR-001–011/013 as applicable. Mandatory CR-M04-009 actual transport gate. T01 preflight, M04 resolver and DestinationAuthorizer reused. Independently callable T03/T04; no dependency on previous T02 inventory or on T03 success for T04. No T05/T06, crawling, forms, authentication, vulnerability scanning, DNS changes, migration, batch, AI, customer data or Track B.

| Task | Deliverable |
|---|---|
| M05.1 | Evaluate HTTPX/transport integration and cryptography, exact lock and licence/security review |
| M05.2 | Real numeric socket dial, peer checks, deadlines, TLS trust and explicit transport integration |
| M05.3 | Typed HTTP probe, redirect and bounded artifact contracts; T03 |
| M05.4 | Typed TLS probe, certificate and verification contracts; T04 |
| M05.5 | Independent CLI commands, atomic private JSON |
| M05.6 | Adversarial offline transport tests, synthetic certificates, installed-wheel CI |
| M05.7 | Traceability, independent security review and human acceptance |

Specifications: [transport](../../specifications/http-tls-transport.md), [T03](../../specifications/tools/T03-http-checker.md), [T04](../../specifications/tools/T04-tls-checker.md), [Codex task](../../tasks/M05-codex-task.md). Retain 382 M02–M04 regression scenarios. Proposed models/http.py, models/tls.py, network/transport.py, tools/http_checker.py, tools/tls_checker.py; isolate third-party APIs.

## Test catalogue
| ID | Scenario |
|---|---|
| M05-T01 | Explicit opt-in/resolver/version preflight; invalid target, no socket |
| M05-T02 | Four apex/www HTTP(S) entry points; explicit non-www subdomain two; deterministic order |
| M05-T03 | Actual transport numeric IPv4/IPv6 socket arguments, no getaddrinfo/hostname dial |
| M05-T04 | Mixed/private/non-global/incomplete answers, alias/negative TTL, no target dial |
| M05-T05 | Single-use proof, expiry, fresh resolution on each connection, rebinding |
| M05-T06 | Actual getpeername address/port mismatch, close before HTTP or ClientHello |
| M05-T07 | Original Host, SNI and hostname verification preserved with numeric IP |
| M05-T08 | Proxy, trust_env, environment CA/proxy, HTTPX mounts, hidden pool/retry bypass absent |
| M05-T09 | Verified TLS context; no request bytes on trust/hostname failure |
| M05-T10 | Relative, absolute, scheme-relative redirects, canonical URL and fragment removal |
| M05-T11 | Every redirect fresh authorization, including same-host and cross-domain |
| M05-T12 | Redirect credentials, unsafe scheme/port/IP/host, controls, backslashes, ambiguous authority blocked before I/O |
| M05-T13 | Loop, missing/conflicting Location, max 5 follows, HTTPS downgrade recorded |
| M05-T14 | 2xx, 3xx, 4xx, 5xx are observations, not transport failures; 429 no retries |
| M05-T15 | DNS/connect/TLS/read/write errors and independent probes; partial/timeout/blocked semantics |
| M05-T16 | Monotonic overall, per-hop/per-operation deadlines, slow headers/body/handshake |
| M05-T17 | Streaming body, decoded 2 MiB limit, wire limit, chunked/compressed oversize, malformed encoding |
| M05-T18 | Header/status-line/count/size bounds; malformed framing, EOF, no unbounded buffering |
| M05-T19 | Header allowlist, URL redaction, no cookies/auth/referrer, no raw sensitive logs |
| M05-T20 | HTML artifact bytes/hash/encoding/content type/truncated state, no executable rendering |
| M05-T21 | Aggregate artifact limit, counts and evidence references after trimming |
| M05-T22 | Trusted valid certificate, SAN, fingerprint, serial and UTC dates |
| M05-T23 | Expired/not-yet-valid, self-signed/untrusted, hostname mismatch and absent certificate |
| M05-T24 | Diagnostic fresh proof and separate context; no app bytes; normal verified path unchanged |
| M05-T25 | Distinguish trust/hostname/time/chain unknowns; no false independent verification |
| M05-T26 | Negotiated protocol/cipher, no claims of all supported versions/revocation |
| M05-T27 | Expiry at exact instant, sub-day, negative days, unknown expiry; deterministic clock |
| M05-T28 | Typed cross-field invariants, JSON round-trip, policy/config/trust provenance |
| M05-T29 | Unexpected adapter exceptions, cleanup, cancellation, evidence construction failure |
| M05-T30 | CLI safe diagnostics, exit codes, atomic private output and no-opt-in tests |
| M05-T31 | Actual production transport path exercised via socket/SSL boundary fixtures; no mock-only final result |
| M05-T32 | Real TLS handshake via in-memory SSL BIO fixture with synthetic CA/certs, no external sockets |
| M05-T33 | Installed-wheel synthetic HTTP/TLS outcomes, S01/T01/T02 regression and socket guard |
| M05-T34 | No hidden secondary requests (assets, AIA/OCSP, auth, redirect auto-follow, alternate address retries) |

## Acceptance
- [x] Dependency selections and transport feasibility demonstrated; exact versions, lock, licences and advisories recorded.
- [x] CR-M04-009 all mandatory controls demonstrated on production call path with adversarial offline tests.
- [x] T03 independent, typed bounded HTTP observations and private reusable HTML artifacts.
- [x] T04 independent, verified handshake and isolated diagnostic observations, accurate expiry and unknowns.
- [x] Limits, redaction, cancellation, partial/failure isolation and resource cleanup verified.
- [x] CLI, model invariants and evidence provenance verified.
- [x] All M05-T01–T34 and 382 accepted regressions; installed wheel, Ruff, strict mypy and CI.
- [x] Independent review and human acceptance before merge; no V0.1 release.

Proposed effort 8–16h including integration/security tests/review, unmeasured and overlapping earlier V0.1 estimate. If safe HTTPX integration cannot be demonstrated, stop and report alternative/ADR deviation rather than use unsafe defaults. Preserve CR-M03-005 M07, CR-M03-006 M08, CR-M04-007 limitation, CR-M04-008 M08 and preserve scoped CR-M04-009 closure.
## Acceptance record
[Final review and merge](../../evaluation/m05-acceptance.md). 535 tests, 2776/2903 statements (96%) in correction CI. All eight gates accepted; no independent local rerun. CR-M04-009 closed on 2026-12-11 within verified M05 production transport-path scope (synthetic socket boundary, real h11 parsing and OpenSSL memory-BIO handshakes). Not universal SSRF certification or live network verification. Registry-specific endpoint and redirect policy remains mandatory M06.

## Outstanding findings and limitations after M05
| ID | Status / gate | Work |
|---|---|---|
| CR-M03-005 | Open M07 | Benchmark PSL subprocess overhead. |
| CR-M03-006 | Open M08 | Controlled PSL freshness/update procedure; pinned provenance and offline regression tests. |
| CR-M04-007 | Documented | Plain DNS lacks cryptographic authentication/encryption and DNSSEC validation. |
| CR-M04-008 | Open M08 | Controlled special-purpose IP policy maintenance. |
| CR-M04-009 | Closed within M05 scope | Actual transport path verified with synthetic I/O; no universal SSRF guarantee. M06 registry-specific policy remains mandatory. |
| CR-M05-005 | Accepted design; M06 constraint | Server and X-Powered-By values redacted; presence only. T06 must not infer product/version from redaction or compensate with uncontrolled requests. Curated vocabulary requires later privacy review. |
| CR-M05-009 | Documented / future improvement | Identity-only HTTP capture; bounded incremental decompression requires separate review. |
| CR-M05-010 | Documented | Chain/trust/hostname acceptance under configured OpenSSL policy, not exhaustive independent chain or revocation verification. |
| CR-M05-011 | Open M08 | Controlled permitted live TCP/DNS/site evaluation. |
Cross-platform verification remains open before wider distribution; Linux tested. No V0.1 release yet.
