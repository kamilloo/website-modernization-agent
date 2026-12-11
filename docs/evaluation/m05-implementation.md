# M05 implementation evaluation

Status — accepted and merged 2026-12-11. See [final acceptance](m05-acceptance.md). CR-M04-009 closed within verified M05 scope.

## Baseline and scope

The implementation branch is feature/m05-http-tls in kamilloo/website-modernization-agent, based on verified origin/main at fd2ba3e7aeea5b1416d7ebee9fe5deecd34f2d69. That revision contains the accepted M04 merge and the committed M05 task. The local checkout had an untracked IDE directory. No local tag identified the base, and the repository declares no project licence. Existing third-party licences and the PSL snapshot remain documented in the dependency register.

Baseline verification on Linux x86_64 with CPython 3.12.16 and uv 0.13.13 used the committed lockfile and the existing offline socket guard. Locked sync succeeded and pytest passed 382 tests in 10.84 seconds before source changes. The first sandboxed sync could not create a cache lock under the user cache directory. The authorized repository setup rerun succeeded.

## Implementation

| Files | Behavior |
| --- | --- |
| `network/destination.py`, `network/transport.py` | Reuse M04 authorization and peer checks. Distinguish unsafe destinations, resolver errors and resolver timeouts while preserving the M04 exception contract for unusable DNS results. Use one numeric connection per attempt. |
| `network/http.py`, `tools/http_checker.py`, `models/http.py` | HTTPX custom transport and bounded h11 parsing. Plan root GET probes, validate and follow up to five redirects, preserve independently observed responses and retain bounded, fingerprinted HTML. |
| `tools/tls_checker.py`, `models/tls.py` | Verified TLS and a separate diagnostic attempt after certificate-verification errors. Capture protocol, cipher, leaf fingerprint, names, bounded SANs and UTC validity. |
| `tools/_web.py`, `models/web.py`, `cli.py` | Shared T01 preflight, typed inventory, peer provenance and evidence. Independent commands with private atomic JSON and safe exit codes. |
| `pyproject.toml`, `uv.lock`, tests and `.github/workflows/ci.yml` | Pinned dependencies, guarded synthetic transport suite, source CLI smoke and hash-checked installed-wheel smoke. |

The supported HTTPX custom transport uses h11's public parsing events and avoids HTTP Core's pooling and implicit network behavior. CPython SSL performs TLS verification with a fixed certifi trust bundle. Cryptography parses the leaf and its dates. Exact dependencies, licences, advisories, OpenSSL versions, CA provenance and the feasibility decision are recorded in the dependency register. [Dependency register](../research/dependency-register.md#m05-httptls-feasibility-and-dependency-verification).

## CR-M04-009 verification

| Control | Production enforcement and fixture verification |
| --- | --- |
| Explicit network opt-in, resolver and version preflight | The shared tool plan checks request versions and the numeric resolver, then runs offline Domain Validator preflight before creating an authorizer. Disabled or invalid requests exercise no resolver or socket (T01). |
| Fresh authorization and rejection of unsafe DNS | SecureTransport.tcp calls DestinationAuthorizer.authorize for every connection. It obtains A/AAAA and rejects incomplete families, invalid aliases, zero TTL, mixed and non-global answers. Same-host and cross-host redirects and diagnostic sessions repeat the resolution (T04/T05/T10/T11/T24). |
| Single-use proof, expiry and numeric dialing | DestinationAuthorizer.dial consumes the in-process proof and enforces the earlier of the proof and hop deadlines. The production dialer uses an address-family-specific numeric tuple and one socket connect. Tests check IPv4 and IPv6 tuples, proof reuse and expiry at the socket boundary, and assert there are no later writes or alternate-address attempts (T03/T05/T34). |
| Actual peer checks and cleanup | The authorizer calls the socket adapter's getpeername and verifies exact IP and port before TLS or HTTP. TLS checks the peer again before yielding the encrypted socket. Wrong address, wrong port and post-wrap mismatch close the sockets, with fixtures checking that unapproved application data was absent (T06/T29). |
| Host, SNI and trust | h11 emits the canonical original Host and OpenSSL receives the canonical original SNI, including an IDNA A-label. Normal TLS uses CERT_REQUIRED, hostname verification, SAN matching, the pinned CA bundle and a minimum of TLS 1.2. A verified handshake failure prevents HTTP writes (T07–T09/T22/T23/T32). |
| No default routes or transports | The checker constructs only the custom HTTPX transport. It uses no HTTPX client mounts, environment CA/proxy settings, automatic redirects, pooling, implicit DNS, retries, or secondary assets. The guard and captured calls enforce these boundaries under synthetic I/O (T03/T07–T09/T14/T19/T31/T34). |
| Bounded request and response processing | Monotonic overall, per-hop or attempt, and per-query deadlines apply before blocking operations. GET requests use origin form on ports 80/443. Redirects are validated and loop-checked. Header blocks, field counts, interim responses, framing overhead, wire body and retained HTML have explicit limits (T12/T13/T16–T18/T21). |
| Isolated diagnostic TLS | T04 opens a new connection with fresh DNS even for the same host and writes zero application bytes. Its distinct context disables verification only for that session. The diagnostic peer or certificate can differ. The failed verified attempt keeps its actual verification error and unrelated check fields remain unknown (T23–T27/T32). |
| Private evidence | Typed probes bind status, timing, resolution, peer and trust provenance. HTTP URL identifiers use an execution-specific hash and retain only origins. Cookie, authorization and Location values are excluded. HTML is bounded, base64-encoded and hashed. The JSON file is atomically replaced with owner-only permissions (T19–T21/T28/T30). |

T01 through T34 in these test references mean the M05 test catalogue.

## Traceability

| Milestone scenarios | Test evidence in `tests/integration/test_web_transport.py` and `tests/offline/web_smoke.py` |
| --- | --- |
| M05-T01–T06 | Explicit preflight and deterministic plans, IPv4/IPv6 socket arguments, unsafe DNS and aliases, proof expiration and reuse, rebinding, pre- and post-TLS peer mismatch. |
| M05-T07–T09 | Original Host and SNI, canonical IDNA A-label, hostile environment settings, fixed TLS trust context, refusal to send HTTP on verification failure. |
| M05-T10–T13 | Relative, absolute and scheme-relative redirects, same-host and cross-domain resolution IDs and addresses, unsafe authorities and query redaction, loop detection, location errors, cap and HTTPS downgrade. |
| M05-T14–T18 | Final 2xx–5xx observations, independent connect/write/read failures, slow headers/body/handshake and tool budget, exact and oversized body limits, identity and unsupported encodings, malformed or oversized header/body framing, interim and trailer handling. |
| M05-T19–T21 | Privacy allowlist, untrusted HTML fidelity and hash, bounded charset, metadata on withheld bodies and newest-first aggregate artifact trimming with reconciled references. |
| M05-T22–T27 | Trusted, expired, future, mismatched and self-signed synthetic certificates, no-certificate protocol failure, isolated diagnostics with different peer and leaf, trust unknowns, negotiated protocol and cipher, signed lifetime boundaries and DER bounds. |
| M05-T28–T30 | Typed model validation and JSON round-trips, tied evidence and peer provenance, ordinary failure isolation, cancellation and evidence-construction errors, CLI exit codes, redaction and atomic private output. |
| M05-T31–T34 | Production dials through injected socket I/O, h11 parsing, OpenSSL memory-BIO handshake and HTTP request verification, installed-wheel smoke and no retries or asset retrieval. |

FR-008 is covered by T02/T10–T21 and FR-009 by T22–T27/T32. The HTTP/TLS portions of FR-003 and FR-016 use independently callable tool envelopes, CLI commands and traceable evidence (T01/T28/T30/T33). NFR-001–006 use offline execution, read-only bounded transports, the destination policy, budgets, sequential probes and isolated verification (T01–T18/T22–T27/T31–T34). NFR-007/008/011/013 use UTC observation times, private typed evidence, partial outcomes and explicit unknowns (T15/T19–T30). NFR-009/010 are supported by the locked dependency review and guarded source and wheel tests (T31–T33).

## Results

| Gate | Result |
| --- | --- |
| `uv sync --locked` | Passed. |
| Ruff formatting and linting | Passed. |
| Strict `mypy src` | Passed on 33 source files. |
| `pytest --cov=website_modernization --cov-report=term-missing` | 489 passed in 79.11 seconds, including 382 accepted regressions and 107 M05 cases. Statement coverage 2,604 of 2,717 lines (96%). |
| Source CLI smoke | S01/T01/T02 smoke and HTTP/TLS help, no-opt-in exit 3, safe blocked payload and private permissions passed under the socket guard. |
| Wheel build and hash-checked isolated installation | Passed for all 21 locked runtime distributions and the built project wheel (SHA-256 `0a62d3541753a2f62c6d642b5ec574c0c705ad975dd5285eefe10b8db0b761ad`). |
| Installed-wheel smoke outside the checkout | S01 import, T01 cold/no-cache validation and T02 success/partial/timeout/failure passed. T03 success/partial/blocked/timeout/failure and T04 trusted/untrusted/expired/blocked/timeout/failure passed under the socket guard. |
| GitHub Actions | The pull request checks record the hosted run against the submitted revision. |

The first integrated full run exposed an M04 exception-contract regression for a resolver-reported timeout. The specialized timeout error now remains a ValueError for existing callers while the new checkers map it to a typed timeout. The focused M04 destination suite passed after the correction.

The JSONL examples contain synthetic ToolResults generated from the installed wheel. They include complete and partial HTTP observations and a verified, untrusted and expired certificate assessment. Synthetic certificate and evidence identifiers vary by execution. [Synthetic ToolResults](m05-web-examples.jsonl).

## Limits and outstanding findings

- HTTP keeps at most 2 MiB of identity-encoded HTML per final response and 12 MiB for the serialized result including the final newline. Header names are allowlisted and free-form server and technology header values are redacted. Redirect queries are refused. URL hashes support correlation within an execution and are unsuitable as anonymization. HTML may contain private data and remains untrusted.
- T04 limits DER input to 128 KiB, individual fields to 4 KiB, retained DNS SANs to 256 and 64 KiB in total, and serialized output to 1 MiB. Other SAN types are counted and omitted. Accepted chain and hostname fields on verified success reflect the combined OpenSSL verification. There is no independent revocation, AIA, protocol enumeration or registration expiry assessment. Date observations describe the certificate in its own session.
- The socket fixture exercises production control flow, passes synthetic response bytes to the actual h11 parser and uses real OpenSSL handshakes and application writes over in-memory BIOs. It replaces OS I/O and certificate trust input for synthetic CAs. Live TCP, DNS, customer sites, and every OS/network topology were outside this verification. Plain HTTP and DNS, operators' trust and the OS routing environment remain part of the threat model.
- CR-M03-005 PSL benchmark (M07), CR-M03-006 controlled PSL updates (M08), CR-M04-007 plain DNS limitation and CR-M04-008 IP policy maintenance (M08) retain their existing dispositions. CR-M04-009 subsequently closed within verified M05 scope.
- M05 covers the HTTP/TLS observations above. T05/T06, crawling, authenticated requests, vulnerability scanning, DNS modifications, AI, batch orchestration, qualification, Track B and V0.1 release remain outside the implementation.

## Independent review correction

Reviewed revision a2209e98a1dc900131319e07fdd32590e2de6b3f on draft PR #4. The reviewed revision passed 489 tests at 96% statement coverage in GitHub Actions. The correction retains the HTTPX custom transport, h11 parser, M04 authorization path and isolated TLS diagnostics. [Reviewed CI job](https://github.com/kamilloo/website-modernization-agent/actions/runs/48755898845/job/149883158766).

| Finding | Disposition for independent re-review |
| --- | --- |
| CR-M05-001 | The models check ordered host/scheme plans and registrable-domain suffix consistency, initial and subsequent hop relationships, probe state, body, artifacts, negotiated TLS state and unique attempt/proof provenance. T01 supplies PSL classification. Direct construction and JSON deserialization reject inconsistent records. |
| CR-M05-002 | Missing, invalid, duplicate, conflicting and oversized Content-Type produces unknown_content_type, preserves the status, and withholds body interpretation. A single valid non-HTML type yields not_html. No sniffing. The synthetic examples include a 200 response with inconclusive type. |
| CR-M05-003 | Probe and attempt boundaries preserve independent successes and failures. A pure model construction failure can retry validation of captured data without replaying I/O. Persistent failures record fixed safe codes. If typed final inventory cannot be assembled, evidence from validated observations remains available. Artifact hashes that would lack their inventory references are omitted. Evidence-construction failures leave other valid evidence available. Cancellation and interruption propagate. |
| CR-M05-004 | Evidence includes applied policy/configuration, resolver identity, probe/hop/attempt IDs and authorization references. TLS observations also carry TLS policy and trust-store version and hash where applicable. Inferred body, redirect and certificate-time assessments carry supporting observation references. The verified marker is limited to the positive TLS verification fact. |
| CR-M05-005 | Retained complete value redaction for Server and X-Powered-By. Syntax and length limits alone cannot prevent an otherwise valid token from containing a secret or tenant identifier. A curated product vocabulary would require versioning and privacy review. T06 gets only presence from these two headers and will have reduced detection capability there. Bounded HTML and other approved signals remain available. |
| CR-M05-006 | Monotonic deadline checks cover header processing, the start and end of artifact processing, and final acceptance. A late capture is omitted with a typed reason and observed status remains. Injected-clock tests cover header, artifact and final inventory processing. |
| CR-M05-007 | ToolResult and evidence source identifiers align with T01/T02 and use T03/T04. |
| CR-M05-008 | Diagnostic outcome identifies ineligibility, operator disablement, exhausted budget, construction failure, or a modeled attempt. A modeled attempt requires a distinct ID and proof and is valid only after certificate verification failure. A complete probe requires the appropriate completed and successfully parsed attempt. Aggregate counts remain per hostname. |
| CR-M05-009 | Identity-only HTTP body handling remains. Support for compression would require bounded incremental decompression and its own review. |
| CR-M05-010 | Verified chain, trust and hostname fields reflect the combined OpenSSL result under this configured policy. Independent exhaustive chain review and revocation assessment remain outside scope. |
| CR-M05-011 | Verification uses fixtures with real h11 and OpenSSL processing and controlled transport I/O. Live TCP, DNS and customer-site evaluation remain for M08. |

Correction verification — 535 tests passed locally in 88.49 seconds, including the 489 reviewed scenarios and 46 new cases. Statement coverage was 2,775 of 2,903 (96%). Locked sync, Ruff, strict mypy, source CLI smoke, hash-checked wheel installation and guarded installed-wheel smoke passed. The locally built correction wheel SHA-256 was `aa9d1fc5534b2526a6dcfe96efee8ba7423ad584104d1d60833d709daf9d6e74`. The lockfile and dependency selections are unchanged. Six examples were regenerated through the installed wheel. [Synthetic ToolResults](m05-web-examples.jsonl) · [Draft PR and correction CI](https://github.com/kamilloo/website-modernization-agent/pull/4).

CR-M04-009 closed on 2026-12-11 within verified M05 production transport-path scope (synthetic socket boundary, real h11 parsing and OpenSSL memory-BIO handshakes). Not universal SSRF certification or live network verification. Registry-specific endpoint and redirect policy remains mandatory M06. CR-M03-005, CR-M03-006, CR-M04-007 and CR-M04-008 retain their recorded dispositions.
## Final acceptance
[Final review, exact accepted revision, verified merge and remaining findings](m05-acceptance.md). 535 tests and 2776/2903 statements in correction CI; no independent live test.
