# M05 implementation evaluation

Status — implementation for independent technical review and human acceptance. CR-M04-009 remains open.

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

The JSONL examples contain five synthetic ToolResults generated from the installed wheel. They include complete and partial HTTP observations and a verified, untrusted and expired certificate assessment. Synthetic certificate and evidence identifiers vary by execution. [Synthetic ToolResults](m05-web-examples.jsonl).

## Limits and outstanding findings

- HTTP keeps at most 2 MiB of identity-encoded HTML per final response and 12 MiB for the serialized result including the final newline. Header names are allowlisted and free-form server and technology header values are redacted. Redirect queries are refused. URL hashes support correlation within an execution and are unsuitable as anonymization. HTML may contain private data and remains untrusted.
- T04 limits DER input to 128 KiB, individual fields to 4 KiB, retained DNS SANs to 256 and 64 KiB in total, and serialized output to 1 MiB. Other SAN types are counted and omitted. Accepted chain and hostname fields on verified success reflect the combined OpenSSL verification. There is no independent revocation, AIA, protocol enumeration or registration expiry assessment. Date observations describe the certificate in its own session.
- The socket fixture exercises production control flow, passes synthetic response bytes to the actual h11 parser and uses real OpenSSL handshakes and application writes over in-memory BIOs. It replaces OS I/O and certificate trust input for synthetic CAs. Live TCP, DNS, customer sites, and every OS/network topology were outside this verification. Plain HTTP and DNS, operators' trust and the OS routing environment remain part of the threat model.
- CR-M03-005 PSL benchmark (M07), CR-M03-006 controlled PSL updates (M08), CR-M04-007 plain DNS limitation and CR-M04-008 IP policy maintenance (M08) retain their existing dispositions. CR-M04-009 awaits independent technical review and human acceptance.
- M05 covers the HTTP/TLS observations above. T05/T06, crawling, authenticated requests, vulnerability scanning, DNS modifications, AI, batch orchestration, qualification, Track B and V0.1 release remain outside the implementation.
