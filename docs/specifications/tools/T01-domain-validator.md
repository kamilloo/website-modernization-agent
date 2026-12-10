# T01 — Domain Validator
Accepted M03 engineering specification; T01 version 0.1.1. Implements FR-006 and T01 portion FR-002/003/016. No network. Extracting labels is not validation. Use urllib.parse only with explicit authority validation, idna (IDNA2008/UTS #46 nontransitional with STD3 rules), tldextract (offline PSL). Do not implement own PSL parser or silently fetch updates. Validate exact resolved versions, upstream licence, bundled snapshot source/version/hash and licence independently; use packaged snapshot with suffix_list_urls=(), cache_dir=None, fallback_to_snapshot=True or equivalent tested configuration. ICANN section only for registrable_domain (private PSL suffixes not treated as registries); document consequence e.g. tenant.blogspot.com -> blogspot.com. Pin snapshot through dependency lock and record version/hash in evidence details; no network/update/cache writes at runtime. Missing/unusable snapshot is tool failure, not invalid domain. No requirement to know live registry status.

## Input and normalization policy
ToolRequest from M02: target nonblank UTF-8 string, timeout positive, policy_version/config_version. Raw input retained from S01; do not mutate seed. Trim surrounding ordinary ASCII spaces for parsing, reject embedded whitespace/control characters (including tabs/newlines before urlsplit), backslashes and invisible/control characters in authority. Reject oversized input (4096 UTF-8 bytes) before parsing; no truncation for validation. Invalid M02 request (blank/nonstring/lone surrogate) fails at request construction; CLI catches safely, exit 2, no forged result. Do not relax shared request invariants.

Accept bare DNS hostname, or hostname with path/query/fragment, or explicit http:// or https:// URL (case insensitive). Bare target defaults to https for normalized URL only, not a finding of HTTPS availability. No protocol-relative URL, userinfo, unsupported scheme, empty authority, malformed port, percent-encoded hostname or ambiguous numeric host. Reject literal IPv4/IPv6 including bracketed, IPv4 shorthand/hex/octal/integer forms (including alternative numeric final labels where ambiguous), zone identifiers. Reject localhost and descendants, single-label/intranet names, local/internal/lan/home.arpa and special-use names .test/.invalid/.example/.onion and descendants; reserved example.com/.net/.org are allowed as synthetic fixtures (no networking). Reject unknown or public-suffix-only names, based on pinned PSL; not a claim of nonregistration. Accept registered-syntax .pl and other recognized TLDs (market eligibility determined separately). Reject labels with underscores or leading/trailing hyphens, empty internal labels; permit one trailing DNS root dot and remove it for canonical host. Convert IDN to lowercase ASCII A-labels; enforce <=63 octets/label and <=253 octets overall excluding root dot; verify IDNA validity. Preserve distinct www and subdomains.

Ports: only scheme-default 80 for HTTP and 443 for HTTPS allowed; reject cross-scheme and nondefault ports under initial conservative policy, even though 80/443 are later network allowlist. Bare host with explicit :80 uses HTTP, :443 uses HTTPS; other ports blocked (no inferred protocol from other ports). Reject empty/nondecimal/out-of-range/ambiguous port syntax; remove explicit default port from normalized URL, retain port field (explicit integer or null). Do not infer availability. No credentials. Check authority parsing independently of URL parser normalization. Preserve path/query spelling (empty path remains empty), strip fragment from normalized URL; retain path, query and fragment fields privately, use null for absent query/fragment (empty delimiters may normalize away; document). Do not decode/re-encode path/query or use them as audited identity; future HTTP probes consume origin, not arbitrary supplied path. No URL fetch. Normalized origin = scheme://hostname (default ports omitted). Sensitive material in arbitrary paths/query must not be printed to terminal or committed. For rejected credential-bearing/unsafe potentially sensitive inputs, redact target/original_input using a fixed placeholder, omit URL components and evidence subjects containing raw input. S01 original private source remains authoritative; explicit exception to raw preservation for secret-bearing rejected targets. Redact even if multiple errors, before any diagnostic; no exception repr or raw trace in normal CLI. Output private. Document exact redaction rules.

## Accepted typed result
ToolResult[ValidatedDomain] uses existing envelope. tool_name T01, tool_version explicit implementation version. Data fields:
| Field | Type / meaning |
|---|---|
| is_valid | bool; true iff syntax and initial policy pass |
| original_input | str; exact accepted input or safe redacted placeholder for sensitive rejected inputs |
| normalized_url | str or null |
| normalized_origin | str or null |
| scheme | http/https or null |
| scheme_inferred | bool or null |
| hostname | lowercase ASCII IDNA str or null |
| registrable_domain | str or null |
| subdomain | str or null (apex null) |
| public_suffix | str or null |
| path | str or null |
| query / fragment | str or null |
| port | explicit int or null |
| is_idn | bool or null (Unicode input or A-label hostname) |
| reason_code | stable enum or null (null for valid) |

The model requires the complete normalized identity on valid results and rejects a reason on valid data. It checks canonical hostname, registrable domain, suffix, subdomain, scheme, default port, origin and URL for consistency. Rejected results require a reason and have no normalized fields. These invariants apply to construction and JSON deserialization.

Validation outcome mapping:
| Outcome | ToolStatus | data.is_valid | reason/error |
|---|---|---|---|
| accepted | success | true | no errors |
| syntactically invalid or unsupported PSL suffix | success | false | reason_code, not execution failure |
| prohibited target by policy | blocked | false | reason_code and nonretryable structured ToolError |
| unexpected dependency/internal failure | failed | no data | safe structured ToolError |
| unsupported policy or configuration version | failed | no data | nonretryable `unsupported_policy_version` or `unsupported_config_version` |
| PSL time budget exhausted | timeout | no data | retryable `psl_timeout` |

Stable codes at minimum invalid_url, invalid_hostname, invalid_idna, unknown_suffix, public_suffix_only, input_too_long, invalid_port, ip_literal, unsafe_scheme, credentials, unsafe_port, local_target, unsafe_authority, dependency_failure, internal_error; document mapping and deterministic precedence, allow finer codes if tested. Invalid/blocked results expose no usable normalized URL/origin/host for downstream network actions. Evidence uses observed facts for deterministic checks, e.g. domain.syntax_valid when actually evaluated, domain.policy_allowed, domain.hostname, domain.registrable_domain, domain.public_suffix; include policy/config and PSL provenance in details. Do not assert syntax invalid merely because policy blocks it; unknown checks null or omit. domain.validation_passed is overall outcome. Use valid UUIDs, UTC timestamps, monotonic duration, safe subjects; preserve M02 UNKNOWN-null and finite JSON rules. "verified" only denotes deterministic check against pinned rules, not DNS/registration/trust. No network-ready claim.

Synthetic success example: input https://WWW.example.com/oferta?lang=pl#top -> normalized_url https://www.example.com/oferta?lang=pl, normalized_origin https://www.example.com, hostname www.example.com, registrable_domain example.com, suffix com, subdomain www, scheme https, scheme_inferred false, path /oferta, query lang=pl, fragment top, port null, is_idn false. Another: sklep.example.com.pl -> hostname sklep.example.com.pl, registrable_domain example.com.pl, suffix com.pl, subdomain sklep (verify pinned PSL). Polish IDN fixtures e.g. żółć.pl (derive A-label using independently checked IDNA); no live observation.

## Version and execution provenance

T01 supports policy and configuration version `1.0`. It rejects unsupported versions before parsing the target and reports neither version as applied. Evidence records applied versions when validation runs. Caller-provided unsupported values stay out of diagnostics.

The PSL subprocess receives the remaining request timeout in seconds, measured from execution start using the monotonic clock and capped at ten seconds. An exhausted budget prevents launching the worker. If process startup extends beyond the budget, any late response is discarded. A worker timeout produces `ToolStatus.TIMEOUT` and no domain data. CLI exit code 1 covers timeouts.

Evidence identifies the `configured_psl` independently of the lookup outcome. `psl_lookup_status` is `not_attempted`, `incomplete` or `completed`. A completed worker response confirms the snapshot hash and successful use of its ICANN rules, including a lookup that returns an unknown or suffix-only rejection. Early rejections leave integrity unknown and use false. A failed or timed-out worker leaves integrity and use unknown.

## Consumer contract
DomainValidator.execute(request: ToolRequest) -> ToolResult[ValidatedDomain], compatible with Tool protocol. M07 orchestration may enrich copy of WebsiteSeed after accepted result and dedupe by hostname (not registrable domain); retain provenance and memberships. M03 does not implement that loop. T02 may use host/domain, T03 origin/host, T04 host, T05 registrable domain; none may treat T01 as proof of public IP, registration, availability, certificate trust or expiry. M04 actual-destination security required independently on every network call and redirect.
## Acceptance and deferred work
[Final M03 review](../../evaluation/m03-acceptance.md). CR-M03-005 performance benchmark deferred M07; CR-M03-006 controlled PSL freshness/update procedure deferred M08. No runtime network downloads. M04 actual destination safety independently required.
