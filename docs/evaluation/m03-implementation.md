# M03 implementation verification

Accepted and merged 2026-12-10; [final independent review and human acceptance record](m03-acceptance.md).

## Requirements

| Requirement | Implementation evidence |
| --- | --- |
| FR-002 | T01 preserves the input and distinguishes the hostname, subdomain and registrable domain. S01 seed and group membership remain intact. |
| FR-003 | The T01 CLI and module entry points return a typed result. |
| FR-006 | Local syntax, IDNA, PSL and target-policy checks classify inputs. |
| FR-016, NFR-007 | UUIDs, UTC timestamps, monotonic duration, and policy, configuration and snapshot provenance are emitted in the shared envelope and evidence. |
| NFR-001, NFR-010 | Synthetic fixtures run offline. The socket guard covers first extraction and the installed wheel. |
| NFR-002, NFR-003 | T01 enforces the syntactic scheme, port and host policy. Actual destination and redirect protection belongs to future network tools. |
| NFR-008 | Rejected inputs with potentially sensitive content are redacted. Explicit stdout JSON and output files contain private accepted inputs. |
| NFR-009 | Code and PSL data licences were verified independently and dependencies and snapshot bytes are pinned. |
| NFR-011, NFR-013 | Structured error codes distinguish execution failure from rejection. Omitted checks and explicit unknown evidence avoid unsupported facts. |

[Dependency register](../research/dependency-register.md).

## Scenario traceability

| Scenario | Automated check |
| --- | --- |
| M03-T01 | `test_m03_t01_schemes` |
| M03-T02 | `test_m03_t02_hostname_identity` |
| M03-T03 | `test_m03_t03_polish_suffix_and_suffix_only` |
| M03-T04 | `test_m03_t04_idna` |
| M03-T05 | `test_m03_t05_dns_boundaries` |
| M03-T06 | `test_m03_t06_url_components` |
| M03-T07 | `test_m03_t07_port_defaults`, `test_m03_t07_unsafe_and_invalid_ports` |
| M03-T08 | `test_m03_t08_ip_and_ambiguous_numbers`, malformed bracket and zone cases in T11 |
| M03-T09 | `test_m03_t09_prohibited_authority_redaction` |
| M03-T10 | `test_m03_t10_local_and_special_use`, `test_m03_t10_unknown_suffix` |
| M03-T11 | `test_m03_t11_malformed_input` |
| M03-T12 | `test_m03_t12_size_and_request_boundary` |
| M03-T13 | `test_m03_t13_icann_private_policy_and_snapshot_evidence`, `test_m03_t13_missing_or_corrupt_packaged_snapshot`, adapter failure in T15 and the review timeout tests |
| M03-T14 | `test_m03_t14_status_and_evidence`, rejection and failure assertions in T03 and T16 |
| M03-T15 | `test_m03_t15_json_round_trip_and_unknown` |
| M03-T16 | `test_m03_t16_*` in the CLI integration suite |
| M03-T17 | `test_m03_t17_first_use_without_cache` and the existing socket audit hook in the test runner and subprocesses |
| M03-T18 | `test_m03_t18_import_result_remains_unchanged` and the complete 96-test M02 suite |
| M03-T19 | CI step **Verify installed wheel**, using the socket guard and a fresh cache directory |

[Validator tests](../../tests/unit/tools/test_domain_validator.py) · [CLI tests](../../tests/integration/test_domain_cli.py) · [CI workflow](../../.github/workflows/ci.yml).

## Outcome and privacy rules

1. Request-level blank, nonstring and malformed Unicode inputs fail the M02 request contract. The CLI reports exit 2 without a ToolResult.
2. The size limit takes precedence over parsing. The validator strips edge ASCII spaces, rejects remaining whitespace and controls, then checks backslashes, protocol-relative syntax and the scheme.
3. For supported schemes, authority checks handle userinfo, escapes, invisible characters, IPv6 syntax and malformed ports before normalization. UTS #46 and IDNA classify labels and ambiguous numeric hosts. Scheme-default port policy and local names precede PSL checks. A recognized suffix without a domain is a suffix-only rejection. An unrecognized single label is local, and an unrecognized suffix on a multilabel hostname is a suffix rejection.
4. `invalid_url`, `invalid_hostname`, `invalid_idna`, `unknown_suffix`, `public_suffix_only`, `input_too_long` and `invalid_port` return `success` with `is_valid=false`. `ip_literal`, `unsafe_scheme`, `credentials`, `unsafe_port`, `local_target` and `unsafe_authority` return `blocked` with `is_valid=false` and a nonretryable error. `dependency_failure` and `internal_error` return `failed` without data.
5. The validator preserves simple rejected authorities composed of letters, digits, dots, hyphens, underscores and limited port or IP punctuation, optionally prefixed by HTTP(S). Rejected opaque schemes, unsafe authority text, path/query/fragment content and oversized inputs are replaced by `[redacted]`. Failure results always redact the target. An accepted raw target is retained exactly. The component fields distinguish absent query or fragment (null) from empty delimiters (empty string). The normalized URL drops empty query delimiters and fragments.
6. Evidence subjects use the accepted canonical hostname or a fixed label. Evidence records applied policy and configuration version `1.0` after the version preflight. It records the configured PSL separately from confirmed integrity and rule use. Lookups that never run leave integrity unknown and use false. A failed or timed-out worker leaves both unknown. A completed lookup can yield a suffix-based rejection. Execution failure and timeout record an unknown overall validation outcome.

## Implementation decisions and remaining limits

The adapter uses one subprocess per target that reaches PSL classification. This isolates an import-time loopback probe in a locked transitive dependency. The subprocess receives the request budget remaining after parsing, capped at ten seconds. An exhausted budget prevents launch. Subprocess timeout returns `timeout` with a retryable error and CLI exit 1. Process startup adds latency to otherwise local validation, and this work covers individual T01 execution only.

PSL recognition describes syntax against an April 2025 dataset. It provides no live registration, network availability, public address or certificate information. Deployment and regression checks were performed on Linux x86_64 with Python 3.12.16. The project licence decision remains open from M02.

## Independent review corrections

| Finding | Disposition | Regression evidence |
| --- | --- | --- |
| CR-M03-001 | Model construction and JSON deserialization enforce the complete, consistent accepted identity and require a reason for rejected data. Rejected data omits normalized fields. | `tests/unit/models/test_domain.py` |
| CR-M03-002 | The adapter uses the request's remaining monotonic budget and caps the subprocess timeout at ten seconds. Expiration before launch and worker timeout return `ToolStatus.TIMEOUT` with a retryable error. | `test_review_psl_subprocess_uses_remaining_timeout`, `test_review_psl_timeout_has_distinct_status`, CLI timeout exit 1 |
| CR-M03-003 | T01 runs with policy and configuration version `1.0`. Unsupported requests fail before parsing and do not claim applied versions. | `test_review_unsupported_versions_never_applied`, `test_m03_t14_status_and_evidence` |
| CR-M03-004 | Configured snapshot metadata, confirmed hash verification and confirmed rule use are distinct. | `test_m03_t13_icann_private_policy_and_snapshot_evidence`, `test_review_rejection_reports_only_psl_checks_that_ran`, CLI dependency failure and timeout cases |
| CR-M03-005 | Deferred to M07 for subprocess overhead benchmarking. | |
| CR-M03-006 | Deferred until before V0.1 for a controlled PSL update procedure. | |

The T01 tool version is `0.1.1` for these result and execution changes. M03 subsequently accepted and merged; see acceptance record.

## Local quality gates (initial revision)

Baseline `212281d18b6286dcfbf8b06074143e3854964170` passed locked environment sync and all 96 M02 tests before implementation. Verification used Ubuntu 22.04.5 x86_64, CPython 3.12.16 and uv 0.13.13.

| Gate | Result |
| --- | --- |
| `uv sync --locked` | Passed |
| `uv run --locked ruff format --check .` | Passed, 25 files |
| `uv run --locked ruff check .` | Passed |
| `uv run --locked mypy src` | Passed in strict mode, 18 source files |
| `uv run --locked pytest --cov=website_modernization --cov-report=term-missing` | 170 passed, including 96 M02 and 74 M03 cases. Statement coverage 699/703, reported as 99%. |
| Import and all three T01 CLI smoke commands in the M03 task | Passed with the socket guard. M02 returned two groups, four accepted records and zero rejections. |
| Invalid, blocked, failed and malformed CLI requests | Offline integration checks passed for exit codes 3, 3, 1 and 2, respectively. |
| Wheel build, isolated hash-checked runtime install and installed console and module entry points | Passed with the socket guard. First extraction returned hostname `www.example.com` and registrable domain `example.com`. It left the cache path absent. |

[Committed M03 quality gate commands](../tasks/M03-codex-task.md).

## Local quality gates (review corrections)

Locked synchronization, Ruff formatting and lint, and strict mypy passed. The complete suite passed 218 tests, including the 96 M02 regressions, with 770 of 774 statements covered (99%). The importer and both domain CLI entry points passed their synthetic smoke tests. The timeout fixture confirmed exit 1 and a redacted timeout result. The wheel built and installed with the original lock and hash-checked runtime dependencies. First use from the isolated installation passed under the socket audit guard, reported the verified PSL lookup and left the cache path absent.
