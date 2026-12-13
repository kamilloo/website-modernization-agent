# Risk register

Qualitative planning judgments, not empirical probabilities. Owners are proposed roles.

| Risk | Priority | Mitigation / gate |
|---|---|---|
| Data loss or email/site disruption in later migration | Critical | Separate authorized project, verified backups, DNS/email inventory, staged acceptance and rollback |
| Low customer conversion / inadequate margin | High | Verify demand, labor and acquisition costs before scaling |
| Hidden backend or email dependencies | High | Unknown is not absent; consultation required |
| Unsafe outbound network calls / SSRF | Critical | Actual IP validation, redirects, time/body limits, adversarial tests |
| Misleading technology inference | High | Evidence signatures, confidence, fixtures, unknown outcomes |
| Registry/source quotas or restricted reuse | High | Source policy, caching, rate limit, partial results |
| Noncompliant marketing or personal data handling | High | Separate discovery and outreach; verify Polish legal requirements |
| Dependency/fingerprint licence conflicts | High | Separate licence register and distribution gate |
| AI hallucinations/prompt injection (future) | High | Untrusted content, read-only tools, grounded output and validation |
| Free-tier changes and vendor dependency | Medium | Verify current prices and alternatives, portable code |
| Scope creep | High | P0 only; independent successor milestones |
| Public repo disclosure | High | No customer identifiers, invoices, credentials or raw audits |

Original pilot exposed preservation and domain lifecycle risks. No verified current customer status or legal opinion is asserted here. Reassess after fixture results and first permitted pilot.

## Pilot and scope updates
Observed recovery gaps and GitHub permission failure are documented in [PoC-001 evaluation](case-studies/poc-001-evaluation.md). Explicitly track missing originals, screenshot reconstruction, failed permissions, rollback untested and legal review pending. Named publication authorized for this case only; future data disclosure requires review. Risk owners remain unassigned. Track B privileged operations deferred.
## M03 deferred review findings
| ID | Risk | Mitigation / gate |
|---|---|---|
| CR-M03-005 | Per-target PSL subprocess overhead at batch scale | Benchmark M07 and evaluate isolated reuse if justified; no empirical batch results yet. |
| CR-M03-006 | Pinned April 2025 PSL may be stale | Controlled snapshot freshness/update procedure before V0.1/M08; retain pinned provenance and offline behavior. |

Actual destination/redirect safety remains critical and mandatory at M04+. T01 validated identity alone does not establish a safe public IP. Cross-platform verification remains open, Linux tested.
## Outstanding review findings
| ID | Status / gate | Work |
|---|---|---|
| CR-M03-005 | Open M07 | PSL subprocess benchmark. |
| CR-M03-006 | Open M08 | Controlled PSL freshness/update procedure, pinned provenance and regression tests; no runtime downloads. |
| CR-M04-007 | Documented limitation | Plain DNS lacks cryptographic authentication/encryption and DNSSEC validation. |
| CR-M04-008 | Open M08 | Controlled special-purpose IP policy maintenance and regression verification before V0.1. |
| CR-M04-009 | Closed within M05 scope | Actual HTTP/TLS transport path verified with synthetic I/O; M06 registry gate remains. |

Cross-platform testing remains non-blocking before wider distribution (Linux tested).

## Mandatory M05 security integration — CR-M04-009 (closed within verified M05 scope)
Before arbitrary target connections, actual HTTP/TLS transport must enforce fresh trusted resolution for each connection and redirect (including same host), numeric-only pinning without implicit hostname re-resolution, proof expiry/single use, fail-closed private/non-global/mixed/incomplete answers, actual peer IP/port checks before application data, original Host/SNI, certificate hostname/trust verification, no proxy/environment/OS fallback, bounded HTTP/S ports 80/443, deadlines, max 5 redirects and 2 MiB decoded body, sanitized artifacts and adversarial offline tests. Isolated unverified certificate diagnostics must not send application data or weaken normal trust. M04 synthetic peer tests are not integrated SSRF protection. M06 registry transport policy remains separate.
CR-M04-009 closed on 2026-12-11 within verified M05 production transport-path scope (synthetic socket boundary, real h11 parsing and OpenSSL memory-BIO handshakes). Not universal SSRF certification or live network verification. Registry-specific endpoint and redirect policy remains mandatory M06.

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
M06 technical implementation accepted on 2026-12-13 within verified offline scope. Registry-specific transport controls accepted in synthetic socket/h11/OpenSSL BIO tests only. CR-M06-008 remains OPEN: NASK access=unverified, blocked before DNS; automated-use, retention/reuse and quotas unresolved. Separate evidence and human acceptance required before live enablement. No universal SSRF guarantee, live verification or V0.1 release.
## Outstanding M06 findings and dispositions
| ID | Disposition |
|---|---|
| CR-M06-007 | Accepted with M07 integration constraint: retain enclosing RegistrationResult.resolver and hop references when aggregating evidence. |
| CR-M06-008 | OPEN operational blocker; live NASK access disabled before DNS. |
| CR-M06-009 | P3 OPEN M07. Registry rate limiting is process-local. Mandatory batch-wide coordination in M07: preserve process limiter; coordinate concurrency, pacing, quota and stop/backoff signals without circumvention. |
| CR-M06-010 | P3 accepted limitation. Only .pl mapping implemented. Preserve explicit unsupported outcomes; evaluate additional suffixes later. Unsupported is not registration absence. |
| CR-M06-011 | P3 OPEN M08. Synthetic corpus closely reflects authored signatures. Independent holdout and real-world evaluation under permitted access conditions in M08. |
| CR-M06-012 | P3 OPEN before wider distribution. Descriptor-based file security uses POSIX-specific features. Preserve cross-platform verification; Linux verified, no weakening controls. |
| CR-M06-013 | P3 accepted documented limitation. External detection engines screened but not benchmarked. Document selection limitation; comparative evaluation if justified. No empirical superiority claim. |

M07 must continue independent tools when T05 is blocked/skipped, preserve unknowns and never treat unavailable registry evidence as negative website condition. No quota circumvention. Preserve CR-M03-005 (M07 PSL benchmark), CR-M03-006 (M08 controlled PSL updates), CR-M04-007 (plain DNS limitation), CR-M04-008 (M08 IP policy maintenance), CR-M04-009 (closed within verified M05 scope only), CR-M05-005 (technology header redaction), CR-M05-009 (identity-only capture), CR-M05-010 (chain/revocation limitation), CR-M05-011 (M08 controlled live evaluation). [Earlier dispositions](../evaluation/m05-acceptance.md).
