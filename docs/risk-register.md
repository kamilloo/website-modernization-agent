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
| CR-M04-009 | Mandatory M05 | Actual HTTP/TLS transport integration and verification. |

Cross-platform testing remains non-blocking before wider distribution (Linux tested).

## Mandatory M05 security integration — CR-M04-009 (open)
Before arbitrary target connections, actual HTTP/TLS transport must enforce fresh trusted resolution for each connection and redirect (including same host), numeric-only pinning without implicit hostname re-resolution, proof expiry/single use, fail-closed private/non-global/mixed/incomplete answers, actual peer IP/port checks before application data, original Host/SNI, certificate hostname/trust verification, no proxy/environment/OS fallback, bounded HTTP/S ports 80/443, deadlines, max 5 redirects and 2 MiB decoded body, sanitized artifacts and adversarial offline tests. Isolated unverified certificate diagnostics must not send application data or weaken normal trust. M04 synthetic peer tests are not integrated SSRF protection. M06 registry transport policy remains separate.
