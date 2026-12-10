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
