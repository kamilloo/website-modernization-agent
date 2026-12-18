# ED-001 / BAT-002 — Exploratory assessment coverage investigation

The stored discovery batch produced **5 published candidates, 8 reviews, 2 scoped negative qualifications and 15 insufficient-data qualifications** from 30 valid audits. The largest actionable coverage gap is how qualification treats verified redirects between the planned apex and www hostnames. Fourteen of the 15 insufficient-data audits finished every HTTP probe with HTTP 200 and passed both verified TLS checks. All 14 still failed both the R03 coverage gate and the final HTTPS origin gate. Nine also hit the offline HTML parser's resource limits. The fifteenth audit had two HTTP-tool timeouts.

For potencjalstrony.pl, the batch supports specific certificate and HTTP redirect conversations. It also shows where WMA needs better coverage diagnostics before an operator can confidently triage a result. The evidence supports five technical leads and an additional redirect opportunity in the review queue. Technology detections in this batch do not establish redesign need, static migration suitability, or customer intent.

## Integrity and counts

- Checked strict JSON, file inventory, reference byte counts and SHA-256 for all 248 referenced artifacts. The 249 JSON files comprise the run manifest, batch report, import, occurrence index, 30 audits, 30 qualifications, 180 tool executions and 5 candidate reports. The run manifest is the local reference root. The stored input size and digest matched one local input file. Independently checked decoded lengths and content hashes of all 110 retained HTML artifacts.
- Ran the repository's offline validator with a socket audit guard. It validated pinned configuration, occurrence and audit membership, typed tool results, T03–T06 linkage and rule evidence. It reproduced all 30 stored qualifications, reconciled the batch summary and verified all five candidate publications against their qualifications. This establishes local integrity and reproducibility. The root manifest had no independent trusted digest supplied for this investigation. [Offline validator](../../src/website_modernization/discovery/replay.py#L44) · [Artifact store](../../src/website_modernization/discovery/store.py#L175)
- Three groups supplied ten accepted records each. All 30 occurrences have their own valid audit. There were zero rejected records, reused audits, invalid targets, unresolved identities or publication failures. Candidate rate was 5/30 (16.7%). The eight review entries and five candidate publications reconcile with their qualification counts.
- The batch and all 30 audits have stored status `partial`. Every audit has a T05 limitation. All 180 slots have stored tool results, including the 27 blocked and three skipped T05 results. Tool coverage, audit status and qualification answer different questions.

## Root-cause distribution

The rows in the first two tables are mutually exclusive within their qualification outcome. Rule and tool counts later in the report can overlap.

| Insufficient-data cohort | Audits | Evidence and blocking prerequisites |
| --- | ---: | --- |
| Completed canonical redirects with analyzed HTML | 5 | All four root probes ended with HTTP 200, both TLS checks verified and all captures were analyzed. An HTTP chain crossed the planned apex/www pair and ended on verified HTTPS. R03 remained unknown for the redirecting hostname. Its separate HTTPS probe also ended on the paired hostname, failing the final-origin equality clause in the scoped negative decision. |
| Completed canonical redirects with incomplete HTML analysis | 9 | Same two qualification gates as the five above. All 36 retained captures across these audits reached a T06 resource limit, adding an independent HTML coverage blocker. |
| HTTP-tool timeouts with opposite-direction redirects | 1 | The initial HTTP and HTTPS probes for one planned hostname timed out. Both probes from its paired hostname reached verified HTTPS 200 on the first hostname. T04 passed on both hosts. T03 inventory was incomplete and T06 analyzed both available captures but inherited incomplete source coverage. The resolved paired-host redirect still left R03 unknown under the current rule. |
| **Total** | **15** | All 15 had affirmative R01 and R02 nonmatches and no review flag or supported candidate match. |

The five complete-artifact cases already have the web evidence needed to evaluate a future policy that explicitly recognizes canonical redirects within the plan. The other nine completed web cases also need HTML coverage repaired or reassessed. Recovering more HTML could reveal review signals, so this is a coverage estimate and carries no prediction of final outcomes. The timeout case still needs an HTTP observation for each missing probe. The successful HTTPS handshake and redirected response observed on that hostname help narrow the gap.

| Review cohort | Audits | Evidence and disposition |
| --- | ---: | --- |
| Form dependency question only | 5 | Medium-confidence eligible form markers on the captured pages. R08 stays unknown and raises a dependency question for the owner. |
| Form dependency question with redirect opportunity | 1 | Same review trigger, with two direct HTTP 200 responses supporting R03 on both planned hostnames. The qualification retains both matches under review precedence. |
| HTTPS downgrade during a redirect | 2 | Each recorded verified HTTPS 301 → HTTP 301 → verified HTTPS 200 across the planned pair. The intermediate plain-HTTP hop warrants review even though the chain finished securely. One audit also had incomplete T06 analysis. |
| **Total** | **8** | Nine origin-scoped form review rows across six audits and two downgrade review rows across two audits. No additional review trigger was recorded. |

The review queue contains zero same-host 5xx triggers, external redirect attribution triggers, contradictory certificate observations, expiry or lifecycle triggers, static feasibility triggers, or matched commerce, payment or booking signals. The form evidence establishes markup presence and supports an owner question about the form's role.

## Qualification rule coverage

Counts are per audit. `M` = matched, `N` = affirmative nonmatch, `U` = unknown. All 240 rule outcomes were applicable. Review flags are separate from rule state. The batch field `missing_data_counts` counts aggregate unknowns. A matched rule can still have an unresolved scope, as with R03 on four candidates.

| Rule | All 30 M/N/U | Insufficient 15 M/N/U | Review 8 M/N/U | Published 5 M/N/U | Scoped negative 2 M/N/U | Evidence gap or restriction |
| --- | --- | --- | --- | --- | --- | --- |
| R01 HTTPS unavailable with HTTP working | 4/26/0 | 0/15/0 | 0/8/0 | 4/1/0 | 0/2/0 | Candidate matches pair HTTP success with explicit verified certificate rejection. Three candidates have a separate host scope without the required combination. |
| R02 verified certificate rejection | 4/26/0 | 0/15/0 | 0/8/0 | 4/1/0 | 0/2/0 | All verified attempts gave a definitive result. No aggregate gap. |
| R03 HTTP-only success or verified HTTPS redirect | 6/2/22 | 0/0/15 | 1/0/7 | 5/0/0 | 0/2/0 | Cross-host canonical redirects within the plan fail the same-host test. A timeout also leaves one initial HTTP observation missing. |
| R04 legacy technology | 0/0/30 | 0/0/15 | 0/0/8 | 0/0/5 | 0/0/2 | Approved legacy version policy unavailable. Technology markers and version strings alone cannot establish obsolescence. |
| R05 observed server error | 0/3/27 | 0/0/15 | 0/1/7 | 0/0/5 | 0/2/0 | All 110 completed probes ended with 200. The rule requires two successful same-host responses for a host-level nonmatch. Redirects ending at the other planned hostname and probes without a response leave that host's result unresolved. |
| R06 near expiry | 0/0/30 | 0/0/15 | 0/0/8 | 0/0/5 | 0/0/2 | 27 registry access blocks and three unsupported registries. No registration object, event coverage or anchored expiry was available. |
| R07 static feasibility | 0/0/30 | 0/0/15 | 0/0/8 | 0/0/5 | 0/0/2 | Informational-content classifier unavailable and no eligible static review flag in this batch. Static feasibility also requires understanding operational dependencies. |
| R08 functional complexity | 0/0/30 | 0/0/15 | 0/0/8 | 0/0/5 | 0/0/2 | Six form questions. Other audits had no qualifying dependency indicator. The root-page scan cannot establish absence of dependencies. |

The two scoped negative decisions had complete web and eligible HTML coverage and affirmative R01–R03 nonmatches. R04, R06, R07 and R08 stayed unknown under the policy. R05 unknown is distinct from observed 5xx and does not itself block the negative decision. NASK access blocks and unsupported registries do not independently force an insufficient-data outcome. [Qualification rules v1.1](../specifications/qualification-rules.md) · [Qualification implementation](../../src/website_modernization/discovery/qualification.py#L612)

## Tool-level observations

| Tool | Stored results | Interpretation |
| --- | --- | --- |
| T01 identity | 30 success | All targets validated and entered the audit plan. |
| T02 DNS | 30 success | Across 360 queries, 220 answers, 136 NODATA and four NXDOMAIN observations. These DNS outcomes did not cause an incomplete inventory. |
| T03 HTTP | 25 success, 5 partial | 120 planned and attempted probes. 110 completed with final HTTP 200, eight rejected certificates and two timed out. |
| T04 TLS | 30 success | 60 completed verified attempts, with 52 passes and eight explicit hostname mismatches. Tool success indicates completed assessment and can include a verified rejection. |
| T05 registration | 27 blocked, 3 skipped | The registry manifest's unverified access policy blocked the 27 eligible lookups. The other three targets were unsupported by the configured registry. Zero reservations and zero registry requests were recorded. |
| T06 technology | 15 success, 15 partial | 110 retained artifacts assessed, 68 fully analyzed and 42 resource-limited. No capture truncation, omitted artifact, encoding failure, T06 deadline or output limit contributed to these partials. |

### All five partial T03 executions

- **Four certificate cases.** Both HTTP probes completed per audit. Both HTTPS probes failed verification before returning HTTP status, eight failures in total. T04 separately recorded a typed verified hostname mismatch at each corresponding hostname. These are actionable observed certificate outcomes. The HTTP tool correctly retained the available evidence and the four audits published candidates.
- **One timeout case.** Two initial probes timed out after approximately 10 seconds each, consistent with the T03 per-hop cap. Both have peer evidence and the HTTPS hop records verified TLS, but neither shows an HTTP status. The other two probes completed. The retained evidence supports a timeout after some connection progress and does not establish the exact stalled operation or its cause. No same-host 5xx, rate limiting, HTTP body truncation, unsupported encoding, redirect loop, destination denial or batch budget skip caused these five partials.
- All five T03 result envelopes have an empty top-level error list. The actionable errors are nested in probes and hops. Batch reasons label all five `T03:tool_returned`, the same reason as successes, which hides the difference between confirmed certificate rejection and timeouts in aggregate reporting. [T03 hop budget and probe handling](../../src/website_modernization/tools/http_checker.py#L428) · [Slot reason selection](../../src/website_modernization/discovery/observations.py#L213)

### All 15 partial T06 executions

| Partial trigger | Audits | Evidence |
| --- | ---: | --- |
| Incomplete upstream source only | 4 | Three certificate cases and the timeout case. Both captured pages per audit were analyzed. |
| Own artifact resource limit only | 10 | Nine insufficient-data audits and one downgrade review. Four artifact-level failures per audit. |
| Both triggers | 1 | One certificate candidate. Both captured pages hit a resource limit. |
| **Total** | **15** | 10 insufficient-data, 1 review and 4 candidate audits. |

Read-only, socket-guarded rescanning of the 42 stored partial artifacts reproduced all failures. **38** hit the 8,192-character unfinished HTML buffer guard while inside a style block. **Four** from a single audit hit the 4,096-character attribute value guard on a script `src`. These counts are artifact executions. Counting distinct body hashes within each affected audit yields 23 bodies across 11 audits. Eighteen artifacts yielded marker matches before reaching a limit, and 24 yielded none. Retained positive markers can still be useful, while detection coverage is incomplete. Across the batch, 16 T06 executions reported some finding or feature signal and 14 reported unknown detection. [T06 attribute guard](../../src/website_modernization/tools/technology_detector.py#L309) · [T06 unfinished-buffer guard](../../src/website_modernization/tools/technology_detector.py#L415) · [Detector specification](../specifications/tools/T06-technology-detector.md)

## Published candidate evidence

| Published cohort | Audits | Validated opportunities and limits |
| --- | ---: | --- |
| Verified hostname mismatch with working HTTP | 4 | Eight R02 host-scope matches cite the verified rejection and typed hostname mismatch. Five R01 host-scope matches cite direct HTTP 200 on the same host and the T04 rejection. The same five HTTP scopes support R03. Three paired HTTP probes finished on the other host and stayed unresolved for R03. |
| HTTP-only success with working HTTPS | 1 | A direct root HTTP 200 supports one R03 opportunity. TLS passed on both planned hosts. The paired HTTP redirect leaves that other R03 host scope unresolved. |

The five publications contain 19 opportunity rows in total (5 R01, 8 R02, 6 R03). These are scoped observations and can describe related work on one site. Replay checked each publication against the eligible rule matches and their typed references. The evidence supports discussing certificate or redirect configuration on the observed hosts. A direct HTTP 200 establishes behavior at the tested root, and the certificate evidence reflects the tested connections. All five candidates retain the registry, legacy-policy, informational-classifier and complexity limitations.

## Proposed findings and implementation priorities

Severity reflects operator impact and measured coverage in this batch. Priority reflects recommended engineering order. All changes below are proposals.

| Priority | Finding and severity | Classification and evidence | Recommended action |
| --- | --- | --- | --- |
| P1 | **ED-001-F01 — Canonical redirect coverage, High** | Qualification scope gap. The documented R03 same-host clause is conservative by design. The separate final HTTPS origin equality check further narrows which healthy, in-plan redirects satisfy the negative decision. Fourteen complete web audits hit both checks, five with no additional coverage blocker. R05 also loses host-level coverage on these chains. | Review R03 and the HTTPS negative-decision gate together. Specify how to credit complete, verified apex/www canonical chains while retaining initial and terminal attribution. Keep external redirects, downgrade, unverified hops, loops and missing responses explicit. Add offline replay cases and separate final-response coverage from direct host-response coverage in R05 reporting. |
| P1 | **ED-001-F02 — Bounded HTML scan stops at irrelevant content, High** | Confirmed implementation coverage defect within an intentional resource safeguard. All 42 locally reproduced failures came from style buffering or an overlong script attribute after T03 captured valid complete bytes. Nine insufficient-data audits had this independent blocker. | Evaluate bounded streaming over inert style content and skipping an overlong marker value while continuing safe scanning. Keep hard time, memory, input and evidence limits. Record a specific guard reason. Use synthetic long style blocks and script attributes, including malformed inputs and later valid markers, for regression checks. |
| P2 | **ED-001-F03 — Partial reasons obscure operator action, Medium** | Reporting gap. Five T03 partials share the same batch reason as successful executions. T06's top-level reason covers inherited source loss and independent parser limits. | Aggregate nested typed reasons and expose a sanitized summary of the blocking qualification prerequisites. Distinguish observed certificate findings, recoverable missing data, upstream gaps, policy restrictions and parser guards. |
| P2 | **ED-001-F04 — Review queue mixes distinct decisions, Medium** | Intentional review precedence with limited triage. Six of eight reviews were forms and two were downgrades. One form review contained a supported R03 opportunity. | Give downgrade evidence and owner dependency questions separate review labels and display supported opportunities in the same queue entry. Assess form triage using labeled examples before changing precedence or confidence thresholds. |
| P3 | **ED-001-F05 — Probe timeout phase is coarse, Low** | Bounded observation with diagnostic limits. Two probes in one audit hit the per-hop cap and returned no status, despite peer evidence and verified HTTPS on one connection. | Add safe phase diagnostics to distinguish connection, TLS, response headers and body. Evaluate bounded rechecks only in a separately authorized run. This batch offers little evidence for increasing the timeout globally. |
| P3 | **ED-001-F06 — Broader modernization hypotheses lack prerequisites, Medium** | R04 has no approved version policy, R07 lacks a classifier and R08 is limited to positive root-page signals. R06 is policy-blocked or unsupported across the batch. | Use human review for site purpose and business dependencies. Evaluate a curated legacy policy and informational classifier against labeled offline data if those hypotheses become priorities. Keep renewal evidence outside the current operating scope and retain registry gating. |

Start with the paired-host coverage policy and bounded parser recovery. Either change alone leaves the other blocker in the nine overlapping cases. Reporting and review triage would help operators act on the evidence while those engineering changes are evaluated.

## Investigation limitations

- One selected Polish-market batch of 30 targets in three groups, captured in one sequential run. Rates and distributions describe this sample. There was no independent prospect labeling or subsequent outcome data to assess accuracy, funnel conversion or commercial value.
- All assessment evidence comes from stored root GET observations, DNS, TLS checks and offline HTML markers. Coverage excludes authenticated pages, user journeys, rendered JavaScript, form behavior, owner requirements and hidden systems. The single run cannot establish persistence, current status or the cause of the timed-out operations.
- Offline replay validates stored evidence linkage and deterministic decisions. The parser rescan reproduces resource guards on saved bytes. Neither supplies a new observation of a remote site. Estimates of policy or parser improvements are conditional and no replacement qualification was issued.
- The report uses aggregate evidence. No prospect domains, private artifact identifiers, hashes, raw captures, redirect destinations or certificates are included. No new network requests were made. Implementation, rules, NASK access, M08 and V0.1 authorization were outside the investigation.
