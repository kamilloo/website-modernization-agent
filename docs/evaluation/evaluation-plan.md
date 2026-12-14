# Evaluation plan

M02 foundation and M03–M05 T01–T04 offline tests executed and accepted; website audit and candidate evaluation targets remain hypotheses.

## Tool fixtures
T01: IDNA, subdomains, invalid/unsafe URLs, PSL cases. T02: records, no data, NXDOMAIN, timeouts, refused. T03: 200/503, redirects, loops, private destinations, DNS rebinding, oversized/decompression responses, TLS errors. T04: trusted, expired, self-signed, mismatch, unavailable. T05: synthetic RDAP records, missing events, 404/429, service outage. T06: stored HTML/headers, known and unknown signatures, misleading signals, no network calls.

Use offline controlled fixtures and permitted small live comparisons against dig, curl, OpenSSL, official RDAP, independent technology detectors. Record versions, timestamp, expected output, actual output and discrepancy analysis.

## Datasets and metrics
Initial manually reviewed 30-site set: 10 informational, 6 CMS, 4 JS, 4 legacy builders, 3 complex/e-commerce, 3 unavailable. Separate proposed T06 set of 40: 10 WordPress, 5 Joomla/Drupal, 5 legacy builders, 5 static, 5 JS, 5 commerce, 5 custom/unknown. Include negative and adversarial examples; do not treat heuristic detector as ground truth. Keep private customer fixtures out of public Git.

Proposed targets: >=95% core factual accuracy and execution coverage, 100% schema validity after validation, zero unsupported claims in approved reports, zero unsafe requests. Track candidate precision/recall, unknown rate, human correction, runtime, network requests and cost per candidate. 100 sites/20 qualified and 80% manual research reduction are original hypotheses, not release guarantees. Compare against timed manual baseline.

Future experiment: deterministic audit vs single agent vs selective tool calling vs supervisor multi-agent on same frozen data; compare accuracy, evidence completeness, time, API cost, reliability and reviewer effort. Advance only for measured benefit.

## Reference pilot
[EC-001](reference-cases.md) is a proposed reference fixture, not a completed evaluation. Separate recorded historical, operator-reported and fresh tool observations. Named case approved for publication; raw evidence not authorized for public Git.
## M02 results
[Acceptance evidence](m02-acceptance.md): 96 tests passed, 419/419 statements covered in correction CI, synthetic import counts reconciled, installed wheel verified. No live website audit or benchmark performed.
## M03 results
[Acceptance evidence](m03-acceptance.md): 218 tests passed, 770/774 statements (99%), offline first-use and installed-wheel verified. No live audit or batch performance benchmark. CR-M03-005: M07 benchmark; CR-M03-006: controlled PSL update procedure before M08 release. Both remain open.
## M04 results
[Acceptance](m04-acceptance.md): 382 tests, 1586/1626 statements (98%), synthetic DNS and adversarial policy/peer checks, installed wheel verified. No live DNS or real HTTP/TLS target connections. M05 must verify actual transport integration (CR-M04-009); CR-M04-008 controlled IP policy maintenance at M08. CR-M04-007 plain DNS limitation retained. Earlier M03 deferrals remain open.
## M05 results
[Acceptance](m05-acceptance.md): 535 tests, 2776/2903 statements (96%), real h11 and SSL BIO fixtures, guarded installed-wheel smoke. CR-M04-009 closed within verified M05 production transport-path scope; synthetic socket I/O with real h11 and OpenSSL BIO processing, not live verification or universal SSRF certification. M06 registry-specific endpoint/redirect policy remains mandatory. CR-M05-011 controlled permitted live TCP/DNS/site evaluation M08. Identity-only HTTP, header redaction, configured chain verification and plain DNS limitations retained. CR-M03-005/006 and CR-M04-008 remain open.
## M06 results
[Acceptance](m06-acceptance.md): 676 tests, 4011/4233 statements (95%), guarded wheel verification. Implementer-reported 46 synthetic captures, 30 TP/1 FP/1 FN, 96.77% precision and recall, 31/31 evidence, 4.503s cumulative. No real-world accuracy claim; M08 independent holdout and controlled permitted live evaluation mandatory. Live NASK access blocked (CR-M06-008); no independent local/corpus rerun. M07 quota coordination and resolver/hop provenance mandatory.

## M07 evaluation preparation
[Milestone test catalogue](../planning/milestones/M07-sequential-discovery.md): >=30 labelled synthetic integrated cases, five outcomes, evidence completeness, unknowns, runtime, CR-M03-005 10/100-seed PSL benchmark and decision. 676 accepted regressions. M08 independent holdout/live evaluation separate; no measured M07 results yet.
## M07 accepted results
772 tests, 5306/5621 statements (94%) exact-head CI. Implementer-reported 36/36 synthetic labels, 92/92 decisive/review evidence, 162/288 unknowns, 19.575s cumulative. Benchmark medians 4.084/11.276s for 10/100 occurrences, six unique hosts each, simulated pacing. M07 accepted within verified offline/synthetic scope; [acceptance](../evaluation/m07-acceptance.md). CR-M03-005 closed measured scope; CR-M06-009 closed run-local scope; CR-M06-008 OPEN, live NASK access blocked before DNS. M08 next. Preserve all earlier findings, candidate-construction refinement CR-M07-007, independent holdout and broader unique-host performance evaluation, compatibility policy and operational restrictions.

## M08 preparation
[Independent evaluation protocol](m08-independent-evaluation.md) defines frozen holdout strata, label independence, metrics and broader performance/manual comparison. Actual independent labels and live authorization not supplied; no measured M08 results. Existing authored corpora remain regression only.

## M08 offline acceptance
841 tests, 6050/6453 statements (94%) exact-head CI. Verified artifact-based scorer and explicit unresolved/missing denominators accepted; no independently measured accuracy or manual savings. Synthetic benchmark 6.289/18.669/62.367s for 10/30/100 unique hosts, three trials each, all audits partial. M08 offline engineering accepted 2026-12-14; [acceptance](../evaluation/m08-offline-acceptance.md). Full validation OPEN: D02/D03 independent holdouts, D06 separately authorized actual live verification, D07 paired manual comparison, distribution rights and release review pending. CR-M06-008 remains OPEN; NASK access blocked before DNS, empty verified quota map. No live execution or release.
