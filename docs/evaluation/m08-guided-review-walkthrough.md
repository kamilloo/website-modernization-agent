# Synthetic reviewer walkthrough for guided M08

The walkthrough uses only socket-guarded fixtures. It needs no screened website inventory, approval for public traffic, or private capture. The fixtures cover the operator flow, process boundaries and verified scoring of original synthetic native artifacts. They are separate tests so a failure identifies the boundary involved.

## Commands

Use the repository's locked Linux environment. For example, when the dependency cache is available, run `uv sync --locked --offline`. Display the CLI options without creating a batch.

```bash
.venv/bin/python evaluations/guided_evaluation.py --help
.venv/bin/pytest -q -p no:cacheprovider --no-cov tests/offline/test_guided_evaluation.py
```

The default command prepares or displays a proposal under the ignored `evaluations/private/` root. It needs the operator's existing screened inventory. The optional switches change the proposed numeric resolver, retention review interval or fixed deletion period, and validity window for a new proposal. Existing plans retain their exact bytes. The review build blocks `--run`. After policy acceptance and regeneration against the accepted pins, `--run` opens the exact-batch approval prompt. The `--stop` option records a durable cancellation for the named batch. For this synthetic walkthrough, use the test command above through every stage.

```bash
# Offline preparation only, when the operator's screened inventory is available.
.venv/bin/python evaluations/guided_evaluation.py example-batch
```

## 1. Review the prepared scope

The fixture creates a private three-case proposal from an invented inventory. The display presents each case's recruitment entry, exact hostname and DNS questions, resolver, UTC window, retention, WMA and reference plan digests, and the batch digest.

In the guided prompt, enter the public-root access and exact evidence-reuse basis for each case. The confirmation asks for `APPROVE` followed by the displayed batch digest prefix. In the fixture for a declined decision, enter `NO`. The process leaves approvals and claims absent. A valid-looking confirmation after the reviewed window expires also leaves them absent. The positive synthetic fixtures supply the confirmation programmatically and substitute synthetic workers at the phase boundary.

## 2. Read and confirm the independent findings

The reference lane runs first for all three cases. Its worksheet displays UTC observation records, DNS answers and response codes, HTTP status and redirect context, verified TLS observations where available, and filenames for permitted static HTML bodies. Example worksheet lines below use reserved documentation values.

```text
0001 dns  question example.com. A, NOERROR
0002 tls  https://example.com, TLSv1.3, verified
0003 http-headers  https://example.com, hop 0, status 200
0004 html  Static source 0004.raw
```

Review the source and supporting facts offline. Use the guided prompts to confirm a qualification outcome, list supported technology positives or explicitly supported negatives, identify the supporting capture, and record the checked family, strata and rationale. Leave unknown fields blank where the worksheet instructs. The unresolved fixture leaves qualification and technology unresolved and confirms the worksheet. Enter `CONFIRM` only once satisfied with the independent record. Enter `:pause` at a prompt to exclude a break from review time.

The CLI seals every case's evidence and confirmed labels before it enables WMA. The altered-seal fixture changes a reference file and confirms the workflow stops before another WMA launch. A reference stop withholds WMA approval entirely. A WMA stop preserves the reference seal and cancels the queued work for the remaining cases. The expired-attempt fixture exercises child process termination.

## 3. Review the discrepancies

The native-artifact fixture runs the accepted adapter against synthetic DNS and HTTP/TLS boundaries, checks its receipt and native ledger, then binds the admitted originals for both D02 and D03. The existing verified scorer evaluates both paths. The fixture confirms a known technology match and known qualification agreement. The initial three-case batch remains below the independent gate minima.

The guided flow writes a private discrepancy summary, per-lane counters, a retention inventory and `measurement.json`. Read the discrepancy summary and acknowledge it at the final prompt. A missing input, missing prediction, unresolved label or incomparable observation stays visible. For a stopped attempt, review the private stop and partial report. Keep first-run evidence and bring the stopped case back to review instead of retrying automatically.

## Timing during the approved first batch

Keep three measures distinct. The synthetic runtime cannot substitute for any of them.

| Measure | Record |
| --- | --- |
| Automated execution | Elapsed CLI execution outside the review prompts. Includes collection, validation, pacing, exact binding and offline scoring. |
| Active operator review | Scope review, reference confirmation and final discrepancy review. Exclude breaks with `:pause`. Record unmarked interruptions if they affect the estimate. |
| Manual comparison effort | In a separate D07 worksheet and timer, record blinded manual work, tool-assisted work, and correction/review time on the same permitted frozen evidence. Do not double-count these intervals as guided operator review or combine this measurement with the guided workload estimate. |

The pilot estimates guided workload from the measured automation and review times only. D07 still needs ten eligible independently reviewed pairs. Keep any pilot comparison result descriptive and report an unmeasured phase as pending.

## Limits for reviewers

The current automatic fact mapping covers unambiguous initial-root HTTP status, with matching origin and numeric peer, verified HTTPS context where applicable, and a twenty-minute window. DNS, TLS and redirect observations remain independently available for manual review. Technology comparison requires the selected complete HTML bytes to match exactly. Qualification is unresolved for scoring if the reviewed root context is inadequate. The first seal always preserves the original reference judgement.

Review this alongside the [proposed procedure](m08-guided-procedure.md). Neither the synthetic walkthrough nor a draft PR authorizes acquisition, NASK access, D06 operation or V0.1 release. All existing independence, privacy and release gates remain open.

## PR #14 follow-up dispositions

| Finding | Implemented correction pending independent follow-up |
| --- | --- |
| CR-M08GUIDED-001 | Bind the displayed snapshot and full digest. Recheck exact scope, plans and pins at issuance and lane launch. The native grant uses the previously approved plan digest. Tests cover edits during confirmation and a consistently rehashed plan after the freeze. |
| CR-M08GUIDED-002 | Require consistent A/AAAA and alias proof with public addresses, explicit negative TTL evidence for NODATA, and monotonic expiry through connect and before application data. Guarded wire tests cover safe success, malformed or expired proof, cancellation, refusal and peer mismatches. |
| CR-M08GUIDED-003 | Tests set a synthetic operator identity and historical input, and check rejection for a different identity. Production still requires the designated account and the private historical input. |
| CR-M08GUIDED-004 | Count context-matched statuses without a scalar mapping as missing comparable predictions. Report selected statuses, comparable statuses, missing mappings, noncomparable context and cases outside scoring separately. |
