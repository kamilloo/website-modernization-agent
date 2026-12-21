# M08-B-04 case-local continuation implementation

The project owner accepted the second-pilot investigation within its verified offline scope. This change is for independent review from PR #17’s accepted merge, `57c71f04ea656b5402017b3bd2dfe7088e78a374`. The baseline is the local `origin/main` revision with Python 3.12.16 on Linux and dependencies from `uv.lock`. Distribution rights, project licensing and release authorization remain open. [Second-pilot investigation](m08-b04-second-pilot-investigation.md) · [M08 gates](../planning/milestones/M08-validation-release-readiness.md)

## What changed

- The reference worker preserves a private diagnostic for DNS exchange, TCP connect, TLS handshake, HTTP send, response headers and response body. The supervisor separately records cancellation, elapsed deadlines and worker signals. A failure binds the case and lane to its exact plan, approval, attempt, claim, start and reference journal. The exclusion additionally binds the exit record.
- The runner continues after a checked DNS-only scope exclusion or a narrowly verified web I/O timeout. A transport exclusion requires the full operation allowance, a still-valid address proof and lane, and a verified TLS observation at another origin and peer in the same case. Known shared endpoints, a second web timeout or repeated unapproved alias, DNS infrastructure errors, shortened deadlines, unknown failures, security failures, integrity failures and cancellation stop the batch. A subsequent reference lane that resolves to the excluded peer stops before the web connection.
- Completed cases go through the ordinary reference review. Exclusions remain in custody and receive no WMA grant. The reference seal binds the dispositions of every selected case, including exclusions and adjudication labels, before the first WMA grant. WMA dispatch rechecks frozen eligibility. A batch with zero eligible cases reports zero WMA attempts and skips scoring.
- D02 and D03 report every selected case, preserve outside-scorer reasons and show the actual scoring denominators. Failed or unavailable observations supply no negative labels or gate credit. Scope review, reference review and discrepancy review remain the three operator steps with one batch approval and no retries.

The accepted packaged WMA collector remains byte-for-byte identical. Its nonzero exits still stop the batch because the native worker does not provide the phase and custody-bound terminal evidence needed to authorize continuation safely. Unavailable observations in successfully admitted native evidence remain visible through the existing comparison and coverage checks. Extending continuation to an actual native worker failure requires a separately reviewed native diagnostic contract.

## Verification

| Check | Result |
| --- | --- |
| Baseline and final pytest collection | All 1,047 original scenario IDs preserved. Twenty synthetic scenarios added for operation phases, verified exclusions, isolation, frozen dispositions, zero eligible cases, coverage and mandatory stops. |
| Guided regression suites | 61 passed under the socket guard, including the final disposition-integrity regression. |
| Full pytest suite | 1,067 passed under the socket guard in 320.11 seconds at implementation revision `37d18746c894e58fbe63b866f3cc8c9d3e7cc754`. |
| Locked dependencies, Ruff and mypy | Passed with the project environment and `uv.lock`. |
| Guided CLI and wheel | CLI help passed in the checkout environment and accepted wheel environment under the offline guard for installed-wheel smoke. Offline build and wheel verification passed. The built wheel matched the accepted activation wheel byte for byte. |
| Pilot custody | Both inventories and consumed approval bindings matched under the socket guard. The original 117 and 163 files remain in their private batch directories. |
| Live testing and release | Outside the review scope. All M08 blockers, disabled NASK and registry calls, separate D06 approval, private evidence and retention controls, and V0.1 restrictions remain in force. |

Use the CI-style pytest invocation below. The repository’s pytest configuration installs the socket guard for test execution and subprocesses. Installing the startup guard through `PYTHONPATH` before pytest-cov initialization blocks coverage’s local hostname lookup. The offline wheel build used the cached build dependencies from the earlier activation build.

```bash
UV_OFFLINE=1 uv sync --offline --locked --check
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/mypy src
.venv/bin/python -m pytest -q
.venv/bin/python -m pytest --collect-only -q
.venv/bin/python -m pytest -q tests/offline/test_guided_evaluation.py tests/offline/test_guided_reference_transport.py
```
