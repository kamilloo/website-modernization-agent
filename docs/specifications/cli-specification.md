# CLI specification — M02
English engineering CLI; customer reports Polish in later milestones.

```bash
uv run wma --help
uv run wma --version
uv run wma import --input input/website_groups.example.json --output output/import-result.json
uv run wma import --input input/businesses.csv --output output/import-result.json
```
Also support python -m website_modernization via __main__. Input/output required for import. Infer format from .json/.csv case-insensitive. Print concise summary with group/input/accepted/distinct/rejected counts, status and output path; no raw customer rows. UTF-8 JSON output, schema version, create parent directory, atomic replacement of existing output using temp file in destination directory. Reject output resolving to input path (including same-file aliases where detectable). Report failures to stderr; no success claim if writing fails. No live audit commands until later milestones.

| Exit | Meaning |
|---|---|
| 0 | Successful import including valid empty collection |
| 1 | Fatal read/parse/persistence failure |
| 2 | Invalid CLI arguments |
| 3 | Partial import with rejected records; valid output persisted |

Synthetic committed fixture: 2 groups, 4 input/accepted, 3 distinct raw, 1 duplicate, 0 rejected, success. CLI errors must not expose secrets/raw personal data. Output ignored by Git.

## M03 extension — T01
`uv run wma domain TARGET [--output PATH]` and `python -m website_modernization domain TARGET`. Default stdout: UTF-8 ToolResult JSON only (explicit operator request, may contain accepted private URL; do not log automatically). With --output write atomically, stdout concise status/validity and output path only, no raw target. stderr safe diagnostic on errors. No output file on invalid CLI request; typed invalid/blocked/failed/timeout results persisted when possible. Exit 0 valid, 3 rejected (invalid or blocked, result available), 1 timeout or internal/dependency/persistence failure, 2 malformed CLI/request. See the M04 extension for T02. Existing import semantics unchanged. Optional `--` before target for argparse. No network.

The domain CLI uses policy and configuration version `1.0` and a ten-second request budget. A timeout produces a redacted ToolResult with status `timeout` and a retryable `psl_timeout` error.

## M04 accepted extension — T02
`uv run wma dns TARGET --resolver IP --allow-network [--output PATH] [--timeout SECONDS]` and module equivalent. Explicit numeric globally routable recursive resolver and network opt-in required; no default resolver or OS fallback. Missing opt-in/resolver blocks execution with safe structured result (exit 3); malformed supplied arguments exit 2. Default timeout 60s, max 120s, 5s/query. Stdout JSON only unless --output, then atomic private JSON and concise status/counts/path, no raw URL or records in logs. Exit 0 complete DNS inventory (including negatives), 3 partial or blocked, 1 failed/timeout/persistence, 2 invalid request. T01 preflight offline, no network if rejected; T02 query transport only, no direct target connection. No real DNS smoke in CI. Existing import/domain commands unchanged.
M04 accepted; see [acceptance record](../evaluation/m04-acceptance.md).

## M05 accepted extensions — T03/T04
`uv run wma http TARGET --resolver IP --allow-network [--timeout SECONDS] [--output PATH]` and `uv run wma tls TARGET --resolver IP --allow-network [--timeout SECONDS] [--output PATH] [--no-diagnostic]`, module equivalent. Explicit operator numeric resolver, no default; no opt-in/resolver exit3 blocked, malformed arguments exit2. HTTP default60s, TLS30s, both max120s; per hop/attempt10s. Exit0 complete assessment (including negative website conditions), 3 partial/blocked, 1 failed/timeout/persistence, 2 invalid request. Full private JSON stdout or atomic private file with concise counts/status only, no raw target/records/headers/cert data logs. No insecure HTTP option. Preserve S01/T01/T02.
[M05 acceptance](../evaluation/m05-acceptance.md). Both commands implemented and independently reviewed; private bounded outputs, explicit resolver/opt-in and no insecure HTTP option. T05/T06 pending.

## M06 prepared extensions
`uv run wma registration TARGET --resolver IP --allow-network [--timeout SECONDS] [--output PATH]`; `uv run wma technology --input PATH [--timeout SECONDS] [--output PATH]`. T05 default30s max120s, T06 default15s max60s. T06 no network flags. Exit0 complete, 3 partial/blocked/skipped, 1 failed/timeout/persistence, 2 invalid request. Private atomic output, no raw payload logging. Prior commands unchanged.
## M06 accepted CLI extensions
Registration and technology commands implemented and verified offline; [acceptance](../evaluation/m06-acceptance.md). NASK access remains blocked before DNS, even with network opt-in, until separate operational approval. Technology remains offline. All previous commands retained.

## M07 discovery command

```bash
uv run wma discover --input PATH --output-dir DIR
uv run wma discover --input PATH --output-dir DIR --allow-network --resolver IP
```

Both invocations accept `--website-timeout` (default 180 seconds, maximum 300) and `--batch-timeout` (default 1800 seconds, maximum 7200). Timeouts must be positive and finite. `--resolver` requires `--allow-network`, and the resolver must be a permitted numeric IP for the existing resolver policy. The default opens no sockets. Network opt-in leaves the shipped registry access restriction in effect.

`DIR` must be a new directory with an existing parent, or an empty operator-owned directory without group/world write access. Output paths reject symlink components. Discovery creates a UUID run subdirectory with mode 0700 and publishes each JSON file with mode 0600. A run becomes readable for replay when `run.json` contains a final batch reference. Stdout carries the run UUID, terminal state and import/candidate counts. See [the workflow](workflows/UC-001-sequential-candidate-discovery.md) for what the private files contain.

| Code | Discovery result |
|---|---|
| 0 | A reconciled completed or empty run. Invalid targets, scope exclusions, negative decisions, insufficient evidence, expected offline blocks, expected registry-policy blocks and a T06 skip for missing captures can occur in a completed run. |
| 1 | Fatal read, parse, batch input limit, persistence, integrity or internal run failure. A private checkpoint may exist without a final batch reference. |
| 2 | Invalid CLI arguments, incompatible opt-in/resolver settings or malformed/out-of-range timeouts. |
| 3 | A reconciled partial run due to rejected input rows, a tool execution exception, a recovered report-processing failure, a failed/partial/timed-out assessment, unexpected tool block, or a workflow budget/storage/unique-host skip. The report preserves the original tool status and a separate qualification. Expected registry blocks and skips alone do not make a run partial. |

Cancellation propagates to the caller. Any checkpoint still has an empty final batch reference. The Python replay API is `website_modernization.discovery.replay.replay(run_directory, audit_id)`. It validates the run and recomputes qualification offline from the pinned rule manifest.
## M07 acceptance
Discover command and private offline replay API accepted; report schema/rules 1.1. M07 accepted within verified offline/synthetic scope; [acceptance](../evaluation/m07-acceptance.md). CR-M03-005 closed measured scope; CR-M06-009 closed run-local scope; CR-M06-008 OPEN, live NASK access blocked before DNS. M08 next. Preserve all earlier findings, candidate-construction refinement CR-M07-007, independent holdout and broader unique-host performance evaluation, compatibility policy and operational restrictions.
