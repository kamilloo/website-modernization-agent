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

## M07 prepared command
`uv run wma discover --input PATH --output-dir DIR [--allow-network --resolver IP] [--batch-timeout SECONDS] [--website-timeout SECONDS]`. Offline default, private run artifacts, proposed exit mapping in [task](../tasks/M07-codex-task.md). Prior commands unchanged.
