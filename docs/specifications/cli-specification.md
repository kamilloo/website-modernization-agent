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
`uv run wma domain TARGET [--output PATH]` and `python -m website_modernization domain TARGET`. Default stdout: UTF-8 ToolResult JSON only (explicit operator request, may contain accepted private URL; do not log automatically). With --output write atomically, stdout concise status/validity and output path only, no raw target. stderr safe diagnostic on errors. No output file on invalid CLI request; typed invalid/blocked/failed/timeout results persisted when possible. Exit 0 valid, 3 rejected (invalid or blocked, result available), 1 timeout or internal/dependency/persistence failure, 2 malformed CLI/request. No T02–T06 commands yet. Existing import semantics unchanged. Optional `--` before target for argparse. No network.

The domain CLI uses policy and configuration version `1.0` and a ten-second request budget. A timeout produces a redacted ToolResult with status `timeout` and a retryable `psl_timeout` error.
