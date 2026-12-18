# ED-003 — Bounded HTML parser recovery

Status: specification proposal approved for documentation-only draft PR 2026-12-17; implementation not authorized. P1; ED-001-F02. T06 only; [T06 specification](tools/T06-technology-detector.md). Depend on independently reviewed ED-002 baseline for combined comparison, but do not modify qualification predicates.

## Evidence and design constraints

ED-001 reproduced 42 resource-limit outcomes on complete stored HTML: 38 unfinished style-block buffers (8,192-character guard), four overlong script src attributes (4,096-character guard), 23 distinct body hashes within 11 affected audits. Nine insufficient audits overlap ED-002. In current MarkerParser.scan, input is fed in 4,096-character chunks, rawdata checked against 8,192; start tags reject >128 attributes, >128-character names or >4,096-character values. Existing safeguards are deliberate. Goal: continue bounded scanning past irrelevant/overlong content while preserving trustworthy marker detection.

## Normative requirements (proposed)

ED3-R1 — Analyze only eligible validated retained T03 artifacts. No additional HTTP/DNS/registry, browser, script execution, external entity, URL resolution/fetch, dependency downloads, LLM or subprocess scanning. Validate envelope, typed linkage, origin, artifact bytes/hash/limits and decoding before parse; preserve input identity and origin even on recovery. Keep existing catalogue/signature version/hash and confidence policy; no new signatures or relaxed promotion.

ED3-R2 — Implement a bounded incremental lexical recovery path for inert style raw text; recognize valid parser-equivalent opening/closing boundaries including case/whitespace and chunk splits, keep only bounded delimiter/state look-behind, never inspect style text as markup or emit markers from it. Do not blindly regex-strip style blocks, interpret fake closing tags in other contexts, reparse skipped bytes as ordinary HTML, discard an arbitrary prefix, or recover from ambiguous/unclosed/truncated regions as though complete. Preserve existing inert semantics for script, iframe fallback/srcdoc, template, noscript, textarea, title, xmp, plaintext and comments, including correct opening-tag handling. If boundary cannot be safely determined, return explicit partial rather than guess. Preserve normal-size inputs' semantic findings, tag identity and deterministic ordinal/evidence linkage.

ED3-R3 — Oversized attribute handling: bounded tokenizer/parser integration must avoid unbounded attribute buffer or repeated rescans. Skip over an oversized value only when quote/unquoted boundaries and lexical context are unambiguous; never match a prefix, truncated URL, fake attribute or embedded tag from skipped content. Continue after a safely recognized tag boundary; do not create markers from ambiguous or duplicate attributes; keep conservative existing inert state transitions. Supported independent bounded markers may be retained when their meaning and provenance are unaffected. For overlong script src (potential marker), omission is a coverage loss unless equivalent full-value evaluation can be demonstrated safely without weakening existing caps. Default: artifact remains partial, but later valid visible markers survive. Do not classify a recovered artifact analyzed solely because scanning resumed. Skipping genuinely irrelevant style contents may count analyzed only if all supported evidence semantics and complete source coverage are preserved. No change to confidence threshold; no hidden backend or absence claims.

ED3-R4 — Preserve hard ceilings: max 4 artifacts, 2 MiB each/8 MiB aggregate, input 12 MiB, 100000 events/artifact, 128 attrs and name length 128, valued marker input 4096, inert nesting 64, unfinished working buffer 8192 plus bounded feed chunk 4096 (or demonstrated stricter equivalent), 96 distinct matches parser cap, existing findings/evidence/result caps incl 1 MiB final envelope. Charge skipped input and recovery scanning to monotonic 15s default/60s max and shared deadlines; check budget before/after bounded work; linear progress with no repeated full-buffer scans or resets. Bound recovery state, counts, look-behind and temporary allocations; document and measure actual peak memory/runtime versus baseline on original synthetic worst cases. Hard ceilings not replaced by mere timeout. Stop on exhausted resource/deadline, preserve earlier valid evidence and cancellation. No new dependencies absent separately reviewed design/rights approval.

ED3-R5 — Record stable typed safe reason(s) distinguishing inert recovery, oversized-value loss, ambiguous boundary, resource/deadline and inherited incomplete source; no raw values, snippets, URLs, credentials or sensitive paths. Counters bounded and reconciled with artifact status; source partial/truncated/encoding or other incomplete coverage cannot be cleared by local recovery. T06 success only if eligible observations covered per existing rules plus R2/R3; partial if any relevant evidence omitted, even with usable later markers. Preserve existing skipped/failed/timeout semantics, error privacy, atomic output and candidate evidence safety. No downstream relaxation to turn partial into negative.

ED3-R6 — Propose T06 tool/detector 0.1.1, technology envelope schema 1.1 where typed reason/status changes, discovery schema 1.4 after ED-002 (rules 1.2 unchanged); final version decisions must be documented and coherent with strict version literals, artifact refs, run config, pilot/replay/evaluation, CLI and wheel. Catalogue unchanged. Retain historical readers by exact commit/version and reject unsupported inputs safely; no relabeling historical findings. BAT-003 rescans original authenticated-by-local-integrity T03 envelopes in a separate private derived output with new pins, never mutates run. Exact format/version review required before implementation.

## Regression acceptance catalogue

| ID | Case / expected behavior | Trace |
|---|---|---|
| ED3-T01 | Ordinary complete fixtures including 46 development captures; unchanged semantic marker IDs, origins, confidence, versions and status | R1/R2 |
| ED3-T02 | Long style >8192, valid later marker, case and close delimiter split across feeds; correct recovery and complete only with equivalent coverage | R2 |
| ED3-T03 | Marker-shaped strings inside style/script/comments/iframe/srcdoc/template and other inert contexts; no false positives | R2/R3 |
| ED3-T04 | Unclosed/truncated style, malformed delimiter/quoted opener, long comment, nested/ambiguous state; bounded partial, no fake recovery | R2/R4/R5 |
| ED3-T05 | Long quoted/unquoted script src >4096, valid later marker; skipped value never matched and partial unless equivalence demonstrated | R3/R5 |
| ED3-T06 | Embedded >, quotes, entities, fake tags/attributes, duplicated keys, boundary splits, long name/attr count; no manufacture or promotion | R3/R4 |
| ED3-T07 | Near-cap and cap+1 buffer/value/events/nesting/matches; repeated oversized constructs, 2 MiB/aggregate/max output; bounded work/memory, explicit outcome | R4 |
| ED3-T08 | Fake clock deadline in recovery, cancellation, truncated/encoding/invalid digest/source identity; fail safely, preserve usable refs | R1/R4/R5 |
| ED3-T09 | Upstream partial source with fully recovered artifact, source missing coverage never cleared; supported positive independent evidence preserved | R5 |
| ED3-T10 | Distinct origins, two independent signal families/ordinals, deterministic ordinals and references, no unsafe raw values in errors | R1/R2/R3/R5 |
| ED3-T11 | Typed schema/hash pin and replay/readers, old unsupported reject, result envelope caps and atomic output | R5/R6 |
| ED3-T12 | Guarded tool/wheel tests, integrated candidate/review precedence unchanged for equivalent observations; no network or new deps | R1/R6 |

Trace FR-003/005/011–016; NFR-001/004/007–011/013. See [Codex task](../tasks/ED-003-codex-task.md).
