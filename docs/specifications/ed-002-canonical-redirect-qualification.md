# ED-002 — Canonical redirect qualification

Status: specification proposal approved for documentation-only draft PR 2026-12-17; implementation not authorized. P1; ED-001-F01. Track A only, no transport changes. Baseline [qualification v1.1](qualification-rules.md), [UC-001](workflows/UC-001-sequential-candidate-discovery.md), [M08 acceptance](../evaluation/m08-offline-acceptance.md).

## Problem and evidence

ED-001 found 14 complete web audits with 4 final 200 responses and two verified TLS checks but R03 unknown and final HTTPS gate false when crossing the planned apex/www pair. Five had no other blocker; nine also had T06 resource limits. One additional insufficient audit has missing HTTP probes. Current WebObservations.assess requires same host in redirect credit; evaluate requires final origin == initial origin for HTTPS negative gate. These are policy coverage gaps, not transport failures. R05 also loses direct-host coverage.

## Normative requirements (proposed)

ED2-R1 — Derive exact allowed hosts from validated audit identity and existing web_hosts plan; compare canonical typed origins, not string suffixes or registrable-domain equality. Bind HTTP/TLS result identities and expected probe plan to audit identity. Apex/www pair only when actually in plan; explicit subdomain remains singleton. Never expand requests, trust or dedup scope.

ED2-R2 — A shared pure chain predicate may credit a planned probe only if its typed result is COMPLETE, expected initial origin and probe identity reconcile, all actually followed redirect hops have linked validated statuses/targets and next-hop identity, no external target/hop, loop, blocked/failed hop, unsupported scheme/port, downgrade or ambiguous/inconsistent summary; final 2xx except 204, final HTTPS and verified TLS at every HTTPS hop. Require resolvable unique observed status, redirect and trust evidence at actual origin/hop/time; inferred summary linked to observations, not substitute for them. Do not convert a diagnostic TLS connection into verified evidence. Direct verified HTTPS success is eligible with equivalent evidence without requiring a redirect summary. A chain leaving and re-entering the plan is external, not canonical. No evidence synthesis, HTTP fetch or DNS retry.

ED2-R3 — R03: preserve existing supported direct/same-origin HTTP-only positive matches and R01/R02 logic. An initial HTTP probe satisfying R2 is an affirmative R03 nonmatch scoped to the initiating hostname; cite chain plus terminal evidence and keep actual terminal origin distinct. Cross-host HTTP-only chain ending plain HTTP remains unknown under existing positive scope; do not broaden candidate eligibility in this task. A separate unknown probe cannot erase a supported match; review precedence unchanged. No completed secure chain credit for unverified or non-2xx outcome.

ED2-R4 — Final NOT_QUALIFIED gate: require exact complete planned HTTP/TLS inventory and all planned initial HTTP and HTTPS probes satisfying their respective secure completion predicates, independent affirmative verified T04 outcome for every actual planned host, R01/R02/R03 affirmative nonmatches, existing T06 eligible complete coverage, registry coverage and no review/candidate gate or observed final 5xx. Replace final-origin equality for HTTPS probes only with R2; do not allow a successful cross-host response to substitute for a missing initial probe or T04 check. Preserve all remaining prerequisites and policy-blocked registry treatment. NOT_QUALIFIED remains scoped absence of enabled core opportunity, not overall website health.

ED2-R5 — Keep R05 direct same-host/nonmatch meaning separate from final response completion. For an eligible in-plan chain terminating in 5xx with valid status evidence, raise R05 recheck review at actual terminal host/origin (with initiating probe chain references); do not say initial host returned that terminal status. Preserve existing same-host positive reviews. R05 direct nonmatch remains conservative, unknown where same-host coverage is absent; unknown alone does not block negative. Document reason codes and differentiate completed canonical probe coverage from direct host-response coverage; no duplicate customer defect count. External attribution/downgrade/conflicting trust review always retained even with another supported match. No persistence claim for a single 5xx.

ED2-R6 — Stable deterministic order, evidence linkage and replay, immutable original observations. New rules manifest version 1.2 and hash; propose discovery schema 1.3 for changed semantics/pins (subject to documented compatibility review). Keep catalogue and T06 behavior unchanged. Historical discovery 1.2/rules 1.1 replay using exact pinned historical reader; current reader must explicitly support exact semantics or reject incompatible versions safely. Never reinterpret or overwrite historical qualifications. Comparative prediction is a distinct derived output, not historical replay, with both policy pins, original source reference, provenance and separate IDs; no unverified mixed-version configuration.

## Regression acceptance catalogue

All cases original synthetic fixtures, actual typed tool envelopes and linked evidence; test rule rows, missing reasons, refs, aggregate, report and replay, not outcome alone.

| ID | Case / expected behavior | Trace |
|---|---|---|
| ED2-T01 | Healthy same-host direct HTTPS and HTTP→HTTPS; existing nonmatches and existing negative gate preserved | R2–R4 |
| ED2-T02 | Apex→www and www→apex, HTTP→HTTPS and HTTPS→HTTPS; all probes complete, both T04 pass, HTML complete; scoped NOT_QUALIFIED | R1–R4 |
| ED2-T03 | Multiple in-plan redirects, direct secure success, origin attribution and every HTTPS-hop trust ref | R2–R4 |
| ED2-T04 | Missing initial probe or T04, timeout, 204 or incomplete capture; no scoped negative | R2–R4 |
| ED2-T05 | External sibling/subdomain even same registrable domain; leave/reenter; singleton scope; external review preserved | R1–R5 |
| ED2-T06 | HTTPS→HTTP→HTTPS, loop, blocked/unfollowed hop, bad chain ordering, unverified intermediate/final HTTPS; no credit, review where existing policy requires | R2–R5 |
| ED2-T07 | Conflicting trust, diagnostic-only trust, missing/duplicate/misattributed evidence refs; no unsupported nonmatch | R2–R4 |
| ED2-T08 | Direct HTTP 200 and same-origin HTTP-only success with working HTTPS or explicit cert rejection; retain qualifying opportunity; unrelated unknown never erases it | R3–R4 |
| ED2-T09 | In-plan final 5xx on paired host; R05 review actual terminal origin; external 5xx not misattributed; same-host review retained | R5 |
| ED2-T10 | Form review with supported R03, downgrade review with match; review precedence unchanged; R05 unknown not alone negative blocker | R4–R5 |
| ED2-T11 | T05 unverified/unsupported, disabled R04/R07, T06 incomplete and all network disabled; no false health claims | R4 |
| ED2-T12 | Exact version/hash pin, tampered evidence/chain, historical reader/reject, deterministic replay and candidate/report reconciliation | R6 |
| ED2-T13 | Socket-guarded replay/wheel; no network, transport-policy, registry or dedup changes | R1/R6 |

Trace: FR-008/009, FR-012–016; NFR-001–008, 010–013. Preserve FR-001–016 full baseline and all prior accepted scoped closures. No new dependencies/transport behavior. See [Codex task](../tasks/ED-002-codex-task.md).

## Draft implementation review

The approved implementation task uses the proposed discovery 1.3 and rules 1.2 pair. The compatibility matrix records the exact hashes and historical reader. [Compatibility review](discovery-recovery-compatibility.md) · [Rule definitions and attribution](qualification-rules.md).
