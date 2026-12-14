# M08 dataset register and reviewer templates

| Dataset | Status and purpose |
|---|---|
| M08-D01 | Existing 46 T06 captures, 36 UC-001 cases and 772 tests. Accepted development and regression evidence. |
| M08-D02 | Blocked awaiting 40 or more independently labelled T06 captures. Use the strata and sample counts in the evaluation protocol. |
| M08-D03 | Blocked awaiting 30 or more independently labelled UC-001 cases. Cover all five outcomes. |
| M08-D04 | Synthetic adversarial regressions in `tests/offline/test_m08.py` and the existing discovery and transport suites. |
| M08-D05 | Synthetic unique-host benchmark, three repetitions per workload size. Historical duplicate-heavy results remain in M07 acceptance. |
| M08-D06 | Blocked awaiting approved and executed pilot. `pilot-synthetic.json` is an offline dry-run input. |
| M08-D07 | Blocked awaiting at least ten paired, independently reviewed manual cases. |

Use the [independent evaluation protocol](../m08-independent-evaluation.md) for recruitment, rights, adjudication and blinding. Freeze raw inputs, label files, manifest bytes, and exact rule/tool/policy pins before the prediction producer sees any labels. Keep the freeze digest with the reviewer, outside the mutable dataset directory. Record family/template similarity and cross-holdout overlap separately. The scorer compares exact input SHA-256 values and the reviewer-supplied regression family list. Family labels alone cannot identify polished near-duplicates.

## Private filenames and field templates

Create an operator-owned directory with mode 0700. Use mode 0600 for each file.
Generate JSON schemas from `Manifest.model_json_schema()`, `Label.model_json_schema()` and `Predictions.model_json_schema()` in `website_modernization.evaluation`.

- `manifest.json` records dataset ID, version, UTC freeze time, reviewer role ID, SHA-256 of the policy/version manifest, known regression input hashes and families, and the cases. A case records case ID, stratum, family, authorization/rights reference, capture time, an input file reference and a separate label file reference. Each reference has a bounded single-component name, exact byte count and SHA-256.
- Each label records the reference instrument/version ID, decision rationale, comparable scalar facts keyed by tool and fact ID (such as `T03:http_status`), unobservable and eligible fact IDs, confirmed technology IDs, unobservable technology IDs, and the qualification outcome when applicable. Explicit JSON null is a comparable value only if the reviewer adjudicates it as such. Omit unobservable facts from comparable facts.
- `predictions.json` records the frozen manifest and policy hashes and case-keyed predictions with input hash, observed facts, completed fact IDs, technology IDs, qualification outcome when applicable, decisive/referenced evidence counts and unknown count. Generate T06 predictions from eligible captured HTTP artifacts via the offline technology command. Generate qualification predictions from pinned discovery observations using offline replay. Extract the agreed comparable fact IDs consistently from the typed outputs. Preserve the predictions and evidence references before scoring.
- The discrepancy follow-up ledger has case ID, field, expected, actual, missing flag, evidence references, category, severity, disposition, reviewer, and adjudication time. Categories include tool defect, reference disagreement, temporal change, policy limitation and unobservable. Publish aggregates without private raw examples.
- Manual paired comparison rows have case ID, frozen manifest hash, blinded assessor, manual active time, assisted active time, corrections/review time, manual decision, assisted decision, reference decision, observable network counts, disagreements, reviewer and disposition. Group medians and ranges only after at least ten completed paired cases.

Within an offline shell use `website_modernization.evaluation.assess(Path(private_directory), reviewer_freeze_sha256)`. Persist its return value inside the private directory. The routine compares frozen predictions and labels and never fetches a reference. It returns comparable facts, eligible operations, completed operations, unknowns, per-technology counts, micro scores, a five-way confusion matrix, evidence totals and discrepancies. Undefined ratios appear as JSON null. Independent scoring and manual measurements are currently blocked.

## Verified prediction generation

Use `website_modernization.evaluation_replay.assess_verified(root, freeze_sha256, sources_sha256)` for the verified path. Write its output privately. It derives predictions from exact artifacts and performs no network retrieval. Calculate `Manifest.policy_pins` with `website_modernization.evaluation_replay.policy_pins()` using the pinned environment before freezing the manifest. The digest includes the implementation, tools, contracts, rules, signatures, PSL, registry and trust bundle. The reviewer keeps both expected digests separately from the input directory.

For D02, the frozen `input` is the original T03 result envelope with captured artifacts. For D03, the frozen `input` is the original run import input and the case must include the preselected `audit_id`. Keep the original discovery run, named by its run UUID, below the private evaluation directory. `verified-sources.json` records the frozen manifest hash and a case-ID map. A D02 map entry is `{"kind":"capture","result":{"name":"original_t06","bytes":123,"sha256":"..."}}`. A D03 map entry is `{"kind":"discovery","run_id":"...","audit_id":"...","manifest_sha256":"..."}`. The index is pinned separately after collecting the predictions. Missing source entries are reported as missing predictions. Inconsistent artifacts stop scoring.

The D02 runner validates original T03/T06 versions, execution IDs, artifact and evidence relationships, and reruns the offline detector to verify observation semantics without depending on generated UUIDs. D03 validates the entire referenced run and recomputes qualification under its pinned configuration. Outputs include exact artifact and execution provenance, and derive counts from rule scopes, resolved evidence, and typed original observations. Comparable scalar evidence fact keys use `T0n:attribute.ordinal`, with the ordinal assigned within each attribute in original envelope order. The output supplies references for those keys. Keep the per-case comparisons, references and evidence-bearing capture bytes private.

D02 verified scoring requires explicit per-case positive IDs in `technology` and explicitly adjudicated negative IDs in `technology_absent`. Use `technology_adjudicated: false` for unresolved cases and list individual unknown IDs in `technology_unobservable`. D03 accepts `qualification: null` for unresolved independent labels. The verified minima use adjudicated cases with usable predictions, and D03 requires all five adjudicated classes among the evaluable cases. Missing predictions count against agreement and factual accuracy. Report selected, adjudicated, unresolved, missing, unusable, and evaluable cases alongside factual and class denominators. An exact label freeze and these checks still rely on a human to confirm independence, template/family leakage and near-duplicate exclusion.

The original `website_modernization.evaluation.assess()` path scores the external `predictions.json` format with its self-reported summaries. It labels the scores `external_unverified` and is ineligible for the verified minimum gate.
