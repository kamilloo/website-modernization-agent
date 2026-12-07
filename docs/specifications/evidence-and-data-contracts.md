# Evidence and data contracts

Proposed typed Pydantic schemas; version 1.0, not implemented.

- WebsiteSeed: original URL, normalized hostname/domain, optional business name/category/country/region/city, source ID/record ID/license, collected_at, group memberships. Do not require personal contacts.
- Group: group_id, name, websites; preserve input row identity.
- ToolRequest: target, timeout, policy/config version; specific typed extension for each tool.
- ToolResult: schema_version, tool_name, tool_version, execution_id, target, status (success/partial/failed/timeout/blocked/skipped), started_at UTC, duration_ms, typed data, evidence[], warnings[], errors[] (code/message/retryable).
- Evidence: evidence_id, subject, attribute, typed value, type (observed/reported/inferred/assumed/unknown), source, observed_at, verification_status (unverified/verified/conflicting), supporting evidence IDs, details. Null means unknown; do not substitute false or zero.
- HttpArtifact: requested/final URLs, status, sanitized headers, bounded HTML or artifact reference/hash, truncation flag, timestamp. Raw content treated as untrusted; do not execute or publish.
- AuditReport: run ID, audited identity, memberships, tool results, evidence, completeness, errors, configuration hash.
- Qualification: rule version, status, reason codes, evidence IDs, missing information, technical opportunity categories.
- CandidateReport: audit reference, qualification, potential improvements, required owner questions; no verified cost until UC-002.
- BatchReport: run ID, group counts, unique counts, outcomes, errors, candidate references, config version; reconcile duplicates explicitly.

Synthetic example:
```json
{"evidence_id":"ev-001","subject":"https://example.com","attribute":"http.status_code","value":200,"evidence_type":"observed","source":"http_checker","observed_at":"2026-12-07T17:00:00Z","verification_status":"unverified"}
```
This is not a live observation. A successful tool can report an expired certificate or HTTP 503; separate tool status from target condition. Deterministic qualification must cite actual evidence IDs and versioned rules.
