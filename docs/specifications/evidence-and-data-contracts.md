# Evidence and data contracts

Version 1.0: M02 shared contracts, M03 ValidatedDomain and M04 DNS contracts and M05 HTTP/TLS contracts implemented and accepted; later tool-specific and reporting schemas remain proposed. [Acceptance evidence](../evaluation/m02-acceptance.md).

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
{"evidence_id":"00000000-0000-4000-8000-000000000001","subject":"https://example.com","attribute":"http.status_code","value":200,"evidence_type":"observed","source":"http_checker","observed_at":"2026-12-07T17:00:00Z","verification_status":"unverified","supporting_evidence_ids":[],"details":{}}
```
The example is synthetic. A successful tool can report an expired certificate or HTTP 503. Tool status describes execution. Deterministic qualification must cite actual evidence IDs and versioned rules.

Evidence with type `unknown` requires `value: null`. For `observed`, `reported`, `inferred` and `assumed` evidence, a null value means no value is available for that attribute while the type captures how the evidence was obtained. Zero and false are valid concrete values for those types. Values and details accept nested JSON with finite numbers and UTF-8 strings and object keys.

## M02 implementation contracts (accepted implementation)
Use Pydantic 2, explicit enums with lowercase serialized values consistent with the existing envelope, UUIDs, aware timestamps normalized to UTC, nonnegative durations and JSON-compatible values. Shared contracts require nonblank strings, preserve `original_url` exactly and represent optional unknowns as null. They reject naive timestamps and validate on construction and JSON round-trip. Use typed models for tool-specific data. The S01 adapter accepts blank optional source metadata as missing, warns about ignored fields and rejects malformed rows before constructing shared records.

| Model | Fields / semantics |
|---|---|
| WebsiteSeed | seed_id UUID, original_url str, hostname/registrable_domain nullable str (always null for S01), optional business_name/category (business_category), pkd_code, country, region, city, source_license, source_record_id; source_id str, collected_at aware datetime. Source location reference for each record. |
| WebsiteGroup | group_id str, name str, websites list[WebsiteSeed]; containment preserves membership; duplicates remain separate seed occurrences. |
| Evidence | evidence_id UUID, subject, attribute, value JsonValue, evidence_type enum observed/reported/inferred/assumed/unknown, source, observed_at aware datetime, verification_status enum unverified/verified/conflicting, supporting_evidence_ids list[UUID], details dict[str,JsonValue]. Unknown value null, never false/zero by default. |
| ToolError | code str, message str, retryable bool |
| ToolRequest | target str, timeout positive seconds, policy_version/config_version str; no network execution |
| ToolResult[DataT] | schema_version '1.0', tool_name, tool_version, execution_id UUID, target, status enum success/partial/failed/timeout/blocked/skipped, started_at aware datetime, duration_ms nonnegative int, data DataT or null, evidence list, warnings list[str], errors list[ToolError]. Status describes execution, not website condition. |
| ImportResult / RejectedRecord | see [S01 specification](supply/S01-manual-importer.md); rejected record includes source location, stable code, safe message. |

Protocols (implementation may use type aliases and variance as needed):

```python
from typing import Protocol, TypeVar
from pathlib import Path

RequestT = TypeVar("RequestT", contravariant=True)
ResultT = TypeVar("ResultT", covariant=True)

class Tool(Protocol[RequestT, ResultT]):
    def execute(self, request: RequestT) -> ResultT: ...

class WebsiteSource(Protocol):
    def fetch(self, path: Path) -> ImportResult: ...
```
The local source protocol is intentionally minimal; general DiscoveryCriteria for remote suppliers deferred. ImportResult import/forward reference required in real code. Fatal local file errors may use a typed exception mapped by CLI. Independent future source adapters can evolve protocol through versioned decision.

ValidatedDomain accepted in M03; DNSRecord/DNSResult accepted in M04; HttpArtifact/CertificateResult accepted in M05; RegistrationResult/TechnologyResult M06; AuditReport/Qualification/CandidateReport/BatchReport M07. No financial or AI models required in M02.

## M03 accepted typed extension
[ValidatedDomain and T01 result/status mapping](tools/T01-domain-validator.md) defines normalized identity, offline validation and evidence. Shared M02 contracts remain unchanged; explicit redaction exception for sensitive rejected inputs, original private S01 record retained. M03 accepted and merged; see [acceptance](../evaluation/m03-acceptance.md).

## M04 accepted typed extension
[DNSRequest, DNSRecord, DNSQueryResult and DNSResult](tools/T02-dns-checker.md) and [resolution proof / destination policy](network-security.md) extend accepted M02/M03 contracts. DNS observations separate from connection authorization; typed per-query outcomes, counts and applied versions, unknowns remain null. See the [M04 implementation evaluation](../evaluation/m04-implementation.md).
[M04 acceptance](../evaluation/m04-acceptance.md). DNS evidence includes per-query observed_at and negative_ttl; incomplete negatives remain distinct. Process-local resolution proofs are not deserialized authorization.

## M05 typed extensions
[HTTPResult/HttpArtifact](tools/T03-http-checker.md), [TLSResult/CertificateResult](tools/T04-tls-checker.md). Reuse M02 envelope and M04 resolver/authorization provenance; no serialized reusable proof. Verified and diagnostic certificate attempts separate. Private bounded artifacts; accepted and merged 2026-12-11.

HTTP and TLS evidence use tool IDs T03 and T04. Evidence includes resolver identity and applied policy/configuration versions, observation IDs, and TLS policy and trust-store version and hash where applicable. Peer proof identifiers refer to resolution observations. HTTP redirect/body assessments and calculated certificate lifetime use inferred evidence with supporting observation IDs. A verified TLS outcome records the configured OpenSSL check. Other certificate and transport observations retain their own evidence classification.
[M05 acceptance](../evaluation/m05-acceptance.md). T03/T04 producer contracts accepted; T06 consumer pending. Technology header values redacted; presence only.

## M06 proposed typed extensions
[RegistrationResult](tools/T05-registration-checker.md) and [TechnologyResult](tools/T06-technology-detector.md) reuse accepted envelope and provenance. Registry reported facts distinct from inferred expiry; technology findings inferred from safe marker observations. Implementation pending.
## M06 accepted typed extensions
[Acceptance](../evaluation/m06-acceptance.md). RegistrationToolResult and TechnologyToolResult concrete envelope validation accepted, including complete serialized output caps, evidence reconciliation, object existence vs lifecycle, event coverage and per-origin signature provenance. M07 must retain enclosing resolver/hop references and handle blocked/skipped T05 as unknown. T05 live access disabled; T06 consumes existing T03 artifacts offline.

## M07 proposed reporting contracts
[Audit, qualification, candidate, group and batch contracts](audit-batch-reports.md). Separate private tool files and immutable references; retain occurrence membership, actual tool status, enclosing resolver/hop provenance and explicit unknowns; bounded integrity-checked replay. Implementation pending.
## Accepted M07 contracts
Discovery schema/rules 1.1; compact per-tool evidence counts, original hashed ToolResults, retained versus unavailable observations, qualification references and replay. M07 accepted within verified offline/synthetic scope; [acceptance](../evaluation/m07-acceptance.md). CR-M03-005 closed measured scope; CR-M06-009 closed run-local scope; CR-M06-008 OPEN, live NASK access blocked before DNS. M08 next. Preserve all earlier findings, candidate-construction refinement CR-M07-007, independent holdout and broader unique-host performance evaluation, compatibility policy and operational restrictions.

## ED-002 discovery records

Discovery schema 1.3 and rules 1.2 pin the changed qualification semantics. T03/T04 typed tool contracts and their evidence formats retain their versions. R03 chain coverage keeps the initiating scope, and its status and trust references resolve at their actual observed origins. Cross-host R05 review carries the terminal origin and the chain references. Store and replay enforce the paired pins, artifact hashes and exact decision reconciliation. [Reason codes and example](qualification-rules.md) · [Reader compatibility](discovery-recovery-compatibility.md).

## ED-003 technology coverage

T06 tool and detector 0.1.1 and envelope 1.1 record typed parser recovery and coverage. An artifact can contain unambiguous positive marker evidence with a partial assessment. A recoverable style region contributes no marker of its own. Each retained marker keeps the original capture and origin and the locator for its opening tag. Discovery 1.4 binds the T06 version into the run and tool references. [T06 contract](tools/T06-technology-detector.md) · [Reader compatibility](discovery-recovery-compatibility.md).
