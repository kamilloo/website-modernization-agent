# Functional requirements

P0 = v0.1 mandatory; P1 = extension; P2 = successor. Proposed acceptance tests below.

| ID | Priority | Requirement | Acceptance |
|---|---|---|---|
| FR-001 | P0 | Import JSON groups and manual CSV/JSON seeds | Two groups, duplicates and invalid values handled |
| FR-002 | P0 | Normalize domain/hostname, retain original input and memberships | Distinct subdomains preserved |
| FR-003 | P0 | Execute T01–T06 individually | CLI per tool returns typed result |
| FR-004 | P0 | Execute six tools in fixed sequence per eligible website | Fixture verifies order and dependencies |
| FR-005 | P0 | Continue after individual failure | Timeout fixture does not abort group |
| FR-006 | P0 | T01 domain syntax and policy | IDNA, PSL, reject unsafe inputs |
| FR-007 | P0 | T02 public DNS record inventory | Distinguish no data, NXDOMAIN, errors |
| FR-008 | P0 | T03 HTTP/HTTPS, redirects, headers, bounded HTML | Fixture verifies 4 entry points for apex seeds |
| FR-009 | P0 | T04 basic certificate trust/validity | Expired, mismatched and unavailable cases |
| FR-010 | P0 | T05 registration records where available | RDAP parse, rate limit, unknown fields |
| FR-011 | P0 | T06 infer technology from collected artifacts | No additional network calls; matched evidence |
| FR-012 | P0 | Build audit for every attempted target | Status, observations, warnings, errors |
| FR-013 | P0 | Apply versioned deterministic qualification rules | Each decision references evidence |
| FR-014 | P0 | Emit candidate and batch reports | Reconcile unique targets and memberships |
| FR-015 | P0 | Distinguish CANDIDATE, REQUIRES_REVIEW, NOT_QUALIFIED, INSUFFICIENT_DATA, INVALID_TARGET | Controlled cases cover all |
| FR-016 | P0 | Persist run IDs and report provenance | Reproduce decisions with same artifacts/rules |
| FR-017 | P1 | Import OSM and Overture sources | Compare yield/coverage with manual baseline |
| FR-018 | P2 | UC-002 financial scenarios | Verified/assumed costs labelled; calculate ROI |
| FR-019 | P2 | UC-003 alternative recommendations | Human review; owner decision; option to do nothing |
| FR-020 | P2 | Optional selective orchestration/agent | Demonstrated incremental benefit over baseline |

Not in scope: automated sales outreach, authentication bypass, vulnerability exploitation, automatic migration or DNS changes. Technical audit must not assert customer costs or hidden backend absence.

## Scope refinement
Poland only; Polish customer-facing outputs (D08). FR-001–016 remain V0.1 scope. UC-003 produces recommendation; future versioned project brief handoff (D05) is successor functionality. No production changes in Track A.

M06 FR-010 and FR-011 implementation and verification are mapped in the [M06 requirements traceability](../evaluation/m06-implementation.md#requirements-and-test-traceability). Registry live access and milestone acceptance remain open.

## M07 implementation traceability

UC-001 composes the accepted M02–M06 source and tools for FR-001 and FR-003/006–011. The sequential workflow and occurrence index cover FR-002/004/005. Scoped qualification, private audit/candidate/group/batch reporting and offline replay cover FR-012–016. The draft implementation report maps these requirements and security controls to the M07 test catalogue. Independent technical review and human acceptance are pending. [M07 traceability](../evaluation/m07-implementation.md).

## Public assessment scope refinement
FR-007–009 and FR-011–016 support ordinary bounded read-only public website assessment and D02/D03 observations without individual site-owner authorization letters or outreach as a project prerequisite. No expansion of allowed operations or implementation is implied. See [public assessment policy](../specifications/public-website-assessment-policy.md); default-off network and D06 separate plan controls remain unchanged.
