# PoC-001 evaluation
2026-12-10. Reference: [original case study](floors-durka-proof-of-concept.md). Publication authorized by D06.

## Evidence and limits
[PR #1](https://github.com/durkafloors-cloud/floorsdurka-website/pull/1) merged 2026-12-08 15:07:45 UTC, nine commits, 67 changed files, merge revision 052728ec477717b0fe89662e5ec70ff64119f895. [CI run](https://github.com/durkafloors-cloud/floorsdurka-website/actions/runs/48085854778) completed successfully for head a4ec405d09a9a2b9c05cc64dfd801b2fa2a0eed5. These were checked via GitHub in the prior evaluation. Thirteen browser tests were reported in PR documentation. Production smoke tests and deployment are operator-reported; deployed revision, release tag, rollback exercise, uptime, legal approval, actual savings and commercial margin not independently established.

Technical feasibility demonstrated for one Polish informational website, not autonomous execution, demand, large-scale discovery or general static migration suitability. Original HTML unavailable; reconstruction and screenshot crops must remain labelled. The 800 PLN to 62.72 PLN scenario implies 737.28 PLN/year (92.16%) infrastructure-only savings, not invoice-verified, excludes migration, email, support and other costs. Do not equate to customer net savings.

## Tool mapping
| Tools | Pilot evidence / limitation |
|---|---|
| T01–T06 | Domain preservation, DNS, HTTP/HTTPS, reported registration expiry and known technology; not an automated audit or full TLS verification |
| T07–T09 | URL investigation, reconstructed content and screenshots; not comprehensive crawler validation |
| T10 | Performance improvement not measured |
| T11–T12 | axe checks, redirects, robots and sitemap; not accessibility certification or ranking evidence |
| T13–T14 | 32 cache resources, 21 archived files, 13 references, five photo crops; full backup not demonstrated |
| T15–T17 | Estimated cost scenario and manual assessment; no automated scoring or commercial validation |

Lessons: preserve evidence and distinguish reconstructed assets from originals; record failed operations (GitHub review HTTP 403 escalated to human); verified recovery, email/DNS inventory, human approval and rollback are mandatory before destructive operations. Human-orchestrated ChatGPT/Codex collaboration is not autonomous multi-agent execution.

## Implications
Preserve Track A MVP: S01 + T01–T06 sequential candidate discovery. Track B documents the successful manual methodology and is deferred. Reuse Codex for implementation later; manual handoff initially. Reference EC-001 for historical evidence and fresh observations kept separate. No new tools or use case IDs approved merely by publishing this case.
