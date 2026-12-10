# Website Modernization Agent — Proof of Concept 001: Floors Durka

**Date:** 2026-12-08  
**Status:** Successful technical pilot; operational and legal follow-up remains  
**Live website:** https://floorsdurka.pl/  
**Agent project:** [kamilloo/website-modernization-agent](https://github.com/kamilloo/website-modernization-agent)

## 1. Executive summary

Floors Durka, a Polish small business selling wooden flooring and briquettes, served as the first real-world proof of concept for an AI-assisted website modernization service. Its legacy website was unavailable following hosting suspension. The objective was to recover its original identity and content, preserve the existing domain, restore HTTPS, establish maintainable source control and automated deployment, and reduce recurring infrastructure costs without an unnecessary redesign.

The pilot successfully restored the website, transferred the domain to Hostido, moved DNS to Cloudflare and deployed a static Astro application through Cloudflare Workers. GitHub Actions validated the implementation, Codex implemented iterative changes, ChatGPT reviewed the code and evidence, and a human operator accepted the visual restoration and authorized the merge and deployment.

The estimated annual infrastructure cost falls from approximately PLN 800 to PLN 62.72, a reduction of 92.2%, assuming the quoted domain renewal price and continued eligibility for free hosting. This is a technical feasibility result, not yet proof of commercial profitability or a fully autonomous agent.

## 2. Baseline and objectives

| Dimension | Before | After |
|---|---|---|
| Domain | Existing `.pl` domain, legacy provider | Same domain, transferred to Hostido |
| Hosting | Suspended legacy hosting | Cloudflare Workers Static Assets |
| Website source | Legacy site builder; original source unavailable | Astro, TypeScript, CSS, local assets, Git |
| HTTPS | Restoration required | HTTPS working on apex and www |
| Content | Partially recoverable | Original visual identity and recovered text restored |
| Deployment | Legacy provider workflow | GitHub main branch → Cloudflare Workers Builds |
| Verification | No known automated tests | Astro checks, Playwright, axe, CI artifacts |
| Estimated annual cost | ~PLN 800 | PLN 62.72 |

Scope was deliberately limited to a business-card website: preserve content and design, avoid server-side complexity and defer analytics, profiling, consent management and CMS integration.

## 3. Execution timeline and recovery workflow

1. **Discovery and rescue:** identify the original domain, legacy hosting and known URLs. Investigate browser history, cached assets and archived versions. The suspended origin returned a hosting block page or 404; no usable original HTML was recovered.
2. **Preserve evidence:** recover 32 browser-cache resources and four HTML files (none of the HTML contained the original website); archive 21 selected files, including the original logo, hero photograph, CSS, JavaScript and fonts. Collect 13 original screenshots as visual and textual references. Request a backup or temporary reactivation from the legacy provider; receipt of a backup was not established.
3. **Transfer domain and DNS:** retain the existing subscriber and domain identity, move registration to Hostido, delegate DNS to Cloudflare and confirm nameserver resolution. Domain expiry was reported as 2027-12-07. DNS migration required human account access and approval.
4. **Create restoration specification:** define routes, design fidelity, asset provenance, acceptance tests, indexing safeguards and release gates. Store specification, source assets and screenshots in the separate website repository.
5. **Implement and review:** Codex reconstructed the website in a draft pull request; ChatGPT inspected diffs and CI metadata, identified deficiencies and requested improvements through the operator. Codex added automated tests, visual comparisons, accessibility checks, Node version pinning, native previews and release documentation.
6. **Human acceptance:** the operator reviewed the site locally, accepted the appearance, directed restoration of the original legal texts and removal of the visible review notice. The original legal wording remains historically preserved; this does not establish legal accuracy or approval.
7. **Production release:** the operator merged PR #1 into `main`, deployed the application and connected both custom domains. After initial smoke tests, the production build variable was changed to enable crawling and generate a sitemap.
8. **Post-release verification:** confirm HTTPS responses, legacy redirect, HTTP 404, Cloudflare cache headers, crawler directives and sitemap contents. Record evidence and outstanding tasks.

### Recovery lessons

- Browser cache and screenshots can recover useful assets when legacy hosting is inaccessible, but cannot guarantee a complete or pixel-perfect recovery.
- Five missing original photos were reconstructed using screenshot crops. The original offer/contact layouts were unavailable and were inferred from verified business details. No mobile reference screenshots were available.
- Preserve originals separately from generated content, track provenance and distinguish observed facts from reconstruction assumptions.
- For future clients, obtain and validate a full backup before cancellation, DNS changes or destructive operations; inventory email, DNS and other dependencies before cutover.

## 4. Implemented architecture

```mermaid
flowchart TD
    A[Legacy site and recovery evidence] --> B[Restoration specification]
    B --> C[Codex implementation in draft PR]
    C --> D[GitHub Actions quality checks]
    C --> E[Independent AI-assisted review]
    D --> F[Human acceptance and release approval]
    E --> F
    F --> G[Merge to main]
    G --> H[Cloudflare Workers Builds]
    H --> I[Cloudflare Workers Static Assets]
    I --> J[Existing custom domain and HTTPS]
    J --> K[Production smoke tests]
```

### Technology stack and configuration

| Layer | Implementation |
|---|---|
| Registrar | Hostido |
| DNS / TLS / CDN | Cloudflare |
| Static frontend | Astro, TypeScript, CSS, local fonts and assets |
| Runtime tooling | Node.js 24 LTS (`.nvmrc`) |
| Source control | GitHub, draft PR workflow |
| CI | GitHub Actions, read-only repository permissions |
| Browser tests | Playwright / Chromium |
| Accessibility | axe automated scans |
| Deployment | Cloudflare Workers Builds, Wrangler |
| Worker | `floorsdurka-website` |
| Production branch | `main` |
| Build command | `npm run build` |
| Deploy command | `npx wrangler deploy` |
| Native preview command | `npx wrangler preview` |
| Static assets directory | `dist/` |
| Release build variable | `PUBLIC_SITE_RELEASE=true` in production; false/unset in previews |

The site has five main content routes (`/`, `/oferta`, `/kontakt`, `/polityka-prywatnosci`, `/klauzula-informacyjna`) and a custom 404. The original `/index.php` redirects permanently to `/`. Legal content renders from archived Markdown through a shared layout. No analytics, optional tracking cookies, external embeds or contact forms were added by the restoration.

GitHub Actions verifies code; Cloudflare handles deployment. Native preview configuration exists in the repository, but the dashboard screenshot showed the workers.dev production and preview URL toggles disabled at the time of verification. Protected preview access and branch protection are recommended follow-ups, not demonstrated capabilities.

## 5. Verified outcomes and evidence

### Source control and CI

- [Restoration PR #1](https://github.com/durkafloors-cloud/floorsdurka-website/pull/1) — GitHub independently confirmed merged on 2026-12-08 at 15:07:45 UTC.
- Reviewed PR head: `a4ec405d09a9a2b9c05cc64dfd801b2fa2a0eed5`.
- Merge commit: `052728ec477717b0fe89662e5ec70ff64119f895`.
- [Restoration CI run #6](https://github.com/durkafloors-cloud/floorsdurka-website/actions/runs/48085854778) — independently verified successful, including dependency install, Astro check/build, browser installation, tests and report upload.
- Codex reported 13 passing browser tests after legal restoration. Coverage includes responsive layout at five widths, navigation, internal links and fragments, image decoding, accessibility scans, legal content regression, redirects, 404 handling and release/preview crawler metadata.
- Visual comparison artifacts include 13 reference comparisons, screenshots and browser reports. The operator accepted the restored site locally; the reviewer did not independently inspect all generated screenshots.

### Production smoke tests

The operator supplied successful terminal results and dashboard evidence on 2026-12-08. These are point-in-time observations, not an uptime guarantee.

| Check | Observed result |
|---|---|
| `https://floorsdurka.pl/` | HTTP/2 200 |
| `https://www.floorsdurka.pl/` | HTTP/2 200 |
| `https://floorsdurka.pl/index.php` | HTTP/2 301, `Location: /` |
| `https://floorsdurka.pl/nonexistent` | HTTP/2 404 |
| TLS / HTTPS | Successful curl requests without bypassing certificate verification |
| Cloudflare delivery | `server: cloudflare`; cache MISS and HIT observed |
| Custom domains | Apex and www listed as production domains in dashboard |
| `robots.txt` | `Allow: /` and sitemap declaration after production rebuild |
| `sitemap.xml` | Three canonical public page URLs |

Reproduce the checks:

```bash
curl -I https://floorsdurka.pl/
curl -I https://www.floorsdurka.pl/
curl -I https://floorsdurka.pl/index.php
curl -I https://floorsdurka.pl/nonexistent
curl https://floorsdurka.pl/robots.txt
curl https://floorsdurka.pl/sitemap.xml
```

Observed production crawler configuration:

```text
User-agent: *
Allow: /
Sitemap: https://floorsdurka.pl/sitemap.xml
```

Sitemap URLs:

- `https://floorsdurka.pl/`
- `https://floorsdurka.pl/oferta`
- `https://floorsdurka.pl/kontakt`

The legal routes remain excluded from the sitemap and have noindex directives by design. Crawl permission does not establish Google indexing or ranking. Production screenshots, complete route-level live tests, deployed Worker version ID and rollback exercise have not been independently verified. Release tag `v1.0.0` creation is not confirmed.

## 6. Estimated financial impact

| Metric | PLN |
|---|---:|
| Previous annual infrastructure cost (approximate) | 800.00 |
| New annual domain renewal estimate | 62.72 |
| Cloudflare hosting (assumed free tier) | 0.00 |
| Estimated annual infrastructure savings | 737.28 |
| Estimated savings over three years, constant prices | 2,211.84 |

**Estimated reduction:** `(800 - 62.72) / 800 × 100 = 92.16%`.

The baseline and renewal estimate were supplied during pilot planning and have not been independently invoice-verified. Excludes migration labor, AI usage, email, support, taxes where applicable, one-off transfer charges, future price changes and paid services. Actual savings and payback require a like-for-like invoice comparison and measured implementation effort.

A future service should calculate:

```text
annual_savings = previous_annual_recurring_cost - proposed_annual_recurring_cost
net_first_year_savings = annual_savings - one_time_migration_cost
payback_months = 12 * one_time_migration_cost / annual_savings
```

Only calculate payback when annual savings are positive. Keep customer savings separate from provider revenue, labor costs and gross margin.

## 7. Translation into the Website Modernization Agent

### Proposed mission

Identify small businesses with outdated or unnecessarily expensive websites, produce evidence-backed modernization proposals, and execute approved migrations through repeatable, testable workflows. Start with Polish static business-card websites; do not assume that dynamic shops, databases, email hosting or regulated services can be migrated using the same template.

### Candidate modules

| Module | Responsibility | Execution model |
|---|---|---|
| Discovery | Domain, DNS, HTTP, TLS and website inventory | Deterministic tooling |
| Qualification | Static-site suitability, scope, risk and opportunity | Rules plus AI-assisted analysis |
| Recovery | Authorized crawl, backup, cache/archive asset inventory, provenance | Deterministic tooling plus AI reconstruction |
| Architecture planner | Target hosting and framework, dependency mapping, migration plan | AI with structured constraints |
| Financial model | Verified cost inputs, savings, payback, assumptions | Deterministic calculations |
| Implementation | Generate spec, branch, code changes and PR | Codex / coding agent |
| Quality supervisor | Independent review, evidence comparison, escalation | AI review plus deterministic tests |
| Release manager | Approval gates, DNS inventory, deployment and rollback | Authorized deterministic actions |
| Verification | HTTP/TLS checks, links, screenshots, indexing and health checks | Deterministic tooling |
| Reporting | Case study, proposal, customer handover and audit log | AI synthesis of verified records |

### Proposed workflow and state model

```mermaid
flowchart LR
    A[Discovered] --> B[Audited]
    B --> C[Qualified]
    C --> D[Proposed]
    D --> E[Authorized]
    E --> F[Backed up]
    F --> G[Implemented]
    G --> H[Verified in staging]
    H --> I[Human accepted]
    I --> J[Released]
    J --> K[Production verified]
    J --> L[Rollback or remediation]
```

Recommended foundational stack (not yet implemented as a standalone agent): Python, OpenAI Agents SDK, Pydantic, HTTPX, Beautiful Soup, dnspython, Playwright, Lighthouse, SQLite and an optional Streamlit operator dashboard. Separate deterministic operations and evidence from model-generated interpretations. Use structured schemas for inputs and outputs, and version every audit record.

Suggested records: `SiteAudit`, `AssetInventory`, `CostBaseline`, `MigrationPlan`, `Approval`, `TestResult`, `DeploymentRecord`, `CaseStudy`. Store evidence references, observation timestamps, source, confidence, assumptions and unresolved issues. Never label an unverified claim as a passed check.

### Human control and security

- Read-only discovery by default; obtain explicit authorization for private assets, account changes, domain transfers, DNS modifications and production deployment.
- Use scoped credentials and keep secrets outside source control and public reports.
- Require a verified backup, dependency inventory and rollback plan before migration. Where a first deployment has no known-good version, document an alternative recovery plan.
- Preserve email records (MX, SPF, DKIM, DMARC) and other existing services when changing DNS; do not assume the website is the only dependency.
- Require owner approval of reconstructed content, privacy disclosures, accessibility trade-offs and financial assumptions.
- Treat automated accessibility scans as partial evidence, not proof of full WCAG compliance.
- Do not let an agent silently bypass failed tests or approval gates. Keep evidence of failed actions: for example, the GitHub connector could read this pilot's PR but returned HTTP 403 when attempting to submit a review. The operator handled the review and merge.

## 8. What the pilot establishes — and what it does not

**Demonstrated:** a real legacy-site recovery, static reconstruction, collaborative AI-assisted development, iterative review, repeatable CI, deployment on an inexpensive managed platform, domain preservation, HTTPS, verified HTTP behavior and production crawler configuration.

**Not demonstrated:** autonomous end-to-end migration, large-scale lead discovery, commercial demand, measured migration labor or margin, recurring support economics, universal suitability of static hosting, independently verified legal compliance, performance improvement metrics, uptime over time or Google ranking improvement.

The most important lesson is that the agent should automate evidence collection, routine checks and artifact generation while preserving human control over irreversible operations and subjective or legal decisions.

## 9. Next steps and roadmap

### Agent MVP (recommended order)

1. Build a read-only domain audit CLI and normalized evidence schema; use Floors Durka as a regression fixture with historical evidence and fresh observations kept separate.
2. Add deterministic opportunity scoring and cost comparison, explicitly marking missing invoice data and static-hosting suitability.
3. Generate standardized audit reports, customer proposals and restoration specifications.
4. Add approved backup and asset inventory workflows with checksums and provenance.
5. Integrate coding-agent PR creation, quality gates and independent review; test failed and partial workflows.
6. Add approval-gated deployment adapters, smoke tests and rollback procedures.
7. Run a small batch of additional pilots, then evaluate an illustrative funnel of 100 audited websites and 20 qualified opportunities. Measure conversion, hours per migration, cost savings, defect rates and support burden before scaling.

### Floors Durka website roadmap

| Version | Scope | Status |
|---|---|---|
| v1.0.0 | Faithful restoration and technical migration | Deployed; tag unverified |
| v1.1.0 | Analytics, consent management and updated privacy documents | Planned |
| v1.2.0 | Pages CMS integration | Planned |
| v1.3.0 | Business intelligence and automated reporting | Proposed |

Outstanding operational items: confirm release tag, deployed revision and Worker version; review the original legal wording against actual hosting and email processing (including international transfers); resolve product-name discrepancy; register Search Console and verify actual indexing; consider www-to-apex canonical redirect, protected previews, branch protection, monitoring and rollback validation. Do not enable optional analytics or profiling until appropriate consent and transparency measures are in place.

## 10. Evidence references

- [Live pilot website](https://floorsdurka.pl/)
- [Agent repository](https://github.com/kamilloo/website-modernization-agent)
- [Website restoration PR](https://github.com/durkafloors-cloud/floorsdurka-website/pull/1)
- [Merged revision](https://github.com/durkafloors-cloud/floorsdurka-website/commit/052728ec477717b0fe89662e5ec70ff64119f895)
- [Final pre-merge CI](https://github.com/durkafloors-cloud/floorsdurka-website/actions/runs/48085854778)
- [Restoration report](https://github.com/durkafloors-cloud/floorsdurka-website/blob/a4ec405d09a9a2b9c05cc64dfd801b2fa2a0eed5/docs/RESTORATION.md)
- [Release checklist](https://github.com/durkafloors-cloud/floorsdurka-website/blob/a4ec405d09a9a2b9c05cc64dfd801b2fa2a0eed5/docs/RELEASE-CHECKLIST.md)
- Operator-provided terminal output and Cloudflare dashboard screenshots, 2026-12-08 (not publicly archived here).

The website source repository may require access permissions. This case study is intended for the public agent repository; raw recovery archives, private customer records, credentials, personal contact details and legal transcriptions are deliberately omitted. Confirm permission to name the pilot client before public publication.

---
**Publication addendum (2026-12-10):** The project owner approved publication of this named case study in decision D06. This records the user's authorization, not independent verification of third-party consent or legal compliance. The original source is preserved above; its proposed agent roadmap is historical, not the active Track A MVP. Financial assumptions and operator-reported observations retain their original evidentiary status.
