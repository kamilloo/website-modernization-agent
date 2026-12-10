# Project baseline v0.1

Date: 2026-12-07. Status: agreed direction; detailed engineering proposals subject to validation. Supersedes the original concept where scope differs. The original source document is retained outside this public repository because it contains customer-specific information.

## Vision
Build an evidence-based decision-support and automation platform that makes website modernization safer, faster, cheaper and repeatable. Help Polish SMEs reduce unnecessary infrastructure costs, improve security and simplify ownership. Learn tool calling, structured outputs, tracing, evaluation and agent orchestration incrementally.

## Scope
Target simple informational business websites; industry-neutral. A technical opportunity does not prove savings, willingness to buy or static migration feasibility. Options include retaining existing service, hosting/domain optimization, targeted fixes, static HTML, Astro, Astro + optional CMS or managed dynamic hosting. Customer ownership and portability are preferred. Modernization only when justified.

## Agreed direction
One reusable platform repository, separate from actual customer website repositories. Reuse existing business aggregators and proven technical libraries; develop evidence normalization, business qualification and reports. Six independent read-only tools T01–T06, initially called sequentially. Main loop processes website groups and evaluates each website; candidate status does not terminate the batch. Tools collect; orchestrator controls; evaluator qualifies; reporter communicates; consultant recommends; owner decides.

## First deliverable
UC-001 Candidate Discovery with a minimal UC-000 manual supply importer. Structured JSON audit, candidate and batch reports; retain negative and unknown results. Technical evidence helps plan UC-002 financial assessment; actual hosting costs and email/backend requirements require confirmation. No autonomous migrations, outreach, credentials, LLM or dashboard in v0.1.

## Commercial and pilot assumptions
Original concept used approximately PLN 800/year prior costs and projected PLN 62.72/year infrastructure, excluding email, labor and support. These are historical illustrative assumptions, not verified prices or savings. Public baseline intentionally omits the customer identity and detailed pilot state. Pilot lessons: expiry and ownership, preservation before cancellation, missing original content, email/DNS dependencies, verified recovery and rollback. Complete an authorized pilot independently and measure actual costs and labor before offering savings claims.
Original proposed prices (unvalidated, net/gross unspecified): audit PLN 150; simple migration 500–750; legacy 900–1500; CMS 1500–2500; annual support 200–300; additional work 150/hour. Validate margins, acquisition costs, tax treatment and support scope. No unlimited support.
Original 48h prototype estimate was illustrative; later estimates differ in scope. See MVP plan for corrected arithmetic.

## Accepted scope refinement — 2026-12-10
D01–D08 approved; D09 open. Poland is the exclusive market, not merely the initial market; Polish businesses with other TLDs eligible. Customer outputs Polish, internal technical docs English, financial calculations PLN and Polish business classifications/registers preferred. One repository per coherent system: current repository is Track A Decision Support, future separate Track B Execution is deferred. Preserve V0.1. The earlier pilot status is historical: technical restoration now demonstrated in [PoC-001](../case-studies/floors-durka-proof-of-concept.md); operational/legal/financial limitations remain. Named publication authorized by D06. Original concept private archive location not verified. See [decision history](../decisions/decision-history.md).
