# Dependency register

Proposed, versions not pinned or installed. Python >=3.12 proposed; uv lock after compatibility test.

| Dependency | Role | Status |
|---|---|---|
| pydantic | Typed models | Proposed adopt |
| tldextract / idna | T01 | Proposed adopt |
| dnspython | T02 | Proposed adopt |
| httpx | T03/T05 | Proposed adopt |
| ssl/socket | T04 standard library | Proposed adopt |
| cryptography | T04 X.509 | Proposed adopt |
| beautifulsoup4 | T06 fallback | Proposed adopt |
| whoisit | Optional general RDAP | Evaluate |
| wappalyzer-pure | Optional technology engine | Identity, licence and tests pending |
| pytest / pytest-cov / Ruff / mypy | Dev quality | Proposed |
| OpenAI Agents SDK, Playwright, Lighthouse, SQLite, Streamlit | Successor capabilities | Deferred |

For each selected version record upstream URL, version/commit, code licence, data licence, maintenance/security review, transitive dependencies, network behavior, lockfile hash and fixture results. Do not treat this register as a verified licence inventory. No commercial API or paid infrastructure planned for v0.1; availability and free allowances unverified.
