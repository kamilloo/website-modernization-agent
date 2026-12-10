# Dependency register

M02 selections and checks appear below. Later milestone dependencies are proposed.

| Dependency | Role | Status |
|---|---|---|
| pydantic | Typed models | Selected for M02 |
| tldextract / idna | T01 | Proposed adopt |
| dnspython | T02 | Proposed adopt |
| httpx | T03/T05 | Proposed adopt |
| ssl/socket | T04 standard library | Proposed adopt |
| cryptography | T04 X.509 | Proposed adopt |
| beautifulsoup4 | T06 fallback | Proposed adopt |
| whoisit | Optional general RDAP | Evaluate |
| wappalyzer-pure | Optional technology engine | Identity, licence and tests pending |
| pytest / pytest-cov / Ruff / mypy | Dev quality | Selected for M02 |
| OpenAI Agents SDK, Playwright, Lighthouse, SQLite, Streamlit | Successor capabilities | Deferred |

For each selected version record upstream URL, version/commit, code licence, data licence, maintenance/security review, transitive dependencies, network behavior, lockfile hash and fixture results. Do not treat this register as a verified licence inventory. No commercial API or paid infrastructure planned for v0.1; availability and free allowances unverified.

## M02 selections and verification

Validated on Linux x86_64 with CPython 3.12.16 and uv 0.13.13. uv resolved runtime and development packages from PyPI. The lock records package versions, artifact URLs and hashes. The Hatchling build backend and its dependencies are pinned separately in `pyproject.toml`.

SHA-256 of `uv.lock` is `aecd40822c449763f64685804ab2b86f5841510c43b2f7ae2f0314a36b24a134`.

| Role | Distribution | Resolved version | Code license |
| --- | --- | --- | --- |
| Runtime | [Pydantic](https://github.com/pydantic/pydantic) | 2.14.4 | MIT |
| Runtime transitive | [pydantic-core](https://github.com/pydantic/pydantic/tree/main/pydantic-core) | 2.50.5 | MIT |
| Runtime transitive | [annotated-types](https://github.com/annotated-types/annotated-types) | 0.8.0 | MIT |
| Runtime transitive | [typing-extensions](https://github.com/python/typing_extensions) | 4.16.0 | PSF-2.0 |
| Runtime transitive | [typing-inspection](https://github.com/pydantic/typing-inspection) | 0.4.5 | MIT |
| Development | [pytest](https://github.com/pytest-dev/pytest) | 9.2.0 | MIT |
| Development | [pytest-cov](https://github.com/pytest-dev/pytest-cov) | 7.1.0 | MIT |
| Development | [Ruff](https://github.com/astral-sh/ruff) | 0.17.6 | MIT |
| Development | [mypy](https://github.com/python/mypy) | 2.4.1 | MIT |
| Development transitive | [ast-serialize](https://github.com/mypyc/ast_serialize) | 0.13.1 | MIT |
| Development transitive, Windows | [colorama](https://github.com/tartley/colorama) | 0.4.6 | BSD-3-Clause |
| Development transitive | [coverage](https://github.com/coveragepy/coveragepy) | 7.18.0 | Apache-2.0 |
| Development transitive | [iniconfig](https://github.com/pytest-dev/iniconfig) | 2.3.1 | MIT |
| Development transitive | [librt](https://github.com/mypyc/librt) | 0.17.0 | MIT |
| Development transitive | [mypy-extensions](https://github.com/python/mypy_extensions) | 1.2.0 | MIT |
| Development and build transitive | [packaging](https://github.com/pypa/packaging) | 26.4 (dev), 26.0 (build) | Apache-2.0 or BSD-2-Clause |
| Development and build transitive | [pathspec](https://github.com/cpburnz/python-pathspec) | 1.1.1 (dev), 1.0.4 (build) | MPL-2.0 |
| Development and build transitive | [pluggy](https://github.com/pytest-dev/pluggy) | 1.7.0 (dev), 1.6.0 (build) | MIT |
| Development transitive | [Pygments](https://github.com/pygments/pygments) | 2.21.0 | BSD-2-Clause |
| Build | [Hatchling](https://github.com/pypa/hatch/tree/master/backend) | 1.29.0 | MIT |
| Build transitive | [trove-classifiers](https://github.com/pypa/trove-classifiers) | 2026.1.14.14 | Apache-2.0 |
| Environment manager | [uv](https://github.com/astral-sh/uv/tree/0.13.13) | 0.13.13 | MIT or Apache-2.0 |
| CI | [actions/checkout](https://github.com/actions/checkout/tree/de0fac2e4500dabe0009e67214ff5f5447ce83dd) | v6.0.2 | MIT |
| CI | [astral-sh/setup-uv](https://github.com/astral-sh/setup-uv/tree/08807647e7069bb48b6ef5acd8ec9567f424441b) | v8.1.0 | MIT |

License evidence came from installed distributions' license metadata and bundled files, plus upstream files or GitHub license metadata for uv and both actions. Verified that the selected PyPI releases had published artifacts, checked project links and queried PyPI's version advisory lists. All queried lists were empty. This review covers the listed distributions and CI tools. The repository has no declared project license, and no third-party dataset is distributed by M02.

Setup uses package registries. The importer and test fixtures use local files only, and the test harness blocks socket operations. Locked sync, Ruff formatting and linting, strict mypy and 96 tests passed locally after the independent review corrections with 100% statement coverage. The wheel built with Hatchling, installed into an isolated environment with hash-checked runtime dependencies, and passed the same synthetic import count check as the editable installation.
