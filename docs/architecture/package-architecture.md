# Package architecture — M02
Approved milestone scope; engineering defaults and layout below are implementation guidance.

```text
src/website_modernization/
  __init__.py
  __main__.py
  cli.py
  config.py
  models/
    __init__.py
    website.py
    evidence.py
    tool.py
    import_result.py
  tools/
    __init__.py
    base.py
  supply/
    __init__.py
    base.py
    manual_importer.py
tests/
  unit/models/
  unit/supply/
  integration/test_cli.py
  fixtures/
.github/workflows/ci.yml
.python-version
pyproject.toml
uv.lock
```

Dependency direction: CLI -> source adapter -> models; protocols depend on shared contracts, models never depend on CLI or adapters. No empty future packages required. Later security, qualification, workflows, reports packages introduced at relevant milestones.

Python 3.12+, pin CI/local baseline to 3.12, uv, Pydantic 2, argparse/csv/json standard library. Development pytest, pytest-cov, Ruff and mypy. Proposed manifest (resolve and lock actual versions during implementation):

```toml
[project]
name = "website-modernization-agent"
version = "0.1.0"
description = "Evidence-based website modernization decision support"
requires-python = ">=3.12"
dependencies = ["pydantic>=2,<3"]

[project.scripts]
wma = "website_modernization.cli:main"

[dependency-groups]
dev = ["pytest", "pytest-cov", "ruff", "mypy"]

[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.build.targets.wheel]
packages = ["src/website_modernization"]

[tool.pytest.ini_options]
testpaths = ["tests"]

[tool.ruff]
line-length = 100
target-version = "py312"

[tool.mypy]
python_version = "3.12"
strict = true
```

Install tool dependencies only at their milestone. Do not install unresolved T06 engines or any AI SDK. Record actual versions, licence checks and lock provenance in dependency register; do not claim verification without evidence. Version metadata does not constitute a V0.1 release.

## M04 accepted DNS and destination authorization

`cli.py` invokes T02 through the existing Tool protocol. `tools/dns_checker.py` runs T01, builds the fixed query plan, and reconciles typed outcomes and evidence. `models/dns.py` validates DNS inventory contracts independently of the concrete transport. `network/resolver.py` translates the dnspython wire API into typed observations. Its only transport endpoint is an approved recursive resolver. Every connect, send and receive operation on that endpoint uses the remaining monotonic budget.

`network/policy.py` defines versioned address and resolver rules. `network/budget.py` supplies deadline and sub-deadline calculations. `network/destination.py` uses fresh address queries from a trusted adapter, binds both completed families to a process-local one-use proof and verifies the connected peer through an injected interface. The destination object preserves the original canonical hostname alongside numeric connection authorization. M05 must integrate the actual HTTP/TLS transport, Host/SNI, TLS certificate trust and fresh authorization for every redirect.

The suite feeds synthetic wire messages through the real dnspython API under a socket guard. Installed-wheel smoke injects a synthetic resolver into the CLI entry point from outside the source checkout. Production CLI execution always selects the real adapter when the operator opts in.
CR-M04-009 remains mandatory M05: enforce actual transport, pinning, actual peer checks before application data, Host/SNI, certificate trust, redirect reauthorization, budgets and no fallback. See [mandatory security integration gate](../specifications/network-security.md). M04 acceptance is not integrated SSRF protection.
