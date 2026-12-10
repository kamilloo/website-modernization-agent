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

## M04 proposed additions
models/dns.py; network/{policy,budget,resolver,destination}.py; tools/dns_checker.py; tests/unit/network and tools, integration DNS CLI. CLI -> tool -> resolver/policy adapters -> typed models; models do not import concrete transport. Reusable resolution proof and pinned dial interfaces are independent of future HTTP/TLS clients. M04 implements no HTTP/TLS transport; M05 must integrate/test actual peer and redirect enforcement. Equivalent smaller layout allowed.
