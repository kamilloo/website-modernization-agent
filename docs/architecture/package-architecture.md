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
CR-M04-009 required M05 to enforce actual transport, pinning, actual peer checks before application data, Host/SNI, certificate trust, redirect reauthorization, budgets and no fallback. See [mandatory security integration gate](../specifications/network-security.md). M04 acceptance is not integrated SSRF protection.

## M05 accepted HTTP and TLS transport

The HTTP and TLS CLI commands execute independently. `tools/_web.py` runs offline T01, checks the explicit resolver and network opt-in, and creates a per-execution `DestinationAuthorizer`. `network/transport.py` obtains a fresh A/AAAA proof, selects one numeric address (IPv4 first, then numerical order), and consumes that proof through `DestinationAuthorizer.dial`. The adapter uses `socket.socket` with an address-family-specific numeric endpoint and verifies the connected IP and port through `getpeername`. TLS supplies the canonical hostname to OpenSSL and checks the peer again before the wrapped stream becomes available to the checker.

`network/http.py` provides the custom HTTPX transport and uses h11 to parse bounded HTTP/1.1 responses. `tools/http_checker.py` owns the deterministic entry plan, redirect validation, artifact capture and evidence. Each redirect runs the same authorization path on a fresh socket, including same-host redirects. `tools/tls_checker.py` uses OpenSSL for verified handshakes and cryptography for DER leaf parsing. A diagnostic connection after a certificate-verification failure uses a new proof and an isolated SSL context, records its own peer and certificate, and writes no application data.

`models/web.py`, `models/http.py` and `models/tls.py` validate typed contracts and observation provenance. The serialized result includes resolution and query identifiers. The dial capability stays in memory. Evidence refers to individual hops or attempts. File output uses private atomic replacement through the CLI. [Implementation report](../evaluation/m05-implementation.md).
[M05 acceptance](../evaluation/m05-acceptance.md). CR-M04-009 closed within verified M05 production transport-path scope; synthetic socket I/O with real h11 and OpenSSL BIO processing, not live verification or universal SSRF certification. M06 registry-specific endpoint/redirect policy remains mandatory. No T05/T06 or batch implementation yet.

## M06 registration and technology

T05 uses T01 preflight, the registry endpoint manifest, and the M05 socket/TLS path. HTTP and registry adapters share the bounded h11 reader. Registry JSON and retained T03 HTML follow separate body paths. The current manifest blocks live .pl lookups before resolver use pending verification of NASK access terms.

T06 consumes private T03 artifacts through a versioned typed envelope. It verifies retained bytes and provenance before applying original, pinned signatures with bounded HTMLParser callbacks. Findings and feature signals link to observations per final origin. See the [M06 implementation evaluation](../evaluation/m06-implementation.md).
## M06 accepted technical implementation
[Acceptance](../evaluation/m06-acceptance.md). Registry adapter uses accepted M05 production transport path with pinned endpoint manifest and fail-closed access gate; no live NASK access. Offline technology consumes validated T03 artifacts, pinned original signatures, concrete envelopes. M07 must preserve enclosing resolver/hop and artifact/evidence references, isolate blocked/skipped T05, coordinate registry quotas. No M07 implementation yet.

## M07 discovery composition

`discovery.workflow` consumes the bounded S01 input snapshot, runs T01 on eligible occurrences and uses each canonical audited hostname as an audit key. Membership lives in the occurrence index, so a later duplicate does not rewrite the first audit. The workflow dispatches accepted T02–T06 entry points in order and gives each a bounded portion of the enclosing monotonic deadline. T03 and T04 perform their own destination authorization. T06 receives the observed T03 envelope.

`discovery.quota` holds one coordinator for all groups in a run. Approved access would require a verified policy and a reservation for up to four registry transactions in addition to the current T05 process limiter. The shipped manifest is unverified and the executable has no verified operational quotas. Offline fixtures exercise the backoff and quota behavior.

`discovery.contracts` defines the typed report and reference models. `discovery.observations` binds source evidence to its enclosing tool results. The pure evaluator in `discovery.qualification` computes scoped rule outcomes. `discovery.store` publishes bounded private files through POSIX descriptors. `discovery.replay` checks sizes, hashes, identities, provenance, decisions and count reconciliation before final manifest publication or offline replay.

[UC-001 and report layout](../specifications/workflows/UC-001-sequential-candidate-discovery.md) · [Implementation, traceability and limitations](../evaluation/m07-implementation.md).
## M07 acceptance
M07 accepted within verified offline/synthetic scope; [acceptance](../evaluation/m07-acceptance.md). CR-M03-005 closed measured scope; CR-M06-009 closed run-local scope; CR-M06-008 OPEN, live NASK access blocked before DNS. M08 next. Preserve all earlier findings, candidate-construction refinement CR-M07-007, independent holdout and broader unique-host performance evaluation, compatibility policy and operational restrictions.
Sequential discovery package, rules/schema 1.1, private atomic bounded reports and offline replay accepted; existing T01–T06 versions preserved.
