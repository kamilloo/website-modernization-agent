"""ED2-T01–T13, using synthetic traffic through the typed discovery pipeline."""

import json
from contextlib import ExitStack
from unittest.mock import patch

import pytest
from discovery_cases import ONLINE_FIXTURE, page, redirect
from web_smoke import Boundary, Clock, Resolver, Wire, certificate_fixture

from website_modernization.discovery.contracts import AuditReport, RunConfig
from website_modernization.discovery.observations import checked_result, validate_rule_evidence
from website_modernization.discovery.qualification import RULES_SHA256, evaluate, load_rules
from website_modernization.discovery.replay import replay
from website_modernization.discovery.store import Store, UnsupportedDiscoverySchema
from website_modernization.discovery.workflow import discover

APEX = "example.pl"
WWW = "www.example.pl"
SHOP = "shop.example.pl"


@pytest.fixture
def run(tmp_path):
    bundle, trusted, _ = certificate_fixture(
        tmp_path, hostname=APEX, additional_hosts=(WWW, SHOP, "synthetic.example.com")
    )
    _, rejected, _ = certificate_fixture(tmp_path, "untrusted", hostname=APEX)

    def perform(paths, *, host=APEX, rejected_tls=False, missing_tls=False):
        wires = []
        for path in paths:
            for origin, response in path:
                context = trusted if origin.startswith("https:") else None
                if origin == "https://unverified.invalid":
                    context = rejected
                wires.append(
                    Wire(connect_error=response)
                    if isinstance(response, OSError)
                    else Wire(response, context=context)
                )
        hosts = (APEX, WWW) if host in {APEX, WWW} else (host,)
        for name in hosts:
            if name == APEX and rejected_tls:
                wires.extend([Wire(context=rejected), Wire(context=rejected)])
            elif name == APEX and missing_tls:
                wires.append(Wire(connect_error=TimeoutError()))
            else:
                wires.append(Wire(context=trusted))
        seed = tmp_path / "input.json"
        seed.write_text(
            json.dumps({"groups": [{"group_id": "ed002", "name": "Synthetic", "websites": [host]}]})
        )
        clock = Clock()
        resolver = Resolver()
        with ExitStack() as stack:
            boundary = stack.enter_context(Boundary(wires, bundle))
            for tool in ("dns_checker", "http_checker", "tls_checker", "registration_checker"):
                stack.enter_context(
                    patch(
                        f"website_modernization.tools.{tool}.DnspythonResolver",
                        return_value=resolver,
                    )
                )
            batch = discover(
                seed, tmp_path / "runs", ONLINE_FIXTURE, clock=clock, wait=clock.advance
            )
        assert not boundary.queue
        assert all(wire.closed for wire in boundary.sockets)
        assert not any(question.qname == "rdap.dns.pl." for question in resolver.calls)
        (ref,) = batch.audits
        directory = tmp_path / "runs" / str(batch.run_id)
        with Store.open(directory) as store:
            config = store.load_manifest().config
            audit = AuditReport.model_validate_json(store.read(ref))
            results = {
                slot.tool_id: checked_result(slot.tool_id, store.read(slot.artifact))
                for slot in audit.slots
                if slot.artifact
            }
        result = replay(directory, audit.audit_id)
        assert result == replay(directory, audit.audit_id)
        validate_rule_evidence(result, results)
        assert bool(batch.candidates) == (result.status == "CANDIDATE")
        return result, audit, config, results, directory

    return perform


def paired(*, canonical=True, body=None):
    secure = page() if body is None else page(body)
    paths = []
    for host, other in ((APEX, WWW), (WWW, APEX)):
        landing = other if canonical else host
        paths.extend(
            [
                [
                    (f"http://{host}", redirect(f"https://{landing}/")),
                    (f"https://{landing}", secure),
                ],
                (
                    [
                        (f"https://{host}", redirect(f"https://{landing}/")),
                        (f"https://{landing}", secure),
                    ]
                    if canonical
                    else [(f"https://{host}", secure)]
                ),
            ]
        )
    return paths


def rows(result, rule):
    return next(entry.scoped for entry in result.rules if entry.rule_id == rule)


@pytest.mark.parametrize("canonical", [False, True], ids=["ED2-T01", "ED2-T02"])
def test_scoped_negative(run, canonical):
    result, audit, config, results, _ = run(paired(canonical=canonical), host=WWW)
    assert (audit.hostname, audit.registrable_domain) == (WWW, APEX)
    assert result.status == "NOT_QUALIFIED"
    assert result.rules_sha256 == config.rules_sha256 == RULES_SHA256
    assert {row.state for key in ("R01", "R02", "R03") for row in rows(result, key)} == {
        "not_matched"
    }
    assert {row.state for row in rows(result, "R05")} == {"unknown" if canonical else "not_matched"}
    if canonical:
        apex, www = rows(result, "R03")
        assert (apex.scope, apex.origin, apex.reason) == (
            APEX,
            f"http://{APEX}",
            "verified_canonical_https_redirect",
        )
        assert (www.scope, www.origin) == (WWW, f"http://{WWW}")
        evidence = {item.evidence_id: item for item in results["T03"].evidence}
        terminal = evidence[apex.evidence[0].evidence_id]
        assert (terminal.subject, terminal.attribute, terminal.value) == (
            f"https://{WWW}",
            "http.status_code",
            200,
        )


def test_ed2_t03_multihop_and_direct_secure(run):
    paths = paired()
    paths[0] = [
        (f"http://{APEX}", redirect(f"https://{WWW}/middle")),
        (f"https://{WWW}", redirect(f"https://{APEX}/landing")),
        (f"https://{APEX}", page()),
    ]
    paths[1] = [(f"https://{APEX}", page())]
    result, _, _, results, _ = run(paths)
    assert result.status == "NOT_QUALIFIED"
    evidence = {item.evidence_id: item for item in results["T03"].evidence}
    apex, _ = rows(result, "R03")
    assert {
        evidence[ref.evidence_id].subject
        for ref in apex.evidence
        if evidence[ref.evidence_id].attribute == "http.tls_verified"
    } == {f"https://{APEX}", f"https://{WWW}"}


@pytest.mark.parametrize("scenario", ["timeout", "204", "incomplete", "tls-timeout", "missing"])
def test_ed2_t04_missing_coverage(run, scenario):
    paths = paired()
    if scenario == "timeout":
        paths[1] = [(f"https://{APEX}", TimeoutError())]
    elif scenario == "204":
        paths[1][-1] = (f"https://{WWW}", page(b"", 204))
    elif scenario == "incomplete":
        paths[1][-1] = (f"https://{WWW}", page()[:-10])
    result, audit, config, results, _ = run(paths, missing_tls=scenario == "tls-timeout")
    if scenario == "missing":
        for absent in ("T03", "T04"):
            reduced = {key: value for key, value in results.items() if key != absent}
            assert reevaluate(audit, config, reduced).status == "INSUFFICIENT_DATA"
    else:
        assert result.status == "INSUFFICIENT_DATA"
        assert not result.rules[2].scoped[0].missing


def reevaluate(audit, config, results):
    return evaluate(
        audit.run_id,
        audit.audit_id,
        config,
        audit.finished_at,
        "valid",
        audit.hostname,
        audit.registrable_domain,
        results,
        load_rules(),
        audit.slots[4].reason,
    )


@pytest.mark.parametrize("singleton", [False, True])
def test_ed2_t05_external_leave_and_reenter(run, singleton):
    if singleton:
        paths = [
            [
                (f"http://{SHOP}", redirect(f"https://{APEX}/")),
                (f"https://{APEX}", redirect(f"https://{SHOP}/landing")),
                (f"https://{SHOP}", page()),
            ],
            [(f"https://{SHOP}", page())],
        ]
    else:
        paths = paired()
        paths[0] = [
            (f"http://{APEX}", redirect(f"https://{SHOP}/")),
            (f"https://{SHOP}", redirect(f"https://{WWW}/landing")),
            (f"https://{WWW}", page()),
        ]
    result, *_ = run(paths, host=SHOP if singleton else APEX)
    assert result.status == "REQUIRES_REVIEW"
    first, *additional = rows(result, "R03")
    assert first.state == "unknown" and first.missing == ("redirect_outcome_unresolved",)
    assert any(row.reason == "external_redirect_attribution" for row in additional)


@pytest.mark.parametrize(
    "scenario",
    [
        "downgrade",
        "loop",
        "unfollowed",
        "unverified-final",
        "unverified-intermediate",
        "plain-cross-host",
    ],
)
def test_ed2_t06_ineligible_chains(run, scenario):
    paths = paired()
    if scenario == "downgrade":
        paths[0] = [
            (f"http://{APEX}", redirect(f"https://{WWW}/")),
            (f"https://{WWW}", redirect(f"http://{WWW}/down")),
            (f"http://{WWW}", redirect(f"https://{WWW}/up")),
            (f"https://{WWW}", page()),
        ]
    elif scenario == "loop":
        paths[0] = [(f"http://{APEX}", redirect(f"http://{APEX}/"))]
    elif scenario == "unfollowed":
        paths[0] = [(f"http://{APEX}", redirect(f"https://{WWW}:444/"))]
    elif scenario == "plain-cross-host":
        paths[0] = [(f"http://{APEX}", redirect(f"http://{WWW}/")), (f"http://{WWW}", page())]
    else:
        if scenario == "unverified-intermediate":
            paths[0][-1] = (f"https://{WWW}", redirect(f"https://{APEX}/landing"))
        # Serve the wrong certificate on the first HTTPS hop.
        paths[0][-1] = ("https://unverified.invalid", paths[0][-1][1])
    result, *_ = run(paths)
    assert result.status == (
        "REQUIRES_REVIEW"
        if scenario in {"downgrade", "unverified-final", "unverified-intermediate"}
        else "INSUFFICIENT_DATA"
    )
    assert rows(result, "R03")[0].state == "unknown"


@pytest.mark.parametrize(
    "alteration",
    ["missing", "duplicate", "wrong-origin", "wrong-order", "unsupported-inference", "diagnostic"],
)
def test_ed2_t07_chain_evidence_and_diagnostic_trust(run, alteration):
    result, audit, config, results, _ = run(paired(), rejected_tls=alteration == "diagnostic")
    if alteration == "diagnostic":
        assert result.status == "REQUIRES_REVIEW"
        assert any(
            row.reason == "contradictory_certificate_observations" for row in rows(result, "R02")
        )
        assert rows(result, "R02")[0].state != "not_matched"
        return
    document = results["T03"].model_dump(mode="json")
    first = document["data"]["probes"][0]
    hop = first["hops"][-1]
    evidence = document["evidence"]
    trust = next(
        item
        for item in evidence
        if item["attribute"] == "http.tls_verified" and item["details"]["hop_id"] == hop["hop_id"]
    )
    if alteration == "missing":
        evidence.remove(trust)
        results["T03"] = checked_result("T03", json.dumps(document).encode())
        revised = reevaluate(audit, config, results)
        assert revised.status == "INSUFFICIENT_DATA"
        assert rows(revised, "R03")[0].missing == ("redirect_outcome_unresolved",)
        return
    if alteration == "duplicate":
        evidence.append(dict(trust))
    elif alteration == "wrong-origin":
        trust["subject"] = f"https://{APEX}"
    elif alteration == "wrong-order":
        first["hops"].reverse()
    else:
        summary = next(item for item in evidence if item["attribute"] == "http.redirect_outcome")
        summary["supporting_evidence_ids"] = []
    with pytest.raises(ValueError):
        checked_result("T03", json.dumps(document).encode())


@pytest.mark.parametrize("followed", [False, True])
def test_ed2_t08_retains_plain_candidate_with_unrelated_unknown(run, followed):
    paths = paired(canonical=False)
    paths[0] = [(f"http://{APEX}", page())]
    if followed:
        paths[0].insert(0, (f"http://{APEX}", redirect(f"http://{APEX}/landing")))
    paths[2] = [(f"http://{WWW}", page(b"", 204))]
    result, *_ = run(paths)
    assert result.status == "CANDIDATE"
    assert [(row.state, row.reason) for row in rows(result, "R03")] == [
        ("matched", "http_only_success"),
        ("unknown", "redirect_outcome_unresolved"),
    ]


def test_ed2_t08_retains_certificate_and_availability_candidates(run):
    paths = paired(canonical=False)
    paths[0] = [(f"http://{APEX}", page())]
    paths[1] = [("https://unverified.invalid", page())]
    paths[2] = [(f"http://{WWW}", page(b"", 204))]
    result, *_ = run(paths, rejected_tls=True)
    assert result.status == "CANDIDATE"
    assert [rows(result, rule)[0].opportunity for rule in ("R01", "R02", "R03")] == [
        "https_remediation",
        "certificate_remediation",
        "https_redirect_configuration",
    ]
    assert rows(result, "R03")[1].state == "unknown"


@pytest.mark.parametrize("destination", [APEX, WWW, SHOP])
def test_ed2_t09_terminal_5xx(run, destination):
    paths = paired()
    paths[0] = [
        (f"http://{APEX}", redirect(f"https://{destination}/")),
        (f"https://{destination}", page(status=503)),
    ]
    result, _, _, results, _ = run(paths)
    assert result.status == "REQUIRES_REVIEW"
    reviews = [row for row in rows(result, "R05") if row.review]
    if destination == SHOP:
        assert not reviews
    else:
        (review,) = reviews
        assert review.scope == destination
        evidence = {item.evidence_id: item for item in results["T03"].evidence}
        assert any(
            evidence[ref.evidence_id].subject == f"https://{destination}"
            and evidence[ref.evidence_id].value == 503
            for ref in review.evidence
        )
        if destination == WWW:
            assert review.origin == f"https://{WWW}"
            assert review.reason == "observed_canonical_terminal_5xx_recheck_required"
            assert any(
                evidence[ref.evidence_id].subject == f"http://{APEX}" for ref in review.evidence
            )
        else:
            assert review.reason == "observed_5xx_recheck_required"


def test_ed2_t09_canonical_terminal_5xx_with_partial_body(run):
    paths = paired()
    paths[0] = [
        (f"http://{APEX}", redirect(f"https://{WWW}/")),
        (f"https://{WWW}", page(status=503)[:-10]),
    ]
    result, _, _, results, _ = run(paths)
    probe = results["T03"].data.probes[0]
    assert probe.status == "partial" and probe.final_status_code == 503
    assert result.status == "REQUIRES_REVIEW"
    (review,) = [row for row in rows(result, "R05") if row.review]
    assert (review.scope, review.origin, review.reason) == (
        WWW,
        f"https://{WWW}",
        "observed_canonical_terminal_5xx_recheck_required",
    )
    terminal = probe.hops[-1]
    assert any(
        item.evidence_id in {ref.evidence_id for ref in review.evidence}
        and item.details["hop_id"] == str(terminal.hop_id)
        and item.attribute == "http.status_code"
        and item.value == 503
        for item in results["T03"].evidence
    )


@pytest.mark.parametrize("form", [False, True])
def test_ed2_t10_review_precedence(run, form):
    paths = paired(canonical=False)
    paths[0] = [(f"http://{APEX}", page(b"<form></form>" if form else b"<p>Example</p>"))]
    if not form:
        paths[1] = [
            (f"https://{APEX}", redirect(f"http://{APEX}/down")),
            (f"http://{APEX}", page()),
        ]
    result, *_ = run(paths)
    assert result.status == "REQUIRES_REVIEW"
    assert rows(result, "R03")[0].opportunity == "https_redirect_configuration"
    assert any(
        row.reason == ("form_dependency_question" if form else "redirect_downgrade")
        for row in rows(result, "R08" if form else "R03")
    )


def test_ed2_t11_t06_incomplete_and_disabled_rules(run):
    result, _, _, results, _ = run(paired(body=b"<!--" + b"x" * 80000 + b"-->"))
    assert result.status == "INSUFFICIENT_DATA"
    assert results["T06"].status == "partial"
    assert rows(result, "R06")[0].reason == "registry_access_unverified"
    assert all(rows(result, rule)[0].state == "unknown" for rule in ("R04", "R07"))
    assert all(row.state == "not_matched" for row in rows(result, "R03"))


@pytest.mark.parametrize("form", [False, True])
def test_ed3_t12_recovered_styles_keep_candidate_and_review_precedence(run, form):
    recovered = b"<style>" + b"x" * 14000 + b"</style>"
    paths = paired(body=recovered + b"<p>Synthetic</p>")
    if form:
        paths[0] = [(f"http://{APEX}", page(recovered + b"<form></form>"))]
    result, _, _, results, _ = run(paths)
    if form:
        assert result.status == "REQUIRES_REVIEW"
        assert rows(result, "R03")[0].opportunity == "https_redirect_configuration"
        assert any(row.reason == "form_dependency_question" for row in rows(result, "R08"))
    else:
        assert result.status == "NOT_QUALIFIED"
    assert results["T06"].data.artifacts[0].recovered_style_blocks == 1


def test_ed2_t11_unsupported_registry_remains_a_limitation(run):
    host = "synthetic.example.com"
    paths = [
        [(f"http://{host}", redirect(f"https://{host}/")), (f"https://{host}", page())],
        [(f"https://{host}", page())],
    ]
    result, *_ = run(paths, host=host)
    assert result.status == "NOT_QUALIFIED"
    assert rows(result, "R06")[0].reason in {"unsupported_registry", "registry_unsupported"}
    assert "technical_observations_only" in result.limitations


def test_ed2_t12_strict_current_and_historical_pins(run):
    result, audit, config, results, directory = run(paired())
    assert result.schema_version == "1.4" and result.rules_version == load_rules().version == "1.2"
    assert result == reevaluate(audit, config, results)
    payload = config.model_dump(mode="json", exclude={"config_sha256"})
    payload["rules_sha256"] = "0" * 64
    damaged = RunConfig.model_validate_json(
        json.dumps(dict(payload, config_sha256=RunConfig.digest(payload)))
    )
    with pytest.raises(ValueError, match="pinned qualification"):
        reevaluate(audit, damaged, results)
    manifest = directory / "run.json"
    document = json.loads(manifest.read_bytes())
    document["schema_version"] = "1.3"
    manifest.write_text(json.dumps(document))
    with pytest.raises(UnsupportedDiscoverySchema, match="original pinned reader"):
        replay(directory, audit.audit_id)


def test_ed2_t13_network_disabled_and_replay(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("A socket was requested during an offline discovery or replay.")

    monkeypatch.setattr("socket.socket", forbidden)
    from website_modernization.discovery.contracts import RunSettings

    seeds = tmp_path / "seeds.json"
    seeds.write_text(
        json.dumps(
            {
                "groups": [
                    {"group_id": "offline", "name": "Offline", "websites": [APEX, APEX, WWW]}
                ],
            }
        )
    )
    batch = discover(seeds, tmp_path / "runs", RunSettings())
    assert len(batch.audits) == 2  # Exact hostname dedup, including separate apex and www.
    for ref in batch.audits:
        result = replay(tmp_path / "runs" / str(batch.run_id), ref.identity)
        assert result.status == "INSUFFICIENT_DATA"
        assert not any(row.evidence for rule in result.rules for row in rule.scoped)
