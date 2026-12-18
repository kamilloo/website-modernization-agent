"""M06-T17–T32 offline artifact and detector acceptance scenarios."""

import json
import os
import runpy
from base64 import b64encode
from collections import Counter
from concurrent.futures import CancelledError
from hashlib import sha256
from pathlib import Path
from stat import S_IMODE
from time import perf_counter
from types import SimpleNamespace

import pytest

from website_modernization.cli import main
from website_modernization.models.http import MAX_HTTP_OUTPUT, HTTPRequest
from website_modernization.models.technology import HTTPArtifactSource, TechnologyRequest
from website_modernization.network.policy import ResolverConfig
from website_modernization.tools import technology_detector as detector
from website_modernization.tools.http_checker import HTTPChecker

offline = Path(__file__).parents[1] / "offline"
web = SimpleNamespace(**runpy.run_path(str(offline / "web_smoke.py")))
OK = b"HTTP/1.1 204 No Content\r\n\r\n"


def wire(body, content_type=b"text/html"):
    return (
        b"HTTP/1.1 200 OK\r\nContent-Type: "
        + content_type
        + b"\r\nContent-Length: "
        + str(len(body)).encode()
        + b"\r\nServer: synthetic-secret\r\nX-Powered-By: WordPress\r\n\r\n"
        + body
    )


def source(wires, ca):
    with web.Boundary(wires, ca):
        result = HTTPChecker(web.Resolver()).execute(
            HTTPRequest(
                target=web.TARGET, resolver=ResolverConfig(address="9.9.9.9"), allow_network=True
            )
        )
    return result.model_dump(mode="json")


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    ca, server, _ = web.certificate_fixture(tmp_path_factory.mktemp("synthetic-cert"))
    return source([web.Wire(wire(b"<p>Fixture</p>")), web.Wire(OK, context=server)], ca)


def capture(template, body, *, charset=None, truncated=False):
    import copy

    payload = copy.deepcopy(template)
    artifact = payload["data"]["artifacts"][0]
    artifact.update(
        charset=charset,
        bytes_base64=b64encode(body).decode(),
        captured_bytes=len(body),
        sha256=sha256(body).hexdigest(),
        complete=not truncated,
        truncated=truncated,
        decoded_size=None if truncated else len(body),
    )
    hop = payload["data"]["probes"][0]["hops"][0]
    hop["content_length"] = len(body) + int(truncated)
    for header in hop["headers"]:
        if header["name"] == "content-length":
            header["value"] = str(hop["content_length"])
    for evidence in payload["evidence"]:
        if evidence["attribute"] == "http.artifact.sha256" and evidence["value"] is not None:
            evidence["value"] = artifact["sha256"]
    if truncated:
        failure = {"code": "response_limit", "message": "Response limit.", "retryable": False}
        hop.update(body_outcome="truncated", error=failure)
        payload["data"]["probes"][0].update(status="partial", error=failure)
        payload["data"].update(completed_count=1, failed_count=1, inventory_complete=False)
        payload["status"] = "partial"
        for evidence in payload["evidence"]:
            if evidence["attribute"] == "http.body_outcome" and evidence["value"] == "complete":
                evidence["value"] = "truncated"
    return payload


def analyze(payload):
    bundle = HTTPArtifactSource.model_validate(payload)
    return detector.TechnologyDetector().execute(TechnologyRequest(source=bundle))


def ids(result):
    return {f.technology_id for f in (*result.data.findings, *result.data.feature_signals)}


def test_t17_t31_private_cli_and_aliases(template, tmp_path, capsys):
    inbound, outbound = tmp_path / "input.json", tmp_path / "output.json"
    inbound.write_text(json.dumps(template))
    assert main(["technology", "--input", str(inbound), "--output", str(outbound)]) == 0
    assert S_IMODE(outbound.stat().st_mode) == 0o600
    aliases = [inbound, tmp_path / "hardlink", tmp_path / "symlink"]
    os.link(inbound, aliases[1])
    aliases[2].symlink_to(inbound)
    for alias in aliases:
        assert main(["technology", "--input", str(inbound), "--output", str(alias)]) == 1
        assert json.loads(inbound.read_text()) == template
    assert main(["technology", "--input", str(aliases[2])]) == 1
    parent_link = tmp_path / "parent"
    parent_link.symlink_to(tmp_path, target_is_directory=True)
    assert main(["technology", "--input", str(parent_link / inbound.name)]) == 1
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    assert main(["technology", "--input", str(fifo)]) == 1
    assert main(["technology", "--input", str(inbound), "--timeout", "nan"]) == 2
    with pytest.raises(SystemExit) as exc:
        main(["technology", "--input", str(inbound), "--resolver", "synthetic-secret"])
    assert exc.value.code == 2 and "synthetic-secret" not in capsys.readouterr().err
    assert main(["registration", "example.pl", "--resolver", "9.9.9.9", "--allow-network"]) == 3


@pytest.mark.parametrize(
    "data",
    [
        b'{"a":1,"a":2}',
        b'{"x":1e999}',
        b'{"x":NaN}',
        b"{}",
        b"[]",
        b" " * (MAX_HTTP_OUTPUT + 1),
    ],
)
def test_t17_invalid_documents(tmp_path, data):
    path = tmp_path / "source.json"
    path.write_bytes(data)
    result = detector.TechnologyDetector().execute_file(path, 15)
    assert result.status == "failed" and result.errors[0].code == "invalid_artifact_input"


@pytest.mark.parametrize(
    "path,value",
    [
        (("tool_name",), "T04"),
        (("tool_version",), "9.0.0"),
        (("schema_version",), "2.0"),
        (("target",), "other.example.com"),
        (("data", "artifacts", 0, "sha256"), "0" * 64),
        (("data", "artifacts", 0, "bytes_base64"), "!!!!"),
        (("data", "artifacts", 0, "probe_id"), "00000000-0000-0000-0000-000000000000"),
        (("data", "artifacts", 0, "final_origin"), "https://other.example.com"),
        (("data", "probes", 0, "hops", 0, "headers", 2, "value"), "Unredacted"),
    ],
)
def test_t18_invalid_artifacts(template, tmp_path, path, value):
    import copy

    payload = copy.deepcopy(template)
    node = payload
    for component in path[:-1]:
        node = node[component]
    node[path[-1]] = value
    file = tmp_path / "source.json"
    file.write_text(json.dumps(payload))
    assert detector.TechnologyDetector().execute_file(file, 15).status == "failed"


def test_t18_copied_typed_artifact_is_revalidated(template):
    source = HTTPArtifactSource.model_validate(template).model_copy(update={"tool_name": "T04"})
    result = detector.TechnologyDetector().execute(TechnologyRequest(source=source))
    assert result.status == "failed" and result.data is None


@pytest.mark.parametrize(
    "body,charset,truncated,expected,decoding",
    [
        (b'<meta name=generator content="WordPress 6.7">', None, False, "success", "utf-8"),
        (
            b"\xef\xbb\xbf<meta name=generator content=WordPress>",
            None,
            False,
            "success",
            "utf-8-bom",
        ),
        (b"<p>\x80</p>", "windows-1252", False, "success", "windows-1252"),
        (b"<p>\xff</p>", None, False, "partial", None),
        (b"<p>Synthetic</p>", "utf-16", False, "partial", None),
        (b"<meta name=generator content=WordPress><sc", None, True, "partial", "utf-8"),
        (b"", None, False, "skipped", None),
    ],
)
def test_t19_t20_coverage(template, body, charset, truncated, expected, decoding):
    result = analyze(capture(template, body, charset=charset, truncated=truncated))
    assert result.status == expected and result.data.artifacts[0].decoding == decoding
    if truncated:
        assert ids(result) == {"wordpress"} and result.data.artifacts[0].truncated


def test_t19_non_html_and_partial_source_without_body(tmp_path):
    ca, _server, _ = web.certificate_fixture(tmp_path)
    payload = source(
        [web.Wire(wire(b"<form>", b"application/json")), web.Wire(connect_error=OSError())], ca
    )
    result = analyze(payload)
    assert result.status == "skipped" and result.data.detection_state == "unknown"


def test_t21_catalogue_integrity_and_offline_first_use(template, monkeypatch):
    this = detector.load_catalogue()
    assert this.version == "1.1" and this.license == "MIT"
    assert len({rule[0] for rule in this.rules}) == len(this.rules)
    monkeypatch.setattr(detector, "SIGNATURE_SHA256", "0" * 64)
    result = analyze(template)
    assert result.status == "failed" and result.errors[0].code == "internal_error"


def test_t22_t23_t24_t29_t32_labelled_corpus(template):
    fixtures = json.loads((offline / "technology_fixtures.json").read_text())
    counts = {key: Counter() for key in ("tp", "fp", "fn")}
    times = []
    evidence_count = complete = 0
    for label, markup, expected in fixtures:
        document = capture(template, markup.encode())
        start = perf_counter()
        result = analyze(document)
        times.append(perf_counter() - start)
        actual = ids(result)
        expected = set(expected)
        counts["tp"].update(actual & expected)
        counts["fp"].update(actual - expected)
        counts["fn"].update(expected - actual)
        if label not in {"unknown-backend", "spoofed-marker"}:
            assert actual == expected, label
        assert "synthetic-secret" not in result.model_dump_json()
        observed = {item.evidence_id: item for item in result.evidence}
        for finding in result.data.findings + result.data.feature_signals:
            evidence_count += 1
            inference = observed.get(finding.evidence_id)
            if (
                inference
                and tuple(inference.supporting_evidence_ids) == finding.observation_ids
                and all(
                    observed[identifier].details["artifact_sha256"]
                    == document["data"]["artifacts"][0]["sha256"]
                    for identifier in finding.observation_ids
                )
            ):
                complete += 1
    assert len(fixtures) >= 40 and complete == evidence_count
    assert sum(counts["fp"].values()) == sum(counts["fn"].values()) == 1
    print(
        json.dumps(
            {
                "fixtures": len(fixtures),
                "counts": counts,
                "evidence_complete": complete,
                "evidence_total": evidence_count,
                "seconds": round(sum(times), 4),
                "slowest_ms": round(max(times) * 1000, 2),
            },
            sort_keys=True,
        )
    )


def test_t25_repetition_independent_signals_and_version_conflict(template):
    core = b"<script src='/wp-includes/core.js'></script>"
    theme = b"<link rel='stylesheet' href='/wp-content/theme.css'>"
    for body, confidence in ((core * 10, "medium"), (core + theme, "medium")):
        result = analyze(capture(template, body))
        assert result.data.findings[0].confidence == confidence
    versions = b"".join(
        b"<meta name=generator content='WordPress " + v + b"'>" for v in (b"6.7", b"6.8")
    )
    result = analyze(capture(template, versions))
    assert result.status == "partial" and result.data.findings[0].versions == ("6.7", "6.8")
    assert result.data.findings[0].version_confidence is None


def test_t26_redirect_attribution_and_separate_origins(tmp_path):
    ca, server, _ = web.certificate_fixture(tmp_path)
    redirect = b"HTTP/1.1 302 Found\r\nLocation: http://other.example.com/page\r\n\r\n"
    payload = source(
        [
            web.Wire(redirect),
            web.Wire(wire(b"<script src='/wp-includes/core.js'></script>")),
            web.Wire(wire(b"<link rel=stylesheet href='/wp-content/theme.css'>"), context=server),
        ],
        ca,
    )
    result = analyze(payload)
    assert {f.origin for f in result.data.findings} == {
        "http://other.example.com",
        "https://shop.example.com",
    }
    assert all(f.confidence == "medium" for f in result.data.findings)


@pytest.mark.parametrize(
    ("page", "reason"),
    [
        (b"<meta name=generator content=WordPress><!--" + b"x" * 20000, "resource_limit"),
        (
            b"<meta name=generator content=WordPress><a href='" + b"x" * 5000 + b"'>",
            "oversized_attribute",
        ),
        (b"<meta name=generator content=WordPress>" + b"<i></i>" * 55000, "resource_limit"),
    ],
)
def test_t27_parser_limits_keep_earlier_markers(template, page, reason):
    result = analyze(capture(template, page))
    assert result.status == "partial" and ids(result) == {"wordpress"}
    assert result.data.artifacts[0].reason == reason


def test_t27_inert_content_and_entities(template):
    page = (
        b'<!DOCTYPE html SYSTEM "https://other.example.com/malicious">'
        b'<!-- <form> --><script>fetch("https://other.example.com/")</script>'
        b"<template><meta name=generator content=WordPress></template>"
        b'<img src="https://other.example.com/image">&bogus;'
    )
    result = analyze(capture(template, page))
    assert result.data.detection_state == "unknown"


def test_t28_deadline_and_safe_evidence(template):
    doc = capture(template, b'<form action="/synthetic-secret"></form>')
    source = HTTPArtifactSource.model_validate(doc)
    times = iter((0.0, 20.0))
    result = detector.TechnologyDetector(clock=lambda: next(times, 20.0)).execute(
        TechnologyRequest(source=source)
    )
    assert result.status == "timeout"
    result = analyze(doc)
    assert "synthetic-secret" not in result.model_dump_json()
    assert result.data.feature_signals[0].technology_id == "form"


def test_t29_reproducibility_and_roundtrip(template):
    from website_modernization.models.technology import TechnologyToolResult

    payload = capture(template, b"<meta name=generator content='Hugo 0.134'>")
    first, second = analyze(payload), analyze(payload)
    assert first.data.findings[0].model_dump(exclude={"evidence_id", "observation_ids"}) == (
        second.data.findings[0].model_dump(exclude={"evidence_id", "observation_ids"})
    )
    assert TechnologyToolResult.model_validate_json(first.model_dump_json()) == first


def test_t30_unexpected_parser_failure_preserves_captured_markers(template, monkeypatch):
    initial = detector.MarkerParser.feed

    def fail(self, text):
        initial(self, text)
        raise RuntimeError("synthetic-secret")

    monkeypatch.setattr(detector.MarkerParser, "feed", fail)
    result = analyze(capture(template, b"<meta name=generator content=WordPress>"))
    assert result.status == "partial" and ids(result) == {"wordpress"}
    assert "synthetic-secret" not in result.model_dump_json()

    def cancel(self, text):
        raise CancelledError

    monkeypatch.setattr(detector.MarkerParser, "feed", cancel)
    with pytest.raises(CancelledError):
        analyze(template)


def test_cr003_iframe_opening_detection_and_inert_fallback(template):
    page = (
        b'<iframe src="https://assets.calendly.com/embed" srcdoc="&lt;form&gt;">'
        b'<form></form><meta name=generator content=WordPress><iframe src="https://js.stripe.com/v3/">'
        b"</iframe><main>Outside fallback</main>"
    )
    result = analyze(capture(template, page))
    assert ids(result) == {"booking"}
    assert result.data.feature_signals[0].confidence == "medium"


@pytest.mark.parametrize(
    "markup,confidence",
    [
        (
            b'<script src="/wp-content/x.js"></script><script src="/wp-includes/y.js"></script>',
            "medium",
        ),
        (
            b'<script id=__NEXT_DATA__ type=application/json src="/_next/static/x.js"></script>',
            "medium",
        ),
        (
            b"<script id=__NEXT_DATA__ type=application/json></script>"
            b'<script src="/_next/static/x.js"></script>',
            "high",
        ),
    ],
)
def test_cr004_independent_family_and_locator(template, markup, confidence):
    result = analyze(capture(template, markup))
    assert result.data.findings[0].confidence == confidence
    assert all(
        "signal_family" in item.details and "tag_ordinal" in item.details
        for item in result.evidence
        if item.attribute == "technology.marker"
    )


@pytest.mark.parametrize("stage", ["finding", "evidence", "summary"])
def test_cr005_technology_construction_keeps_other_findings(template, monkeypatch, stage):
    from website_modernization.models.evidence import Evidence

    markup = b"<meta name=generator content=Hugo><meta name=generator content=WordPress>"
    construct = detector._web.construct

    def fail(model, **fields):
        if (
            stage == "finding"
            and model is detector.TechnologyFinding
            and fields["technology_id"] == "wordpress"
            or stage == "evidence"
            and model is Evidence
            and fields["value"] == "wordpress"
            or stage == "summary"
            and model is detector.TechnologyResult
        ):
            raise RuntimeError("synthetic-secret")
        return construct(model, **fields)

    monkeypatch.setattr(detector._web, "construct", fail)
    result = analyze(capture(template, markup))
    assert result.status == "partial"
    assert ids(result) == ({"hugo", "wordpress"} if stage == "summary" else {"hugo"})
    assert "synthetic-secret" not in result.model_dump_json()


def test_cr005_artifact_assessment_failure_preserves_other_capture(tmp_path, monkeypatch):
    ca, server, _ = web.certificate_fixture(tmp_path)
    payload = source(
        [
            web.Wire(wire(b"<meta name=generator content=Hugo>")),
            web.Wire(wire(b"<meta name=generator content=WordPress>"), context=server),
        ],
        ca,
    )
    construct = detector._web.construct

    def fail(model, **fields):
        if model is detector.ArtifactAssessment and fields["origin"].startswith("https:"):
            raise RuntimeError("synthetic-secret")
        return construct(model, **fields)

    monkeypatch.setattr(detector._web, "construct", fail)
    result = analyze(payload)
    assert result.status == "partial" and ids(result) == {"hugo"}
    assert result.data.limitations == ("construction_failed",)


def test_cr006_technology_exact_envelope_limit(template, monkeypatch):
    from website_modernization.models.technology import TechnologyToolResult

    monkeypatch.setattr(detector, "MAX_TECHNOLOGY_OUTPUT", 3_000)
    result = analyze(
        capture(
            template, b"<meta name=generator content=Hugo><meta name=generator content=WordPress>"
        )
    )
    assert result.status == "partial" and result.serialized_size() <= 3_000
    assert ids(result) == {"hugo"} and "output_limit" in result.data.limitations
    assert TechnologyToolResult.model_validate_json(result.model_dump_json()) == result


@pytest.mark.parametrize(
    "corruption", ["signature_hash", "rule_id", "artifact", "inference", "confidence"]
)
def test_cr007_technology_envelope_provenance(template, corruption):
    from pydantic import ValidationError

    from website_modernization.models.technology import TechnologyToolResult

    result = analyze(capture(template, b"<meta name=generator content=Hugo>"))
    payload = result.model_dump(mode="json")
    if corruption == "signature_hash":
        payload["data"]["signature_sha256"] = "0" * 64
    elif corruption == "rule_id":
        payload["evidence"][0]["details"]["signature_id"] = "unknown-rule"
    elif corruption == "artifact":
        payload["evidence"][0]["details"]["artifact_sha256"] = "0" * 64
    elif corruption == "inference":
        payload["evidence"][-1]["supporting_evidence_ids"] = []
    else:
        payload["data"]["findings"][0]["confidence"] = "low"
        payload["evidence"][-1]["details"]["confidence"] = "low"
    with pytest.raises(ValidationError):
        TechnologyToolResult.model_validate(payload)


@pytest.mark.parametrize("corruption", ["missing_digest", "wrong_peer", "cross_hop"])
def test_cr007_source_evidence_checks(template, corruption):
    document = capture(template, b"<meta name=generator content=Hugo>")
    evidence = document["evidence"]
    digest = next(item for item in evidence if item["attribute"] == "http.artifact.sha256")
    if corruption == "missing_digest":
        evidence.remove(digest)
    elif corruption == "wrong_peer":
        digest["details"]["peer_ip"] = "8.8.4.4"
    else:
        inferred = next(item for item in evidence if item["attribute"] == "http.body_outcome")
        inferred["supporting_evidence_ids"] = [
            item["evidence_id"]
            for item in evidence
            if item["attribute"] == "http.status_code"
            and item["details"]["hop_id"] != inferred["details"]["hop_id"]
        ]
    assert analyze(document).errors[0].code == "invalid_artifact_input"


def test_cr005_final_envelope_recovery_preserves_findings(template, monkeypatch):
    construct = detector._web.construct

    def fail(model, **fields):
        if model is detector.TechnologyToolResult:
            raise RuntimeError("synthetic-secret")
        return construct(model, **fields)

    monkeypatch.setattr(detector._web, "construct", fail)
    result = analyze(capture(template, b"<meta name=generator content=Hugo>"))
    assert result.status == "partial" and ids(result) == {"hugo"}
    assert result.errors[0].code == "envelope_construction_failed"
