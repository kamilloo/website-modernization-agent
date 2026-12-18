"""ED3-T01–T12 recovery, coverage and provenance regressions."""

from concurrent.futures import CancelledError

import pytest
import test_m06_technology as baseline
from pydantic import ValidationError
from test_m06_technology import analyze, capture, ids

from website_modernization.models.http import MAX_BODY
from website_modernization.models.technology import (
    ArtifactAssessment,
    HTTPArtifactSource,
    TechnologyRequest,
    TechnologyToolResult,
)
from website_modernization.network.budget import Budget
from website_modernization.tools import technology_detector as detector

template = baseline.template

WORDPRESS = b"<meta name=generator content=WordPress>"
ASSET = b"<link rel=stylesheet href=/wp-content/theme.css>"
FORM = b"<form></form>"
PAYMENT = b"https://js.stripe.com/"
CSS = b"<style>" + b"x" * 14000 + b"</style>"


@pytest.mark.parametrize("leading", [b"", b" " * 17, b" " * 4090])
def test_ed3_t02_style_recovery_close_case_and_feed_splits(template, leading):
    # Place the closing name across an original 4 KiB boundary.
    body = leading + b"<StYlE>"
    body += b"x" * (16382 - len(body)) + b"</sTyLe \t\n>" + WORDPRESS + ASSET
    result = analyze(capture(template, body))
    assessment = result.data.artifacts[0]
    assert result.status == "success" and assessment.state == "analyzed"
    assert (assessment.recovered_style_blocks, assessment.oversized_values_omitted) == (1, 0)
    assert ids(result) == {"wordpress"}
    assert result.data.findings[0].confidence == "high"


def test_ed3_t03_inert_contexts_do_not_produce_markers(template):
    deceptive = FORM + WORDPRESS
    body = (
        b"<!-- <style>" + deceptive + b"</style> -->"
        b"<script>" + deceptive + b"</script>"
        b"<iframe srcdoc='" + deceptive + b"'>" + deceptive + b"</iframe>"
        b"<template><style>" + deceptive + b"x" * 14000 + b"</style>" + deceptive + b"</template>"
        b"<noscript>" + deceptive + b"</noscript>"
        b"<textarea>" + deceptive + b"</textarea><title>" + deceptive + b"</title>"
        b"<xmp>" + deceptive + b"</xmp>"
    )
    result = analyze(capture(template, body + b"<plaintext>" + deceptive))
    assert result.status == "success"
    assert result.data.artifacts[0].recovered_style_blocks == 1
    assert not ids(result)


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        (b"<style>" + b"x" * 15000 + FORM, "ambiguous_boundary"),
        (CSS[:-8] + b"</style data-x='>'>" + FORM, "ambiguous_boundary"),
        (b"<style data-x='" + b"x" * 15000 + FORM, "ambiguous_boundary"),
        (b"<!-- <style>" + b"x" * 15000 + b"</style>" + FORM, "resource_limit"),
        (b"<template>" * 65 + CSS + FORM, "resource_limit"),
        (b"<style>short</stylex>" + FORM, "ambiguous_boundary"),
    ],
)
def test_ed3_t04_ambiguous_or_unclosed_regions_are_partial(template, body, reason):
    result = analyze(capture(template, WORDPRESS + body))
    assert result.status == "partial" and ids(result) == {"wordpress"}
    assert result.data.artifacts[0].reason == reason
    assert result.data.artifacts[0].recovered_style_blocks == 0


@pytest.mark.parametrize("quoted", [b"", b"'", b'"'])
@pytest.mark.parametrize("size", [4097, 18000])
def test_ed3_t05_oversized_script_src_preserves_later_visible_markers(template, size, quoted):
    url = PAYMENT + b"x" * (size - len(PAYMENT))
    tag = b"<script src=" + quoted + url + quoted + b">"
    result = analyze(capture(template, tag + FORM + b"</script>" + WORDPRESS))
    assessment = result.data.artifacts[0]
    assert result.status == "partial"
    assert ids(result) == {"wordpress"}
    assert (assessment.reason, assessment.oversized_values_omitted) == ("oversized_attribute", 1)


def test_ed3_t06_quoted_fake_markup_and_duplicate_attributes(template):
    value = b"x" * 9000 + b'&quot;><form><script src="' + PAYMENT + b'"></script>'
    body = b"<script src='" + value + b"' src='" + PAYMENT + b"'>" + FORM + b"</script>" + WORDPRESS
    result = analyze(capture(template, body))
    assert result.status == "partial" and ids(result) == {"wordpress"}
    assert result.data.artifacts[0].oversized_values_omitted == 1
    assert PAYMENT.decode() not in result.model_dump_json()


@pytest.mark.parametrize(
    "start",
    [
        b"<script src=" + b"x" * 9000 + b'" invalid>',
        b"<script src='" + b"x" * 9000 + b"' />",
        b"<script src='" + b"x" * 9000 + b"' " + b"a" * 129 + b"=y>",
        b"<script src='" + b"x" * 9000 + b"' " + b"a=b " * 128 + b">",
    ],
)
def test_ed3_t06_rejects_unsafe_resumption(template, start):
    result = analyze(capture(template, WORDPRESS + start + FORM))
    assert result.status == "partial" and ids(result) == {"wordpress"}
    assert result.data.artifacts[0].reason in {"resource_limit", "ambiguous_boundary"}


def test_ed3_t07_exact_attribute_body_and_match_limits(template):
    exact = PAYMENT + b"x" * (4096 - len(PAYMENT))
    result = analyze(capture(template, b"<script src='" + exact + b"'></script>"))
    assert result.status == "success" and ids(result) == {"payment"}
    open_tag, end_tag = b"<style>", b"</style>"
    body = open_tag + b"x" * (MAX_BODY - len(open_tag + end_tag + WORDPRESS)) + end_tag + WORDPRESS
    result = analyze(capture(template, body))
    assert result.status == "success" and ids(result) == {"wordpress"}
    with pytest.raises(ValidationError):
        analyze(capture(template, body + b"x"))
    parser = detector.MarkerParser(
        Budget.start(5, lambda: 0.0), "https://example.pl", detector.load_catalogue()
    )
    with pytest.raises(detector.ParserLimit):
        parser.scan("".join(f"<div ng-version='{i}'></div>" for i in range(97)), complete=True)
    assert len(parser.matches) == 96


def test_ed3_t07_repeated_recovery_is_bounded_and_ordinals_remain_distinct(template):
    body = (CSS + b"<p></p>") * 40 + WORDPRESS + CSS + ASSET
    result = analyze(capture(template, body))
    assert result.status == "success" and result.data.artifacts[0].recovered_style_blocks == 41
    markers = [e for e in result.evidence if e.attribute == "technology.marker"]
    assert len({e.details["tag_ordinal"] for e in markers}) == 2


@pytest.mark.parametrize("interrupt", [TimeoutError, CancelledError])
def test_ed3_t08_recovery_checks_budget_and_propagates_cancellation(
    template, monkeypatch, interrupt
):
    original = detector.style_close
    now = 0.0

    def stop_inside_recovery(text, start, check):
        calls = 0

        def checked():
            nonlocal calls, now
            calls += 1
            if calls == 3:
                if interrupt is CancelledError:
                    raise CancelledError
                now = 16.0
            return check()

        return original(text, start, checked)

    monkeypatch.setattr(detector, "style_close", stop_inside_recovery)
    payload = HTTPArtifactSource.model_validate(capture(template, WORDPRESS + CSS + FORM))
    tool = detector.TechnologyDetector(clock=lambda: now)
    request = TechnologyRequest(source=payload)
    if interrupt is CancelledError:
        with pytest.raises(CancelledError):
            tool.execute(request)
    else:
        result = tool.execute(request)
        assert result.status == "partial" and ids(result) == {"wordpress"}
        assert result.data.artifacts[0].reason == "timeout"


@pytest.mark.parametrize("tail", [b"<style>" + b"x" * 15000, CSS + WORDPRESS])
def test_ed3_t08_truncated_source_is_never_complete(template, tail):
    result = analyze(capture(template, tail, truncated=True))
    assert result.status == "partial" and result.data.artifacts[0].reason == "truncated"
    assert "incomplete_source" in result.data.limitations


def test_ed3_t09_upstream_partial_with_recovered_complete_artifact(template):
    payload = capture(template, CSS + WORDPRESS)
    payload["status"] = "partial"
    result = analyze(payload)
    assert result.status == "partial" and ids(result) == {"wordpress"}
    assert result.data.artifacts[0].state == "analyzed"
    assert "incomplete_source" in result.data.limitations


def test_ed3_t10_same_capture_deterministic_evidence_and_safe_diagnostics(template):
    payload = capture(template, CSS + WORDPRESS + ASSET)
    payload["data"]["artifacts"][0]["charset"] = "windows-1252"
    first, second = analyze(payload), analyze(payload)

    def markers(result):
        return [
            (e.subject, e.observed_at, e.details)
            for e in result.evidence
            if e.attribute == "technology.marker"
        ]

    assert markers(first) == markers(second)
    technology = first.data.findings[0]
    assert technology.origin == first.data.artifacts[0].origin and technology.confidence == "high"
    assert all(
        item["artifact_id"] == str(first.data.artifacts[0].artifact_id)
        for _, _, item in markers(first)
    )


def test_ed3_t11_new_strict_envelope_and_recovery_counter_invariants(template):
    result = analyze(capture(template, CSS + WORDPRESS))
    assert (result.tool_version, result.schema_version, result.data.detector_version) == (
        "0.1.1",
        "1.1",
        "0.1.1",
    )
    assert TechnologyToolResult.model_validate_json(result.model_dump_json()) == result
    for key, old in (("tool_version", "0.1.0"), ("schema_version", "1.0")):
        with pytest.raises(ValidationError):
            TechnologyToolResult.model_validate(dict(result.model_dump(), **{key: old}))
    partial = analyze(capture(template, b"<script src='" + b"x" * 14000 + b"'></script>"))
    with pytest.raises(ValidationError):
        TechnologyToolResult.model_validate(dict(partial.model_dump(), status="success"))
    artifact = result.data.artifacts[0].model_dump()
    for fields in ({"recovered_style_blocks": 256}, {"oversized_values_omitted": 1}):
        with pytest.raises(ValidationError):
            ArtifactAssessment.model_validate(artifact | fields)


@pytest.mark.parametrize("size", [4096, 4100, 9000])
@pytest.mark.parametrize("truncated", [False, True])
def test_final_style_feed_retains_later_form_and_coverage(template, size, truncated):
    body = WORDPRESS + b"<style title='" + b"x" * size + b"'></style>" + FORM
    result = analyze(capture(template, body, truncated=truncated))
    item = result.data.artifacts[0]
    reason = "truncated" if truncated else "oversized_attribute" if size > 4096 else None
    assert (item.state, item.reason, item.oversized_values_omitted) == (
        "partial" if reason else "analyzed",
        reason,
        int(size > 4096),
    )
    assert item.resource_guard is None
    assert item.recovered_style_blocks == 0
    assert result.status == ("partial" if reason else "success")
    assert ids(result) == {"wordpress", "form"}
    assert {
        evidence.details["tag_ordinal"]
        for evidence in result.evidence
        if evidence.attribute == "technology.marker"
    } == {1, 4}


def test_pending_final_style_tag_with_bounded_attributes(template):
    body = b"<style a='" + b"x" * 2500 + b"' b='" + b"x" * 2500 + b"'></style>" + FORM
    result = analyze(capture(template, body))
    item = result.data.artifacts[0]
    assert (result.status, item.state, item.oversized_values_omitted) == ("success", "analyzed", 0)
    assert ids(result) == {"form"}
    assert (
        next(e for e in result.evidence if e.attribute == "technology.marker").details[
            "tag_ordinal"
        ]
        == 3
    )


@pytest.mark.parametrize(
    "tail",
    [
        b"<style>body" + FORM,
        b"<style>body</style broken>" + FORM,
        b"<STYLE title='" + FORM,
        b"<style>body</sty",
    ],
)
@pytest.mark.parametrize("truncated", [False, True])
def test_style_boundary_is_checked_after_draining_pending(template, tail, truncated):
    # The final short feed contains the comment close and the first style token.
    body = WORDPRESS + b"<!--" + b"x" * 4300 + b"-->" + tail
    result = analyze(capture(template, body, truncated=truncated))
    item = result.data.artifacts[0]
    assert result.status == "partial"
    assert item.reason == ("truncated" if truncated else "ambiguous_boundary")
    assert item.oversized_values_omitted == item.recovered_style_blocks == 0
    assert ids(result) == {"wordpress"}


def test_unfinished_token_buffer_guard_still_applies_at_final_feed(template):
    result = analyze(capture(template, WORDPRESS + b"<!--" + b"x" * 9000 + FORM))
    item = result.data.artifacts[0]
    assert result.status == "partial" and ids(result) == {"wordpress"}
    assert (item.reason, item.resource_guard) == ("resource_limit", "unfinished_buffer")
