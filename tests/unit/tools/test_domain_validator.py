from datetime import UTC

import pytest
from pydantic import ValidationError

from website_modernization.models.domain import ValidatedDomain
from website_modernization.models.evidence import EvidenceType, VerificationStatus
from website_modernization.models.tool import ToolRequest, ToolResult, ToolStatus
from website_modernization.tools import domain_validator
from website_modernization.tools.domain_validator import PSL_SHA256, REDACTED, DomainValidator


def run(
    target: str, *, timeout=10.0, policy_version="1.0", config_version="1.0"
) -> ToolResult[ValidatedDomain]:
    return DomainValidator().execute(
        ToolRequest(
            target=target,
            timeout=timeout,
            policy_version=policy_version,
            config_version=config_version,
        )
    )


def valid(target: str) -> ValidatedDomain:
    result = run(target)
    assert result.status == ToolStatus.SUCCESS and result.data and result.data.is_valid
    assert result.target == result.data.original_input == target
    assert not result.errors
    return result.data


def rejected(target: str, reason: str, status: ToolStatus) -> ToolResult[ValidatedDomain]:
    result = run(target)
    assert result.status == status
    assert result.data and not result.data.is_valid
    assert result.data.reason_code == reason
    assert result.data.original_input == result.target
    assert all(
        value is None
        for key, value in result.data.model_dump().items()
        if key not in {"is_valid", "original_input", "reason_code"}
    )
    if status == ToolStatus.BLOCKED:
        assert len(result.errors) == 1
        assert result.errors[0].code == reason and not result.errors[0].retryable
    else:
        assert not result.errors
    return result


@pytest.mark.parametrize(
    ("target", "scheme", "inferred"),
    [
        ("  ExAmPle.COM  ", "https", True),
        ("HTTP://EXAMPLE.COM", "http", False),
        ("HtTpS://example.com", "https", False),
    ],
)
def test_m03_t01_schemes(target, scheme, inferred):
    data = valid(target)
    assert data.normalized_url == f"{scheme}://example.com"
    assert (data.scheme, data.scheme_inferred, data.path) == (scheme, inferred, "")


@pytest.mark.parametrize("subdomain", [None, "www", "shop.eu"])
def test_m03_t02_hostname_identity(subdomain):
    host = f"{subdomain}.example.com" if subdomain else "example.com"
    data = valid(host)
    assert (data.hostname, data.registrable_domain, data.subdomain) == (
        host,
        "example.com",
        subdomain,
    )


def test_m03_t03_polish_suffix_and_suffix_only():
    data = valid("sklep.example.com.pl")
    assert (data.registrable_domain, data.public_suffix) == ("example.com.pl", "com.pl")
    assert valid("example.net").public_suffix == "net"
    for suffix in ("com.pl", "com"):
        rejected(suffix, "public_suffix_only", ToolStatus.SUCCESS)


def test_m03_t04_idna():
    unicode_form = valid("ŻÓŁĆ.pl")
    ascii_form = valid("xn--kda4b0koi.pl")
    assert unicode_form.hostname == ascii_form.hostname == "xn--kda4b0koi.pl"
    assert unicode_form.is_idn and ascii_form.is_idn
    assert valid("faß.pl").hostname == "xn--fa-hia.pl"
    for target in ("xn--a.pl", "💡.pl", "a·b.pl"):
        rejected(target, "invalid_idna", ToolStatus.SUCCESS)
    for target in ("a_b.pl", "-abc.pl", "abc-.pl", "www..example.pl"):
        rejected(target, "invalid_hostname", ToolStatus.SUCCESS)


def test_m03_t05_dns_boundaries():
    assert valid("www.example.com.").hostname == "www.example.com"
    rejected("www.example.com..", "invalid_hostname", ToolStatus.SUCCESS)
    assert valid("a" * 63 + ".pl").registrable_domain
    rejected("a" * 64 + ".pl", "invalid_idna", ToolStatus.SUCCESS)
    hostname = ".".join(["a" * 63] * 3 + ["b" * 58, "pl"])
    assert len(hostname) == 253 and valid(hostname + ".").hostname == hostname
    rejected("b" + hostname, "invalid_idna", ToolStatus.SUCCESS)


def test_m03_t06_url_components():
    data = valid("https://WWW.example.com/a%2Fb//c?z=+%20&&q=#f?g")
    assert data.normalized_origin == "https://www.example.com"
    assert data.normalized_url == "https://www.example.com/a%2Fb//c?z=+%20&&q="
    assert (data.path, data.query, data.fragment) == ("/a%2Fb//c", "z=+%20&&q=", "f?g")
    data = valid("example.com?#")
    assert (data.normalized_url, data.path, data.query, data.fragment) == (
        "https://example.com",
        "",
        "",
        "",
    )


@pytest.mark.parametrize(
    ("target", "scheme", "port"),
    [
        ("http://example.com:80", "http", 80),
        ("example.com:80", "http", 80),
        ("https://example.com:443", "https", 443),
        ("example.com:443", "https", 443),
    ],
)
def test_m03_t07_port_defaults(target, scheme, port):
    data = valid(target)
    assert (data.normalized_origin, data.normalized_url, data.port) == (
        f"{scheme}://example.com",
        f"{scheme}://example.com",
        port,
    )


def test_m03_t07_unsafe_and_invalid_ports():
    for target in ("http://example.com:443", "https://example.com:80", "example.com:8080"):
        rejected(target, "unsafe_port", ToolStatus.BLOCKED)
    for port in ("", "0443", "0", "no", "65536", "４４３", "+443", "-443"):
        rejected(f"example.com:{port}", "invalid_port", ToolStatus.SUCCESS)


@pytest.mark.parametrize(
    "host",
    [
        "192.0.2.1",
        "127.1",
        "0177.0.0.1",
        "0x7f000001",
        "2130706433",
        "example.0xff",
        "example.0001",
        "１２７。０。０。１",
        "[2001:db8::1]:443",
        "2001:db8::1",
        "192.0.2.1.",
    ],
)
def test_m03_t08_ip_and_ambiguous_numbers(host):
    rejected(host, "ip_literal", ToolStatus.BLOCKED)


@pytest.mark.parametrize(
    ("target", "reason"),
    [
        ("https://user:synthetic-secret@example.com/path?token=synthetic-secret", "credentials"),
        ("user@localhost", "credentials"),
        ("ftp://user:synthetic-secret@example.com", "unsafe_scheme"),
        ("javascript:synthetic-secret", "unsafe_scheme"),
        ("//example.com", "unsafe_authority"),
        ("example.com\\private", "unsafe_authority"),
    ],
)
def test_m03_t09_prohibited_authority_redaction(target, reason):
    result = rejected(target, reason, ToolStatus.BLOCKED)
    assert result.target == REDACTED
    assert target not in result.model_dump_json()


@pytest.mark.parametrize(
    "target",
    [
        "localhost",
        "sub.localhost.",
        "printer",
        "sub.local",
        "sub.internal",
        "sub.lan",
        "sub.home.arpa",
        "sub.test",
        "sub.invalid",
        "sub.example",
        "sub.onion",
    ],
)
def test_m03_t10_local_and_special_use(target):
    rejected(target, "local_target", ToolStatus.BLOCKED)


def test_m03_t10_unknown_suffix():
    result = rejected("example.synthetic-tld", "unknown_suffix", ToolStatus.SUCCESS)
    assert result.target == "example.synthetic-tld"


@pytest.mark.parametrize(
    ("target", "reason", "status"),
    [
        ("https:///example.com", "invalid_url", ToolStatus.SUCCESS),
        ("example.com\t/path", "invalid_url", ToolStatus.SUCCESS),
        ("ex ample.com", "invalid_url", ToolStatus.SUCCESS),
        ("\nexample.com", "invalid_url", ToolStatus.SUCCESS),
        ("example.com?x=\u007f", "invalid_url", ToolStatus.SUCCESS),
        ("https://%65xample.com", "unsafe_authority", ToolStatus.BLOCKED),
        ("[2001:db8::1%25zone]", "unsafe_authority", ToolStatus.BLOCKED),
        ("[2001:db8::1", "unsafe_authority", ToolStatus.BLOCKED),
        ("[2001:db8::1]extra", "unsafe_authority", ToolStatus.BLOCKED),
        ("exam\u200bple.com", "unsafe_authority", ToolStatus.BLOCKED),
        ("example\ufe0f.com", "unsafe_authority", ToolStatus.BLOCKED),
        ("example.com／private", "invalid_idna", ToolStatus.SUCCESS),
    ],
)
def test_m03_t11_malformed_input(target, reason, status):
    rejected(target, reason, status)


def test_m03_t12_size_and_request_boundary():
    prefix = "example.com/"
    path = "é" * ((4096 - len(prefix)) // 2)
    assert valid(prefix + path).path == "/" + path
    assert rejected(prefix + path + "a", "input_too_long", ToolStatus.SUCCESS).target == REDACTED
    for target in ("", " \t", "\ud800", 5):
        with pytest.raises(ValidationError):
            run(target)


def test_m03_t13_icann_private_policy_and_snapshot_evidence():
    result = run("tenant.blogspot.com")
    assert result.data and result.data.registrable_domain == "blogspot.com"
    assert result.data.subdomain == "tenant"
    details = result.evidence[0].details
    assert details["configured_psl"]["sha256"] == PSL_SHA256
    assert details["psl_lookup_status"] == "completed"
    assert details["psl_integrity_verified"] is True and details["psl_used"] is True


def test_m03_t14_status_and_evidence(monkeypatch):
    result = run("example.com")
    assert result.warnings
    assert result.started_at.tzinfo == UTC and result.duration_ms >= 0
    assert result.execution_id != run("example.com").execution_id
    assert len({item.evidence_id for item in result.evidence}) == len(result.evidence)
    assert {item.attribute: item.value for item in result.evidence} == {
        "domain.validation_passed": True,
        "domain.syntax_valid": True,
        "domain.policy_allowed": True,
        "domain.hostname": "example.com",
        "domain.registrable_domain": "example.com",
        "domain.public_suffix": "com",
    }
    assert all(
        item.observed_at >= result.started_at
        and item.evidence_type == EvidenceType.OBSERVED
        and item.verification_status == VerificationStatus.VERIFIED
        and item.details["applied_policy_version"] == "1.0"
        and item.details["applied_config_version"] == "1.0"
        for item in result.evidence
    )
    blocked = run("https://user:synthetic-secret@example.com")
    assert {item.attribute: item.value for item in blocked.evidence} == {
        "domain.validation_passed": False,
        "domain.policy_allowed": False,
    }
    assert "synthetic-secret" not in blocked.model_dump_json()

    def fail(_self, _raw, _psl):
        raise RuntimeError("synthetic-secret")

    monkeypatch.setattr(DomainValidator, "_validate", fail)
    failed = run("example.com/?token=synthetic-secret")
    assert failed.status == ToolStatus.FAILED and failed.data is None
    assert failed.errors[0].code == "internal_error"
    assert "synthetic-secret" not in failed.model_dump_json()


def test_m03_t15_json_round_trip_and_unknown(monkeypatch):
    result = run("example.com/synthetic#top")
    typed = ToolResult[ValidatedDomain]
    assert typed.model_validate_json(result.model_dump_json()) == result

    def fail(*args, **kwargs):
        raise domain_validator.subprocess.CalledProcessError(1, ["synthetic-secret"])

    monkeypatch.setattr(domain_validator.subprocess, "run", fail)
    failed = run("example.com/?token=synthetic-secret")
    assert failed.status == ToolStatus.FAILED
    assert failed.data is None and failed.errors[0].code == "dependency_failure"
    assert failed.evidence[0].evidence_type == EvidenceType.UNKNOWN
    assert failed.evidence[0].value is None
    assert "synthetic-secret" not in failed.model_dump_json()
    assert typed.model_validate_json(failed.model_dump_json()) == failed


@pytest.mark.parametrize(("timeout", "expected"), [(2.0, 1.75), (20.0, 10.0)])
def test_review_psl_subprocess_uses_remaining_timeout(monkeypatch, timeout, expected):
    ticks = iter([5_000_000_000, 5_250_000_000, 5_350_000_000, 5_400_000_000])
    monkeypatch.setattr(domain_validator, "monotonic_ns", lambda: next(ticks))

    def extract(cmd, *, timeout, **kwargs):
        assert timeout == expected
        assert kwargs["input"] == "example.com"
        return domain_validator.subprocess.CompletedProcess(cmd, 0, '["example.com","","com"]', "")

    monkeypatch.setattr(domain_validator.subprocess, "run", extract)
    result = run("example.com", timeout=timeout)
    assert result.data and result.data.is_valid
    assert result.duration_ms == 400


def test_review_psl_discards_response_after_deadline(monkeypatch):
    ticks = iter([5_000_000_000, 5_250_000_000, 5_550_000_000, 5_600_000_000])
    monkeypatch.setattr(domain_validator, "monotonic_ns", lambda: next(ticks))
    monkeypatch.setattr(
        domain_validator.subprocess,
        "run",
        lambda cmd, **kwargs: domain_validator.subprocess.CompletedProcess(
            cmd, 0, '["example.com","","com"]', ""
        ),
    )
    result = run("example.com", timeout=0.5)
    assert result.status == ToolStatus.TIMEOUT and result.data is None
    assert result.evidence[0].details["psl_lookup_status"] == "incomplete"
    assert result.evidence[0].details["psl_used"] is None


@pytest.mark.parametrize("expired_before_launch", [False, True])
def test_review_psl_timeout_has_distinct_status(monkeypatch, expired_before_launch):
    elapsed_ns = 500_000_000 if expired_before_launch else 125_000_000
    ticks = iter([1_000_000_000, 1_000_000_000 + elapsed_ns, 1_600_000_000])
    monkeypatch.setattr(domain_validator, "monotonic_ns", lambda: next(ticks))
    calls = []

    def expire(cmd, *, timeout, **kwargs):
        calls.append(timeout)
        raise domain_validator.subprocess.TimeoutExpired(cmd, timeout)

    monkeypatch.setattr(domain_validator.subprocess, "run", expire)
    result = run("example.com/synthetic-secret", timeout=0.5)
    assert calls == ([] if expired_before_launch else [0.375])
    assert result.status == ToolStatus.TIMEOUT and result.data is None
    assert result.errors[0].code == "psl_timeout" and result.errors[0].retryable
    evidence = result.evidence[0]
    assert evidence.evidence_type == EvidenceType.UNKNOWN and evidence.value is None
    assert evidence.details["psl_integrity_verified"] is None
    assert evidence.details["psl_lookup_status"] == (
        "not_attempted" if expired_before_launch else "incomplete"
    )
    assert evidence.details["psl_used"] is (False if expired_before_launch else None)
    assert "synthetic-secret" not in result.model_dump_json()


@pytest.mark.parametrize("kind", ["policy", "config"])
def test_review_unsupported_versions_never_applied(monkeypatch, kind):
    def should_not_run(*args, **kwargs):
        pytest.fail("The PSL subprocess should not be called for unsupported versions")

    monkeypatch.setattr(domain_validator.subprocess, "run", should_not_run)
    result = run("example.com", **{f"{kind}_version": "synthetic-unsupported"})
    assert result.status == ToolStatus.FAILED and result.data is None
    assert result.errors[0].code == f"unsupported_{kind}_version"
    assert not result.errors[0].retryable
    assert "synthetic-unsupported" not in result.model_dump_json()
    details = result.evidence[0].details
    assert details["applied_policy_version"] is None and details["applied_config_version"] is None
    assert details["psl_lookup_status"] == "not_attempted"
    assert details["psl_integrity_verified"] is None and details["psl_used"] is False


@pytest.mark.parametrize(
    ("target", "status", "used"),
    [
        ("https://user:synthetic-secret@example.com", "not_attempted", False),
        ("example..com", "not_attempted", False),
        ("example.synthetic-tld", "completed", True),
        ("com.pl", "completed", True),
    ],
)
def test_review_rejection_reports_only_psl_checks_that_ran(target, status, used):
    result = run(target)
    assert result.data and not result.data.is_valid
    for evidence in result.evidence:
        assert evidence.details["psl_lookup_status"] == status
        assert evidence.details["psl_integrity_verified"] is (True if used else None)
        assert evidence.details["psl_used"] is used
