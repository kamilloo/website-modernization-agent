import json

import pytest
from pydantic import ValidationError

from website_modernization.models.domain import ValidatedDomain

ACCEPTED = {
    "is_valid": True,
    "original_input": "https://WWW.example.com:443/a?x=1#top",
    "normalized_url": "https://www.example.com/a?x=1",
    "normalized_origin": "https://www.example.com",
    "scheme": "https",
    "scheme_inferred": False,
    "hostname": "www.example.com",
    "registrable_domain": "example.com",
    "subdomain": "www",
    "public_suffix": "com",
    "path": "/a",
    "query": "x=1",
    "fragment": "top",
    "port": 443,
    "is_idn": False,
}
REJECTED = {"is_valid": False, "original_input": "[redacted]", "reason_code": "credentials"}


@pytest.mark.parametrize("record", [ACCEPTED, REJECTED])
def test_review_domain_model_matches_direct_and_json_construction(record):
    direct = ValidatedDomain(**record)
    assert ValidatedDomain.model_validate_json(json.dumps(record)) == direct


@pytest.mark.parametrize(
    "change",
    [
        {"scheme": None},
        {"scheme_inferred": None},
        {"hostname": ""},
        {"hostname": "other.example.com"},
        {"registrable_domain": None},
        {"registrable_domain": "www.example.com"},
        {"subdomain": ""},
        {"subdomain": None},
        {"public_suffix": None},
        {"public_suffix": "net"},
        {"normalized_url": None},
        {"normalized_url": "https://www.example.com:443/a?x=1#top"},
        {"normalized_origin": None},
        {"normalized_origin": "https://www.example.com:443"},
        {"normalized_origin": "https://example.com"},
        {"path": None},
        {"path": "/a?x=1"},
        {"query": "x=1#top"},
        {"is_idn": None},
        {"reason_code": "credentials"},
        {"scheme": "http"},
        {"port": 80},
        {"port": "443"},
        {"scheme": "http", "port": None, "scheme_inferred": True},
        {"hostname": "WWW.example.com", "subdomain": "WWW"},
        {"hostname": "xn--a.example.com", "subdomain": "xn--a"},
        {
            "hostname": "example.com.",
            "registrable_domain": "example.com.",
            "public_suffix": "com.",
            "subdomain": None,
        },
        {
            "hostname": "192.0.2.1",
            "registrable_domain": "2.1",
            "public_suffix": "1",
            "subdomain": "192.0",
        },
    ],
)
def test_review_inconsistent_valid_domain_cannot_be_constructed_or_deserialized(change):
    payload = ACCEPTED | change
    with pytest.raises(ValidationError):
        ValidatedDomain(**payload)
    with pytest.raises(ValidationError):
        ValidatedDomain.model_validate_json(json.dumps(payload))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("reason_code", None),
        ("normalized_url", "https://example.com"),
        ("normalized_origin", "https://example.com"),
        ("hostname", "example.com"),
        ("registrable_domain", "example.com"),
        ("port", 443),
    ],
)
def test_review_rejected_domain_requires_reason_and_omits_identity(field, value):
    payload = REJECTED | {field: value}
    with pytest.raises(ValidationError):
        ValidatedDomain(**payload)
    with pytest.raises(ValidationError):
        ValidatedDomain.model_validate_json(json.dumps(payload))
