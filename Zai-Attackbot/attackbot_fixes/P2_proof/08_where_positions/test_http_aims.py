"""P2-8 (E6) tests: the payload is PHYSICALLY in the named position.

These are the gap analysis acceptance checks, verbatim: "where unit tests
assert the payload is physically in the named position for all five values
(URL, method, body/content-type), not merely that a probe was emitted."
"""

import json
from urllib.parse import parse_qsl, unquote, urlsplit

import pytest

from http_aims import (
    AimError,
    SeedValidationError,
    aim,
    form_body_request,
    header_request,
    json_body_request,
    path_request,
    query_request,
    url_request,
    validate_seed_surface,
    validate_seed_surfaces,
    xml_body_request,
)

PAYLOAD = "<svg/onload=alert(1)>"


def _surface(**kw):
    base = {"url": "https://t.example/item?id=42", "param": "id", "where": "query"}
    base.update(kw)
    return base


# ---------------------------------------------------------------------------
# query: payload is the param's value in the query string
# ---------------------------------------------------------------------------

def test_query_payload_is_in_query_string():
    spec = query_request("https://t.example/item?id=42&x=1", "id", PAYLOAD)
    assert spec.method == "GET"
    query = dict(parse_qsl(urlsplit(spec.url).query, keep_blank_values=True))
    assert query["id"] == PAYLOAD  # decoded physical presence
    assert query["x"] == "1"        # other params untouched
    assert spec.body is None


# ---------------------------------------------------------------------------
# body-form: POST + form content type + param in the form body
# ---------------------------------------------------------------------------

def test_form_body_payload_is_in_body():
    spec = form_body_request("https://t.example/api", "name", PAYLOAD)
    assert spec.method == "POST"
    assert spec.headers["Content-Type"] == "application/x-www-form-urlencoded"
    body = dict(parse_qsl(spec.body, keep_blank_values=True))
    assert body == {"name": PAYLOAD}


# ---------------------------------------------------------------------------
# body-json: POST + json content type + param in the JSON body
# ---------------------------------------------------------------------------

def test_json_body_payload_is_in_body():
    spec = json_body_request("https://t.example/api", "name", PAYLOAD)
    assert spec.method == "POST"
    assert spec.headers["Content-Type"] == "application/json"
    assert json.loads(spec.body) == {"name": PAYLOAD}


def test_xml_body_is_raw_xml_not_a_json_wrapper():
    xml = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/hostname">]><r>&x;</r>'
    spec = xml_body_request("https://t.example/api", xml)
    assert spec.method == "POST"
    assert spec.headers["Content-Type"] == "application/xml"
    assert spec.body == xml           # raw XML, byte for byte
    assert not spec.body.startswith("{")  # the old bug: {"xml": ...}


# ---------------------------------------------------------------------------
# header: payload is a header VALUE
# ---------------------------------------------------------------------------

def test_header_payload_is_in_header_value():
    spec = header_request("https://t.example/", "X-Custom", PAYLOAD)
    assert spec.headers == {"X-Custom": PAYLOAD}
    assert spec.body is None and spec.method == "GET"


def test_header_rejects_invalid_header_names():
    with pytest.raises(AimError):
        header_request("https://t.example/", "bad header name", PAYLOAD)


# ---------------------------------------------------------------------------
# path: payload replaces the placeholder segment; query untouched
# ---------------------------------------------------------------------------

def test_path_payload_replaces_the_brace_placeholder():
    spec = path_request("https://t.example/users/{id}/profile", "id", PAYLOAD)
    path = urlsplit(spec.url).path
    assert unquote(path) == f"/users/{PAYLOAD}/profile"
    assert urlsplit(spec.url).query == ""


def test_path_payload_replaces_the_colon_placeholder():
    spec = path_request("https://t.example/users/:id/profile", "id", PAYLOAD)
    assert unquote(urlsplit(spec.url).path) == f"/users/{PAYLOAD}/profile"


def test_path_without_placeholder_is_refused_not_fatal():
    with pytest.raises(AimError) as exc:
        path_request("https://t.example/users/42/profile", "id", PAYLOAD)
    assert "placeholder" in str(exc.value)


def test_path_does_not_leak_payload_into_the_query():
    spec = path_request("https://t.example/users/{id}/profile?tab=1", "id", PAYLOAD)
    assert dict(parse_qsl(urlsplit(spec.url).query)) == {"tab": "1"}


# ---------------------------------------------------------------------------
# url: whole-URL placeholder substitution
# ---------------------------------------------------------------------------

def test_url_payload_replaces_placeholder_anywhere():
    spec = url_request("https://t.example/redirect?to={url}", "url", "https://evil.example/x")
    assert "to=https%3A%2F%2Fevil.example%2Fx" in spec.url or unquote(spec.url).endswith("https://evil.example/x")


# ---------------------------------------------------------------------------
# aim(): one dispatcher, five positions, refusal instead of crash
# ---------------------------------------------------------------------------

def test_aim_dispatches_all_five_positions():
    specs = [
        aim(_surface(), PAYLOAD),
        aim(_surface(where="body"), PAYLOAD, body_style="form"),
        aim(_surface(where="body"), PAYLOAD, body_style="json"),
        aim(_surface(where="header", param="X-Custom"), PAYLOAD),
        aim(_surface(url="https://t.example/users/{id}/profile", where="path"), PAYLOAD),
        aim(_surface(url="https://t.example/redirect?to={url}", where="url", param="url"), "https://evil.example/"),
    ]
    positions = [s.position for s in specs]
    assert positions == ["query", "body", "body", "header", "path", "url"]
    # Each spec is verifiable in its position:
    assert dict(parse_qsl(urlsplit(specs[0].url).query))["id"] == PAYLOAD
    assert dict(parse_qsl(specs[1].body))["id"] == PAYLOAD
    assert json.loads(specs[2].body)["id"] == PAYLOAD
    assert specs[3].headers["X-Custom"] == PAYLOAD
    assert unquote(urlsplit(specs[4].url).path).startswith("/users/")
    assert "evil.example" in unquote(specs[5].url)


def test_aim_honors_surface_body_style_hint():
    spec = aim(_surface(where="body", body_style="json"), PAYLOAD)
    assert spec.headers["Content-Type"] == "application/json"


def test_aim_default_body_style_is_form():
    spec = aim(_surface(where="body"), PAYLOAD)
    assert spec.headers["Content-Type"] == "application/x-www-form-urlencoded"


def test_aim_refuses_unknown_where_without_raising_valueerror():
    with pytest.raises(AimError):
        aim(_surface(where="cookie"), PAYLOAD)


def test_aim_error_is_catchable_as_refusal_not_engagement_crash():
    """The driver must be able to do: try aim() except AimError: skip."""
    bad = [_surface(where="cookie"), _surface(url="https://t.example/users/42", where="path")]
    aimed, refused = [], []
    for surface in bad:
        try:
            aimed.append(aim(surface, PAYLOAD))
        except AimError as exc:
            refused.append(str(exc))
    assert aimed == [] and len(refused) == 2
    assert all("placeholder" in r or "unknown where" in r for r in refused)


# ---------------------------------------------------------------------------
# Seed validation: refuse at assembly, never abort mid-run
# ---------------------------------------------------------------------------

def test_seed_validation_accepts_good_surfaces():
    assert validate_seed_surface(_surface()) == []
    assert validate_seed_surface(_surface(url="https://t.example/users/{id}", where="path")) == []


def test_seed_validation_rejects_placeholderless_path_surface():
    problems = validate_seed_surface(_surface(url="https://t.example/users/42", where="path"))
    assert any("placeholder" in p for p in problems)


def test_seed_validation_rejects_unknown_where_and_bad_header():
    assert any("not in" in p for p in validate_seed_surface(_surface(where="cookie")))
    assert any("header name" in p for p in validate_seed_surface(_surface(where="header", param="bad name")))


def test_seed_validation_rejects_body_style_typos():
    problems = validate_seed_surface(_surface(where="body", body_style="yaml"))
    assert any("body_style" in p for p in problems)


def test_validate_seed_surfaces_splits_instead_of_aborting():
    surfaces = [
        _surface(),                                                   # good
        _surface(url="https://t.example/users/42", where="path"),      # missing placeholder
        _surface(where="body", body_style="yaml"),                    # bad style
        _surface(url="notaurl"),                                      # no scheme/host
    ]
    valid, refused = validate_seed_surfaces(surfaces)
    assert len(valid) == 1
    assert len(refused) == 3
    assert all(entry["problems"] for entry in refused)


def test_seed_validation_error_carries_all_problems():
    from http_aims import SeedValidationError as SVE
    problems = validate_seed_surface({"url": "x", "param": "", "where": "path"})
    assert problems
    with pytest.raises(SVE) as exc:
        raise SVE(problems)
    assert "invalid seed surface" in str(exc.value)
