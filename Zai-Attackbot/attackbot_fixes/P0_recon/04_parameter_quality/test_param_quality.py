"""P0-4 (R4) tests: parameter quality, real locations, new discovery."""

from forms import (
    extract_forms,
    extract_json_keys,
    extract_path_params,
    form_field_observations,
    json_key_observations,
    looks_like_identifier,
)
from param_quality import (
    build_observation,
    classify_parameter,
    dedupe_observations,
    normalize_location,
    parameter_allowed_on_kind,
    summarize_observations,
)


# ---------------------------------------------------------------------------
# The measured qbsco noise must die
# ---------------------------------------------------------------------------

def test_ver_on_static_assets_is_dropped_two_ways():
    # ver=1702058037 on wp-content/*.css — the 209-observation failure.
    assert classify_parameter("ver", "1702058037", "css").keep is False
    assert classify_parameter("ver", "1702058037", "page").keep is False  # numeric build-stamp
    # ...but a non-numeric ver on a page is a versioned API parameter:
    assert classify_parameter("ver", "v2", "page").keep is True


def test_static_asset_kinds_lose_all_parameters():
    for kind in ("css", "js", "image", "font"):
        assert classify_parameter("p", "42", kind).keep is False
        assert classify_parameter("anything", "x", kind).keep is False
        assert parameter_allowed_on_kind(kind) is False


def test_wordpress_p_is_kept():
    # p=46 on WordPress pages: the one real, interesting name (post ID).
    d = classify_parameter("p", "46", "page")
    assert d.keep is True and d.reason == "kept"


def test_trackers_are_dropped_regardless_of_value():
    for name, value in (("utm_medium", "social"), ("gclid", "EAIaIQobChMI"), ("_ga", "2.123456.123"), ("fbclid", "IwAR0")):
        assert classify_parameter(name, value, "page").keep is False, name


def test_csrfish_names_are_kept_but_flagged():
    d = classify_parameter("csrf_token", "a1b2c3", "page")
    assert d.keep is True and d.likely_csrf is True
    d2 = classify_parameter("authenticity_token", "x", "page")
    assert d2.keep is True and d2.likely_csrf is True


def test_prose_and_dotted_names_still_dropped():
    assert classify_parameter("hello world", None, "page").keep is False
    assert classify_parameter("a.b.c", None, "page").keep is False


# ---------------------------------------------------------------------------
# Real locations, not the hardcoded "query"
# ---------------------------------------------------------------------------

def test_locations_normalize_without_inventing_query():
    assert normalize_location(None) == "query"  # absent means unknown, ok
    assert normalize_location("POST") == "body"
    assert normalize_location("json") == "body"
    assert normalize_location("form") == "body"
    assert normalize_location("route") == "path"
    assert normalize_location("path-segment") == "path"
    assert normalize_location("HEADER") == "header"
    assert normalize_location("query-string") == "query"


def test_build_observation_carries_real_location_and_kind():
    rec = build_observation("https://t.example/api", "user", "42", location="body", url_kind="json", source="json_api")
    assert rec["location"] == "body" and rec["url_kind"] == "json"
    assert rec["name"] == "user" and rec["source"] == "json_api"


def test_build_observation_drops_noise():
    assert build_observation("https://t.example/a.css", "ver", "1702058037", location="query", url_kind="css") is None
    assert build_observation("https://t.example/", "utm_source", "x", url_kind="page") is None


def test_dedupe_keeps_latest_per_url_name_location():
    records = [
        {"url": "https://t.example/a", "name": "p", "location": "query", "seen": 1},
        {"url": "https://t.example/a", "name": "p", "location": "query", "seen": 2},
        {"url": "https://t.example/a", "name": "p", "location": "body", "seen": 3},
    ]
    out = dedupe_observations(records)
    assert len(out) == 2
    latest = [r for r in out if r["location"] == "query"][0]
    assert latest["seen"] == 2


def test_summarize_reports_the_supply_that_was_missing():
    records = [
        {"url": "https://t.example/a", "name": "p", "location": "query", "url_kind": "page"},
        {"url": "https://t.example/b", "name": "p", "location": "query", "url_kind": "page"},
        {"url": "https://t.example/api", "name": "user", "location": "body", "url_kind": "json"},
        {"url": "https://t.example/c", "name": "id", "location": "path", "url_kind": "page"},
        {"url": "https://t.example/d", "name": "csrf_token", "location": "body", "url_kind": "page", "likely_csrf": True},
    ]
    s = summarize_observations(records)
    assert s["distinct_names"] == 4  # the acceptance instrument: >= 5 needs
    assert s["by_location"] == {"query": 2, "body": 2, "path": 1}  # more recon
    assert s["by_url_kind"]["page"] == 4
    assert s["csrf_flagged"] == 1


# ---------------------------------------------------------------------------
# Form discovery (incl. hidden inputs)
# ---------------------------------------------------------------------------

HTML = """
<html><body>
<form action="/login" method="POST">
  <input type="text" name="username">
  <input type="password" name="password">
  <input type="hidden" name="csrf_token" value="abc123">
  <input type="hidden" name="redirect_to" value="/home">
  <button type="submit" name="go">Go</button>
</form>
<form action="/search" method="get">
  <input type="text" name="q">
  <select name="category"><option>a</option></select>
</form>
</body></html>
"""


def test_forms_extracted_with_true_locations():
    base = "https://shop.example/"
    forms = extract_forms(HTML, base)
    assert len(forms) == 2

    login = next(f for f in forms if f["method"] == "POST")
    assert login["url"] == "https://shop.example/login"
    assert login["location"] == "body"
    names = {f["name"] for f in login["fields"]}
    assert names == {"username", "password", "csrf_token", "redirect_to"}

    search = next(f for f in forms if f["method"] == "GET")
    assert search["location"] == "query"  # GET serializes into the query string
    assert {f["name"] for f in search["fields"]} == {"q", "category"}


def test_hidden_inputs_become_observations():
    forms = extract_forms(HTML, "https://shop.example/")
    obs = form_field_observations(forms)
    by_name = {o["name"]: o for o in obs}
    assert by_name["csrf_token"]["location"] == "body"
    assert by_name["redirect_to"]["location"] == "body"  # stored-input surface
    assert by_name["q"]["location"] == "query"


# ---------------------------------------------------------------------------
# JSON keys -> body parameters
# ---------------------------------------------------------------------------

def test_json_keys_nested_and_capped():
    payload = {"user": {"id": 1, "role": "viewer"}, "items": [{"id": 1, "sku": "x"}, {"id": 2, "sku": "y"}], "b": "c"}
    keys = extract_json_keys(payload)
    assert {"user", "user.id", "user.role"} <= keys
    assert {"items", "items.id", "items.sku"} <= keys
    assert "b" in keys
    assert all(".." not in k for k in keys)


def test_json_observations_from_response_body():
    body = '{"data": {"invoices": [{"id": 9, "total": 12}]}, "ok": true}'
    obs = json_key_observations(body, "https://api.example/invoices")
    names = {o["name"] for o in obs}
    assert names == {"data", "data.invoices", "data.invoices.id", "data.invoices.total", "ok"}
    assert all(o["location"] == "body" and o["source"] == "json_api" for o in obs)


def test_invalid_json_yields_nothing():
    assert json_key_observations("<html>not json</html>", "https://x/") == []


# ---------------------------------------------------------------------------
# Path segments -> path parameters
# ---------------------------------------------------------------------------

def test_identifier_heuristics():
    assert looks_like_identifier("42") is True
    assert looks_like_identifier("9f8a7b6c-1d2e-3f4a-5b6c-7d8e9f0a1b2c") is True
    assert looks_like_identifier("deadbeef1234") is True
    assert looks_like_identifier("my-product-slug-123") is True
    assert looks_like_identifier("profile") is False
    assert looks_like_identifier("api") is False


def test_concrete_url_segments_become_path_params():
    params = extract_path_params("https://shop.example/users/42/profile")
    assert params == [{"name": "path_1", "value": "42", "location": "path", "source": "url_segment"}]


def test_route_placeholders_are_preferred_over_guessing():
    params = extract_path_params("https://api.example/users/{id}/orders/:order_id")
    names = {p["name"] for p in params}
    assert names == {"id", "order_id"}
    assert all(p["location"] == "path" for p in params)
