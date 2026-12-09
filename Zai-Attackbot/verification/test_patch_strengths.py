"""The parts of the bundle that genuinely work, tested on real data.

These are the pieces worth porting. They are exercised against real graph
observations and real payloads, not the bundle's private fixtures.
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qs, parse_qsl, urlsplit

REPO = Path(__file__).resolve().parents[2]


def _parameter_rows(graph_state):
    rows = []
    for edge in graph_state["edges"]:
        if edge.get("type") != "observed_parameter":
            continue
        props = edge.get("props") or {}
        rows.append(
            {
                "url": str(edge["from"]).removeprefix("url:"),
                "name": str(edge["to"]).removeprefix("parameter:"),
                "location": props.get("location") or "query",
                "url_kind": props.get("kind") or "",
            }
        )
    return rows


# --------------------------------------------------------------------------- #
# P0-4: policy is right on the measured noise
# --------------------------------------------------------------------------- #


def test_glm_parameter_filter_drops_exactly_the_static_asset_noise(graph_state):
    import param_quality as pq

    rows = _parameter_rows(graph_state)
    kept = [pq.build_observation(r["url"], r["name"], None, r["location"], r["url_kind"] or None) for r in rows]
    kept = [record for record in kept if record]

    assert len(rows) == 255
    assert len(kept) == 46
    assert {record["url_kind"] for record in kept} == {"page"}
    assert {record["name"] for record in kept} == {"p"}

    summary = pq.summarize_observations(kept)
    assert summary["distinct_names"] == 1
    assert summary["by_location"] == {"query": 46}


def test_glm_parameter_filter_does_not_over_filter_wordpress_p(graph_state):
    import param_quality as pq

    assert pq.classify_parameter("p", "1237", "page").keep is True
    assert pq.classify_parameter("ver", "1702058037", "css").keep is False
    assert pq.classify_parameter("ver", "v2", "page").keep is True


# --------------------------------------------------------------------------- #
# P2-8: the builder puts the payload in the position it names
# --------------------------------------------------------------------------- #


def test_glm_where_builders_place_the_payload_in_all_five_positions():
    import http_aims

    payload = "<script>alert('x&y')</script>"

    query = http_aims.aim(
        {"url": "https://h/search?q=old", "param": "q", "where": "query"}, payload
    )
    assert parse_qs(urlsplit(query.url).query)["q"] == [payload]

    form = http_aims.aim(
        {"url": "https://h/search", "param": "q", "where": "body"}, payload, "form"
    )
    assert form.method == "POST"
    assert parse_qs(form.body)["q"] == [payload]

    json_body = http_aims.aim(
        {"url": "https://h/api", "param": "q", "where": "body"}, payload, "json"
    )
    assert json.loads(json_body.body)["q"] == payload

    path = http_aims.aim(
        {"url": "https://h/users/{id}/profile", "param": "id", "where": "path"}, payload
    )
    assert "{id}" not in path.url
    # The quoted payload replaces the whole path segment, before /profile.
    assert urlsplit(path.url).path.endswith("/profile")
    assert "users/" in path.url and "profile" in path.url

    header = http_aims.aim(
        {"url": "https://h/", "param": "X-Trace-Id", "where": "header"}, payload
    )
    assert header.headers["X-Trace-Id"] == payload

    url = http_aims.aim(
        {"url": "https://h/redirect?to={to}", "param": "to", "where": "url"}, payload
    )
    assert "{to}" not in url.url
    assert "redirect" in url.url


# --------------------------------------------------------------------------- #
# P2-9: the three-response table is classified correctly
# --------------------------------------------------------------------------- #


def test_glm_ssti_classifier_gets_the_three_response_table_right():
    import ssti_oracle as so

    assert so.classify("Hello, 49<ssti-mark>!") == so.CANDIDATE
    assert so.classify("Hello, {{7*7}}<ssti-mark>!") == so.ECHO
    assert so.classify("Hello, 49!") == so.NONE
    assert so.classify("Hello, 7*7<ssti-mark>!") == so.NONE


# --------------------------------------------------------------------------- #
# P2-10: the in-band XML document is real XML
# --------------------------------------------------------------------------- #


def test_glm_xxe_inband_body_is_a_raw_xml_document():
    import xxe_fixes

    arm = xxe_fixes.build_inband_xxe()
    xml = arm["xml"]
    assert xml.startswith("<?xml")
    assert "<!DOCTYPE r" in xml
    assert "<!ENTITY xxe SYSTEM \"file:///etc/passwd\">" in xml
    assert arm["request"].headers["Content-Type"] == "application/xml"
    assert arm["request"].body == xml
    with __import__("pytest").raises(json.JSONDecodeError):
        json.loads(xml)


# --------------------------------------------------------------------------- #
# P2-11: the JSON example loads with the bundle's own schema
# --------------------------------------------------------------------------- #


def test_glm_manual_example_loads_five_surfaces():
    import manual_seed_loader as loader

    rows = loader.load(
        REPO / "Zai-Attackbot/attackbot_fixes/P2_proof/11_manual_seed/example_manual_surfaces.json"
    )
    assert len(rows) == 5
    assert {row["location"] if "location" in row else row["where"] for row in rows} == {
        "query",
        "body",
        "path",
        "header",
        "url",
    }


# --------------------------------------------------------------------------- #
# P1-5: dedupe does what it claims on the real qbsco shape
# --------------------------------------------------------------------------- #


def test_glm_surface_dedupe_collapses_qbsco_p_variants():
    import surface_selection as ss

    candidates = [
        {
            "node_id": f"url:https://qbsco.net/?p={n}",
            "url": f"https://qbsco.net/?p={n}",
            "host": "qbsco.net",
            "param": "p",
            "where": "query",
            "capability": "public_param",
            "capabilities": frozenset({"public_param"}),
            "score": 85,
            "band": "high",
        }
        for n in range(1, 47)
    ]
    report = ss.select_surfaces(candidates, max_surfaces=40)
    assert len(report.kept) == 1
    assert report.summary["distinct_endpoints"] == 1
    assert report.unused_slots == 39
