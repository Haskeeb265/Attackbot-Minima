"""Tests for the advisory parameter classification column.

The rules the plan asks for, and the invariant that makes them safe: the label is
*advisory*.  Every observation is still written — 324 rows in, 324 rows out — and
no consumer is forced to filter on it.
"""

from __future__ import annotations

import json
from pathlib import Path

from service.recon_pipeline.pipelines.graph_normalize import merge, sources
from service.recon_pipeline.pipelines.url_endpoint import extract, forms, params

APEX = "acme.test"


def test_the_three_classes_are_decided_by_name_kind_and_extension() -> None:
    # The acceptance's three cases.
    assert params.classify("ver", kind="css", path="/style.css") == params.CACHE_BUSTER
    assert params.classify("p", kind="page", path="/post") == params.SEMANTIC
    assert params.classify("utm_source", kind="page", path="/") == params.TRACKER

    # The cache-buster rule needs the asset evidence: the same name on a page is
    # a real field until something says otherwise.
    assert params.classify("ver", kind="page", path="/checkout") == params.SEMANTIC
    assert params.classify("v", kind="api", path="/app.js") == params.CACHE_BUSTER
    assert params.classify("q", kind="page", path="/search") == params.SEMANTIC


def test_every_observation_survives_the_label() -> None:
    parsed = extract.parse_urls(
        [
            f"https://www.{APEX}/style.css?ver=1702058037",
            f"https://www.{APEX}/post?p=12",
        ],
        APEX,
    )

    rows = extract.parameter_observations(parsed)
    by_name = {str(row["parameter"]): row for row in rows}

    assert set(by_name) == {"ver", "p"}
    assert by_name["ver"]["classification"] == params.CACHE_BUSTER
    assert by_name["p"]["classification"] == params.SEMANTIC
    # The raw facts are untouched.
    assert by_name["ver"]["kind"] == "css"
    assert by_name["p"]["location"] == "query"
    # Tracking keys in a URL are already stripped by canonitalisation, so the
    # extract stage never sees them — the tracker label matters for the sources
    # that do (form fields, JSON keys, bundle strings).
    assert params.classify("utm_source") == params.TRACKER


def test_form_rows_carry_the_label_too() -> None:
    page = forms.parse_forms(
        "<form action='/search' method='get'><input name='q'><input name='utm_campaign'></form>"
    )
    rows = forms.parameter_rows(f"https://www.{APEX}/page", page)
    by_name = {str(row["parameter"]): row for row in rows}

    assert by_name["q"]["classification"] == params.SEMANTIC
    assert by_name["utm_campaign"]["classification"] == params.TRACKER


def test_the_graph_edge_carries_the_advisory_column(tmp_path: Path) -> None:
    urls = tmp_path / "urls" / "output"
    urls.mkdir(parents=True)
    (urls / "urls.jsonl").write_text(
        json.dumps({"url": f"https://www.{APEX}/style.css?ver=1", "kind": "css"}) + "\n",
        encoding="utf-8",
    )
    (urls / "parameters.jsonl").write_text(
        json.dumps(
            {
                "parameter": "ver",
                "url": f"https://www.{APEX}/style.css?ver=1",
                "host": f"www.{APEX}",
                "location": "query",
                "kind": "css",
                "classification": "cache_buster",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    facts = [sources.read_urls(tmp_path / "urls")]
    result = merge.build_model(
        facts, target=APEX, scored=False, plan_escalation=False, scope=None
    )

    edges = [
        edge for edge in result.model.edges.values() if edge.type == "observed_parameter"
    ]
    assert edges, result.model.edges
    assert edges[0].props["classification"] == "cache_buster"
