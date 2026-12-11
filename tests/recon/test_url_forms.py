"""Tests for the form-parameter stage — the body surface recon never saw.

Hermetic by construction: the stage takes an injected ``fetcher`` and an injected
``scope``, so every case here is a table of canned pages and a fake verdict. The
only I/O is the ``tmp_path`` artifact the stage writes.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from service.recon_pipeline.pipelines.url_endpoint import forms
from service.recon_pipeline.pipelines.url_endpoint.main import (
    FORMS_REPORT_FILE,
    PARAMETERS_JSONL_FILE,
    run_forms_stage,
)

PAGE = "https://acme.test/contact"

CONTACT_FORM = """
<html><body>
  <form action="/contact.php" method="POST" enctype="multipart/form-data">
    <input name="email" value="a.real.address@example.com">
    <textarea name="message">hello</textarea>
    <select name="department"><option>sales</option></select>
    <input type="hidden" name="csrf_token" value="a-real-token">
    <input type="file" name="attachment">
    <input type="submit" name="send" value="Send">
  </form>
</body></html>
"""

SEARCH_FORM = """
<html><body>
  <form action="/search">
    <input name="q">
    <input name="page" type="number">
    <button name="go">Search</button>
  </form>
</body></html>
"""


def _parse(html: str):
    return forms.parse_forms(html)


def _names(rows) -> set[str]:
    return {str(row["parameter"]) for row in rows}


# --------------------------------------------------------------------------- #
# the parser
# --------------------------------------------------------------------------- #


def test_a_missing_method_is_a_get_form_so_its_fields_are_query_parameters() -> None:
    rows = forms.parameter_rows(PAGE, _parse(SEARCH_FORM))

    assert _names(rows) == {"q", "page"}
    assert {row["location"] for row in rows} == {"query"}
    assert {row["kind"] for row in rows} == {forms.KIND_FORM}


def test_a_post_form_submits_its_fields_in_the_body() -> None:
    rows = forms.parameter_rows(PAGE, _parse(CONTACT_FORM))
    by_name = {str(row["parameter"]): row for row in rows}

    assert set(by_name) == {"email", "message", "department", "csrf_token"}
    assert {row["location"] for row in by_name.values()} == {"body"}


def test_control_labels_files_and_orphan_inputs_are_not_parameters() -> None:
    """A button label, a file part and an input outside a form are not fields."""
    page = _parse(
        """
        <form action="/x" method="post">
          <input name="keep">
          <input type="submit" name="submit">
          <input type="button" name="btn">
          <input type="reset" name="reset">
          <input type="image" name="img">
          <input type="file" name="upload">
          <input>
        </form>
        <input name="orphan">
        """
    )

    assert [field.name for field in page.fields] == ["keep"]


def test_a_value_attribute_is_never_recorded() -> None:
    """A prefilled value is somebody's real data; the artifact carries names only."""
    rows = forms.parameter_rows(PAGE, _parse(CONTACT_FORM))
    serialised = json.dumps(rows)

    assert "a.real.address@example.com" not in serialised
    assert "a-real-token" not in serialised
    assert "hello" not in serialised
    assert set(rows[0]) == {
        "parameter",
        "url",
        "host",
        "location",
        "kind",
        # Advisory label (cache_buster/tracker/semantic); it never carries a value.
        "classification",
        "discovered_by",
    }
    assert rows[0]["classification"] == "semantic"


def test_a_relative_action_is_resolved_and_an_empty_action_is_the_page() -> None:
    relative = forms.parameter_rows(PAGE, _parse(CONTACT_FORM))
    assert {row["url"] for row in relative} == {"https://acme.test/contact.php"}

    page_itself = forms.parameter_rows(
        PAGE, _parse('<form method="post"><input name="x"></form>')
    )
    assert {row["url"] for row in page_itself} == {"https://acme.test/contact"}


def test_a_field_seen_in_two_forms_is_one_observation() -> None:
    rows = forms.parameter_rows(
        PAGE,
        _parse(
            """
            <form action="/a" method="post"><input name="token"></form>
            <form action="/a" method="post"><input name="token"></form>
            """
        ),
    )

    assert len(rows) == 1


def test_a_nested_form_start_is_ignored_the_way_a_browser_ignores_it() -> None:
    """The spec drops a nested ``<form>`` start tag, so its controls submit with
    the outer form.  Recording ``inner_field`` under ``/inner`` would state a form
    the target does not have, and an engine aiming at that action would aim at a
    URL no submission ever reaches."""
    page = _parse(
        """
        <form action="/outer" method="post">
          <input name="outer_field">
          <form action="/inner"><input name="inner_field"></form>
        </form>
        """
    )

    assert [field.name for field in page.fields] == ["outer_field", "inner_field"]
    # The nested start tag opens nothing, so the model has one form, not two.
    assert page.forms == 1
    rows = forms.parameter_rows("https://acme.test/p", page)
    assert {row["url"] for row in rows} == {"https://acme.test/outer"}


def test_a_malformed_document_still_yields_what_was_read() -> None:
    page = _parse('<form action="/x" method="post"><input name="good"><<<>>><input name=')
    assert "good" in [field.name for field in page.fields]


def test_only_http_actions_become_rows() -> None:
    rows = forms.parameter_rows(
        "https://acme.test/p",
        _parse('<form action="javascript:void(0)" method="post"><input name="x"></form>'),
    )
    assert rows == []


# --------------------------------------------------------------------------- #
# the stage
# --------------------------------------------------------------------------- #


def _scope(states: dict[str, str]):
    return SimpleNamespace(
        check_host=lambda host: SimpleNamespace(
            state=states.get(host, "needs_review"), reason="test"
        )
    )


def test_an_out_of_scope_page_is_never_requested() -> None:
    requested: list[str] = []

    def fetcher(url: str):
        requested.append(url)
        return 200, CONTACT_FORM

    rows, counts = forms.crawl(
        ["https://foreign.test/contact"],
        fetcher=fetcher,
        scope=_scope({"foreign.test": "out_of_scope"}),
    )

    assert requested == []
    assert rows == []
    assert counts["form_scope_refused"] == 1


def test_one_request_per_place_not_per_query_string() -> None:
    requested: list[str] = []

    def fetcher(url: str):
        requested.append(url)
        return 200, SEARCH_FORM

    rows, counts = forms.crawl(
        ["https://acme.test/list?p=1", "https://acme.test/list?p=2"],
        fetcher=fetcher,
        scope=_scope({"acme.test": "in_scope"}),
    )

    assert len(requested) == 1
    assert counts["form_duplicates"] == 1
    assert _names(rows) == {"q", "page"}


def test_a_failed_fetch_is_counted_not_silently_skipped() -> None:
    _, counts = forms.crawl(
        ["https://acme.test/x"],
        fetcher=lambda url: (503, ""),
        scope=_scope({"acme.test": "in_scope"}),
    )

    assert counts["form_failed"] == 1
    assert counts["form_fetched"] == 0


def test_the_page_cap_is_applied_to_fetched_pages_and_the_rest_is_counted() -> None:
    pages = [f"https://acme.test/p{i}" for i in range(5)]
    _, counts = forms.crawl(
        pages,
        fetcher=lambda url: (200, SEARCH_FORM),
        scope=_scope({"acme.test": "in_scope"}),
        max_pages=2,
    )

    assert counts["form_fetched"] == 2
    assert counts["form_truncated"] == 3


def _write_urls(directory: Path, rows: list[dict]) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "urls.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
    )


def test_the_stage_appends_to_parameters_jsonl_and_edits_nothing(tmp_path: Path) -> None:
    existing = {
        "parameter": "ver",
        "url": "https://acme.test/app.css?ver=1",
        "host": "acme.test",
        "location": "query",
        "kind": "css",
        "discovered_by": ["url_endpoint:passive"],
    }
    (tmp_path / PARAMETERS_JSONL_FILE).write_text(
        json.dumps(existing) + "\n", encoding="utf-8"
    )
    _write_urls(
        tmp_path,
        [
            {"host": "acme.test", "kind": "page", "path": "/contact", "url": PAGE},
            {"host": "acme.test", "kind": "js", "path": "/app.js", "url": "https://acme.test/app.js"},
        ],
    )

    report = run_forms_stage(
        output_dir=tmp_path,
        fetcher=lambda url: (200, CONTACT_FORM),
        scope=_scope({"acme.test": "in_scope"}),
    )

    rows = [
        json.loads(line)
        for line in (tmp_path / PARAMETERS_JSONL_FILE).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert existing in rows  # the earlier stage's row survives byte-for-byte
    assert {row["parameter"] for row in rows} == {
        "ver",
        "email",
        "message",
        "department",
        "csrf_token",
    }
    assert {row["location"] for row in rows if row["kind"] == "form"} == {"body"}
    assert report["counts"]["form_rows_merged"] == 4
    # Only the page row is a candidate: a JS bundle is not parsed for forms.
    assert report["counts"]["form_pages"] == 1
    assert (tmp_path / FORMS_REPORT_FILE).is_file()


def test_the_stage_fetches_through_the_run_identity_not_a_bare_urllib_call(
    tmp_path: Path, monkeypatch
) -> None:
    """The default fetcher is the stealth session's, and that is load-bearing.

    Measured against the target on 2026-12-10: ``Python-urllib/3.x`` was refused
    with 403 on every page while a browser UA returned 200. A stage that fell
    back to a bare urllib call would therefore report zero rows *and* look
    healthy, so the wiring — not just the parser — is pinned here.
    """
    from service.recon_pipeline.pipelines.url_endpoint import main as stage

    used: list[object] = []

    def fake_default(session=None):
        used.append(session)
        return lambda url: (200, CONTACT_FORM)

    monkeypatch.setattr(stage, "_default_js_fetcher", fake_default)
    _write_urls(
        tmp_path,
        [{"host": "acme.test", "kind": "page", "path": "/contact", "url": PAGE}],
    )

    report = run_forms_stage(output_dir=tmp_path, enabled=True)

    assert used == [None]
    assert report["counts"]["form_rows"] == 4


def test_a_disabled_stage_writes_an_honest_report_and_touches_no_artifact(
    tmp_path: Path,
) -> None:
    report = run_forms_stage(output_dir=tmp_path, enabled=False)

    assert report == {"stage": "forms", "ok": True, "enabled": False}
    assert not (tmp_path / PARAMETERS_JSONL_FILE).exists()
    assert json.loads((tmp_path / FORMS_REPORT_FILE).read_text(encoding="utf-8"))["enabled"] is False


def test_a_stage_with_no_pages_is_ok_and_empty(tmp_path: Path) -> None:
    report = run_forms_stage(
        output_dir=tmp_path,
        fetcher=lambda url: (200, CONTACT_FORM),
        enabled=True,
    )

    assert report["ok"] is True
    assert report["counts"]["form_pages"] == 0
    assert report["counts"]["form_rows"] == 0


# --------------------------------------------------------------------------- #
# embedded JSON documents — recorded, and deliberately not probed
# --------------------------------------------------------------------------- #


JSON_PAGE = """
<html><body>
  <script type="application/json">{"user": {"id": 7, "email": "x@y"}, "items": [{"sku": "a"}]}</script>
  <script type="application/ld+json">{"@context": "https://schema.org"}</script>
  <script>var notJson = {a: 1};</script>
  <form action="/save" method="post"><input name="note"></form>
</body></html>
"""


def test_json_script_keys_become_body_rows_with_their_own_kind() -> None:
    page = _parse(JSON_PAGE)
    rows = forms.parameter_rows(PAGE, page) + forms.json_rows(PAGE, page)
    json_rows = [row for row in rows if row["kind"] == "json"]

    assert {row["parameter"] for row in json_rows} == {
        "@context",
        "items",
        "items.sku",
        "user",
        "user.email",
        "user.id",
    }
    assert {row["location"] for row in json_rows} == {"body"}
    # A script that is not JSON contributes nothing.
    assert "notJson" not in {row["parameter"] for row in json_rows}


def test_the_engine_gate_does_not_admit_json_keys_as_inputs() -> None:
    """A key in a document is not evidence the server reads it from a request.

    The observation is kept in the graph; the probe budget is not spent on it.
    """
    from service.vuln_engine.seed import from_graph

    assert "form" in from_graph.INPUT_KINDS
    assert "json" not in from_graph.INPUT_KINDS
    assert {"form", "json"} <= from_graph.LIVE_OBSERVATION_KINDS


def _page_forms(n: int) -> str:
    return "".join(
        f'<form action="/f{i}" method="post"><input name="a{i}"></form>' for i in range(n)
    )


def test_the_per_page_caps_are_applied_and_visible() -> None:
    page = _parse(_page_forms(forms.MAX_FORMS_PER_PAGE + 5))
    assert page.forms == forms.MAX_FORMS_PER_PAGE

    wide = _parse(
        '<form action="/w" method="post">'
        + "".join(f'<input name="f{i}">' for i in range(forms.MAX_FIELDS_PER_PAGE + 5))
        + "</form>"
    )
    assert len(wide.fields) == forms.MAX_FIELDS_PER_PAGE


def test_the_run_row_cap_is_counted_not_silent() -> None:
    pages = [f"https://acme.test/p{i}" for i in range(3)]
    html = _page_forms(forms.MAX_FORMS_PER_PAGE)
    rows, counts = forms.crawl(
        pages,
        fetcher=lambda url: (200, html),
        scope=_scope({"acme.test": "in_scope"}),
    )
    # Under the cap nothing is refused.
    assert counts["form_rows_capped"] == 0
    assert counts["form_rows"] == len(rows) > 0


def test_the_contract_exposes_every_stage_it_actually_runs() -> None:
    """The manifest is what the platform runner reads; a stage it does not
    declare cannot run through the canonical CLI, however implemented it is."""
    from service.recon_pipeline.pipelines.url_endpoint.contract import MANIFEST

    assert MANIFEST.stage_names() == (
        "passive",
        "extract",
        "jscrawl",
        "forms",
        "validate",
    )
    assert MANIFEST.passive_only is False
