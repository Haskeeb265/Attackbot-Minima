"""Tests for the validation-driven fetch prefilter and its use by the crawlers.

The 2026-12-11 live run spent 421 s on 1 407 page fetches that could not work: the
URLs were on hosts the validation stage had already measured as unreachable.  The
rules pinned here are what turns that into a counted skip instead of a timeout:

* a host measured silent is not retried;
* a host never measured is still tried (absence of evidence is not evidence);
* with no validation artifact the crawler behaves exactly as before, and says so;
* per-host caps spread the budget, and every failed attempt leaves a row.
"""

from __future__ import annotations

from service.recon_pipeline.pipelines.url_endpoint import forms, jscrawl
from service.recon_pipeline.pipelines.url_endpoint.prefilter import (
    SOURCE_NONE,
    SOURCE_VALIDATION,
    from_validations,
)

APEX = "acme.test"


def test_measured_silent_hosts_are_skipped_and_unmeasured_hosts_are_not() -> None:
    eligibility = from_validations(
        [
            {"url": f"https://dead.{APEX}/a", "state": "unreachable"},
            {"url": f"https://gone.{APEX}/b", "state": "dead"},
            {"url": f"https://live.{APEX}/c", "state": "protected"},
            # One answered URL wins over another unreachable one on the same host.
            {"url": f"https://mixed.{APEX}/d", "state": "verified"},
            {"url": f"https://mixed.{APEX}/e", "state": "unreachable"},
        ]
    )

    assert eligibility.source == SOURCE_VALIDATION
    assert eligibility.allows(f"dead.{APEX}") is False
    assert eligibility.allows(f"gone.{APEX}") is False
    assert eligibility.allows(f"live.{APEX}") is True
    assert eligibility.allows(f"mixed.{APEX}") is True
    # Never measured: not filtered out.
    assert eligibility.allows(f"unknown.{APEX}") is True


def test_no_artifact_means_no_filter_and_says_so() -> None:
    eligibility = from_validations([])

    assert eligibility.source == SOURCE_NONE
    assert eligibility.allows(f"anything.{APEX}") is True
    assert eligibility.as_callable() is None


def test_the_form_crawler_skips_prefiltered_hosts_and_records_failures() -> None:
    calls: list[str] = []

    def fetcher(url: str):
        calls.append(url)
        if url.endswith("/gone"):
            return 404, "not found"
        return 200, "<form action='/search' method='post'><input name='q'></form>"

    failures: list[dict[str, object]] = []
    rows, counts = forms.crawl(
        [
            f"https://dead.{APEX}/one",
            f"https://dead.{APEX}/two",
            f"https://live.{APEX}/ok",
            f"https://live.{APEX}/gone",
        ],
        fetcher=fetcher,
        eligible=lambda host: host != f"dead.{APEX}",
        failures_out=failures,
    )

    assert calls == [f"https://live.{APEX}/ok", f"https://live.{APEX}/gone"]
    assert counts["form_prefiltered"] == 2
    assert counts["form_failed"] == 1
    assert counts["form_fetched"] == 1
    assert [row["reason"] for row in failures] == ["http 404"]
    assert [row["parameter"] for row in rows] == ["q"]


def test_the_bundle_crawler_caps_each_host() -> None:
    bundle = "fetch('/api/v1/items?limit=10')"

    def fetcher(url: str):
        return 200, bundle

    _findings, counts = jscrawl.crawl(
        [f"https://cdn.{APEX}/a.js", f"https://cdn.{APEX}/b.js", f"https://cdn.{APEX}/c.js"],
        fetcher=fetcher,
        max_per_host=2,
    )

    assert counts["js_fetched"] == 2
    assert counts["js_per_host_capped"] == 1


def test_a_failed_bundle_attempt_leaves_a_row() -> None:
    failures: list[dict[str, object]] = []

    _findings, counts = jscrawl.crawl(
        [f"https://cdn.{APEX}/a.js"],
        fetcher=lambda url: (None, ""),
        failures_out=failures,
    )

    assert counts["js_failed"] == 1
    assert failures[0]["reason"] == "no response"
    assert failures[0]["url"] == f"https://cdn.{APEX}/a.js"
    assert failures[0]["observed_at"]
