"""P1-5 (E1) tests: dedupe, diversity, static exclusion, explanation."""

from surface_selection import dedupe_key, explain, select_surfaces, url_parts


def _cand(url, param="p", kind="page", evidence="actively_verified", score=50):
    return {"url": url, "param": param, "kind": kind, "evidence_state": evidence, "score": score}


# ---------------------------------------------------------------------------
# The measured qbsco failure: 45 ?p= duplicates on one host
# ---------------------------------------------------------------------------

def test_forty_identical_p_surfaces_collapse_to_one():
    candidates = [_cand(f"https://qbsco.net/?p={i}", score=50 + i) for i in range(45)]
    report = select_surfaces(candidates, max_surfaces=40)
    # 45 variants of (qbsco.net, "/", p) are ONE surface, not 40.
    assert len(report.kept) == 1
    assert report.summary["distinct_endpoints"] == 1
    # The run must admit it under-used its budget instead of pretending.
    assert report.unused_slots == 39
    assert "UNUSED" in explain(report)
    assert report.summary["drop_counts"].get("duplicate_endpoint_param") == 44


def test_best_ranked_member_is_kept_per_key():
    candidates = [
        _cand("https://qbsco.net/shop/?p=1", kind="page", evidence="historical", score=90),
        _cand("https://qbsco.net/shop/?p=2", kind="page", evidence="actively_verified", score=10),
    ]
    report = select_surfaces(candidates, max_surfaces=40)
    # Same (host, path, param) key: keep the actively verified member even
    # though the historical one scored higher — evidence beats stale score.
    assert len(report.kept) == 1
    assert report.kept[0]["evidence_state"] == "actively_verified"


def test_distinct_paths_are_all_kept():
    candidates = (
        [_cand(f"https://qbsco.net/?p={i}") for i in range(10)]
        + [_cand(f"https://qbsco.net/shop/?p={i}") for i in range(10)]
        + [_cand(f"https://qbsco.net/wp-admin/options.php?page={i}", param="page") for i in range(10)]
    )
    report = select_surfaces(candidates, max_surfaces=40)
    assert len(report.kept) == 3
    assert report.summary["distinct_params"] == 2  # p, page


# ---------------------------------------------------------------------------
# Static assets excluded, HTML preferred
# ---------------------------------------------------------------------------

def test_static_asset_kinds_never_become_surfaces():
    candidates = [
        _cand("https://qbsco.net/style.css?ver=1", kind="css", score=99),
        _cand("https://qbsco.net/logo.png?x=1", kind="image", score=99),
        _cand("https://qbsco.net/page?p=1", kind="page", score=10),
    ]
    report = select_surfaces(candidates, max_surfaces=40)
    assert len(report.kept) == 1 and report.kept[0]["url"].endswith("page?p=1")
    assert report.summary["drop_counts"].get("static_asset_kind") == 2


def test_rank_prefers_page_kinds_over_unknown_kinds():
    candidates = [
        _cand("https://qbsco.net/a?x=1", kind="weird-unknown", score=90),
        _cand("https://qbsco.net/b?x=1", kind="page", score=10),
    ]
    report = select_surfaces(candidates, max_surfaces=40)
    assert report.kept[0]["url"].endswith("/b?x=1")


# ---------------------------------------------------------------------------
# Host diversity
# ---------------------------------------------------------------------------

def test_single_host_fills_the_run_when_it_is_all_there_is():
    candidates = [_cand(f"https://qbsco.net/path{i}/?p=1") for i in range(10)]
    report = select_surfaces(candidates, max_surfaces=4)
    assert len(report.kept) == 4
    assert report.summary["drop_counts"].get("max_surfaces_cap") == 6


def test_no_host_can_starve_the_others():
    candidates = [_cand(f"https://qbsco.net/path{i}/?p=1") for i in range(30)]
    candidates += [_cand(f"https://blog.qbsco.net/post/{i}?id=1", param="id") for i in range(10)]
    report = select_surfaces(candidates, max_surfaces=40)
    assert report.summary["per_host"] == {"qbsco.net": 20, "blog.qbsco.net": 10}
    assert all(d["reason"].startswith(("per_host_cap", "max_surfaces")) for d in report.dropped if "qbsco.net/path" in d["candidate"]["url"])


def test_explicit_per_host_cap_is_honored():
    candidates = [_cand(f"https://qbsco.net/path{i}/?p=1") for i in range(5)]
    candidates += [_cand(f"https://shop.qbsco.net/item/{i}?id=1", param="id") for i in range(5)]
    report = select_surfaces(candidates, max_surfaces=40, per_host_cap=2)
    assert report.summary["per_host"] == {"qbsco.net": 2, "shop.qbsco.net": 2}


# ---------------------------------------------------------------------------
# Keys and helpers
# ---------------------------------------------------------------------------

def test_dedupe_key_ignores_param_value_and_scheme_case():
    a = dedupe_key({"url": "https://Qbsco.net/shop?a=1", "param": "a"})
    b = dedupe_key({"url": "https://qbsco.net/shop?a=2", "param": "a"})
    assert a == b == ("qbsco.net", "/shop", "a")
    assert a != dedupe_key({"url": "https://qbsco.net/shop?a=1", "param": "b"})


def test_url_parts_paths():
    assert url_parts("https://t.example/a/b?x=1") == ("t.example", "/a/b")
    assert url_parts("t.example") == ("t.example", "/")
