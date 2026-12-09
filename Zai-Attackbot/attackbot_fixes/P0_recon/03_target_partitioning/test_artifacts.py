"""P0-3 (R1) tests: target partitioning, foreign-record guards, legacy split."""

import json

import pytest

from artifacts import (
    TargetMismatch,
    append_jsonl,
    artifact_path,
    canonical_target,
    is_foreign_host,
    merge_records,
    read_jsonl,
    registrable_domain,
    slugify_target,
    split_legacy_jsonl,
    strip_www,
)


# ---------------------------------------------------------------------------
# Target identity (also covers the R6 www-footgun)
# ---------------------------------------------------------------------------

def test_www_is_not_an_apex():
    assert strip_www("www.hackerone.com") == "hackerone.com"
    assert canonical_target("www.hackerone.com") == "hackerone.com"


def test_www_target_and_bare_records_are_the_same_engagement():
    # The gap analysis: -t www.hackerone.com classified every bare
    # hackerone.com URL as foreign (48,489 of them).
    assert is_foreign_host("hackerone.com", "www.hackerone.com") is False
    assert is_foreign_host("assets.hackerone.com", "www.hackerone.com") is False


def test_subdomains_belong_to_target_registrable():
    assert is_foreign_host("blog.qbsco.net", "qbsco.net") is False


def test_foreign_registrables_are_detected():
    for foreign in (
        "www.a5s.hackerone-ext-content.com",
        "autoauctionsjacksonville.com",
        "evcgroup.com",
        "topsindia.com",
        "try.discourse.org",
    ):
        assert is_foreign_host(foreign, "qbsco.net") is True, foreign


def test_multi_label_suffixes():
    assert registrable_domain("shop.example.co.uk") == "example.co.uk"
    assert registrable_domain("www.example.com.au") == "example.com.au"
    assert registrable_domain("plain.example.com") == "example.com"


def test_slug_and_paths_partition_by_target(tmp_path):
    p_qbsco = artifact_path(tmp_path, "url_endpoint", "qbsco.net", "url_validation.jsonl")
    p_other = artifact_path(tmp_path, "url_endpoint", "discourse.org", "url_validation.jsonl")
    assert p_qbsco != p_other
    assert p_qbsco.parent.name == slugify_target("qbsco.net") == "qbsco-net"


# ---------------------------------------------------------------------------
# Stamped writes, filtered reads, loud skips
# ---------------------------------------------------------------------------

def test_append_stamps_and_read_filters_foreign(tmp_path):
    path = tmp_path / "url_validation.jsonl"
    n = append_jsonl(path, [{"url": "https://qbsco.net/a", "state": "verified"}], "qbsco.net")
    assert n == 1
    # The measured R1 failure: a qbsco-scoped stage writing a foreign URL
    # into the qbsco artifact. It must refuse, not quietly blend.
    with pytest.raises(TargetMismatch):
        append_jsonl(path, [{"url": "https://try.discourse.org/", "state": "dead"}], "qbsco.net")
    # And a foreign run writes into its own partitioned file instead:
    own = artifact_path(tmp_path, "url_endpoint", "discourse.org", "url_validation.jsonl")
    assert append_jsonl(own, [{"url": "https://try.discourse.org/", "state": "dead"}], "discourse.org") == 1
    assert own != path

    records, audit = read_jsonl(path, "qbsco.net")
    assert len(records) == 1 and records[0]["target"] == "qbsco.net"
    assert audit["skipped_foreign_target"] == 0


def test_read_counts_foreign_records_loudly(tmp_path):
    path = tmp_path / "mixed.jsonl"
    rows = [
        {"target": "qbsco.net", "url": "https://qbsco.net/1"},
        {"target": "try.discourse.org", "url": "https://try.discourse.org/"},
        {"target": "evcgroup.com", "url": "https://evcgroup.com/"},
    ]
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    records, audit = read_jsonl(path, "qbsco.net")
    assert len(records) == 1
    assert audit["skipped_foreign_target"] == 2


def test_read_infers_target_from_url_when_unstamped(tmp_path):
    path = tmp_path / "legacy.jsonl"
    path.write_text(
        json.dumps({"url": "https://www.qbsco.net/x?ver=1"}) + "\n"
        + json.dumps({"url": "https://topsindia.com/y"}) + "\n",
        encoding="utf-8",
    )
    records, audit = read_jsonl(path, "qbsco.net")
    assert len(records) == 1
    assert audit["skipped_foreign_target"] == 1


# ---------------------------------------------------------------------------
# The R1 killer: cross-target merge must not blend engagements
# ---------------------------------------------------------------------------

def test_merge_skips_and_counts_foreign_records():
    existing = [
        {"url": "https://try.discourse.org/t", "target": "try.discourse.org", "params": ["track_visit"]},
        {"url": "https://try.discourse.org/t", "target": "try.discourse.org", "params": ["loadedAllPosts"]},
    ]
    incoming = [{"url": "https://qbsco.net/", "target": "qbsco.net", "params": ["p"]}]
    merged, audit = merge_records(existing, incoming, target="qbsco.net")
    # Not one discourse parameter may survive into a qbsco merge.
    assert all("discourse" not in r["url"] for r in merged)
    assert audit["skipped_foreign_target"] == 2
    assert audit["merged"] == 1


def test_merge_raise_mode_is_loud_for_unexpected_foreign_data():
    existing = [{"url": "https://try.discourse.org/t", "target": "try.discourse.org"}]
    incoming = [{"url": "https://qbsco.net/", "target": "qbsco.net"}]
    with pytest.raises(TargetMismatch):
        merge_records(existing, incoming, target="qbsco.net", on_foreign="raise")


def test_merge_with_skip_counts_instead_of_blending():
    existing = [
        {"url": "https://try.discourse.org/t", "target": "try.discourse.org"},
        {"url": "https://www.qbsco.net/a", "target": "qbsco.net"},
    ]
    incoming = [{"url": "https://qbsco.net/a", "target": "qbsco.net", "state": "verified"}]
    merged, audit = merge_records(existing, incoming, target="qbsco.net")
    urls = {r["url"] for r in merged}
    # Both qbsco variants survive (merge keys on the exact URL string); the
    # discourse record must not. Old behaviour kept all three.
    assert urls == {"https://www.qbsco.net/a", "https://qbsco.net/a"}
    assert audit["skipped_foreign_target"] == 1


# ---------------------------------------------------------------------------
# Legacy migration
# ---------------------------------------------------------------------------

def test_split_legacy_file_loses_nothing(tmp_path):
    src = tmp_path / "url_validation.jsonl"
    rows = [
        {"url": "https://qbsco.net/a", "state": "verified"},
        {"url": "https://www.qbsco.net/b", "state": "errored"},
        {"url": "https://try.discourse.org/", "state": "dead"},
        {"url": "https://evcgroup.com/", "state": "verified"},
    ]
    src.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    report = split_legacy_jsonl(src, tmp_path / "out", "url_endpoint")

    total = sum(v for k, v in report.items() if not k.startswith("_"))
    assert total == 4
    assert report["qbsco.net"] == 2
    assert report["discourse.org"] == 1
    assert report["evcgroup.com"] == 1

    records, audit = read_jsonl(tmp_path / "out" / "url_endpoint" / "qbsco-net" / "url_validation.jsonl", "qbsco.net")
    assert len(records) == 2 and audit["skipped_foreign_target"] == 0


def test_split_reports_unattributed_without_dropping(tmp_path):
    src = tmp_path / "url_validation.jsonl"
    src.write_text(json.dumps({"state": "verified"}) + "\n", encoding="utf-8")
    report = split_legacy_jsonl(src, tmp_path / "out", "url_endpoint")
    assert report.get("_unattributed") == 1
    assert report["_files_total"] >= 1
    # The unattributed record is still on disk, just quarantined:
    quarantined = list((tmp_path / "out" / "url_endpoint" / "_unattributed").glob("*.jsonl"))
    assert len(quarantined) == 1
