"""P0-1 (R2) tests: native validation, classification, loud-fail contract."""

from native_validate import (
    DEAD,
    ERRORED,
    FetchResult,
    PROTECTED,
    REDIRECTED,
    VERIFIED,
    ValidatorUnavailable,
    apply_to_graph,
    classify_response,
    is_serving,
    pick_backend,
    run_validation,
    validate_url,
)


# ---------------------------------------------------------------------------
# Classification: the qbsco 523 case must never be "serving"
# ---------------------------------------------------------------------------

def test_523_is_errored_not_serving():
    assert classify_response(523) == ERRORED
    assert not is_serving(ERRORED)


def test_2xx_and_3xx_are_serving():
    assert classify_response(200) == VERIFIED and is_serving(VERIFIED)
    assert classify_response(204) == VERIFIED
    assert classify_response(301) == REDIRECTED and is_serving(REDIRECTED)


def test_4xx_is_protected_not_serving():
    assert classify_response(401) == PROTECTED
    assert classify_response(403) == PROTECTED
    assert not is_serving(PROTECTED)


def test_transport_failure_is_dead():
    assert classify_response(None, error="ConnectError 10061") == DEAD


def test_native_validator_uses_serving_not_alive():
    # The old code: verified = bool(alive). Here the record carries
    # serving=False for a 523 answer regardless of any alive flag upstream.
    rec = validate_url("https://qbsco.net/", fetch=lambda url: FetchResult(url, status=523))
    assert rec.state == ERRORED
    assert rec.serving is False


# ---------------------------------------------------------------------------
# run_validation: loud-fail contract
# ---------------------------------------------------------------------------

def _ok_fetch(url):
    return FetchResult(url, status=200, body="<html>ok</html>", final_url=url, elapsed=0.1)


def test_unavailable_validator_fails_loudly_and_preserves_state():
    def broken_fetch(url):
        raise ValidatorUnavailable("native transport has no httpx and no session")

    report = run_validation(["https://a.example/", "https://b.example/"], broken_fetch, backend="native")
    assert report.ok is False
    assert report.measured == 0
    assert report.fatal and report.fatal.startswith("validator_unavailable")
    # THE R2 acceptance: the caller must be able to tell "tool missing" from
    # "all dead", and must not reclassify the unmeasured remainder.
    assert report.preserve_state is True
    assert report.records == []


def test_no_backend_at_all_fails_loudly():
    report = run_validation(["https://a.example/"], fetch=_ok_fetch, backend=None)
    assert report.ok is False and report.preserve_state is True
    assert "no backend" in report.fatal


def test_normal_run_measures_everything_and_is_ok():
    urls = ["https://a.example/1", "https://a.example/2", "https://a.example/3"]
    report = run_validation(urls, _ok_fetch, backend="native")
    assert report.ok is True
    assert report.measured == 3
    assert report.preserve_state is False
    assert {r.state for r in report.records} == {VERIFIED}


def test_dead_urls_are_measurements_not_failures():
    def dead_fetch(url):
        return FetchResult(url, status=None, error="timeout")

    report = run_validation(["https://a.example/"], dead_fetch, backend="native")
    assert report.ok is True and report.measured == 1
    assert report.records[0].state == DEAD


# ---------------------------------------------------------------------------
# Backend selection: Docker optional, native floor
# ---------------------------------------------------------------------------

def test_docker_preferred_when_available():
    assert pick_backend(docker_available=True) == "docker"


def test_native_used_when_docker_image_missing():
    assert pick_backend(docker_available=False) == "native"


def test_both_missing_is_none_and_caller_must_fail_loudly():
    assert pick_backend(docker_available=False, native_available=False) is None


# ---------------------------------------------------------------------------
# graph consumer: unmeasured URLs keep their state
# ---------------------------------------------------------------------------

def test_apply_to_graph_never_reclassifies_unmeasured():
    measured = {"https://a.example/": validate_url("https://a.example/", _ok_fetch)}
    out = apply_to_graph(measured, node_state=lambda url: "historical")
    assert out == {"https://a.example/": "actively_verified"}


def test_apply_to_graph_523_never_becomes_actively_verified():
    rec = validate_url("https://qbsco.net/", fetch=lambda u: FetchResult(u, status=523))
    out = apply_to_graph({"https://qbsco.net/": rec}, node_state=lambda url: "historical")
    assert out["https://qbsco.net/"] == "needs_review"
