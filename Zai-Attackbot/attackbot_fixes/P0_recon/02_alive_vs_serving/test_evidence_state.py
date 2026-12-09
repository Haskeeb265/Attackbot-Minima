"""P0-2 (R3) tests: the qbsco 523 regression, verbatim from the gap analysis."""

import evidence_state as es


def _props(**kw):
    base = {"alive": False, "validation_state": None, "http_status": None, "serving": None}
    base.update(kw)
    return base


def test_qbsco_523_node_is_never_actively_verified():
    """The exact measured node from the gap analysis.

    Old behaviour: evidence_state=actively_verified, band=high, score 85,
    audit "live URL validation (this run)".
    """
    props = _props(alive=True, validation_state="errored", http_status=523, serving=False)
    state, band, audit = es.evidence_state(props, validated_this_run=True)
    assert state == "needs_review"
    assert band == "low"
    assert "server error" in audit and "523" in audit
    assert not es.must_not_be_high_band(props, band)  # guard is consistent


def test_serving_200_is_actively_verified_high():
    props = _props(alive=True, validation_state="verified", http_status=200, serving=True)
    state, band, _ = es.evidence_state(props, validated_this_run=True)
    assert (state, band) == ("actively_verified", "high")


def test_redirect_is_serving_and_verified():
    props = _props(validation_state="redirected", http_status=301, serving=True)
    state, band, _ = es.evidence_state(props, validated_this_run=True)
    assert (state, band) == ("actively_verified", "high")


def test_403_is_needs_review_not_verified():
    props = _props(alive=True, validation_state="protected", http_status=403, serving=False)
    state, band, audit = es.evidence_state(props, validated_this_run=True)
    assert state == "needs_review" and band == "medium"
    assert "gated" in audit


def test_no_answer_is_dead():
    props = _props(alive=False, validation_state=None, http_status=None)
    state, band, _ = es.evidence_state(props, validated_this_run=True)
    assert (state, band) == ("dead", "none")


def test_archive_only_is_historical():
    props = _props()
    state, band, audit = es.evidence_state(props, validated_this_run=False, historical=True)
    assert (state, band) == ("historical", "low")
    assert "archive" in audit


def test_alive_is_never_consulted():
    """Even with serving flags absent, alive=True alone must not flip state."""
    props = _props(alive=True)  # answered, but state unknown -> not serving
    assert es.is_serving(props) is False
    state, _, _ = es.evidence_state(props, validated_this_run=True)
    assert state != "actively_verified"


def test_score_bonus_no_longer_awards_85_for_a_523():
    props = _props(alive=True, validation_state="errored", http_status=523)
    score, state, band, _ = es.score_node(props, base_score=45, validated_this_run=True)
    assert state == "needs_review" and band == "low"
    assert score == 45  # low band contributes nothing


def test_score_bonus_still_rewards_real_serving_urls():
    props = _props(validation_state="verified", http_status=200)
    score, state, band, _ = es.score_node(props, base_score=45, validated_this_run=True)
    assert (state, band) == ("actively_verified", "high")
    assert score == 85


def test_regression_table_from_analysis_document():
    """The regression the gap analysis asks for, as data."""
    case = es.QBSO_523_NODE
    state, band = es.evidence_state(case["props"], validated_this_run=True)[:2]
    assert (state, band) == es.EXPECTED_FOR_QBSO_523
    assert state != "actively_verified"
