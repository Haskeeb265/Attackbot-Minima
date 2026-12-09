"""P0-2 (R3): "alive" must never mean "actively verified".

Reference drop-in for the evidence-state computation in
``service/recon_pipeline/pipelines/graph_normalize/score.py`` (the bug sits
at ``score.py:367``: ``verified = bool(node.props.get("alive")) and
CATEGORY_ACTIVE in categories``).

Problem being fixed (gap analysis R3):
  The validate stage sets ``alive`` whenever *any* server answered — including
  523s. A qbsco.net node with ``validation_state:"errored"``,
  ``http_status:523``, ``serving:false`` ended up ``evidence_state:
  "actively_verified"``, band ``high``, score 85, audit "live URL validation
  (this run)". The engine's evidence filter (E12) trusts exactly this field,
  so broken endpoints became the run's only "verified" surface.

Rule implemented here:
  ``merge.py:854`` already defines ``serving = state in {"verified",
  "redirected"}``. Evidence scoring must key on ``serving`` — never on
  ``alive`` — and an answered-but-broken endpoint is ``needs_review`` (or
  ``dead`` when there was no answer), with an audit string that says so.
"""

from __future__ import annotations

from typing import Any, Mapping, Optional

VERIFIED = "verified"
REDIRECTED = "redirected"
PROTECTED = "protected"
ERRORED = "errored"
DEAD = "dead"

SERVING_STATES = frozenset({VERIFIED, REDIRECTED})

EVIDENCE_ACTIVELY_VERIFIED = "actively_verified"
EVIDENCE_NEEDS_REVIEW = "needs_review"
EVIDENCE_DEAD = "dead"
EVIDENCE_HISTORICAL = "historical"


def is_serving(props: Mapping[str, Any]) -> bool:
    """The only acceptable source of truth for "this URL serves content".

    Precedence:
      1. explicit ``validation_state``/``state`` in {"verified","redirected"}
      2. an explicit ``serving`` boolean
      3. False

    ``alive`` is deliberately NEVER consulted here: it means "something
    answered on that port", which a 523 also does.
    """
    state = props.get("validation_state") or props.get("state")
    if state is not None:
        return state in SERVING_STATES
    serving = props.get("serving")
    if serving is not None:
        return bool(serving)
    return False


def evidence_state(
    props: Mapping[str, Any],
    *,
    validated_this_run: bool,
    historical: bool = False,
) -> tuple[str, str, str]:
    """Return ``(evidence_state, band, audit)`` for a URL node.

    ``props`` is the node's property bag (``node.props``): expected keys are
    ``validation_state`` (or ``state``), ``http_status``, ``serving``.
    ``alive`` is ignored on purpose — see module docstring.
    """
    if validated_this_run:
        if is_serving(props):
            return (
                EVIDENCE_ACTIVELY_VERIFIED,
                "high",
                "live URL validation (this run): serving response",
            )
        state = props.get("validation_state") or props.get("state") or ""
        status = props.get("http_status")
        if state == DEAD or not _answered(props):
            return (EVIDENCE_DEAD, "none", "live URL validation (this run): no answer")
        if state == ERRORED:
            return (
                EVIDENCE_NEEDS_REVIEW,
                "low",
                f"live URL validation (this run): server error (HTTP {status})",
            )
        if state == PROTECTED:
            return (
                EVIDENCE_NEEDS_REVIEW,
                "medium",
                f"live URL validation (this run): gated response (HTTP {status})",
            )
        return (EVIDENCE_NEEDS_REVIEW, "low", "live URL validation (this run): non-serving response")

    if historical:
        return (EVIDENCE_HISTORICAL, "low", "archive observation only, not validated this run")
    # Not touched this run, not archive-only: leave the caller to carry the
    # previous state over; signal that explicitly.
    return (EVIDENCE_NEEDS_REVIEW, "low", "not validated this run")


def _answered(props: Mapping[str, Any]) -> bool:
    """Did any server answer at all (even with garbage)?"""
    status = props.get("http_status")
    if status is not None:
        return True
    state = props.get("validation_state") or props.get("state")
    return state not in (None, "", DEAD)


def band_to_score_bonus(band: str) -> int:
    """Deterministic band -> score contribution, to replace the old 85.

    The old code awarded score 85 to anything ``alive``. Keep the bonus for
    genuinely serving endpoints and refuse it for everything else, so the
    engine's trust in ``band``/score is not silently inflated.
    """
    return {"high": 40, "medium": 10, "low": 0, "none": -10}.get(band, 0)


def score_node(props: Mapping[str, Any], base_score: int, *, validated_this_run: bool, historical: bool = False) -> tuple[int, str, str, str]:
    """Convenience wrapper returning (score, evidence_state, band, audit)."""
    state, band, audit = evidence_state(
        props, validated_this_run=validated_this_run, historical=historical
    )
    return (max(0, base_score + band_to_score_bonus(band)), state, band, audit)


def must_not_be_high_band(props: Mapping[str, Any], band: str) -> bool:
    """Guard for tests and CI: a non-serving node can never land in high band."""
    return (not is_serving(props)) and band == "high"


# The one regression that matters, kept as data so the real repo can lift it
# straight into tests/recon/test_score.py.
QBSO_523_NODE = {
    "url": "https://qbsco.net/some/path",
    "props": {
        "alive": True,  # the trap: something answered
        "validation_state": "errored",
        "http_status": 523,
        "serving": False,
    },
    "validated_this_run": True,
    "historical": False,
}

EXPECTED_FOR_QBSO_523 = (EVIDENCE_NEEDS_REVIEW, "low")
