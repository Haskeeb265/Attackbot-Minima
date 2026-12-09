"""P2-9 (E4): SSTI oracle — evaluation is the signal, echo is the negative.

Reference drop-in for ``techniques/ssti/interpret.py`` (the bug is at
``interpret.py:48``: it returns ``[]`` unless ``payload.get("reflected")``,
i.e. it only fires when the target ECHOED the raw canary — which is exactly
what a template engine that did NOT evaluate produces).

Problem being fixed (gap analysis E4), reproduced from the analysis:

    Response body                          reflected  transformed  candidates
    Hello, 49<ssti-mark>! (SSTI evaluated)   False       True          0   <- wrong
    Hello, {{7*7}}<ssti-mark>! (echo)        True        False         1   <- wrong
    Hello, 49! (evaluated, mark stripped)    False       False         0   <- right by accident

  So SSTI fires only on a target that echoes the raw canary — i.e. NOT SSTI
  — and never on the class it is named for. CATALOG_TRIAGE's "free win" is
  a negative win.

The corrected rule (also from the analysis):
  evaluation signal = mark present AND expression absent AND expected value
  present; full-canary echo = NOT SSTI; mark stripped = no lineage, none.

Also included:
  * ``CANARY_VARIANTS`` — multi-engine canaries (Jinja/Twig ``{{7*7}}``,
    FreeMarker/Velocity ``${7*7}``, ERB ``<%= 7*7 %>``) sharing one mark,
    so one probe round covers the common template families and the same
    interpreter classifies each.
  * ``downgrade_transformed_lead`` — the E11 pattern for the XSS siblings
    (xss_reflected/interpret.py:52): transformed-but-not-reflected should
    become a low-confidence lead, not silence. For SSTI that same branch
    means "not evaluated" and stays a non-event; the two techniques get
    opposite semantics from the same observation shape, which is why the
    helper lives here next to the oracle.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional

CANARY_MARK = "<ssti-mark>"


@dataclass(frozen=True)
class CanaryVariant:
    engine: str          # engine family the expression targets
    expr: str            # the template expression we send
    expected: str        # what a template engine evaluates it to
    canary: str          # expr + mark: the full probe payload


def _variant(engine: str, expr: str, expected: str) -> CanaryVariant:
    return CanaryVariant(engine=engine, expr=expr, expected=expected, canary=f"{expr}{CANARY_MARK}")


JINJA = _variant("jinja-twig", "{{7*7}}", "49")
FREEMARKER = _variant("freemarker-velocity", "${7*7}", "49")
ERB = _variant("erb", "<%= 7*7 %>", "49")

CANARY_VARIANTS = (JINJA, FREEMARKER, ERB)

# Kept for compatibility with techniques/ssti/probes.py:51 which hardcodes
# this single canary.
CANARY = JINJA.canary
CANARY_EXPR = JINJA.expr
EXPECTED_VALUE = JINJA.expected

# Outcomes
CANDIDATE = "candidate"   # evaluation signature present
ECHO = "echo"            # raw canary echoed verbatim: definitively NOT SSTI
NONE = "none"            # no evidence (mark stripped, or mangled-not-evaluated)


def find_reflection(body: str, canary: str, mark: str = CANARY_MARK) -> dict:
    """Reference of world/observe.find_reflection's semantics.

    ``reflected``: the full canary survived into the response verbatim.
    ``transformed``: the mark survived but the canary did not (something
    rewrote it). In the real tree call the real observe module; both agree
    on this contract.
    """
    body = body or ""
    reflected = canary in body
    transformed = (not reflected) and (mark in body)
    return {"reflected": reflected, "transformed": transformed}


def classify(body: str, variant: CanaryVariant = JINJA) -> str:
    """The corrected oracle.

    Order matters:
      1. full canary present  -> ECHO: the template engine did not evaluate
         the expression (an interpolating echo is not SSTI);
      2. mark absent          -> NONE: no evidence our payload shaped the
         response at all (e.g. evaluated AND mark stripped);
      3. expression still present (mangled but unevaluated, like
         ``7*7<ssti-mark>``) -> NONE;
      4. expected value present -> CANDIDATE: the only true evaluation
         signature: mark survived, expression rewritten, 49 computed.
    """
    body = body or ""
    if variant.canary in body:
        return ECHO
    if CANARY_MARK not in body:
        return NONE
    if variant.expr in body:
        return NONE
    if variant.expected in body:
        return CANDIDATE
    return NONE


def body_excerpt(body: str, around: str = CANARY_MARK, width: int = 48) -> str:
    body = body or ""
    idx = body.find(around)
    if idx < 0:
        return body[: width * 2]
    lo = max(0, idx - width // 2)
    hi = min(len(body), idx + width // 2 + len(around))
    return body[lo:hi]


def interpret(hypothesis: Any, observations: Iterable[Any]) -> list[dict]:
    """Drop-in shaped like techniques/ssti/interpret.py's interpret().

    ``observations``: iterable of dicts (or objects) each carrying the
    observation payload — at minimum ``body``; ``reflected``/``transformed``
    are used when present (as the engine's observe layer provides), else
    computed from the body. ``variant``/``canary_sent`` optional to match
    the probe arm that produced the observation.

    Returns candidates with proposal evidence class "semantic" (a computed
    value in the response is semantic evidence, not a reflection) — the
    verifier still has to confirm with an independent class (browser
    execution), per kernel/verdict.py.
    """
    candidates: list[dict] = []
    for obs in observations:
        payload = obs if isinstance(obs, Mapping) else {k: getattr(obs, k) for k in dir(obs) if not k.startswith("_") and not callable(getattr(obs, k))}
        body = str(payload.get("body") or "")
        variant = _variant_from_payload(payload)
        flags = payload.get("reflected"), payload.get("transformed")
        if flags[0] is None or flags[1] is None:
            computed = find_reflection(body, variant.canary)
            reflected, transformed = computed["reflected"], computed["transformed"]
        else:
            reflected, transformed = bool(flags[0]), bool(flags[1])

        outcome = classify(body, variant)
        if outcome == CANDIDATE:
            candidates.append(
                {
                    "kind": "ssti_evaluated",
                    "evidence_class": "semantic",  # proposal class; verifier must differ
                    "engine_hint": variant.engine,
                    "expr": variant.expr,
                    "expected": variant.expected,
                    "position": payload.get("position"),
                    "url": payload.get("url"),
                    "excerpt": body_excerpt(body),
                    "detail": (
                        "mark survived, expression rewritten, computed value "
                        f"{variant.expected!r} present — template evaluation"
                    ),
                }
            )
        # ECHO and NONE produce nothing. Echo is NOT a lead: an echo is the
        # signature of a NON-template path (or a template engine in a
        # non-evaluating mode); treating it as a lead is the old inversion.
    return candidates


def _variant_from_payload(payload: Mapping[str, Any]) -> CanaryVariant:
    sent = payload.get("canary_sent")
    if isinstance(sent, str):
        for variant in CANARY_VARIANTS:
            if variant.canary == sent or variant.expr == sent:
                return variant
    named = payload.get("engine_hint") or payload.get("variant")
    if isinstance(named, str):
        for variant in CANARY_VARIANTS:
            if variant.engine == named:
                return variant
    return JINJA


# ---------------------------------------------------------------------------
# E11 companion: transformed-but-not-reflected as a LEAD, not silence
# ---------------------------------------------------------------------------


def downgrade_transformed_lead(body: str, mark: str = CANARY_MARK) -> Optional[dict]:
    """For xss_reflected / xss_stored interpret: a surviving mark whose
    canary was rewritten is a mangled reflection — exploitable in some
    other context, so it must surface as a low-confidence lead instead of
    ``[]`` (the current behaviour at xss_reflected/interpret.py:52).

    For SSTI this exact branch is NOT a lead (rewritten-but-not-computed
    means not evaluated) — which is why classify() above returns NONE there
    and this helper is only for the XSS siblings.
    """
    body = body or ""
    if mark not in body:
        return None
    flags = find_reflection(body, canary=_any_canary(body), mark=mark)
    if flags["reflected"]:
        return None  # full echo is plain reflection; the reflected path already handles it
    if flags["transformed"]:
        return {
            "kind": "reflection_mangled",
            "evidence_class": "reflection",
            "confidence": "low",
            "excerpt": body_excerpt(body, around=mark),
            "detail": "canary rewritten but mark survived — reflection through a filter; lead, not silence",
        }
    return None


def _any_canary(body: str) -> str:
    """Best-effort canary for the lead helper when variant is unknown."""
    for variant in CANARY_VARIANTS:
        if variant.expr in body:
            return variant.canary
    return CANARY_VARIANTS[0].canary
