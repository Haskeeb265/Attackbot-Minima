"""P2-9 (E4) tests: the three-response regression table, verbatim."""

from ssti_oracle import (
    CANARY,
    CANARY_MARK,
    ECHO,
    CANDIDATE,
    NONE,
    CANARY_VARIANTS,
    classify,
    downgrade_transformed_lead,
    find_reflection,
    interpret,
)


# ---------------------------------------------------------------------------
# THE acceptance table from the gap analysis (E4), reproduced exactly
# ---------------------------------------------------------------------------

TABLE = [
    # (body, reflected, transformed, candidates)
    ("Hello, 49<ssti-mark>! (SSTI evaluated)", False, True, 1),
    ("Hello, {{7*7}}<ssti-mark>! (echo, no SSTI)", True, False, 0),
    ("Hello, 49! (evaluated, mark stripped)", False, False, 0),
]


def test_the_three_response_table():
    for body, want_reflected, want_transformed, want_candidates in TABLE:
        flags = find_reflection(body, CANARY)
        assert flags["reflected"] is want_reflected, body
        assert flags["transformed"] is want_transformed, body
        n = len(interpret({}, [{"body": body}]))
        assert n == want_candidates, f"{body!r}: expected {want_candidates} candidates, got {n}"


def test_evaluated_expression_is_a_candidate():
    assert classify("Hello, 49<ssti-mark>!") == CANDIDATE
    cands = interpret({}, [{"body": "Hello, 49<ssti-mark>!", "url": "https://t.example/render?tpl=x"}])
    assert len(cands) == 1
    assert cands[0]["kind"] == "ssti_evaluated"
    assert cands[0]["evidence_class"] == "semantic"  # proposal class


def test_literal_echo_is_not_ssti():
    assert classify("Hello, {{7*7}}<ssti-mark>!") == ECHO
    assert interpret({}, [{"body": "Hello, {{7*7}}<ssti-mark>!"}]) == []


def test_mark_stripped_is_none():
    assert classify("Hello, 49!") == NONE
    assert classify("") == NONE


# ---------------------------------------------------------------------------
# Edge cases the table does not spell out
# ---------------------------------------------------------------------------

def test_mangled_but_unevaluated_expression_is_none():
    # Braces stripped but nothing computed: the engine did NOT evaluate.
    assert classify("Hello, 7*7<ssti-mark>!") == NONE


def test_mark_present_without_49_and_without_expr_is_none():
    # e.g. output filtering ate the expression entirely.
    assert classify("Hello, <ssti-mark>!") == NONE


def test_page_that_contains_49_by_chance_is_none_without_the_mark():
    assert classify("Order total: 49 USD") == NONE


def test_multi_engine_variants_classify_their_own_evaluation():
    freemarker = CANARY_VARIANTS[1]
    assert classify("Value: 49<ssti-mark>!", freemarker) == CANDIDATE
    assert classify(f"Value: {freemarker.canary}!", freemarker) == ECHO


def test_interpret_uses_observation_flags_when_provided():
    # The real observe layer already computed reflected/transformed:
    obs = {"body": "Hello, 49<ssti-mark>!", "reflected": False, "transformed": True}
    assert len(interpret({}, [obs])) == 1


def test_interpret_reports_engine_hint_and_excerpt():
    cands = interpret({}, [{"body": "Rendered: 49<ssti-mark>!", "canary_sent": "{{7*7}}<ssti-mark>"}])
    assert cands[0]["engine_hint"] == "jinja-twig"
    assert "49" in cands[0]["excerpt"] and CANARY_MARK in cands[0]["excerpt"]


# ---------------------------------------------------------------------------
# E11 companion: transformed reflection becomes a lead, not silence
# ---------------------------------------------------------------------------

def test_xss_mangled_reflection_becomes_a_low_confidence_lead():
    # The mark survived, the canary was rewritten by a filter:
    lead = downgrade_transformed_lead("Hello, &lt;svg&gt;<ssti-mark>!")
    assert lead is not None
    assert lead["kind"] == "reflection_mangled"
    assert lead["confidence"] == "low"
    assert lead["evidence_class"] == "reflection"


def test_full_echo_is_not_a_lead():
    assert downgrade_transformed_lead("Hello, {{7*7}}<ssti-mark>!") is None


def test_mark_absent_is_not_a_lead():
    assert downgrade_transformed_lead("Hello, world") is None


def test_ssti_and_xss_disagree_on_the_same_observation_shape():
    """The same flags mean opposite things for the two techniques — the
    point where the old shared code inverted SSTI while silencing XSS."""
    body_mangled = "Hello, 7*7<ssti-mark>!"
    assert classify(body_mangled) == NONE          # SSTI: not evaluated
    assert downgrade_transformed_lead(body_mangled) is not None  # XSS: mangled echo, lead
