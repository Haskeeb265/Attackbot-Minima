"""P1-6 (E2) tests: shares, rollover, honest refusal split, default unification."""

import pytest

from budget import (
    ALLOW,
    DEFER,
    TechniqueShareLedger,
    classify_receipts,
    resolve_host_budget,
    summarize_budget_report,
)


def _ten_techniques():
    return [
        "ssti", "xss_dom", "xss_reflected", "xss_stored", "sqli_blind_time",
        "command_injection", "oob_fetch", "idor_differential",
        "generic_differential", "xxe",
    ]


# ---------------------------------------------------------------------------
# The measured failure: SSTI starving nine other techniques
# ---------------------------------------------------------------------------

def test_ssti_cannot_starve_the_others():
    """The exact qbsco scenario: budget 20, 10 techniques, SSTI runs first."""
    ledger = TechniqueShareLedger(host_budget=20, techniques=_ten_techniques())
    assert ledger.share == 2  # ceil(20 / 10)

    # SSTI goes first and tries to spend everything (its canaries per
    # surface, 20 surfaces x 3 probes in the real run):
    results = [ledger.request("qbsco.net", "ssti") for _ in range(20)]
    allowed = sum(1 for d in results if d.allowed)
    assert allowed == 2  # its share, not the whole host budget

    # And the defers name the mechanism:
    assert results[2].decision == DEFER
    assert "technique_share_exhausted" in results[2].reason

    # Every other technique still gets its probes:
    for tech in _ten_techniques()[1:]:
        d1 = ledger.request("qbsco.net", tech)
        d2 = ledger.request("qbsco.net", tech)
        d3 = ledger.request("qbsco.net", tech)
        assert (d1.allowed, d2.allowed, d3.allowed) == (True, True, False), tech


def test_host_budget_is_never_exceeded():
    ledger = TechniqueShareLedger(host_budget=3, techniques=["a", "b", "c"])
    decisions = []
    for _ in range(9):
        for tech in ("a", "b", "c"):
            decisions.append(ledger.request("host.example", tech))
    assert sum(1 for d in decisions if d.allowed) == 3
    # Every defer names its mechanism (share or host budget), never silence:
    assert all(d.reason for d in decisions if not d.allowed)
    assert any("host_budget_exhausted" in d.reason for d in decisions if not d.allowed)


def test_unspent_shares_roll_over_to_the_common_pool():
    ledger = TechniqueShareLedger(host_budget=20, techniques=_ten_techniques())
    # Only SSTI and xss_reflected actually make requests (8 techniques are
    # unarmed on this surface class). Their shares alone cap them at 2+2.
    for _ in range(4):
        ledger.request("t.example", "ssti")
    for _ in range(4):
        ledger.request("t.example", "xss_reflected")
    st = ledger.counts()["t.example"]
    assert st["total"] == 4 and st["remaining"] == 16

    # First pass is over; the driver opens the rollover pool:
    assert ledger.open_rollover("t.example") is True
    # Now either technique may spend what the eight unarmed ones left:
    spent = sum(1 for _ in range(16) if ledger.request("t.example", "ssti").allowed)
    assert spent == 16
    assert ledger.request("t.example", "ssti").allowed is False  # host budget hit


def test_rollover_is_per_host():
    ledger = TechniqueShareLedger(host_budget=4, techniques=["a", "b"])
    ledger.open_rollover("one.example")
    # Opening rollover on one host must not open it on another:
    assert ledger.request("two.example", "a").allowed
    assert ledger.request("two.example", "a").allowed
    d = ledger.request("two.example", "a")  # share (2) exhausted in phase 1
    assert d.allowed is False and "technique_share" in d.reason
    # Only after opening rollover on THIS host can the pool be spent:
    ledger.open_rollover("two.example")
    assert ledger.request("two.example", "a").allowed
    assert ledger.request("two.example", "b").allowed
    assert ledger.request("two.example", "a").allowed is False  # 4/4 spent


def test_counts_expose_the_plan():
    ledger = TechniqueShareLedger(host_budget=20, techniques=_ten_techniques())
    for _ in range(2):
        ledger.request("qbsco.net", "ssti")
    st = ledger.counts()["qbsco.net"]
    assert st["total"] == 2 and st["remaining"] == 18
    assert st["per_technique"]["ssti"] == 2


# ---------------------------------------------------------------------------
# Default unification (50 vs 20)
# ---------------------------------------------------------------------------

def test_disagreeing_defaults_govern_strictly_and_warn():
    value, warnings = resolve_host_budget(profile=50, dispatch=20)
    assert value == 20  # what the dispatcher would actually enforce
    assert len(warnings) == 1 and "disagree" in warnings[0]


def test_cli_overrides_and_still_warns_about_disagreement():
    value, warnings = resolve_host_budget(cli=60, profile=50, dispatch=20)
    assert value == 60 and len(warnings) == 1


def test_agreeing_defaults_are_silent():
    value, warnings = resolve_host_budget(profile=20, dispatch=20)
    assert value == 20 and warnings == []


# ---------------------------------------------------------------------------
# E10: DEFER is not refusal
# ---------------------------------------------------------------------------

def test_classify_receipts_splits_the_qbsco_shape():
    receipts = (
        [{"decision": "ALLOW", "reason": "policy gate passed"} for _ in range(20)]
        + [{"decision": "DEFER", "reason": "host budget exhausted for qbsco.net"} for _ in range(140)]
        + [{"decision": "DEFER", "reason": "technique share exhausted for xss_dom on qbsco.net"} for _ in range(12)]
        + [{"decision": "REFUSE", "reason": "url out of scope"} for _ in range(3)]
        + [{"decision": "REFUSE", "reason": "score floor not met"} for _ in range(2)]
    )
    split = classify_receipts(receipts)
    assert split["allowed"] == 20
    assert split["deferred_budget"] == 140
    assert split["deferred_technique_share"] == 12
    assert split["refused_scope"] == 3
    assert split["refused_policy"] == 2
    # The old single number "probes_refused = 157" is gone:
    assert split["deferred_budget"] + split["deferred_technique_share"] != split["refused_scope"] + split["refused_policy"]


def test_summarize_budget_report_includes_both_ledgers():
    ledger = TechniqueShareLedger(host_budget=2, techniques=["a", "b"])
    ledger.request("h", "a")  # the ledger knows host "h" only via use
    receipts = [
        {"decision": "ALLOW", "reason": "ok"},
        {"decision": "DEFER", "reason": "host budget exhausted for h"},
    ]
    report = summarize_budget_report(ledger, receipts)
    assert report["shares"]["per_technique"] == 1
    assert report["receipts"]["deferred_budget"] == 1
    assert "h" in report["host_budgets"]
