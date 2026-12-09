"""P1-6 (E2): per-technique host budgets; DEFER is never confused with refusal.

Reference drop-in for the scheduler/driver budget seam
(``scheduler/driver.py:369`` iterates ``registry.all()`` sorted by name; the
defaults disagree: ``run_engine.Profile.host_budget = 50`` vs
``platform/dispatch.DispatchPolicy.host_budget = 20``; nothing scales the
budget to the technique count).

Problem being fixed (gap analysis E2):
  On the qbsco run, SSTI (alphabetically first) consumed the entire host
  budget with its canaries: 20 ALLOW, 140 DEFER "host budget exhausted for
  qbsco.net". Every later technique — including all of xss_dom and
  xss_reflected — was starved. The run reported "600 probes, no findings"
  while 80 arms were never executed. Also (E10) the report printed
  ``probes_refused = 140`` for what were budget DEFERs, not policy refusals:
  an operator cannot tell "tested and negative" from "starved".

Contract implemented here:
  * ``TechniqueShareLedger`` — the per-host budget is divided evenly across
    the ARMED techniques (ceil), so 10 techniques on a budget of 20 get 2
    probes each on that host. The alphabetically first technique can spend
    its share and nothing more while others still have theirs.
  * Unspent shares roll over: after every technique has been through the
    surface list once, ``open_rollover()`` releases the remaining host
    budget as a common pool that any technique may draw from (second pass
    in the driver loop — see README for the two-line wiring).
  * Every DEFER carries a reason that names the mechanism
    (``technique_share_exhausted`` vs ``host_budget_exhausted``), and
    ``classify_receipts`` turns the gate ledger into an honest split:
    allowed / deferred_budget / deferred_technique_share / refused_scope /
    refused_policy.
  * ``resolve_host_budget`` unifies the two disagreeing defaults: the
    stricter (lower) value governs and the disagreement is returned as a
    loud warning instead of silently disagreeing with itself.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Iterable, Mapping, Optional

ALLOW = "ALLOW"
DEFER = "DEFER"

REASON_HOST_BUDGET = "host_budget_exhausted"
REASON_TECHNIQUE_SHARE = "technique_share_exhausted"


@dataclass(frozen=True)
class Decision:
    decision: str  # ALLOW | DEFER
    reason: Optional[str] = None

    @property
    def allowed(self) -> bool:
        return self.decision == ALLOW


class TechniqueShareLedger:
    """Fair division of a per-host budget across armed techniques."""

    def __init__(self, host_budget: int, techniques: Iterable[str]):
        if host_budget < 0:
            raise ValueError("host_budget must be >= 0")
        self.host_budget = host_budget
        self.techniques = tuple(dict.fromkeys(techniques))  # order-stable dedupe
        if not self.techniques:
            self.share = 0
        else:
            self.share = math.ceil(host_budget / len(self.techniques))
        # host -> {"total": n, "per_tech": {tech: n}, "rollover": bool}
        self._state: dict[str, dict] = {}

    def _host(self, host: str) -> dict:
        return self._state.setdefault(
            host, {"total": 0, "per_tech": {t: 0 for t in self.techniques}, "rollover": False}
        )

    def request(self, host: str, technique: str) -> Decision:
        st = self._host(host)
        if technique not in st["per_tech"]:
            st["per_tech"][technique] = 0
        if st["total"] >= self.host_budget:
            return Decision(DEFER, f"{REASON_HOST_BUDGET} for {host}")
        spent = st["per_tech"][technique]
        if not st["rollover"] and spent >= self.share and self.share > 0:
            return Decision(DEFER, f"{REASON_TECHNIQUE_SHARE} for {technique} on {host}")
        # Spend.
        st["per_tech"][technique] = spent + 1
        st["total"] += 1
        return Decision(ALLOW)

    def open_rollover(self, host: str) -> bool:
        """Release unspent shares of finished techniques as a common pool.

        Returns True when a pool actually remains. The driver calls this
        once per host after the first technique-major pass, then retries
        the DEFER-red technique/share probes once.
        """
        st = self._host(host)
        st["rollover"] = True
        return st["total"] < self.host_budget

    def counts(self) -> dict:
        return {
            host: {
                "total": st["total"],
                "per_technique": dict(st["per_tech"]),
                "remaining": self.host_budget - st["total"],
            }
            for host, st in self._state.items()
        }


# ---------------------------------------------------------------------------
# Unifying the two disagreeing defaults
# ---------------------------------------------------------------------------


def resolve_host_budget(
    cli: Optional[int] = None,
    profile: Optional[int] = None,
    dispatch: Optional[int] = None,
) -> tuple[int, list[str]]:
    """One host budget, chosen loudly.

    Precedence: explicit CLI value; otherwise the STRICTER (lower) of the
    profile/dispatch defaults governs, because that is what the dispatcher
    would actually enforce — while the other number would keep lying in
    reports. Disagreement is returned as warnings for the run log.
    """
    warnings: list[str] = []
    if cli is not None:
        if cli < 0:
            raise ValueError("host budget cannot be negative")
        if profile is not None and dispatch is not None and profile != dispatch:
            warnings.append(
                f"profile.host_budget={profile} and DispatchPolicy.host_budget={dispatch} "
                f"disagree; CLI value {cli} governs for this run — delete one default"
            )
        return cli, warnings
    values = {name: v for name, v in (("profile", profile), ("dispatch", dispatch)) if v is not None}
    if not values:
        return 20, []
    if len(values) > 1 and len(set(values.values())) > 1:
        warnings.append(
            "profile.host_budget and DispatchPolicy.host_budget disagree ("
            + ", ".join(f"{k}={v}" for k, v in values.items())
            + "); the stricter value governs. Unify the defaults — see the E2 fix."
        )
    return min(values.values()), warnings


# ---------------------------------------------------------------------------
# E10: honest reporting — DEFER is not refusal
# ---------------------------------------------------------------------------


def classify_receipts(receipts: Iterable[Mapping[str, str]]) -> dict:
    """Split a gate receipt ledger into mechanisms, for the run report.

    Receipts are {decision, reason} dicts (the append-only world log rows).
    The old report collapsed everything into ``probes_refused``, so
    "starved by budget" and "refused by policy" were indistinguishable.
    """
    out = {
        "allowed": 0,
        "deferred_budget": 0,
        "deferred_technique_share": 0,
        "refused_scope": 0,
        "refused_policy": 0,
        "unknown": 0,
    }
    for receipt in receipts:
        decision = (receipt.get("decision") or "").upper()
        reason = (receipt.get("reason") or "").lower()
        if decision == ALLOW:
            out["allowed"] += 1
        elif decision == DEFER:
            if REASON_TECHNIQUE_SHARE.split("_")[0] in reason and "share" in reason:
                out["deferred_technique_share"] += 1
            elif "budget" in reason or "exhausted" in reason:
                out["deferred_budget"] += 1
            else:
                out["unknown"] += 1
        elif decision in ("REFUSE", "REFUSED", "DENY", "DENIED"):
            if "scope" in reason or "out of scope" in reason:
                out["refused_scope"] += 1
            else:
                out["refused_policy"] += 1
        else:
            out["unknown"] += 1
    return out


def summarize_budget_report(ledger: TechniqueShareLedger, receipts: Iterable[Mapping[str, str]]) -> dict:
    """The block the run report should print for every host."""
    return {
        "host_budgets": ledger.counts(),
        "shares": {"per_technique": ledger.share, "techniques": list(ledger.techniques)},
        "receipts": classify_receipts(receipts),
    }
