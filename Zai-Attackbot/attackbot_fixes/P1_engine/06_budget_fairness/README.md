# P1-6 (E2): per-technique host budgets; DEFER is never a refusal

## The gap

`scheduler/driver.py:369` iterates `registry.all()` (sorted by name) technique-major. SSTI went first and
consumed the host budget: 20 ALLOW, 140 DEFER `"host budget exhausted for qbsco.net"` — every later
technique (all of `xss_dom`, `xss_reflected`) starved while the run reported "600 probes". Defaults also
disagree: `run_engine.Profile.host_budget = 50` vs `platform/dispatch.DispatchPolicy.host_budget = 20`,
and nothing scales the budget to the technique count. On top (E10), the report printed one
`probes_refused = 140` number for what were budget defers.

## What this patch provides

`budget.py` (per your chosen design: **per-technique share with rollover**):

- `TechniqueShareLedger(host_budget, techniques)` — the host budget divides evenly across the ARMED
  techniques (`ceil`), so SSTI gets 2 probes on a 20-budget with 10 techniques, not 20. Defers carry the
  mechanism in the reason: `technique_share_exhausted` vs `host_budget_exhausted`.
- `open_rollover(host)` — unspent shares roll into a common pool **after** every technique has been through
  the surface list once; then any technique may draw from the remainder. Per-host, no cross-host leakage.
- `resolve_host_budget(cli, profile, dispatch)` — unifies the 50-vs-20 defaults: the stricter value
  governs and the disagreement is returned as a loud warning ("delete one default").
- `classify_receipts(receipts)` — the honest report split: `allowed / deferred_budget /
  deferred_technique_share / refused_scope / refused_policy`. "Starved" is never reported as "refused".

## Integration into the real tree

1. In `driver.py:369`'s loop: build `ledger = TechniqueShareLedger(effective_budget, [t.name for t in armed])`
   per host (or one ledger, keyed by host — the API already is). Every gate decision routes through
   `ledger.request(host, technique)`; a `DEFER` reason goes into the receipt ledger as-is.
2. After the first technique-major pass, for each host with remaining budget call `open_rollover(host)` and
   re-run the deferred probes once (second pass). This is a ~10-line change around the existing loop.
3. `run_engine.py` startup — call `resolve_host_budget(cli, profile, dispatch)`, print warnings, and use the
   returned value for BOTH the profile and the dispatcher policy so reports stop disagreeing with traffic.
4. Reporting — replace `probes_refused` with `classify_receipts(world_log_rows)` in `report.json` and the
   printed summary; `coverage` gains `not executed: deferred (budget)` markers so "tested and negative" is
   distinguishable from "starved".

## Tests

```
python3 -m pytest P1_engine/06_budget_fairness -q
```

Key regressions: `test_ssti_cannot_starve_the_others` (the exact qbsco arithmetic: budget 20, 10
techniques, SSTI first), `test_unspent_shares_roll_over_to_the_common_pool`,
`test_classify_receipts_splits_the_qbsco_shape`.

## Acceptance mapping

- PLAN.md acceptance check 6 (budget divided per technique, DEFER reported separately from refused).
