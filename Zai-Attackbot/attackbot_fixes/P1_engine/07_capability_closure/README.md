# P1-7 (E3): capability closure ON by default — measure, don't assume

## The gap

`seed/from_graph.py` supplies only `public_param` (plus a name-guessed `can_influence_remote_fetch` for
URL-shaped names). The elicitation layer exists (`elicit/`, elicitors for all five facts) but runs only with
`--elicit` (`run_engine.py:813`, `driver.py:342`), and the two-gate prober is a separate binary
(`run_twogate.py`). A default graph-seeded run arms exactly **3 of 10 techniques**; SQLi, command injection,
SSRF, XXE, IDOR, stored XSS and generic differential are structurally unreachable.

## What this patch provides

`closure.py`:

- `resolve_elicit_policy(...)` — the polarity flip: closure is **ON by default for graph-seeded runs**;
  the CLI can only turn it off (`--no-elicit`). Manual seeds skip closure (their capabilities are
  declared, not guessed).
- `should_elicit(surface)` — a `public_param` surface with unmeasured facts gets measured before
  techniques arm; fully measured surfaces are never re-measured.
- Reference elicitors, pure behind an injected transport (`TransportResponse`): `measure_reflection`
  (canary echo), `measure_timing` (two baselines vs param-bearing request; delayed only on a 3x AND +0.5s
  margin — conservative, because the claim arms two techniques), `measure_storage` (marker round-trip).
- `auto_elicit` / `apply_measurements` / `armable_techniques` — orchestration plus the
  capability→technique arming map for the current 10-technique corpus.
- **Acceptance**: measured reflection + timing on a `public_param` surface arms 5 techniques
  (`xss_reflected`, `xss_dom`, `ssti`, `sqli_blind_time`, `command_injection`) — more than 3.

## Integration into the real tree

1. `run_engine.py:813` — invert the flag polarity per `resolve_elicit_policy`; `driver.py:342` runs the
   elicitors for every graph-seeded surface that `should_elicit` accepts, **through the dispatcher** so
   elicitor traffic is gate-checked and budgeted (the R7 lesson again).
2. `seed/from_graph.py` — after building surfaces, call `auto_elicit`; attach the measured capabilities to
   the Surface (the `capabilities` set — which is also what fixes E5's XXE arming, see patch 10).
3. Two-gate wiring: either fold `run_twogate.py`'s differential routines into `run_engine.py` as a
   subcommand or retire the split — the closure-on default makes the gap between them visible immediately.
4. Report the measured capabilities per surface in `coverage` — an operator must see *why* a technique
   armed (measured, not assumed).

## Tests

```
python3 -m pytest P1_engine/07_capability_closure -q
```

Key regressions: `test_measured_facts_arm_more_than_three_techniques` (the acceptance check),
`test_closure_is_on_by_default_for_graph_runs`, `test_auto_elicit_failure_is_false_not_crash`.

## Acceptance mapping

- PLAN.md acceptance check 7 (a default graph-seeded run arms more than 3 techniques).
