# P1-5 (E1): surface selection — deduped, host-diverse, value-ranked, explained

## The gap

`seed/from_graph.py:153` caps at `DEFAULT_MAX_SURFACES = 40`; `collect_candidates` sorts by
`(-score, url, param)` — score-then-alphabetical, no diversity constraint, no static-kind exclusion, no
preference for HTML. Measured: 45 graph candidates → 40 surfaces, **all** `https://qbsco.net/?p=...` — one
host, one parameter name, one endpoint. The graph read is also capped at `DEFAULT_URL_LIMIT = 2000` against
3 062 URL nodes (`urls_capped`), so ~1 000 URLs were never inspected.

## What this patch provides

`surface_selection.py`:

- `dedupe_key(candidate)` = `(host, path, param_name)` — one surface per distinct endpoint+parameter,
  keeping the best-ranked member (rank: kind → evidence state → score → url, deterministic). The 45 `?p=`
  variants collapse to 1; the freed slots go to *distinct endpoints*.
- Static-asset kinds are dropped (`static_asset_kind:css|js|image|...`); page-like kinds rank first.
- Host diversity: with >1 host, each gets at most `ceil(max_surfaces / n_hosts)` slots; a single host
  (the qbsco case) is a no-op.
- `SelectionReport` + `explain(report)` — every drop has a reason; **unused slots are reported**. When the
  graph only offers duplicates, the report says "39 slots UNUSED: the graph offered too few distinct
  (host, path, param) surfaces — widen recon" instead of pretending the run covered the target.

## Integration into the real tree

1. `seed/from_graph.py` — replace the `DEFAULT_MAX_SURFACES` slice with
   `report = select_surfaces(candidates, max_surfaces=...)`; surfaces = `report.kept`;
   print `explain(report)` into the run log and attach `report.summary` to `report.json`.
2. `DEFAULT_URL_LIMIT` — raise (e.g. 10 000) or paginate the graph read in `from_graph`; ~1 000 unseen URL
   nodes is a silent recall hole. The selector handles whatever you feed it.
3. Keep the `skipped_no_param` accounting — parameterless URLs still skip (no technique arms on them
   without a position), but they must count in the report.

## Tests

```
python3 -m pytest P1_engine/05_surface_selection -q
```

Key regressions: `test_forty_identical_p_surfaces_collapse_to_one` (the exact measured failure, including
the 39-unused-slots admission), `test_no_host_can_starve_the_others`, `test_static_asset_kinds_never_become_surfaces`.

## Acceptance mapping

- PLAN.md acceptance check 5 (surface selection dedupes by host/endpoint/param-name, prefers HTML,
  explains what the cap dropped).
