# P0-2 (R3): "alive" is not "serving"

## The gap

`graph_normalize/score.py:367` computes
`verified = bool(node.props.get("alive")) and CATEGORY_ACTIVE in categories`, but the validate stage sets
`alive` whenever *any* server answered — including 523s. Measured in the qbsco graph: a node with
`validation_state:"errored"`, `http_status:523`, `serving:false` carried `evidence_state:"actively_verified"`,
`band:"high"`, score 85, audit `"live URL validation (this run)"`. The engine's evidence filter (E12) trusts
exactly this field.

## What this patch provides

`evidence_state.py`:

- `is_serving(props)` — precedence: `validation_state`/`state` in `{verified, redirected}` (the
  `merge.py:854` definition), then an explicit `serving` flag, then False. **`alive` is never consulted.**
- `evidence_state(props, validated_this_run, historical)` — returns `(state, band, audit)`:
  serving + this run → `actively_verified/high`; errored (e.g. HTTP 523) → `needs_review/low` with the
  status in the audit; no answer → `dead/none`; 401/403 → `needs_review/medium`; archive-only →
  `historical/low`.
- `band_to_score_bonus` — replaces the flat 85: `high: +40, medium: +10, low: 0, none: -10`.
- `QBSO_523_NODE` / `EXPECTED_FOR_QBSO_523` — the regression kept as importable data, so the real repo can
  lift it straight into `tests/recon/test_score.py`.

## Integration into the real tree

1. `graph_normalize/score.py:367` — replace the `alive`-based `verified` with `is_serving(node.props)`
   (or inline the precedence rule if you prefer not to import).
2. Keep the audit string `"live URL validation (this run)"` **only** for the serving branch — the audit is
   what operators read when they distrust a band.
3. `score.py` — the 85-point bonus for `actively_verified` becomes `band_to_score_bonus(band)`, so a 523
   no longer outranks an archive-only page.

## Tests

```
python3 -m pytest P0_recon/02_alive_vs_serving -q
```

Key regression: `test_qbsco_523_node_is_never_actively_verified` — the exact measured node, asserting
`needs_review/low` and an audit naming the 523.

## Acceptance mapping

- PLAN.md acceptance check 2 (a 523/errored/protected URL must not be `actively_verified/high`).
- Unblocks the honest half of E12: the evidence filter's labels stop lying, so excluding `historical`
  stops excluding the run's only real surface.
