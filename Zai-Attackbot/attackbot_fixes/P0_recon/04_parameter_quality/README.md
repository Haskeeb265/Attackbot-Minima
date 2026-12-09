# P0-4 (R4): parameter quality, and the three missing parameter supplies

## The gap

2 000 URLs produced `parameters: 2` and `parameter_observations: 255`: `ver=1702058037` 209 times (nearly all
on `wp-content/*.css|js|png`), `p=` 46 times on WordPress pages. `is_plausible_parameter`
(`normalize.py:604`) had no cache-buster/analytics denylist; the `kind` on the graph edge was never used to
exclude static assets; `extract.py:194` hardcodes `"location": "query"`, so recon could only ever offer
query parameters — and there was **no form-field, hidden-input, route-segment or JSON-key discovery at all**.

## What this patch provides

### `param_quality.py` — the noise filter and the honest location

- `classify_parameter(name, value, url_kind)` — keep/drop with a reason:
  static-asset kinds lose all parameters; `utm_*`/`gclid`/`fbclid`/... trackers drop regardless of value;
  cache-buster names (`ver`, `v`, `ts`, ...) drop on build-stamp values; **`p` on WordPress pages and
  non-numeric `ver` on API pages are kept** — they are the real surface the last run found.
- `PARAM_LOCATIONS` — the closed position vocabulary; `normalize_location` maps source locations
  (`POST`, `form`, `json`, `route`, ...) onto it instead of defaulting everything to `query`.
- `build_observation(url, name, value, location, url_kind, source)` — normalized records with the real
  location and a `likely_csrf` flag (CSRF tokens are real surface; the engine decides what to do with them).
- `summarize_observations` — the parameter-supply report: distinct names, by location, by URL kind. This is
  the instrument for the ">= 5 distinct parameter names" acceptance check.

### `forms.py` — the three missing supplies (stdlib only)

- `extract_forms(html, base_url)` + `form_field_observations` — `<form>` discovery with **true locations**
  (GET → `query`, POST → `body`), including hidden inputs (`redirect_to`, `csrf_token` — the
  stored-input surface). Runs over validated HTML the run already paid for.
- `extract_json_keys` / `json_key_observations` — dotted key paths from JSON API bodies → `body`-location
  params (`data.invoices.id`, ...).
- `extract_path_params` — route placeholders (`{id}`, `:order_id`) and concrete identifier segments
  (`/users/42/` → `path_1`, UUIDs, long hex, digit-bearing slugs — conservative on purpose: "profile"
  is not an identifier) → `path`-location params. Feed it route tables from the jscrawl fix (R7).

## Integration into the real tree

1. `url_endpoint/extract.py:194` — delete the hardcoded `"location": "query"`; build observations through
   `build_observation(...)`, passing the true location per source.
2. `normalize.py:604` (`is_plausible_parameter`) — add the cache-buster/analytics denylist and the
   `kind` gate; graph edges for parameters must not attach to static-asset URL kinds
   (`parameter_allowed_on_kind`).
3. Add three extract steps over content the run already fetches: forms over validated HTML pages, JSON keys
   over JSON responses, path params over harvested URLs + jscrawl route tables.
4. Wire `summarize_observations` into the pipeline report — the operator-facing number that says whether
   recon is actually feeding the engine.

## Tests

```
python3 -m pytest P0_recon/04_parameter_quality -q
```

Key regressions: `test_ver_on_static_assets_is_dropped_two_ways` (the 209-observation failure),
`test_wordpress_p_is_kept` (do not over-filter), `test_build_observation_carries_real_location_and_kind`,
`test_hidden_inputs_become_observations`, `test_json_observations_from_response_body`.

## Acceptance mapping

- PLAN.md acceptance check 4 (>= 5 distinct real parameter names) — `summarize_observations` is the
  measuring instrument; forms/JSON/path supplies are where the names come from.
