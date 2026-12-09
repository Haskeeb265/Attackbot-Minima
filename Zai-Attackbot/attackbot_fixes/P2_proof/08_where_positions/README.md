# P2-8 (E6): the payload physically in the position it claims — all five

## The gap

`techniques/common.py` has `with_parameter`, `header_request`, `json_body_request`, `with_url_parameter` —
no path builder, no form builder, no raw-XML builder. Every cheap technique's `_aim`
(`ssti/probes.py:123-137`, `xss_reflected/probes.py:137-157`) sends `with_parameter` for everything except
header/url, and documents it. Measured consequences:

- `where="body"` → `GET .../item?q=<payload>` (no body, no POST) for XSS and SSTI; only SQLi builds a body.
- `where="path"` → `.../users/42/profile?42=<payload>` — the path never touched.
- Browser confirmation probes are built the same way, so confirmation is mis-aimed too.
- `where="url"` without a `{param}`/`:param` placeholder raises a bare `ValueError` inside `probes()`;
  `seed/validate.py` accepts the surface and `technique_probes()` has no try/except — **one malformed
  declaration aborts the engagement**.

## What this patch provides

`http_aims.py` — one builder per position, all returning the same `RequestSpec`, plus the dispatcher:

- `query_request` / `form_body_request` / `json_body_request` / `xml_body_request` (raw XML body — the XXE
  fix, patch 10) / `header_request` (validates header names) / `path_request` / `url_request`
  (placeholder substitution `{param}` and `:param`, `AimError` when missing).
- `aim(surface, payload, body_style)` — the single dispatcher every technique **and** browser verifier
  consume: `where` → correct builder. For body positions: `body_style` from the surface hint, defaulting
  to `form`; techniques that don't know the endpoint flavor should arm one probe per style (two lines with
  this dispatcher).
- `validate_seed_surface` / `validate_seed_surfaces` — seed-assembly validation: bad `where`, missing
  placeholders, invalid header names, `body_style` typos — **refused at load with reasons, never fatal
  mid-run**. `AimError` is the catch-and-skip contract for the driver (`except AimError: skip surface`).

## Integration into the real tree

1. `techniques/common.py` — add the four missing builders (`form_body_request`, `xml_body_request`,
   `path_request`, and the `aim` dispatcher); keep the existing three as-is (same return shape).
2. `ssti/probes.py:123-137` and `xss_reflected/probes.py:137-157` — replace each `_aim` with
   `aim(surface, payload)` (plus a second arm with `body_style="json"` for body surfaces).
3. Browser confirmation probes — build from the same `aim()` so confirmation hits the same position the
   proposal did.
4. `seed/validate.py` — call `validate_seed_surfaces` at assembly; wire `validate_seed_surfaces` output into
   `report.json` (refused surfaces + reasons).
5. `driver.py` around `technique_probes()` — wrap in try/except `AimError`: skip the surface, record the
   reason, continue.

## Tests

```
python3 -m pytest P2_proof/08_where_positions -q
```

These ARE the acceptance checks from your §7, verbatim: for every position the payload is asserted
**physically present** by parsing the built request (query value, form field, JSON field, path segment with
the query untouched, header value, substituted URL) — plus `test_aim_error_is_catchable_as_refusal_not_engagement_crash`.

## Acceptance mapping

- PLAN.md acceptance check 8 (where unit tests assert physical position for all five values, URL, method,
  body/content-type).
