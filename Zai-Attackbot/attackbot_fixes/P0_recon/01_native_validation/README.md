# P0-1 (R2): URL validation without Docker, and loud failure when the validator is gone

## The gap (from your RECON_GAP_ANALYSIS)

`validation.json` from the qbsco run: `candidates: 2000, selected: 200, probed: 200, measured: 0`, with
`probe.error = "Docker image 'port_service_host_image' is not built, and it is where httpx lives"` — and `ok: true`.
The pipeline continued, `graph_normalize` marked the unmeasured remainder `historical`, the engine's evidence
filter excluded them (E12), and a missing Docker image produced a zero-surface engagement that *looked* like
"no bugs found".

## What this patch provides

`native_validate.py`:

- `classify_response(status, error)` — the state vocabulary that matches `merge.py:854`: `verified` (2xx),
  `redirected` (3xx), `protected` (401/403/4xx), `errored` (5xx/408/429/523...), `dead` (transport failure).
  `is_serving(state)` is true only for `verified|redirected` — this is the R3 rule enforced at the source.
- `validate_url(url, fetch)` — one probe through an **injected** transport (`FetchResult` in, `ValidationRecord`
  out). No Docker, no httpx binary, no `StealthSession` import.
- `pick_backend(docker_available, native_available)` — Docker stays the accelerator, native is the floor,
  `None` means "fail loudly".
- `run_validation(candidates, fetch, backend)` — **the loud-fail contract**: when the transport raises
  `ValidatorUnavailable`, the report is `ok: false`, `fatal: "validator_unavailable: ..."`, `measured: 0`
  and `preserve_state: true`.
- `apply_to_graph(...)` — the consumer-side guard showing how merge must treat unmeasured URLs: unchanged.

## Integration into the real tree

1. `url_endpoint/validate.py` — replace the Docker-only prober with a backend chain:
   `pick_backend()` first; on `docker` keep the existing image path; on `native` build a `fetch` callable
   from the existing dispatcher/StealthSession transport (so validation traffic stays inside the
   active-policy accounting — that is the R7 lesson, do NOT bypass the dispatcher here).
2. `url_endpoint/validate.py:862` (and the write at :934) — when `report.preserve_state` is true, **do not
   reclassify unmeasured candidates to `historical`**; write the `fatal` into `report.json` and set `ok: false`.
3. Same pattern for `names/active` and `names/permutation` (missing
   `subdomain_domain_wildcards_image`): native resolver fallback per PLAN.md follow-up R8 — the
   `pick_backend` shape is the one to reuse.
4. `graph_normalize` — only fold a validation pass into evidence states when the stage report was `ok: true`.

## Tests

```
python3 -m pytest P0_recon/01_native_validation -q
```

Key regression: `test_unavailable_validator_fails_loudly_and_preserves_state` — the exact R2 failure must be
distinguishable from "everything is dead". And `test_523_is_errored_not_serving` — the qbsco 523 case.

## Acceptance mapping

- PLAN.md acceptance check 1 (measuring stage must run without Docker / fail loudly) — `run_validation` + tests.
- Feeds acceptance check 5 (live in-scope surfaces): validation is what produces `actively_verified` evidence.
