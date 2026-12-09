# Attackbot remediation bundle — P0 / P1 / P2 per your §7 order

Standalone patches + runnable tests for the twelve ordered items from your gap analysis
(`attackbot/feature/vuln-engine`, HEAD 41a2c12). Scope decisions you picked: **standalone patches keyed to
your file paths; the 12 ordered items; native fallbacks for Docker-blocked stages; per-technique budget
shares with rollover; a standalone no-compose OOB collaborator; markdown docs.**

The one-line diagnosis from your analysis — *the engine is not the bottleneck any more; the seam between
recon's observations and the engine's surfaces is* — drives the ordering below: P0 makes data exist and be
correct, P1 makes the engine use what exists, P2 fixes the proof seams.

## How to use this bundle

Each patch folder is self-contained: a drop-in module (or two), its tests, and a README with the real-tree
integration anchors (`file:line` references taken verbatim from your analysis). Nothing imports the real
attackbot tree; the modules duck-type the documented contracts (graph-shaped dicts, `surface.capability` vs
`surface.capabilities`, `find_reflection` semantics), so the tests run anywhere:

```
python3 -m pytest . -q          # whole bundle: 170 tests, < 1 s, hermetic
python3 -m pytest P0_recon/03_target_partitioning -q   # one patch
```

When you port a patch into the repo, move its tests next to the existing suites (`tests/recon`,
`tests/vuln_engine`) — the regression cases are written to drop in there unchanged.

## Why the last engagement found nothing — and which guarantee each patch breaks

Your §5 narrative: at least six independent defects each *guaranteed* zero findings. This bundle breaks them
in this order:

| # | Guarantee-of-zero | Broken by |
|---|---|---|
| 1 | Docker-blocked validation → everything mislabeled `historical` (R2) | P0-1 native backend + loud fail, P0-2 correct labels |
| 2 | Foreign surface + no real parameters (R1, R4) | P0-3 partitioning, P0-4 parameter quality + new supplies |
| 3 | 40 identical `?p=` surfaces (E1) | P1-5 dedupe/diversity/explain |
| 4 | SSTI ate the host budget; XSS starved (E2) | P1-6 per-technique shares + rollover |
| 5 | Only 3 of 10 techniques could arm (E3) | P1-7 closure on by default |
| 6 | Even armed, techniques aimed at the wrong position (E6), the SSTI oracle was inverted (E4), XXE sent JSON (E5), and the collaborator was down (E9) | P2-8/9/10/12 |

## Wiring table

| Order | Gap | Patch folder | Module(s) | Real-tree anchors (from your analysis) | Acceptance test |
|---|---|---|---|---|---|
| 1 | R2 | `P0_recon/01_native_validation` | `native_validate.py` | `url_endpoint/validate.py:862,747-760,934`; names/active + names/permutation same class | loud-fail contract; 523 ≠ serving |
| 2 | R3 | `P0_recon/02_alive_vs_serving` | `evidence_state.py` | `graph_normalize/score.py:367`; `merge.py:854` semantics | the qbsco 523 node regression |
| 3 | R1 (+R6) | `P0_recon/03_target_partitioning` | `artifacts.py` | `validate.py` merge/write; `graph_normalize/sources.py`; every pipeline output path | zero foreign nodes; www ≠ apex |
| 4 | R4 | `P0_recon/04_parameter_quality` | `param_quality.py`, `forms.py` | `extract.py:194`; `normalize.py:604`; graph edge `kind` | ver-on-css dropped; p kept; forms/JSON/path supplies |
| 5 | E1 | `P1_engine/05_surface_selection` | `surface_selection.py` | `seed/from_graph.py:153` (`DEFAULT_MAX_SURFACES`), `collect_candidates` sort, `DEFAULT_URL_LIMIT` | 45→1 dedupe; unused slots admitted |
| 6 | E2 (+E10) | `P1_engine/06_budget_fairness` | `budget.py` | `scheduler/driver.py:369`; `run_engine.Profile.host_budget=50` vs `DispatchPolicy.host_budget=20` | share=2 of 20 for SSTI; honest refusal split |
| 7 | E3 | `P1_engine/07_capability_closure` | `closure.py` | `run_engine.py:813`; `driver.py:342`; `run_twogate.py` split; `from_graph.py:93-123` | default graph run arms >3 techniques |
| 8 | E6 | `P2_proof/08_where_positions` | `http_aims.py` | `techniques/common.py`; `ssti/probes.py:123-137`; `xss_reflected/probes.py:137-157`; `seed/validate.py` | payload physically in position ×5 |
| 9 | E4 (+E11) | `P2_proof/09_ssti_oracle` | `ssti_oracle.py` | `techniques/ssti/probes.py:51`, `interpret.py:48`; `xss_reflected/interpret.py:52` | the three-response table, verbatim |
| 10 | E5 | `P2_proof/10_xxe` | `xxe_fixes.py` | `techniques/xxe/probes.py`, `hypothesis.py:24`, `interpret.py` | raw XML; set-based arming; no candidate for a bare answer |
| 11 | E7 | `P2_proof/11_manual_seed` | `manual_seed_loader.py`, `example_manual_surfaces.json` | `seed/from_manual.py`; `seed/example_manual_surfaces.yaml` | shipped example loads; old one refused with vocabulary |
| 12 | E9 | `P2_proof/12_oob_collaborator` | `collaborator.py`, `oob_gate.py` | `run_engine.py` startup; OOB verifier; the compose-only collaborator | startup gate; blind classes honest before the run |

## Your acceptance checks, mapped

From §7 of your analysis — every check has a test in this bundle or a wired change:

1. **A qbsco-sized run yields live, in-scope surfaces with >=5 distinct parameter names, and zero foreign
   nodes.** Parameter names: `P0_recon/04` (`summarize_observations` is the instrument; forms/JSON/path are
   the supply). Zero foreign nodes: `P0_recon/03` (`read_jsonl` filtering + graph-build guard). The
   qbsco-sized end-to-end assertion belongs in your repo once P0 is merged — the pieces are tested here.
2. **`where` unit tests assert the payload is physically in the named position for all five values.**
   `P2_proof/08/test_http_aims.py` — this is the entire file's purpose.
3. **SSTI: evaluated expression → 1 lead; literal echo → 0.**
   `P2_proof/09/test_ssti_oracle.py::test_the_three_response_table`.
4. **A default graph-seeded run arms more than 3 techniques.**
   `P1_engine/07/test_closure.py::test_measured_facts_arm_more_than_three_techniques`.
5. **The recon suite stays hermetic and under ~60 s; no test invokes a binary against the internet.**
   This bundle's suite: 170 tests, <1 s, loopback-only, no Docker/DNS/network. For your `gau` test (R13):
   replace the live-binary invocation with a fixture script + `gau_native.fetch` per-source timeout (see
   follow-ups).

## Sequencing and expected observable effect

Merge in table order; after each phase the run report should show:

- **After P0** — `validation.json` has `measured > 0` without Docker; `graph_state.json` for target X
  contains zero foreign registrables; the 523-class nodes are `needs_review/low`, not
  `actively_verified/high`; `summarize_observations` reports distinct names > 2 (assuming forms/JSON
  discovered any).
- **After P1** — the surface list is diverse (distinct endpoints, hosts, param names) with an explanation
  of every drop; the gate ledger shows per-technique ALLOWs instead of one technique's 20; capability
  report shows measured reflection/timing; >3 techniques armed.
- **After P2** — the three-response SSTI table passes; a body/path surface is actually probed in the body
  /path; XXE sends raw XML and arms on measured remote-fetch; the run starts by telling you whether blind
  classes are probeable.

## Follow-ups (out of this pass's scope, ordered by leverage)

- **R5 — validation budget spent on `.well-known` and static assets.** P0-4's kind gating fixes the worst
  of it; remaining work is the priority sample in `validate.py`: parameterized pages get a large weight
  (not +6), static kinds rank last, and the per-host share should round-robin hosts. One function.
- **R7 — the JS crawl returns nothing** (`js_fetched: 0/11`, `ok: true`). Fix `_default_js_fetcher` to run
  through the dispatcher, record a per-bundle failure reason, set `ok: false` when every bundle fails, MIME
  filter (JS content type), and cap per-bundle timeouts (30 s, not the 600 s stage timeout). Feeds P0-4's
  path/route supply.
- **R8 — native resolver + wildcard-aware bruteforce** for names/active + names/permutation, using the
  `pick_backend` pattern from P0-1. Wildcard rule: resolve several random labels first; if they resolve,
  discovered names are only "real" when they resolve AND the random ones don't.
- **R9 — `url_endpoint/contract.py:52` `repeat_stages=()`** → declare the URL stages repeatable
  (harvest/validate/extract, with a per-round delta guard: only new hosts, max N rounds) so a round-2
  subdomain gets its URL layer.
- **R10 — interesting files have no consumer.** The acid test makes this cheap: add a `file_disclosure`
  technique folder (probes hit the recon-flagged path, interpret checks content signatures —
  `[core]` for `.git/config`, `KEY=` for `.env`) plus a response-differential verifier. Recon already pays
  for the detection; this cashes it in.
- **R11 — cloud `verdicts.jsonl` never reaches the graph.** `graph_normalize/sources.py` should read it
  (72 rows vs the two empty files), and `counts.dangling` must distinguish `evidence_class: derived`
  (guessed) from CNAME-claimed (real takeover candidates).
- **R12 — 2 054 Cloudflare network nodes.** Cap announced-prefix ingestion (or require in-scope IP
  linkage) and fix the `sources_missing` counter (every row lists `missing: []` while the summary says 1 —
  the counter is reading the wrong field).
- **R13 — the gau test is not hermetic.** Replace the live binary with a fixture script; default
  `gau_native.fetch` to a per-source timeout (60 s) instead of the stage's 600 s, and continue on source
  timeout rather than blocking the stage.
- **E8 — proof-model limits.** SSTI without an HTML sink stays a lead (honest); the
  `differential.response/extraction` routines from `run_twogate.py` should be wired into `run_engine.py`
  (or the split retired — see P1-7) so the differential evidence classes are reachable from the default
  path; `path_traversal`'s payloads should go into a path via P2-8's `path_request`, making it actual
  traversal.
- **E10 remainder — coverage markers.** `classify_receipts` (P1-6) splits the printed number; add
  `"not executed: deferred (budget)"` coverage entries for deferred arms so the report can't present
  starvation as a negative result (the startup report in P2-12 shows the pattern).
- **E12 — evidence filter.** Resolved by the R3 fix plus honest labels; keep
  `--graph-include-historical` as the operator's explicit choice, and document that archive-only
  parameters are now reachable via P0-4's location-carrying observations.

## Test suite (this bundle)

170 tests across 12 patch folders; stdlib + pytest only; loopback sockets only where needed (the
collaborator tests); no Docker, no DNS, no network, no live binaries; full run under one second.
