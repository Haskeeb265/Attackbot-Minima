# PROGRESS.md — working state for the next session

> **Read this first if you are picking this work up cold.** It is the state of the tree, not a
> plan someone handed me. Everything marked MEASURED was run on this checkout on 2026-12-10.
> The GLM-facing brief is `PROMPT_glm_remaining_errors.md` in this same folder.

---

## 1. Position

| | |
|---|---|
| Branch | `attackbot/feature/vuln-engine` |
| Committed? | **No.** Every change described below is uncommitted working-tree state. |
| Live requests issued by me? | **None.** No network traffic was generated in this work. |
| Target in the artifacts | `qbsco.net` |
| Verification suite | **50 passed, 2 failed** (`python -m pytest Zai-Attackbot/verification -q`) |
| `tests/recon` | 1543 passed, 1 skipped (gau live test deselected) |
| `tests/vuln_engine` | 910 passed, 18 skipped |

The two red checks are `test_acceptance_1b_at_least_five_parameter_names` and
`test_acceptance_4_default_graph_seed_arms_more_than_three_techniques`. Both are supply
failures, not code failures. See §6.

---

## 2. What this tranche actually did

Four pieces of work, in the order they were done.

### 2.1 Foreign-node partitioning → closes check 1a

`graph_normalize/merge.py` gained `_partition_foreign_urls` / `_host_in_scope`: URL nodes whose
host is neither the target nor a subdomain of it are dropped, together with their edges and any
parameter node left orphaned. `MergeResult` carries `foreign_urls_dropped`,
`foreign_edges_dropped`, `orphaned_parameters_dropped`, and `GraphNormalizeReport.partition`
exposes the per-host breakdown.

Why here and not in the seed: node identity carries the host, so foreignness is a property of
the graph, not of the derivation. Dropping at emit time means every consumer — seed, LLM
context rows, agent navigation, the acceptance check — sees the same world. A seed-side filter
would have left `graph_state.json` lying.

MEASURED before/after on the regenerated artifact:

```
URL nodes:        3062 -> 2804
foreign:           258 -> 0      (discourse 218, hackerone 20+20)
redirects_to:      407 -> 386    (21 dangling edges removed with their nodes)
integrity:         consistent, 0 dangling
```

### 2.2 Per-URL scope annotation

`_annotate_scope` previously annotated only domain/IP/network nodes, so all 3062 URL nodes had
`scope_state = None` and the engine's scope callable was the only boundary. It now annotates
URL and SERVICE nodes by host, cached per host. All 2804 URL nodes are `in_scope` after the
partition (the `needs_review` ones were the foreign hosts).

Report counts: `urls_in_scope` / `urls_needs_review` / `urls_out_of_scope` / `urls_unannotated`.

### 2.3 Body/form parameter extraction → the recon half of check 1b

New `service/recon_pipeline/pipelines/url_endpoint/forms.py`:

* stdlib `HTMLParser` over fetched pages; `crawl` at `:362`, `parameter_rows` at `:324`,
  `json_rows` at `:274`, `extract_json_keys` at `:246`.
* GET forms → `location="query"` (browser semantics), POST → `body`.
* `file` / `submit` / `button` / `reset` / `image` refused **by type**; inputs outside a form
  are ignored.
* Caps: `MAX_FORMS_PER_PAGE=20`, `MAX_FIELDS_PER_PAGE=50`, `MAX_ROWS_PER_RUN=5000`, all counted
  when they bind.
* Names and locations only. **Never a value.** That is the existing discipline in
  `extract.py` / `jscrawl.py` and it is non-negotiable.

`main.py`: `run_forms_stage:302`, wired as stage `forms` (`ALL_STAGES:93`), invoked at `:570`,
reading the `page`-kind URLs `extract` already wrote and merging into `parameters.jsonl` via
`_merge_parameter_rows` (dedupe on `(url, param, location)`).
Settings: `FORMS_ENABLED` (`settings.py:185`, env `URL_FORMS`), `FORMS_MAX_PAGES`
(`settings.py:190`, env `URL_FORMS_MAX_PAGES`, default 40).

**It has never been run against the target.** That is the whole of the 1b blocker.

### 2.4 Engine-side seed fixes

`service/vuln_engine/seed/from_graph.py`:

* `INPUT_KINDS = {"page", "form"}` (`:140`). JSON body keys are recorded in the graph
  (`kind="json"`) but deliberately **not** probed — a document key is not request evidence.
* `LIVE_OBSERVATION_KINDS = {"form", "json"}` (`:145`). A body observation means the page was
  fetched and parsed live during this engagement, so it overrides an archive-derived
  `historical` verdict. `_evidence_refuses` takes `live_observation=`, counts
  `report["promoted_by_live_observation"]`; `dead` still refuses unconditionally. This closed a
  real bug: the historical gate would have hidden the very surfaces the new stage produced.
* `fair_selection`: class-first round-robin, one surface per `(where, param)` class before any
  class gets a second. **Correction worth remembering:** the first port treated param-less
  endpoint surfaces as a single class, which took half the cap and halved arms 120 → 60. They
  are not a class; they fill leftover seats by rank.

`techniques/generic_differential/__init__.py`: eligibility and armhood now test the same
predicate, so the "silent arm" the module exists to prevent is no longer live. MEASURED:
`generic_differential` went from `40 surfaces / 0 arms` to `0 / 0`.

---

## 3. Decisions and why (do not re-litigate without a measurement)

| Decision | Rationale |
|---|---|
| Partition foreign nodes in `graph_normalize`, not in the seed | Keeps the artifact honest for every consumer; a seed filter leaves the graph lying. |
| GET forms → `query`, not `body` | A browser sends a GET form as a query string. `where` must describe the wire, not the HTML. |
| JSON keys in the graph but not in `INPUT_KINDS` | A key in a JSON document is not evidence that a request parameter exists. Recorded, not probed. |
| Rejected bundle-2 `closure2.py` | The tree already has `service/vuln_engine/elicit/` (sessions, storage, timing, remote-fetch) plus `elicit.closure.run_closure`, wired into `campaign` behind `--elicit` with a policy gate and a ledger. Bundle-2's capability strings were also wrong for this tree (`CAP_PERSISTENT_STORAGE` is `server_stores_input`; `CAP_INFLUENCE_REMOTE_FETCH` is `can_influence_remote_fetch`). |
| Adopted bundle-2's B2 partition, JSON-key idea, caps, and B4 fair rule | Each verified against the tree before adopting; B4 needed the correction above. |
| Did not raise `url_limit` to cover 2804 | That converts a bounded read into an unbounded one and hides the defect. A supplemental edge-aware read is the honest fix (§6, R2). |

---

## 4. Files touched in this tranche

Code:

* `service/recon_pipeline/pipelines/url_endpoint/forms.py` (new)
* `service/recon_pipeline/pipelines/url_endpoint/main.py`
* `service/recon_pipeline/pipelines/url_endpoint/settings.py`
* `service/recon_pipeline/pipelines/graph_normalize/merge.py`
* `service/recon_pipeline/pipelines/graph_normalize/main.py`
* `service/vuln_engine/seed/from_graph.py`
* `service/vuln_engine/techniques/generic_differential/__init__.py`

Tests added/updated:

* `tests/recon/test_url_forms.py` (new, 20 tests)
* `tests/recon/test_graph_normalize.py` (partition test)
* `tests/vuln_engine/test_seed_from_graph.py` (fair selection, live-observation promotion)
* `tests/vuln_engine/techniques/test_generic_differential_eligibility.py` (new)

Artifacts regenerated through the pipeline (not hand-edited):
`graph_normalize/output/graph_state.json`, `report.json`.

Verification-side updates (these are claim tests, not acceptance thresholds):
`Zai-Attackbot/verification/test_repo_claims.py`, `test_patch_compatibility.py` — four stale
claims updated to the fixed facts.

---

## 5. Measured state of the world (2026-12-10)

```
graph_state.json: 4908 nodes, 2804 url nodes, foreign 0, all url nodes in_scope
edges: announced_by 2049, has_url 2027, redirects_to 386, observed_parameter 255,
       exposes_service 30, resolves_to 10, owned_by 9, belongs_to_asn 4,
       hosted_by 4, in_network 4
parameter names: ['p', 'ver']          <- check 1b wants >= 5
parameters.jsonl: 255 rows, all location="query"     <- zero body rows on disk

derive_surfaces(...max_surfaces=40, infer_remote_fetch=True):
  surfaces 40, urls_considered 2000, urls_capped True, locations {'query': 45},
  classes {'query:p': 40}, dropped 35
  ssti 40/40, xss_dom 40/40, xss_reflected 40/40, everything else 0/0
  total 120 arms across 3 techniques      <- check 4 wants > 3
```

Enriched-graph experiment (run earlier on a *copy* of the artifact with synthetic pages, not
on the shipped graph): names 2 → 7 (`ver, p, s, cat, author, email, comment`), 12 body edges,
query edges 255 → 263. This proves the plumbing works end to end. It is **not** evidence for
the acceptance check, because it was not the real target.

---

## 6. What is still open

### R1 — 1b needs a real `forms` run (no code left to write)

`parameters.jsonl` has no body rows because the stage has never run against the target. One
command closes it:

```bash
python -m service.recon_pipeline.pipelines.url_endpoint.main -t qbsco.net --stages forms
python -m service.recon_pipeline.pipelines.graph_normalize.main -t qbsco.net
```

I did not run it: it issues live requests to the target and nobody asked for that in this
sitting. The GLM brief tells the next agent to run it, and to report rather than fabricate if
it has no network.

### R2 — the walk reads 2000 of 2804 URL nodes (real structural defect)

`from_graph.collect_candidates` calls `backend.top_by_score(limit=url_limit)` (`:676`),
`DEFAULT_URL_LIMIT = 2000` (`:197`). The graph has 2804 URL nodes, and the report already says
`urls_capped: True`. So whatever the forms run produces, a body surface on a low-scoring URL is
never walked. **Fairness at the 40-cap cannot help what the read never returned.**

Fix shape: add an edge-aware read to the `GraphBackend` protocol (`reader.py:67`, file impl
`:271`, Neo4j `neo4j_backend.py:295`) and union it with the score read in
`collect_candidates`, deduped by node id, deterministic, with a counter showing how many came
from the supplemental path. Keep `top_by_score` backwards compatible. Deliberately **not**
made here: it is a protocol change touching three implementations and I would not ship it
without the body data to prove it matters.

### R3 — check 4 needs a fourth technique, and the honest routes are narrow

The existing `REMOTE_FETCH_PARAM_HINTS` heuristic (`from_graph.py:93`) is already active
(`infer_remote_fetch=True` in the acceptance test). If real extraction surfaces a parameter
named `url` / `redirect` / `callback` / `next` / `return` / `target`, then `oob_fetch` and
`xxe` arm with **no code change**. That is the cheapest honest path to 5 techniques, and it
depends entirely on R1.

The alternative — declaring session claims so `generic_differential` / `idor_differential`
fire — has a problem worth remembering: the acceptance test builds
`EngagementSeed(target=..., surfaces=tuple(derived.surfaces))` with no profile, so a claim
living in a profile file never reaches it. Do not promise that route without checking it.

---

## 7. Traps and landmines

* **`observed_parameter` edges carry no metadata.** All 255 have `meta == {}`; `location` and
  `kind` come from the `parameters.jsonl` row via `backend.edges_of` (`_locations_of:244`).
  Any gate that assumes edge props will silently drop every candidate.
* **Do not collapse `www.`** — `www.qbsco.net` and `qbsco.net` both present is correct; the
  check's `endswith("." + target)` accepts both. Duplicates are not foreignness.
* **Param-less endpoint surfaces are not a fair-selection class.** Doing so once halved arms.
* **`ssti/__all__` contains the undefined name `"EXPRESSIONS"`.** Pre-existing, left
  deliberately. Do not fix opportunistically.
* **`parameter_rows` must never store values**, and `forms.py` refuses file/submit controls by
  type. Both are load-bearing for the privacy posture.
* **`Zai-Attackbot/` is untracked in git.** Deletions there are permanent — no `git checkout`
  to undo them.

---

## 8. Known-unrelated failures (do not "fix" these)

* `tests/recon/test_url_passive.py::test_run_all_gau_is_no_longer_docker_skipped_without_docker`
  — live binary/network, ~224s, A8 hermeticity, out of scope.
* `tests/ui/test_ui_server.py::test_an_exposed_server_requires_the_bearer_token` — pre-existing
  `TimeoutError`, fails in isolation, unrelated.

---

## 9. Next move

1. If the user wants the checks closed: run the two commands in §6 R1, then re-measure the arm
   table. That is the only thing between the current state and 1b.
2. Before or after, land R2 (edge-aware read) — it is a genuine defect and independent of the
   run.
3. Then re-measure §5 and decide whether R3 is reachable via the remote-fetch heuristic. If it
   is not, leave check 4 red with the measured reason; that is the honest outcome.
4. Commit only when asked. Nothing in this tranche has been committed.
