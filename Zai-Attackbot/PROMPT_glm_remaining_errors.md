# Task prompt — close the last two acceptance failures (fresh-session brief)

> **You are starting with no history. This file is the whole brief.** Read it end to end
> before touching anything. Every number marked **MEASURED** was produced on this checkout
> on **2026-12-10** by the commands shown; re-run them rather than trusting me, but do not
> assume they are stale guesses.
>
> Repo root is the project folder. Branch: `attackbot/feature/vuln-engine`. All work below is
> **uncommitted** — do not commit, do not reset, do not clean.

---

## 0. Where the project stands (do not rebuild any of this)

Two of the three original red checks are **closed**. The third tranche of work is done and
verified; it is frozen ground:

| Area | State | Evidence |
|---|---|---|
| Foreign nodes in the graph (**check 1a**) | **CLOSED** | `graph_state.json` now has **0** foreign URL nodes (was 258: discourse 218, hackerone 20+20). `graph_normalize` reports `partition` with per-host drop counts. |
| Per-URL scope verdicts | **DONE** | All 2804 URL nodes carry `props.scope_state`; previously all 3062 were `None`. |
| Form / body parameter extraction (**recon side of 1b**) | **DONE, CODE COMPLETE, NOT YET RUN LIVE** | `url_endpoint/forms.py` + `run_forms_stage`; wired as stage `forms` in `ALL_STAGES`. |
| `generic_differential` silent-arm bug | **FIXED** | Eligibility and armhood now test the same predicate. |
| `historical` evidence wrongly refusing a live observation | **FIXED** | `live_observation=True` promotes; `dead` still refuses; counted in `promoted_by_live_observation`. |
| Fair selection at the 40-surface cap | **DONE** | `from_graph.fair_selection`, class-first round-robin; param-less endpoints are not a class (grouping them halved arms 120→60). |

Suite status right now:

```
python -m pytest Zai-Attackbot/verification -q
# 2 failed, 50 passed in ~1.2s
#   FAILED test_glm_acceptance.py::test_acceptance_1b_at_least_five_parameter_names
#   FAILED test_glm_acceptance.py::test_acceptance_4_default_graph_seed_arms_more_than_three_techniques
```

Everything else in that folder is green and must stay green.

---

## 1. Your mission

Make those **two** checks green **by fixing supply and plumbing**, or prove — with a
measurement — that a check cannot go green honestly, in which case a written explanation is
the deliverable and the red check stays red.

**Do not touch the acceptance tests.** They are the evidence.

The two failures are not technique bugs. They are two supply facts:

* the shipped graph carries only **two** parameter names, both from query strings;
* the seed therefore arms **three** techniques, and that is the correct behaviour for the
  claims those surfaces actually carry.

---

## 2. MEASURED ground truth (reproduce before you change anything)

### 2.1 The artifact

```bash
python - <<'PY'
import json, collections
from urllib.parse import urlsplit
g = json.load(open("service/recon_pipeline/pipelines/graph_normalize/output/graph_state.json", encoding="utf-8"))
t = g["target"]; hosts=collections.Counter(); scopes=collections.Counter(); nurl=0
for n in g["nodes"]:
    if n.get("kind") == "url":
        nurl+=1
        h=(urlsplit(n.get("identity") or "").hostname or "").lower()
        if h: hosts[h]+=1
        scopes[(n.get("props") or {}).get("scope_state")]+=1
print("target",t,"nodes",len(g["nodes"]),"urls",nurl,
      "foreign",sum(c for h,c in hosts.items() if not (h==t or h.endswith("."+t))))
print("params",sorted({str(e["to"]).removeprefix("parameter:") for e in g["edges"] if e.get("type")=="observed_parameter"}))
print("scope",dict(scopes))
print("edges",dict(collections.Counter(e.get("type") for e in g["edges"])))
PY
```

```
target qbsco.net nodes 4908 urls 2804 foreign 0
params ['p', 'ver']
scope {'in_scope': 2804}
edges {'announced_by': 2049, 'belongs_to_asn': 4, 'exposes_service': 30, 'has_url': 2027,
       'hosted_by': 4, 'in_network': 4, 'observed_parameter': 255, 'owned_by': 9,
       'redirects_to': 386, 'resolves_to': 10}
```

* **1b wants ≥ 5 distinct names. There are 2** (`ver` 209 edges, `p` 46). Both are
  cache-buster/query noise on static assets. Do not filter them away — they are real.
* `parameters.jsonl` (the upstream source of those edges) has 255 rows, **all**
  `location="query"`. There is not one `body` row on disk today.
* Scope is fully annotated now, so `needs_review` is no longer a confound: every URL node in
  the artifact is `in_scope`.

### 2.2 What the seed derivation does with that artifact

```bash
python - <<'PY'
import sys, json; sys.path.insert(0, ".")
import run_engine
from service.vuln_engine.kernel.technique import EngagementSeed
from service.vuln_engine.registry import TechniqueRegistry
from service.recon_pipeline.platform.graph.reader import JsonFileBackend
P="service/recon_pipeline/pipelines/graph_normalize/output/graph_state.json"
g=json.load(open(P,encoding="utf-8")); b=JsonFileBackend(P)
d=run_engine.derive_surfaces(b, scope_state=lambda h:"in_scope", max_surfaces=40,
                             infer_remote_fetch=True, include_historical=False)
print("surfaces", len(d.surfaces))
print({k:v for k,v in d.report.items() if k in ("urls_considered","urls_capped","locations","selection","dropped")})
seed=EngagementSeed(target=g["target"], surfaces=tuple(d.surfaces)); tot=0
for r in TechniqueRegistry.discover().all():
    s=r.technique.surfaces(seed); h=sum(len(r.technique.hypotheses(x)) for x in s); tot+=h
    print(f"{r.name:22s} surfaces={len(s):3d} arms={h:3d}")
print("total arms", tot)
PY
```

```
surfaces 40
{'urls_considered': 2000, 'locations': {'query': 45}, 'urls_capped': True,
 'dropped': 35, 'selection': {'cap': 40, 'classes': {'query:p': 40},
 'skipped_cap': 35, 'rule': 'one surface per (where, parameter) class before any class gets a second'}}

command_injection      0 / 0      ssti               40 / 40
generic_differential   0 / 0      xss_dom            40 / 40
idor_differential      0 / 0      xss_reflected      40 / 40
oob_fetch              0 / 0      xss_stored          0 / 0
sqli_blind_time        0 / 0      xxe                 0 / 0
total arms 120   (3 techniques)
```

Three facts in that output matter:

1. `urls_capped: True` and `urls_considered: 2000` against **2804** URL nodes. The walk reads
   `top_by_score(limit=2000)` and silently loses the other 804.
2. `locations: {'query': 45}` — only 45 `(url, param)` candidates exist in the whole graph,
   because only 45 URL nodes have parameter edges at all.
3. `classes: {'query:p': 40}` — the fair rule is working, but every candidate is the same
   class, so it can only hand out `p` surfaces.

### 2.3 Why the other seven techniques refuse

All of it is correct gating, not bugs:

| Technique | Needs |
|---|---|
| `command_injection`, `sqli_blind_time` | `claims(CAP_DELAYED_RESPONSE)` |
| `xss_stored` | `claims(CAP_PERSISTENT_STORAGE)` |
| `oob_fetch`, `xxe` | `claims(CAP_INFLUENCE_REMOTE_FETCH)` |
| `idor_differential`, `generic_differential` | `claims(CAP_ACCESS_DIFFERS_BY_SESSION)` |

`derive_surfaces` only ever produces `public_param` (plus the `can_influence_remote_fetch`
**heuristic** described below). So they refuse — correctly — because nobody has measured
anything about these endpoints yet.

---

## 3. Root causes, in the order you must address them

**R1 — the artifact has no body supply.** The extraction code exists and is tested, but it
has never run against the target, so `parameters.jsonl` has no `body` rows and the graph has
no body edges. Check 1b is red purely for this reason. *Fix is a run, not code — unless the
run reveals a bug in `forms.py`.*

**R2 — the walk cannot reach what it never reads.** `collect_candidates` calls
`top_by_score(limit=url_limit)` where `url_limit` defaults to 2000
(`from_graph.py:676`, `DEFAULT_URL_LIMIT = 2000` at `from_graph.py:197`). Even once body rows
exist, a form page whose score ranks below 2000th is never walked, so its parameters never
become surfaces. This is a real structural defect and it exists **today**, independent of
1b. *Fix is code.*

**R3 — armhood requires a claim that nobody measures.** Six techniques gate on a capability
string. `derive_surfaces` is not allowed to invent one (§5). So check 4 can only grow through
either (a) real parameter names that legitimately trigger the existing
`REMOTE_FETCH_PARAM_HINTS` heuristic, or (b) a measured/declared claim that reaches the seed
the acceptance test builds. *Fix is data plus, at most, honest plumbing.*

---

## 4. Work items, in this order

### W1 — make the walk read the whole parameter surface (code, do this first)

`GraphBackend.top_by_score` is declared at
`service/recon_pipeline/platform/graph/reader.py:67`, implemented for the file model at
`reader.py:271`, and for Neo4j at
`service/recon_pipeline/platform/graph/neo4j_backend.py:295`.

Required outcome: a URL node that has an `observed_parameter` edge is never skipped merely
because it sorts below the score cut.

Constraints:

* Keep `top_by_score` **backwards compatible**. Existing callers and tests
  (`tests/recon/test_graph_reader.py:136`, `tests/recon/test_graph_neo4j_backend.py:198`,
  `service/recon_pipeline/platform/graph/tools.py:215`) must keep passing unchanged.
* Add the capability to the **protocol and both implementations**; do not reach into
  `JsonFileBackend` internals from `from_graph.py`.
* `from_graph.collect_candidates` (`from_graph.py:648`) should union the two reads and dedupe
  by node id, deterministically. Keep the output order rule `(-score, url, param)`; a union
  must not make results depend on dict iteration order.
* Report it honestly: add a counter pair such as `urls_with_edges` / `urls_read_by_edges` so a
  reader can see how much of the surface came from the supplemental read. Do **not** just
  raise `url_limit` to 10000 — that is the "bigger hammer" version of this fix and it turns a
  bounded read into an unbounded one, which is exactly what `urls_capped` exists to expose.
* Add a focused test in `tests/vuln_engine/test_seed_from_graph.py`: a graph where a
  param-bearing URL sits below the score cut still yields its surface; and the same graph
  without that edge does not.

Sanity gate for W1: record the arm table before and after. Body rows do not exist yet, so no
*new kind* of surface can appear, but the supplemental read may legitimately surface the
`query` candidates that currently sit below the score cut — so an increase from 45 candidates
is expected and fine, and a change in the 40-surface composition must be explained by that
addition, not by reordering. If the surfaces change with **no** new parameter-bearing node
accounting for it, you have changed ordering semantics — investigate before continuing.

### W2 — produce the body supply (a real run, then regenerate)

The stage is already wired. `ALL_STAGES` is
`("passive", "extract", "jscrawl", "forms", "validate")` (`url_endpoint/main.py:93`); the
stage function is `run_forms_stage` (`main.py:302`) and it is invoked in the run loop at
`main.py:570`. Settings: `FORMS_ENABLED` (`settings.py:185`, env `URL_FORMS`) and
`FORMS_MAX_PAGES` (`settings.py:190`, env `URL_FORMS_MAX_PAGES`, default 40, and
`forms.MAX_PAGES`).

```bash
# 1. fetch + parse in-scope pages, merge body/query rows into parameters.jsonl
python -m service.recon_pipeline.pipelines.url_endpoint.main -t qbsco.net --stages forms

# 2. rebuild the graph through the pipeline (never hand-edit graph_state.json)
python -m service.recon_pipeline.pipelines.graph_normalize.main -t qbsco.net

# 3. re-measure
#    - distinct parameter names (want >= 5)
#    - per-location breakdown (query vs body)
#    - the arm table from §2.2
```

Then run the whole `url_endpoint` pipeline if `parameters.jsonl` needs rows the lone `forms`
stage does not have (the stage reads the `page`-kind URLs already written by `extract`; if
`urls.jsonl` is populated — it is, 2000 rows — the lone stage is enough).

Rules for this step:

* **Values are never stored.** Names and locations only. That discipline is already in
  `extract.py` / `jscrawl.py` and is not negotiable.
* Dedupe on `(url, parameter, location)`; `merge.py:85` already assumes repeats are possible.
* GET forms become `location="query"`, POST forms `location="body"` — that is where a browser
  sends them, and `forms.py` already implements it.
* `submit` / `button` / `reset` / `image` / `file` controls are refused **by type**. Keep
  that.
* If the run yields fewer than 5 distinct names, say so with the real counts. Do not widen the
  fetch set to the point of hammering the target, and do not lower the 1b threshold.

**If you have no network access**, stop here and report: 1b stays red, the code is complete,
and the blocker is one command the operator must run. Do **not** fabricate rows.

### W3 — turn the arms over to > 3 techniques (only via earned claims)

After W1 + W2, re-run the §2.2 table. Two legitimate routes, cheapest first:

1. **The existing remote-fetch heuristic.** `derive_surfaces` is called with
   `infer_remote_fetch=True` (hardcoded in the acceptance test), and a parameter whose name is
   in `REMOTE_FETCH_PARAM_HINTS` (`from_graph.py:93`) already carries
   `CAP_INFLUENCE_REMOTE_FETCH` instead of `public_param`. That is an operator-opted
   heuristic, not a fabrication. If real form/body extraction surfaces a name like `url`,
   `uri`, `redirect`, `callback`, `webhook`, `next`, `return`, `dest`, `target`, `href`, then
   `oob_fetch` and `xxe` arm with **no code change at all** — and 3 + 2 = 5.
2. **A measured or declared claim.** The tree already has
   `service/vuln_engine/elicit/closure.py::run_closure` (with sessions / storage / timing /
   remote-fetch elicitors) wired into `campaign` behind `--elicit`, plus
   `declared_facts(seed)` for operator-declared claims. If a session claim can be declared in
   a way that reaches the seed `derive_surfaces` returns — **and only if it is genuinely
   declared, not assumed** — `generic_differential` and `idor_differential` arm.
   Be aware: the acceptance test builds its seed with
   `EngagementSeed(target=graph_state["target"], surfaces=tuple(derived.surfaces))` and no
   profile, so a claim that lives only in a profile file **will not** reach it. Verify before
   claiming this route works; if it cannot reach the test honestly, say so.

If after both routes the count is still 3, leave check 4 red and write the measured reason. A
red check with an explanation is an accepted deliverable. **Do not** invent a claim.

Optional, only if W3 lands 5 and you have budget: `xss_stored` needs
`CAP_PERSISTENT_STORAGE` established by writing a canary to a body surface and reading it
back. That is real work and a real request pair; it is not needed for the check. Skip it.

---

## 5. Anti-gaming rules (read twice — this is the failure mode)

* **Do not add** `CAP_DELAYED_RESPONSE`, `CAP_INFLUENCE_REMOTE_FETCH` or
  `CAP_PERSISTENT_STORAGE` to derived surfaces to arm more techniques. A capability on a
  surface is a claim about the world. Arming six techniques by lying makes the engine louder,
  not better, and the check would pass while the system got worse.
* **Do not register a technique** to move the count. `registry.all()` already discovers all
  ten folders; the count is stuck for a substantive reason.
* **Do not** lower `max_surfaces`, reorder the seed by technique name, or otherwise arrange for
  a fourth technique to appear in the first 40 by luck. Ordering changes only if a fairness
  rule says so, and then it is documented.
* **Do not** wrap anything in `xfail`, `skip`, or "expected to fail". Do not edit
  `test_glm_acceptance.py`, its thresholds, or its fixtures.
* **Do not** hand-edit `graph_state.json` or `parameters.jsonl`. They are real pipeline
  output. Regenerating them through the pipeline is allowed and expected; editing them is
  fabrication.
* **Do not** weaken an existing assertion anywhere in `tests/` to make room for a change. If
  your change breaks a passing test, fix the cause.
* No new runtime dependencies. Stdlib only (`html.parser.HTMLParser` is already used). PyYAML
  stays optional; the JSON path must not depend on it.

---

## 6. Definition of done

Run both from the repo root and paste the tails into your report:

```bash
python -m pytest Zai-Attackbot/verification -q
# target: 52 passed, 0 failed   (from 50 passed, 2 failed)
# acceptable: 51 passed, 1 failed WITH a measured explanation of the one that cannot close

python -m pytest tests/vuln_engine -q
python -m pytest tests/recon -q -k "not test_run_all_gau_is_no_longer_docker_skipped_without_docker"
# target: no NEW failures. Known-unrelated, out of scope: the gau live-binary test
# (network, ~224s) and tests/ui/test_ui_server.py::test_an_exposed_server_requires_the_bearer_token
```

Plus these measured numbers, before → after:

* distinct parameter names in the graph, split by location (`query` / `body`)
* `observed_parameter` edge count, and how many URL nodes carry one
* `urls_considered` / `urls_capped` from the derivation report
* the full per-technique arm table from §2.2
* for every newly armed technique: **which surface, which capability, and where that claim
  came from** (heuristic name match, declared, or measured). A claim with no provenance is the
  thing §5 forbids.

---

## 7. Explicitly out of scope

* Any technique-layer change. A1/A2/A3/A4/B3/C1 are implemented and green; the technique
  contracts (`Surface`, `Hypothesis`, `ProbeSpec`, `Candidate`, `EngagementSeed`, `claims()`,
  `CAPABILITIES`) are frozen. New capability constants are a contract change — justify one
  explicitly or do not add it.
* The `gau` hermeticity failure (A8) and the `tests/ui` bearer-token failure: pre-existing,
  unrelated, leave them.
* `service/vuln_engine/techniques/ssti/__all__` contains the undefined name `"EXPRESSIONS"`. It
  is a pre-existing landmine left deliberately. Do not fix it opportunistically; if you touch
  that file, mention it and leave the name alone.
* That `infer_remote_fetch` is a name heuristic rather than a measurement. That is a known,
  documented design choice, not your bug to fix.

---

## 8. Report format

Evidence first, one block per item (W1, W2, W3):

```
Item:      W1 whole-surface read
Changed:   file:line — what changed, one sentence
Measured:  before -> after, with the command that produced it
Verified:  test name, red/green before and after
Left open: anything not done, and why
```

End with one honest paragraph: which of the two checks are green, which are not, and what the
remaining cost is. If you could not close one without violating §5, say that plainly — that is
a successful report, not a failed one.

---

## 9. Quick map of the files you will touch or read

| Path | Why |
|---|---|
| `service/vuln_engine/seed/from_graph.py` | `collect_candidates:648` (`url_limit` read at `:676`), `derive_surfaces:821`, `INPUT_KINDS:140` (`{"page","form"}`), `LIVE_OBSERVATION_KINDS:145`, `REMOTE_FETCH_PARAM_HINTS:93`, `DEFAULT_URL_LIMIT:197` |
| `service/recon_pipeline/platform/graph/reader.py` | `GraphBackend.top_by_score` protocol `:67`, file impl `:271` |
| `service/recon_pipeline/platform/graph/neo4j_backend.py` | `top_by_score:295` |
| `service/recon_pipeline/pipelines/url_endpoint/forms.py` | parser, `crawl:362`, `parameter_rows:324`, `json_rows:274`, `MAX_FORMS_PER_PAGE:68`, `MAX_FIELDS_PER_PAGE:69`, `MAX_ROWS_PER_RUN:70` |
| `service/recon_pipeline/pipelines/url_endpoint/main.py` | `ALL_STAGES:93`, `run_forms_stage:302`, invocation `:570` |
| `service/recon_pipeline/pipelines/url_endpoint/settings.py` | `FORMS_ENABLED:185`, `FORMS_MAX_PAGES:190` |
| `service/recon_pipeline/pipelines/graph_normalize/merge.py` | `_partition_foreign_urls`, `_annotate_scope`, dedupe assumption `:85` |
| `service/vuln_engine/elicit/closure.py` | `run_closure:98` — existing closure machinery, reuse it, do not reimplement |
| `Zai-Attackbot/verification/conftest.py` | fixtures point at the **real** artifacts (`graph_state.json`, `url_validation.jsonl`) |
