# Brief: fix the validated gaps in the recon → vuln-engine pipeline

You are being asked for **implementation designs against this repository**, not for another patch bundle.
The previous bundle (`Zai-Attackbot/attackbot_fixes/`) is reference material only. Its modules do not
match the real schemas: its merge writes `name`/`url_kind` where the repo reads `parameter`/`location`/`kind`,
its surface loader rejects the repo's `parameter` key, its collaborator cannot be read by the engine's
OOB client, and its SSTI interpreter drops the only candidate that invokes the OOB verifier. Do not
restate it. If you want to reuse a piece of it, show the reconciliation against the code below.

Every claim you make about current behaviour must cite `path:line`. If you need a field or artifact
that does not exist, say so and propose where it comes from — do not invent one. If a premise in this
brief is wrong, refute it with evidence before proposing anything. If you cannot answer an item
without reading a file, name the exact path and symbol you need instead of guessing.

---

## 1. System in one page

**Repo:** `Zai-Attackbot`, branch `attackbot/feature/vuln-engine`, Python 3.11+, no framework.
Engine CLI: `run_engine.py`. Engine tests: `tests/vuln_engine/`. Recon tests: `tests/recon/`.

### Recon side (`service/recon_pipeline/`)

Stages: `passive/*` (wayback, commoncrawl, gau, urlscan, httpjson) → `url_endpoint/` (normalize,
extract, validate, jscrawl) → `graph_normalize/` (merge, score, emit) → `platform/` (scope, dispatch,
scoring, stealth).

Artifacts that matter:

| Artifact | Path | Shape |
|---|---|---|
| Graph | `pipelines/graph_normalize/output/graph_state.json` | `{"nodes": [...], "edges": [...]}` |
| Validation | `pipelines/url_endpoint/output/url_validation.jsonl` | one `ValidationRecord` per URL |
| Parameters | `pipelines/url_endpoint/output/parameters.jsonl` | one `(url, parameter, location, kind)` per row |
| Recon report | `pipelines/url_endpoint/output/report.json` | stage counters |

A graph `observed_parameter` edge carries `props: {"location": "query", "kind": "css|js|page"}`.
Edge endpoints are `from` / `to` (not `src` / `dst`). The URL node's `props.kind` is the same value.
`ValidationRecord` has **no target field** and **no body field** (this is measured, see §2).

### Engine side (`service/vuln_engine/`)

```
seed (Surface[]) → registry → hypotheses(surface) → probes(hypothesis)
     → PolicyGate → transport → Observation[] → interpret() → Candidate
     → independent verifier (response/browser/OOB/...) → Verdict
```

Pure-technique contract (`kernel/technique.py`):

- `Surface` (`kernel/technique.py:165`): `url`, `host`, `param`, `where` (`query|body|path|header|url`),
  `capability`, `label`, `companions`, `read_back`, `capabilities: frozenset[str]`.
- `Hypothesis`, `ProbeSpec` (`kernel/technique.py:296`): `id`, `kind`, `host`, `detail`, `oracle`,
  `canary`, `mark`, `noise`, `requires_context`, `produces`, `purpose`, `payload`. **No `expects` field.**
- OOB probes embed `oob_sentinel(probe_id)` (`kernel/technique.py:139`); the driver substitutes the real
  per-probe URL before building the request.
- Techniques are pure: no I/O, no clock, no LLM. The acid test is that adding a technique touches
  nothing outside `techniques/<name>/`.

Gate (`policy/gate.py`) wraps `platform.dispatch.Dispatcher.decide()` in this order:
scope verdict → **scope-level** `needs_review` denial (unless `allow_needs_review`) → score floor →
escalation eligibility → budgets → `ALLOW`. `EffectRequest.evidence_state` is forwarded to the
escalation policy, but **the driver never sets it** (`scheduler/driver.py:950`), so the graph's evidence
state is currently dropped at the engine boundary.

Relevant policy knobs (`platform/dispatch.py:65`): `min_score=40`, `run_budget=0` (unlimited),
`host_budget=20` default; `run_engine.py:503` passes `profile.host_budget` (50).
Per-probe declared cost is `noise.requests_per_surface`; e.g. `sqli_blind_time` declares 6,
`ssti` declares 1.

OOB: `OobEffect` (`transports/oob.py`) with `local_base=http://127.0.0.1:9009`,
`public_base=http://collaborator.test` defaults. `PolicyGate` already accepts `oob_public_base`
(`policy/gate.py:532`), and `run_engine.py` passes `profile.collaborator_public`.

---

## 2. Measured baseline — do not re-derive, and do not contradict without evidence

These numbers come from the real artifacts and a real-model test suite
(`Zai-Attackbot/verification/`, 45 passing characterisation tests, 6 failing acceptance checks).

**Graph (`graph_state.json`)**

- 2,054 nodes. 255 `observed_parameter` edges: **145 `css` (`ver`), 64 `js` (`ver`), 46 `page` (`p`)**.
  Every edge has `props.location == "query"`. Only two parameter names exist: `ver`, `p`.
- 258 URL nodes are foreign to the target (218 `try.discourse.org`, 20 `api.hackerone.com`,
  20 `www.hackerone.com`); 240 `url_validation.jsonl` rows are foreign.
- 94 nodes have `serving == false` yet `evidence_state == "actively_verified"`:
  **91 `protected` (90 × HTTP 429, 1 × 403), 3 `errored` (HTTP 523)**.
- `report.sources_missing == 1`, but the only zero-row source (`cloud_resource`) has `missing: []`.
- 3 nodes with HTTP 523 are `actively_verified/high/85`.

**Validation (`url_validation.jsonl`)**

- 1,262 rows; 359 of static asset kind; 25 `.well-known` rows; 240 foreign.
- `validate.py:124` treats `429` as `PROTECTED_STATUSES`, so a rate-limited URL is recorded as
  "answered but refused" and then scored as strong evidence.

**Engine behaviour (real seed, real registry)**

- Default graph seed executes **120 arms across 3 techniques** (`ssti`, `xss_dom`, `xss_reflected`),
  0 findings.
- An evaluated SSTI response is dropped: the real observation payload is
  `{'reflected': False, 'occurrences': 0, 'context': 'unknown', 'contexts': [], 'transformed': True}`,
  and `ssti/interpret.py` returns `[]` because it gates on `payload["reflected"]`.
- `Reflection.to_payload()` (`world/observe.py:123`) only records `prefix`/`suffix` when `reflected`
  is true; the transformed branch records neither the expected value nor its offset.
- XXE body probe is JSON (`json_body_request`) under `Content-Type: application/xml`
  (`techniques/xxe/probes.py:65`).
- A surface that **measured** `CAP_INFLUENCE_REMOTE_FETCH` yields `surfaces=1, hypotheses=0` because
  `xxe/hypothesis.py:24` checks `surface.capability == ...` and ignores `surface.capabilities`.
- Shipped manual example (`seed/example_manual_surfaces.yaml`) uses `capability: "ssti"`, which arms
  0 techniques; `capability: "public_param"` arms 4. PyYAML is not installed, so the shipped YAML
  cannot load; JSON seeds work.
- A `where="url"` surface with no `{param}` / `:param` placeholder raises `ValueError` from
  `with_url_parameter` (`techniques/common.py:110`), called during `technique_probes`
  (`scheduler/driver.py:1199`), which aborts the run instead of skipping one surface.
- No HTML body survives the recon pipeline: `ValidationRecord` has no body, `extract.py` parses only
  URLs, and `jscrawl.py` fetches JavaScript bundles only. The last run fetched **0 of 11** bundles.
- `platform.scoring.evidence_state(verified_alive=False, needs_review=False, active=True)`
  returns `"actively_verified"`; `score.py:375` passes `needs_review` only from `scope_state`, and
  never passes `serving`.

**Definition of done (currently red, in `Zai-Attackbot/verification/test_glm_acceptance.py`)**

1a. zero foreign URL nodes; 1b. ≥5 distinct parameter names.
2. body payload physically in the body; path payload physically in the path.
3. one real SSTI lead from an evaluated response.
4. default graph seed arms >3 techniques.
The 45 green tests are the regression guard: `python -m pytest Zai-Attackbot/verification -q`.

---

## 3. Questions

Answer in three sections. For **every** item use this format:

> **Verdict on premise** — confirmed / refuted / insufficient data (cite `path:line`).
> **Design** — files and functions to change, signatures and data shapes, exact behaviour before/after.
> **Tests** — path + test name + the assertion, using real repo models (no mocks of the code under test).
> **Risks / failure modes** — what breaks, what false negatives/positives appear.
> **Open questions** — only if genuinely blocking; otherwise decide and say why.

### A. Confirm and specify (these are believed unambiguous — verify, then design)

**A1. Seed safety.** `with_url_parameter` raises inside `technique_probes`, so one malformed
`where="url"` surface kills the whole run. Design: an `AimError` (or equivalent) raised by the builder,
caught per-surface in the driver, logged as a refused arm; plus validation at seed assembly (manual and
graph) that rejects `where="url"` without a matching placeholder, and `where="body"` without a parameter.
State which layer owns the check and how the arm is represented in the report (`OUTCOME_REFUSED`?).

**A2. Parameter quality.** The graph already carries the discriminator: `edge.props.kind` is `css`/`js`/
`page`, and the 255 edges split exactly 145/64/46. `seed/from_graph.py` reads `props.location` but
ignores `kind`, so `ver` on stylesheets becomes a probe surface. Propose the gate (allowlist on kind,
denylist on asset extensions, or both), where it belongs, and the report counters. Note that a name-based
denylist (`ver`, `v`) is strictly worse than the kind gate on this data — justify any denylist you keep.
Then address supply: only 46 `(page, p)` pairs exist, and acceptance 1b wants ≥5 names. Do not propose
"harvest more URLs" as the whole answer; see B5.

**A3. XXE.** Two independent defects: the body is JSON under an XML content type, and measured
capabilities do not arm the hypothesis. Specify: a raw-body request helper in `techniques/common.py`,
the exact `detail` shape the transport expects (confirm `Http1Effect` accepts `content` + headers), and
`surface.claims(CAP_INFLUENCE_REMOTE_FETCH)` instead of the singular comparison. Confirm the
interpretation keeps a candidate when there is no echo (blind XXE) — the candidate must still carry
`confirm.kind == "oob.read"`.

**A4. Manual seed.** Fix `seed/example_manual_surfaces.yaml` to use real capability tokens
(`public_param`, `can_influence_remote_fetch`, `delayed_response`, `server_stores_input`,
`access_differs_by_session`), not technique names. Decide whether `from_manual.py` should accept
`param` as an alias for `parameter` (the repo's own docs use `parameter`; the bundle uses `param`).
Decide whether PyYAML becomes a hard dependency or the example ships as JSON. Give the exact loader
error messages.

**A5. Receipt semantics.** The report currently conflates "budget exhausted" (`DEFER`) with "policy
refused" (`DENY`). Specify the split in `RunReport`/`CampaignReport`, the effect on the receipts ledger,
and a test that a DEFER is retried on the next round while a DENY is not. `run_engine.py:503,566` is
where the host budget is set; `profile.host_budget` is 50.

**A6. Cloud verdicts.** `verdicts.jsonl` has 72 rows that the graph never reads; `buckets`/`dangling`
are empty. Design the merge: read the artifact, distinguish a provider verdict from a derived claim,
attach it to the cloud node, and define what `evidence_state` a `dangling` bucket gets. Name the
pipeline stage that owns it.

**A7. `sources_missing`.** The counter is `rows_read == 0`, not "expected but missing". Define the
expected source set per run profile and the exact condition for the counter. The current case:
`cloud_resource` has 0 rows and `missing: []`, so the run reports a missing source that is not missing.

**A8. Hermetic gau test.** `tests/recon/test_url_passive.py` shells out to the real binary. Design the
fixture (recorded output file or a fake binary on `PATH`), the per-source timeout, and the assertion
that the stage reports a timeout rather than hanging. Keep one live smoke test behind an opt-in marker.

### B. Decisions — options, then a recommendation

For each: give the options, the consequences in this codebase, a recommendation, and the exact change
if the recommendation is accepted.

**B1. What to do with the 91 `protected` nodes (90 × 429, 1 × 403) and 3 × 523.**
Context: `validate.py` maps 429 to `protected`; `score.py` marks them `actively_verified`; the engine
never receives `evidence_state`, so the label currently affects ranking but not gating. A `needs_review`
**scope** verdict would deny at the gate, but a `needs_review` **evidence** state would not.
Options:
(a) retry 429 with backoff inside `validate.py` and record the final outcome;
(b) add a `rate_limited` validation state + evidence state, distinct from `protected`, that ranks below
verified but is still seedable;
(c) keep `protected`, change `_evidence_state` to consult `serving` and emit `needs_review`;
(d) propagate `Surface.evidence_state` into `EffectRequest` and let the escalation policy decide.
Say which combination you recommend, what happens to the 3 × 523, and whether a 401/403 page should be
seedable (it is often the most interesting surface). Do not silently exclude 91 URLs.

**B2. Target partitioning.** 258 foreign URL nodes and 240 foreign validation rows are in the artifacts.
The validation record has no target field. Options:
(a) per-target artifact roots (`output/<target>/...`) and a run manifest that stamps provenance;
(b) add `target` to `ValidationRecord` and filter at merge;
(c) keep shared artifacts and partition at seed time by registrable domain.
Consider: `canonical_target("app.example.com") == "example.com"` collapses subdomain engagements; CDN
assets found on a target's pages are foreign by host but in scope by provenance. Recommend one, define
the scope key (exact host vs registrable domain vs operator-declared set), and give the migration story
for the existing artifacts.

**B3. Body style.** `Surface` has no `body_style`; real body surfaces do not exist yet (0 discovered).
Options: probe both `application/x-www-form-urlencoded` and `application/json` for every body surface
(two requests per probe); add `body_style` to `Surface` and infer it at validation time from the
response content type / form markup; or infer from the parameter name. Recommend one, state the cost,
and say what happens when the style is unknown. Note `json_body_request` currently builds
`{"param": value}` — that is not a form body.

**B4. Budget shape.** Host budget is 50; the default seed produces 120 arms; `ssti` costs 1 request per
surface, `sqli_blind_time` costs 6. Equal division starves the 6-request techniques and creates false
negatives; a large budget erodes stealth. Options: per-technique floor (`requests_per_surface` reserved
before ranking), surface-major vs technique-major ordering, per-technique budget envelopes, or raising
`host_budget`. Recommend a policy that is explainable in the report and does not lie about coverage.
Include how a starved technique appears (DEFER with reason, not "no finding").

**B5. Where forms and JSON parameters come from.** This is the hidden dependency behind acceptance 1b.
Today the pipeline stores no HTML: `ValidationRecord` has no body, `extract.py` only parses URLs, and
`jscrawl.py` fetches JS only (0/11 succeeded last run). Options:
(a) a new enrichment stage that fetches each validated 2xx page once through `StealthSession`, extracts
forms/inputs/JSON endpoint shapes, and stores only derived observations (no raw bodies, no values);
(b) extend `validate.py` to derive those observations inline, since it already has the response;
(c) rely on JS bundles only — insufficient, and currently broken.
Recommend one, give the request budget, the privacy rule for query values and input defaults, the
artifact shape, and how it feeds `observed_parameter` edges with `kind == "page"` / `"api"`.

### C. Investigate and design — not ready to code

**C1. SSTI evaluation evidence (the hard one).** The technique is pure and the acid test forbids kernel
changes, but the evaluation signal is discarded in `world/observe.py`. Two candidate designs:
(i) **technique-local**: make the canary the *expected evaluated constant*, e.g. send
`{{7*7*191}}<ssti-mark>` and declare `canary="9359"`, `mark="ssti-mark"`. If evaluated, `9359` appears
(real reflection, with context/offset); if not, the literal payload appears and only the mark matches
(`transformed=True`). This needs no kernel change but must argue collision risk and integer formatting.
(ii) **contract extension**: add `ProbeSpec.expects: tuple[str, ...]`, pass it through the driver, and
have `http_observations(..., expects=...)` record which expected token appeared, at what offsets and
contexts. Generic for SSTI/EL/SpEL, but changes the kernel.
Evaluate both against: purity, the acid test, false positives on numbers already on the page, the
`transformed` semantics, and the existing `Reflection` fields. Recommend one and give the full design.
Do not propose matching the raw payload bytes — that was already tried and produced false positives.

**C2. Capability-closure cost.** Closure is opt-in (`--elicit`); the polarity flip is trivial, but nobody
has measured it. Design a measurement protocol on the current 46-surface seed: which world-log events to
count, how to count requests, what "armed a technique" means, and the decision rule for changing the
default. Include the effect on the 50-request host budget.

**C3. JS crawl root cause.** 0 of 11 bundles fetched. `main.py:180` swallows `StealthSession` exceptions
into `log.debug`; the report has `js_bundles`, `js_fetched`, `js_failed`, `js_scope_refused`. Give a
diagnostic plan (what to log, what to reproduce), not a blind fix. Do not propose a new fetcher — the
invariant is one request path.

**C4. Two-gate / differential.** Decide whether `twogate/` should fold into the elicitation/closure pass
or be retired. Base the answer on what `twogate/capability.py` actually measures and whether
`techniques/generic_differential` duplicates it. Give the migration or deletion plan.

**C5. Repeat stages, native resolver, file-disclosure technique.** These are scope questions, not bugs.
For each: state the smallest viable slice, the evidence it would produce, and why it should (or should
not) come before acceptance checks 1a–4. Do not design a new feature unless it unblocks a red check.

---

## 4. Output contract

- One document, sections A / B / C, items in order.
- Per item: Verdict, Design, Tests, Risks, Open questions.
- Cite `path:line` for every statement about existing code. A design that cannot name the function it
  changes is not an answer.
- Tests must import the real modules (`service.vuln_engine.*`, `service.recon_pipeline.*`) and use real
  artifacts where one exists. Do not test a reimplementation of the thing under test.
- No new runtime dependency unless you name the import site and the fallback behaviour.
- Do not propose changes to the technique contract in A or B; if a fix needs it, it belongs in C1.
- End with: a dependency-ordered implementation table (item → files → depends on → red check it turns
  green), and a list of things you deliberately did **not** propose.
