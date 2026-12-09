# Attackbot — implementation design for the recon → vuln-engine seam

Branch `attackbot/feature/vuln-engine`. This document answers brief items A1–A8 (confirm and specify), B1–B5 (decisions), C1–C5 (investigate and design), and ends with the dependency-ordered implementation table and the deliberately-not-proposed list.

## 0. Evidence basis and citation protocol

The repository is **not present in this workspace** (checked `/home/z/my-project/`, `upload/`, `/tmp/`; only the previous patch bundle and the gap-analysis document are here). Every statement about current behaviour below therefore cites one of three evidence classes:

- **[B]** — brief-measured anchor: `path:line` taken from §1/§2 of the brief, produced by the user's verification suite on the current tree (`Zai-Attackbot/verification/`, 45 passing characterisation tests).
- **[G]** — gap-analysis anchor: line-anchored findings in the uploaded `RECON_GAP_ANALYSIS` content, written against HEAD `41a2c12` (R1–R13 / E1–E12).
- **READ `path::symbol`** — a fact the design needs that neither document pins down. Per the brief's own protocol, I name the exact path and symbol instead of guessing. Every READ is a naming/locality check that can adjust identifiers, not the shape of the design.

**Premise audit.** No premise in §2 of the brief is refuted. Every §2 claim that overlaps the gap analysis cross-checks consistent: the 255 parameter edges split 145 css + 64 js + 46 page = `ver` 209 + `p` 46 [G R4]; the 258 foreign URL nodes = 218 + 20 + 20 [B §2]; the 94 mislabelled nodes = 91 protected + 3 errored [B §2, consistent with G R3's 523 example]. The brief's graph (2,054 nodes) and the gap analysis' graph (5,166 nodes, G §2) are different runs of the same pipeline, not a contradiction; all designs below are stated against the brief's verification-suite snapshot and re-anchored by symbol where the tree has moved between snapshots (e.g. `_evidence_state`, cited at `score.py:375` [B] and `score.py:367` [G R3]).

**Reconciliation with the previous bundle** (per the brief, reference material only — nothing below restates its modules). The four schema mismatches are accepted and baked in: the graph/`parameters.jsonl` vocabulary here is `parameter` / `location` / `kind` (A2, B5); the manual-seed key here is `parameter` (A4); C1 does **not** match raw payload bytes and does not reuse the bundle's interpreter; no collaborator service is proposed — OOB touches only the repo's existing `transports/oob.py::OobEffect` and the existing `PolicyGate` wiring (`policy/gate.py:532` [B], `run_engine.py` `profile.collaborator_public` [B §1]).

**Constraint compliance.** No new runtime dependency is proposed except where explicitly named with import site and fallback (A4: `yaml`, optional, fallback `ManualSeedError`; B5 uses stdlib `html.parser`). No technique-contract change is proposed inside A or B; the three contract amendments the analysis would eventually want (`ProbeSpec.expects`, `Surface.body_style`, `Surface.evidence_state`) are explicitly parked as a C1-batched decision in §C1 and §E.

Test paths follow the repo layout (`tests/vuln_engine/`, `tests/recon/` [B §1]); the regression guard is `python -m pytest Zai-Attackbot/verification -q` (45 green) plus the 6 red acceptance checks in `Zai-Attackbot/verification/test_glm_acceptance.py` [B §2]. Each item below names the red check it turns green where one exists: **1a** zero foreign URL nodes; **1b** ≥5 distinct parameter names; **2** body payload physically in the body, path payload physically in the path; **3** one real SSTI lead from an evaluated response; **4** default graph seed arms >3 techniques. The brief itemises five; the sixth red check is presumably the suite-hygiene check ("hermetic and under ~60 s", G §7 last bullet, which the live `gau` test breaks — A8). READ `Zai-Attackbot/verification/test_glm_acceptance.py` to confirm the sixth check's name.

---

## A. Confirm and specify

### A1. Seed safety — one malformed `where="url"` surface kills the run

**Verdict on premise** — confirmed. `techniques/common.py:110` (`with_url_parameter`) raises `ValueError` when the URL template carries no `{param}` / `:param` placeholder [B §2]; the call site is `technique_probes` at `scheduler/driver.py:1199` [B §2], which has no per-surface guard — "one malformed declaration aborts the engagement (proven)" [G E6]. `seed/validate.py` accepts such a surface today [G E6].

**Design** — two layers, different jobs, plus a runtime safety net.

1. **Declarative check at seed assembly — `seed/validate.py` owns it.** Both loaders (`seed/from_manual.py`, `seed/from_graph.py`) already produce a `Surface[]`; route both through one `validate_surfaces(surfaces) -> (surfaces, rejections)` in `seed/validate.py`. Rules:
   - `where == "url"`: URL must contain `{param}` or `:param` (the placeholder syntax `with_url_parameter` itself accepts — READ `techniques/common.py::with_url_parameter` for the exact accepted forms, around `:100–110`).
   - `where in {"query","body","path","header"}`: `param` must be a non-empty string (a body/path/header aim is unbuildable without a parameter name; today a `where="body"` surface is mis-aimed into a query [G E6], which B3 fixes — the *validation* rule is needed now so the B3 builders can assume a param exists).
   - Rejections are data, not exceptions: `{"url", "where", "code": "url_placeholder_missing" | "param_missing", "message"}`. A run with zero valid surfaces after validation still fails loudly (`SeedValidationError`); a run with some valid surfaces proceeds and reports `seed.rejected: [n]` with reasons.
2. **Runtime guard — builder raises `AimError`, driver catches per surface.** In `techniques/common.py`, next to `with_url_parameter`, define `class AimError(ValueError)` and raise it instead of the bare `ValueError` (subclassing keeps any existing test that expects `ValueError` green). At `scheduler/driver.py:1199` (`technique_probes`), wrap the per-surface probe build in `try/except AimError`: no probe is sent, nothing reaches the transport, and the arm is recorded in the existing receipts/coverage ledger with `outcome="refused"`, `reason="aim_error"`, `conclusive=false`. The coverage row shape (`outcome` / `conclusive` keys) is the one already emitted today — e.g. `ssti: {outcome: "none", conclusive: true}` in the last run's coverage [G E10]; READ `scheduler/driver.py::(coverage/receipt row construction)` to bind the exact constructor. Outcome vocabulary proposal: `ran|none|deferred|refused` — `refused` is policy/builder refusal (terminal, not retried), `deferred` is budget (retriable, see A5).

**Tests** — all import real modules; no mock of code under test.

- `tests/vuln_engine/test_seed_validation.py::test_where_url_without_placeholder_is_rejected_not_fatal` — build one bad `Surface(url="https://t.example/page", param="x", where="url", ...)` and one good `where="query"` surface through the real `seed/validate.py` + a real `Engine.run` (real registry); assert the run completes, the good surface's technique produced probes, `report.counts.arms_refused == <armed-technique count>`, and no exception propagated from `scheduler/driver.py:1199`.
- `tests/vuln_engine/test_seed_validation.py::test_body_surface_without_param_is_rejected` — `where="body"`, empty `param` → rejection code `param_missing`.
- `tests/vuln_engine/test_seed_validation.py::test_aim_error_is_caught_per_surface` — call the real `technique_probes` (or `Engine.run`) with a `where="url"` surface lacking a placeholder that was injected *after* validation (simulating a runtime-assembled surface, e.g. from closure); assert `AimError` caught, arm refused, run continues.

**Risks / failure modes** — over-broad catch would mask real builder bugs: catch `AimError` only, never `Exception`. A seed where *every* `where="url"` surface is refused signals a systemic assembly bug, so the report aggregates: if `arms_refused / arms > 0.5`, emit a run-level warning. Existing tests asserting the old `ValueError` type still pass (subclass). The receipts ledger gains refused rows that replay must reproduce deterministically (world log is append-only and replay recomputes decisions [G §1.2 invariant 2] — refused arms must be logged as decisions, not just counters).

**Open questions** — none blocking. The exact coverage/receipt row constructor is a READ (naming only).

### A2. Parameter quality — gate on `kind`, then honest supply accounting

**Verdict on premise** — confirmed. 255 `observed_parameter` edges, 145 `css` / 64 `js` / 46 `page`, all `props.location == "query"`, only names `ver` and `p` [B §2]; edge `props.kind` is the discriminator the seed ignores — `seed/from_graph.py` reads `props.location` and ignores `kind` [B §3 A2], consistent with "kind (carried on the graph edge) is never used to exclude non-HTML assets" [G R4]. `is_plausible_parameter` (`normalize.py:604`) has no cache-buster/analytics denylist [G R4]; `extract.py:194` hardcodes `"location": "query"` [G R4].

**Design** — the gate belongs at **seed assembly** (`seed/from_graph.py::collect_candidates`, the single place surfaces are born [G E1]), not in the graph: the graph is the evidence record and must stay complete; policy belongs where surfaces are selected. Three rules, in this order, plus the counters that make them auditable:

1. **Allowlist on edge `kind`**: `kind ∈ {"page"}` now; widen to `{"page", "api"}` exactly when B5 lands (the `api` kind does not exist in today's edges [B §1: `kind` is `css|js|page`]). This alone removes 209 of 255 edges (all `ver`).
2. **Path-extension denylist as defence in depth**: drop when the URL path ends in an asset extension (`.css .js .mjs .map .png .jpg .jpeg .gif .svg .webp .ico .woff .woff2 .ttf .otf .mp4 .webm .pdf`) *regardless of kind*. Justification for keeping it although the kind gate already wins on this data: `kind` is derived by the extractor (`extract.py` classifies URLs [G R4]); a mislabelled `page` edge on a `.css` path is dropped by path evidence, which is the stronger signal. It is cheap, explainable, and independent of extractor drift.
3. **Name denylist — dropped for asset names, kept small for trackers.** A `ver`/`v` name denylist is strictly worse than the kind gate on this data (it would also kill a legitimate `v` on a future target) and is **not** proposed. What is kept: a tracker-prefix denylist applied to `page`-kind edges only — `utm_*, gclid, fbclid, msclkid, igshid, _ga, ref, si` — justified independently of asset noise: these are page-kind, pass the kind gate, are set by *other* sites' links, consumed by analytics, and would burn host budget without any technique value. On today's data this list matches zero edges (only `p` survives the kind gate), so it is forward-looking for B5's supply.
4. **Report counters** (in the seed section of the engine report, extending the existing skip-counter mechanism — `from_graph` already reports `skipped_no_param` 400/2000 [G R10]): `edges_seen`, `dropped_by_kind: {css: 145, js: 64}`, `dropped_by_extension`, `dropped_tracker`, `candidates_after_filter`.

Supply: after the gate, only 46 `(page, p)` pairs with **one** distinct name survive — acceptance 1b cannot be met by filtering, and "harvest more URLs" is not proposed as the answer (B5 is: forms and JSON keys). Note the interplay with E12: of the 255 edges, 210 sit on dead URLs and the 45 seedable `?p=` edges are `actively_verified` partly because of the alive/serving bug [G E12, R3] — B1 makes those labels true, which is why B1 lands before B5's supply is trusted.

**Tests**

- `tests/vuln_engine/test_seed_from_graph.py::test_asset_kind_edges_are_not_surfaces` — fixture `graph_state.json` (real node/edge shapes: `from`/`to`, `props: {location, kind}` [B §1]) with one `css`, one `js`, one `page` edge; real `from_graph`; assert surfaces only from the `page` edge and `dropped_by_kind == {"css": 1, "js": 1}`.
- `::test_extension_denylist_beats_mislabeled_kind` — `page`-kind edge on `…/style.css?ver=…` → dropped, counted under `dropped_by_extension`.
- `::test_tracker_param_dropped_on_page_kind` — `page` edge with `utm_source` → dropped, counter incremented.

**Risks / failure modes** — a genuine semantic parameter that happens to be named `ver` on an HTML page is dropped only if the extractor also tagged it `css`/`js` or the path is an asset — acceptable (WordPress `?ver=` is a cache-buster even on pages). After the gate, the default 40-cap (`DEFAULT_MAX_SURFACES = 40`, `from_graph.py:153` [G E1]) stops being the binding constraint — the binding constraint becomes supply, which is B5's problem. False positives: none (filtering only); false negatives: documented above.

**Open questions** — none blocking.

### A3. XXE — raw XML body, capabilities arming, honest blind candidate

**Verdict on premise** — confirmed on all three counts. `techniques/xxe/probes.py:65` builds a JSON body (`json_body_request`) under `Content-Type: application/xml` [B §2; G E5: `{"xml": "<xml…>"}` then the content-type override]; `techniques/xxe/hypothesis.py:24` compares `surface.capability = CAP_INFLUENCE_REMOTE_FETCH` and ignores `surface.capabilities` [B §2; G E5], while `Xxe.surfaces()` accepts the wider set — proven `surfaces=1, hypotheses=0` for `capability=public_param` + remote-fetch in `capabilities` [B §2; G E5]. Current interpret emits a candidate for any completed exchange and the OOB verifier refuses them [G E5].

**Design**

1. **Raw-body helper — `techniques/common.py`.** Add next to `json_body_request`:
   ```python
   def raw_body_request(url, body, content_type, *, headers=None, method="POST") -> dict
   ```
   returning the **same detail shape** `json_body_request` returns, with the serialized body replaced by the raw string and `Content-Type` set to `content_type`. This is shape-preserving by construction: `json_body_request`'s detail is the only body shape proven to reach the transport end-to-end (SQLi builds JSON bodies [G E6] and the engine proves `sqli` on DVWA [G §2 works-list]), so mirroring it cannot invent an unsupported field. The brief asks to confirm `Http1Effect` accepts `content` + headers: insufficient data in this workspace — READ `service/vuln_engine/transports/http1.py::Http1Effect` (field names) and `techniques/common.py::json_body_request` (which key the builder uses for the body). The design does not depend on the answer: whatever key `json_body_request` uses for the serialized JSON, `raw_body_request` uses for the raw string.
2. **`techniques/xxe/probes.py`** — `where="body"` probes call `raw_body_request(url, xml_document, "application/xml")` where `xml_document` is the technique's full entity-carrying XML document (payload templates stay technique-internal). Query/header aims unchanged.
3. **`techniques/xxe/hypothesis.py:24`** — replace the singular comparison with the membership predicate, with **no kernel change** (A/B constraint):
   ```python
   if not (CAP_INFLUENCE_REMOTE_FETCH == surface.capability
           or CAP_INFLUENCE_REMOTE_FETCH in surface.capabilities):
       return []
   ```
   The brief suggests `surface.claims(...)`; if that helper does not exist on `Surface` (`kernel/technique.py:165` [B §1] lists no such method), adding it is a kernel-file change — parked as a C1-batched amendment if a sweep finds more than one call site (READ: `rg "surface.capability ==" service/vuln_engine/techniques/`). Until then the inline predicate is identical and constraint-compliant.
4. **`techniques/xxe/interpret.py`** — split on how the probe was armed (the technique knows its own probes; `interpret(hypothesis, observations)` receives the hypothesis [G §1.2]):
   - **Blind (oob-armed probe: payload embeds `oob_sentinel(probe_id)`, `kernel/technique.py:139` [B §1])** — keep a candidate on *any* completed response for that probe, carrying `confirm.kind == "oob.read"` tied to the probe id (the existing verifier then polls `OobEffect`, `transports/oob.py` [B §1]). This is the one legitimate "no echo" candidate.
   - **Echo-armed probes** — candidate only when the observation actually carries reflected entity evidence (file contents / error signature / mark). The current "candidate for any HTTP answer" [G E5] is what made the count meaningless; the split removes it.
   - Either way, no candidate is emitted for a probe whose request was refused/deferred (receipts say it never ran).

**Tests**

- `tests/vuln_engine/techniques/test_xxe.py::test_body_probe_is_raw_xml` — real `Xxe.probes(hypothesis)` for a `where="body"` surface; assert the body detail is the raw XML string (starts with `<?xml` or `<!DOCTYPE`), is not JSON (does not start with `{`), `Content-Type == "application/xml"`, method is POST, and the detail's key set equals `json_body_request(...)`'s key set.
- `::test_remote_fetch_in_capabilities_arms_hypothesis` — real `Xxe.hypotheses(surface)` with `capability="public_param"`, `capabilities=frozenset({"can_influence_remote_fetch"})` → `len(hypotheses) >= 1` (the measured counter-example: `surfaces=1, hypotheses=0` [B §2]).
- `::test_blind_candidate_carries_oob_confirm` — real `interpret` on a plain 200 observation for an oob-armed hypothesis → exactly one candidate, `confirm.kind == "oob.read"`; echo-armed hypothesis with a non-reflecting observation → zero candidates.

**Risks / failure modes** — parsers rejecting `application/xml` without charset (rare; if seen, a `text/xml` probe *variant* is a technique-internal addition, not a new helper). Parsers with entity expansion disabled produce neither echo nor OOB hit → no candidate (honest negative). If the collaborator is down, blind candidates are unverifiable — that is the existing E9 startup-gate problem, referenced but not redesigned here (the repo now has `OobEffect` defaults and `profile.collaborator_public` wiring [B §1]).

**Open questions** — none blocking; the two READs are naming checks.

### A4. Manual seed — real capability tokens, `parameter` canonical, JSON example, exact errors

**Verdict on premise** — confirmed. `seed/example_manual_surfaces.yaml` declares `capability: "ssti"` (and `"xxe"`), values not in the closed 8-token vocabulary, so all 10 techniques arm zero [G E7; B §2: `capability: "ssti"` arms 0, `capability: "public_param"` arms 4]; PyYAML is not installed and not in `requirements.txt`, so loading the shipped YAML raises `ManualSeedError` [G E7; B §2]; the docstring points to a non-existent module [G E7]. The vocabulary is closed: `public_param, http_response_reflects_input, can_influence_remote_fetch, delayed_response, server_stores_input, access_differs_by_session, cross_account_readable, script_execution` [G §1.2].

**Design**

1. **Example file.** Rewrite `seed/example_manual_surfaces.yaml` using only real tokens (`public_param`, `can_influence_remote_fetch`, `delayed_response`, `server_stores_input`, `access_differs_by_session`), and **also ship `seed/example_manual_surfaces.json`** as the canonical, guaranteed-loadable twin (identical content; JSON seeds already work [B §2]). Keep the loader's existing envelope key (READ `seed/from_manual.py` for the top-level key the loader actually reads); fix the docstring to reference `run_engine.py`.
2. **`parameter` vs `param`.** Canonical input key is **`parameter`** (the repo's own docs use it; the bundle's `param` is the mismatched one). `from_manual.py` accepts `param` as an alias: if both keys are present and differ → error; if only `param` → accept and normalise onto the `Surface` dataclass field `param` (`kernel/technique.py:165` [B §1]).
3. **Capability input.** Loader accepts `capability` (str) and optional `capabilities` (list of str); `capabilities` defaults to `{capability}` when absent; every token is validated against the live vocabulary constant (READ for its symbol: it backs the closed vocabulary [G §1.2], likely in `kernel/` — the loader must import it, not duplicate the list).
4. **PyYAML stays optional; JSON is the shipped format.** Import site: `seed/from_manual.py`, `try: import yaml except ImportError:` → `raise ManualSeedError(...)`. Rationale: the engine has no framework and one optional human-format input does not justify a hard dependency; the JSON example removes the out-of-the-box failure mode entirely. Fallback behaviour is the exact error below.
5. **Exact loader error messages**:
   - YAML without PyYAML: `ManualSeedError: <path>: PyYAML is not installed (import yaml failed). Install it (pip install pyyaml) or use the JSON example: seed/example_manual_surfaces.json`
   - Missing parameter key: `ManualSeedError: <path> surface 2 (url=https://t.example/search): missing required key 'parameter' (alias accepted: 'param')`
   - Unknown capability: `ManualSeedError: <path> surface 3 (url=...): unknown capability 'ssti'; valid capabilities: access_differs_by_session, can_influence_remote_fetch, cross_account_readable, delayed_response, http_response_reflects_input, public_param, script_execution, server_stores_input`
   - Bad `where`: `ManualSeedError: <path> surface 4 (url=...): 'where' must be one of: body, header, path, query, url (got 'cookie')`
   - Placeholder rule shared with A1, same wording: `... where='url' requires a '{param}' or ':param' placeholder in the URL`
6. **Wire `from_manual` through A1's `validate_surfaces`** so manual seeds get the same placeholder/param rules (one validator, two loaders).

**Tests**

- `tests/vuln_engine/test_manual_seed.py::test_shipped_example_loads_and_arms` — load the real `seed/example_manual_surfaces.json` through the real loader; assert every surface's capability ∈ vocabulary and, arming over the real registry, `sum(len(t.hypotheses(s)) for t in registry.all() for s in surfaces) >= 4` per the measured `public_param` arms-4 baseline [B §2].
- `::test_unknown_capability_message_is_exact` — assert the full error string above (the message is part of the contract).
- `::test_param_alias_normalises` — a seed using `param:` yields a `Surface` equal to the `parameter:` variant.
- `::test_yaml_without_pyyaml_raises_with_remediation` — monkeypatch the loader's yaml-availability probe to unavailable (design the loader with a module-level `_yaml_available` set by a guarded import, so the test is hermetic even on a machine with PyYAML); assert `ManualSeedError` with the remediation text.

**Risks / failure modes** — alias acceptance can hide typos (`paramter` still errors — fine); vocab drift between the constant and docs is prevented by importing the constant. The YAML example remains a trap for users without PyYAML — mitigated by the error message pointing at the JSON twin.

**Open questions** — none blocking (two READs: envelope key, vocabulary constant symbol).
### A5. Receipt semantics — split budget `DEFER` from policy `DENY`

**Verdict on premise** — confirmed. The last run printed one number for two different things: `counts.probes_refused = 140` was entirely budget `DEFER`, not scope/policy denial [G E10], and the gate's tally was `20 ALLOW / 140 DEFER` with every defer being `host budget exhausted for qbsco.net` [G §2]. The gate wraps `Dispatcher.decide()` in the order scope verdict → scope-level `needs_review` denial → score floor → escalation eligibility → budgets → ALLOW [B §1], so budget exhaustion and scope/score refusal are already distinct decisions inside the dispatcher — the conflation happens in reporting and in retry behaviour. Host-budget wiring sits at `run_engine.py:503` and `:566`; `profile.host_budget` is 50 while `DispatchPolicy.host_budget` defaults to 20 (`platform/dispatch.py:65`) [B §1; G E2].

**Design**

1. **Decision vocabulary, unchanged; report vocabulary, split.** `Dispatcher.decide()` already distinguishes the cases; the change is in how the driver records them (READ `platform/dispatch.py::Dispatcher.decide` return type — decision kind and reason fields — and `scheduler/driver.py` receipts construction):
   - `DENY` — terminal policy refusal: scope verdict, scope-level `needs_review`, score floor. Recorded once, never resubmitted.
   - `DEFER` — budget only: `reason ∈ {host_budget, run_budget}`. Recorded and placed on the retry ledger.
   - Receipt rows gain `outcome: "allow"|"defer"|"deny"` and a machine-readable `reason` (today's receipts carry the human string, e.g. `"host budget exhausted for qbsco.net"` [G E2]).
2. **Report split in `RunReport` / `CampaignReport`** (READ the report dataclasses in the engine's reporting module for exact field names): `counts: {probes_allowed, probes_deferred, probes_denied}` replacing the single `probes_refused`; `deferred_reasons: {host_budget: n, run_budget: n}`; `denied_reasons: {scope: n, score_floor: n, needs_review: n}`. Coverage (per technique) gains `outcome: "ran"|"none"|"deferred"|"refused"` with `conclusive: false` for deferred — today `ssti: {outcome: "none", conclusive: true}` is printed for surfaces that ran while starved techniques are simply absent [G E10]; after the split, a starved technique *must* appear as `outcome: "deferred", conclusive: false`, never as a silent absence and never as "no finding".
3. **Retry semantics.** `Engine.run` (`scheduler/driver.py:369` iteration [G E2]) gains a round loop: probes that deferred are collected into `pending`; the next round re-decides only `pending` DEFER rows (deduplicated by probe id); DENY rows are never resubmitted. The loop ends when `pending` is empty, a round re-defers everything (no progress), or `profile.rounds` (new engine-side knob in `run_engine.py`, default 2) is hit. Note the dependency: a retry only becomes *fruitful* once B4's fairness policy can free budget mid-run (e.g. a technique completing its surfaces releases its share); without B4 the second round correctly re-defers and the report shows `deferred_final` — honest, just not rescuing anything.
4. **Idempotence guard.** A deferred probe that is re-decided must not double-execute if it was in fact already sent (race between defer and send); the pending ledger keys on probe id and the world log (append-only, replay recomputes decisions [G §1.2 invariant 2]) stays the source of truth.

**Tests**

- `tests/vuln_engine/test_receipts.py::test_budget_defer_is_reported_separately_from_deny` — real `PolicyGate` + `Dispatcher` with `DispatchPolicy(host_budget=1)`; run the real `Engine` over a 2-surface seed on one host with a cost-1 technique; assert `counts.probes_deferred == 1`, `counts.probes_denied == 0`, and the legacy `probes_refused` key no longer counts budget deferrals.
- `::test_deny_is_terminal_defer_is_retried` — same setup but one surface's host is out of scope (real scope engine, out-of-scope boundary set [G §6]); assert exactly one DENY receipt for it across both rounds (never resubmitted), while the deferred probe appears in the round-2 decision ledger (ALLOW or re-DEFER).
- `::test_starved_technique_is_deferred_not_absent` — coverage for every armed technique exists with `conclusive: false` when its probes deferred (the E10 regression).

**Risks / failure modes** — consumers of `counts.probes_refused` (scripts, dashboards) must migrate; keep the old key for one release with the new semantics documented, then remove. Round 2 re-decisions grow the world log (bounded by `profile.rounds`); replay must be deterministic. If the pending ledger ever drops rows, coverage silently loses "starved" techniques again — the E10 test above is the guard.

**Open questions** — none blocking. Binding the exact receipt/report constructors is a READ; the vocabulary (`allow/deny/defer`) is already observable in the run output [G §2].

### A6. Cloud verdicts — `verdicts.jsonl` must reach the graph, honestly

**Verdict on premise** — confirmed. The cloud run probed 72 names; `buckets.jsonl` and `dangling.jsonl` are 0 lines, while `graph_normalize/sources.py` reads exactly those two files and not `verdicts.jsonl` (72 rows), so the run contributes zero nodes [G R11; B §2]. All 72 rows are `evidence_class: derived` — guessed brand shapes, not CNAME-claimed absences [G R11] — and `counts.dangling: 72` overstates them as takeover candidates [G R11; B §2]. `from_graph` can consume `cloud` nodes as surfaces (it reads url/service/cloud only [G R12]).

**Design** — owner: the **graph_normalize merge stage**, via its source reader.

1. **Reader.** Extend `graph_normalize/sources.py`'s cloud input (an in-flight reader exists but has never had data [G R11]) to read `pipelines/cloud_resource/output/verdicts.jsonl` in addition to `buckets.jsonl` / `dangling.jsonl`. READ `pipelines/cloud_resource/output/verdicts.jsonl` (first row) for the exact field names beyond `evidence_class`; the mapping is defined by semantics:
   - `evidence_class == "derived"` (guessed shape, no DNS/CNAME proof) → **no graph node**; counted in the cloud report as `derived_guesses` (see 3). Rationale: 72 speculation nodes would repeat the R12 bloat problem (2,054 `needs_review` network nodes dominating an 8.3 MB document [G R12]).
   - `evidence_class == "provider"` (provider-verified observation: an existing bucket, or a CNAME-claimed absence) → a `cloud` node with the verdict attached as node props (`{name, evidence_class, cname?, verdict}` — bind exact keys from the artifact).
2. **Evidence states** (vocabulary as observed in the graph: `needs_review, historical, dead, actively_verified, passive, unverified` [G §2]):
   - A `dangling` bucket — a CNAME-claimed absence, the real takeover candidate → `evidence_state: "needs_review"`: it is a checkable claim requiring a decision, ranked seedable-but-unproven.
   - An existing bucket (`buckets.jsonl` row) → `evidence_state: "passive"`: observed to exist via the provider/DNS, nothing more claimed.
   - Derived guesses never get an evidence state because they never become nodes.
3. **Honest counters** in the cloud stage's own report (`pipelines/cloud_resource/output/report.json`): `dangling` counts only CNAME-claimed rows; `derived_guesses: 72` counts the rest. The current `counts.dangling: 72` line [G R11] disappears.
4. **Engine side.** Nothing required now: `from_graph` can already consume `cloud` nodes [G R12]; a takeover *technique* is R10-class work and is deliberately not proposed (§E). The `needs_review` label is what keeps these nodes visible to a future consumer without letting them consume budget today.

**Tests**

- `tests/recon/test_graph_normalize_cloud.py::test_verdicts_jsonl_reaches_graph` — fixture `verdicts.jsonl` with 2 `derived` + 1 provider-dangling row, empty `buckets.jsonl`/`dangling.jsonl`; run the real sources reader + merge + score; assert exactly 1 cloud node, `evidence_state == "needs_review"`, and the derived rows produced no nodes.
- `::test_bucket_row_is_passive` — a `buckets.jsonl` row → cloud node `evidence_state == "passive"`.
- `::test_dangling_counter_counts_only_cname_claimed` — the cloud report's `dangling == 0` and `derived_guesses == 2` for the fixture above.

**Risks / failure modes** — mis-keying nodes if the artifact's field names differ from the assumed semantics (the READ in 1 removes this). Operator surprise when `dangling: 72` becomes `dangling: 0` — that is the point, and the release note should say so. If a provider-verdict row carries a host that fails the scope engine (B2), the node is still created (graph is evidence) but not probed — consistent with the CDN-asset rule in B2.

**Open questions** — none blocking.

### A7. `sources_missing` — count "expected but absent", not "zero rows"

**Verdict on premise** — confirmed. `report.sources_missing == 1` while the only zero-row source (`cloud_resource`) lists `missing: []` [B §2; G R12: "the run report says sources_missing: 1 while every source row lists missing: [] — an observability bug in the counter"]. The counter is computed as `rows_read == 0`, not "expected but missing" [B §3 A7]. The current case is a source that *ran and legitimately found nothing* being reported as missing.

**Design**

1. **Expected source set.** The set of sources the run profile planned to execute — owned by the runner that schedules pipelines (READ the run-profile/plan structure; `platform/runner.py` repeats declared stages [G R9], so the planned set already exists there). A source is *expected* iff it was planned for this run and target.
2. **Per-source status vocabulary**, replacing the single counter:
   - `ok` — rows_read > 0;
   - `empty` — planned, ran, artifact exists, 0 rows (a real result: "no cloud resources for this target");
   - `missing` — planned, but the artifact file does not exist (stage did not run / crashed before writing);
   - `error` — the stage ran and reported a fatal (e.g. the class of failure in R2/R8, where a `fatal` names an unbuilt Docker image and the pipeline continues [G R2, R8]).
3. **Counter definition**: `sources_missing = |{s : status(s) == "missing"}|` — i.e. expected ∧ artifact absent. `cloud_resource` with 0 rows and an existing artifact → `empty`, not missing; `sources_missing` becomes 0 for the current run.
4. **Where**: the report builder that aggregates source rows (READ: locate the `sources_missing` computation — `rg "sources_missing" service/recon_pipeline/`; per the brief the recon report is `pipelines/url_endpoint/output/report.json` stage counters [B §1], but the row shape with per-source `missing: []` [B §2] suggests the aggregation lives in the platform runner or graph emit; the definition above is location-independent).
5. **Visibility**: keep the per-source rows (`{source, rows_read, missing: [...]}`) and add `status`; the top-level `sources_missing` keeps its name but changes meaning per 3.

**Tests**

- `tests/recon/test_graph_report.py::test_zero_row_source_is_empty_not_missing` — real report builder fed a source table where `cloud_resource` has `rows_read: 0` and an existing artifact row; assert `sources["cloud_resource"]["status"] == "empty"` and `report["sources_missing"] == 0`.
- `::test_planned_source_without_artifact_is_missing` — a planned source with no artifact row → `status == "missing"`, `sources_missing == 1`.
- `::test_fatal_stage_is_error_not_missing` — a source whose stage reported a fatal → `status == "error"` (distinct from both).

**Risks / failure modes** — "empty" for a source that should never be empty (e.g. wayback on any real target) hides upstream breakage; mitigation is per-source review, not a new mechanism: the status row makes it *visible* that the stage ran, which is strictly more information than today. Alerting scripts keyed on `sources_missing` change meaning — release note required.

**Open questions** — none blocking.

### A8. Hermetic `gau` test — fake binary, per-source timeout, opt-in live smoke

**Verdict on premise** — confirmed. `tests/recon/test_url_passive.py` shells out to the real binary; the failing test `test_run_all_gau_is_no_longer_docker_skipped_without_docker` invokes the real `gau` over the network for 312 s and asserts `urls == 0` [G §2, R13], in a suite whose `conftest.py` claims "no test in this directory touches Docker, DNS or the network" [G §2]. `gau_native.fetch` defaults to the stage timeout (600 s), so one absent/slow source can block the stage for ten minutes [G R13]; the 60 s cut-off earlier was only because the CLI passed `--timeout 60` [G R13].

**Design**

1. **Fixture: a fake `gau` binary on `PATH`, not a recorded-output file.** The stage's seam is the process boundary (subprocess); only a fake binary exercises argument wiring, exit codes, and timeout handling. Fixture writes a tiny script to `tmp_path/bin/gau`, `chmod +x`, and prepends it to `PATH` via `monkeypatch.setenv`:
   - `gau_good` — emits 3 recorded URLs to stdout, exit 0;
   - `gau_sleep` — `time.sleep(60)`, no output;
   - `gau_fail` — exit 1, stderr message;
   - `gau_garbage` — emits non-URL lines, exit 0 (parse robustness).
   Script body: `#!/usr/bin/env python3` + a few lines (repo targets Linux; Docker-free native path is the whole point [G §1.3]).
2. **Per-source timeout.** `gau_native.fetch` currently inherits the stage timeout (600 s) [G R13]. Change: an explicit per-source timeout parameter (default 30 s) passed to the subprocess call; on expiry the child is killed, the source row is recorded `status: "timeout"`, and the stage continues to the next source. The timeout must be injectable (parameter or module constant) so the test can set 0.5 s. READ: module path of `gau_native.fetch` (the passive-source rewrite [G §1.3]; locate by `rg -l "gau_native" service/recon_pipeline/pipelines/`) and its current signature.
3. **Stage report**: per-source rows gain `{source, status: ok|timeout|error|empty, rows, error}`; `ok` stays true if ≥1 source produced rows (a stage that produces nothing is `ok: false` with reasons — the loud-fail contract from R2's lesson).
4. **Replace the failing live test** with the fake-binary version, preserving its property (the stage runs without Docker). **Keep one live smoke test** behind an opt-in marker: `@pytest.mark.live` + skipif `not os.environ.get("ATTACKBOT_LIVE")`, asserting the real binary produces a row (not `urls == 0`, which is host-dependent [G R13]). READ the repo's pytest config (markers registration — `pyproject.toml` / `pytest.ini` / `conftest.py`) and register `live` there; also add `-m "not live"` to the default addopts so the default suite stays hermetic.
5. **Hermeticity assertion for the suite**: a `tests/recon/conftest.py` guard that fails if any test exceeds a wall-clock budget (e.g. 60 s per test) — cheap insurance for the "under ~60 s" acceptance bullet [G §7].

**Tests**

- `tests/recon/test_url_passive.py::test_gau_native_replays_fake_binary_output` — `gau_good` on PATH; real stage run; assert 3 URLs harvested, source row `status: "ok"`.
- `::test_gau_native_timeout_is_reported_not_hung` — `gau_sleep` + per-source timeout 0.5 s; assert the stage returns in < 5 s with `status: "timeout"` and `rows == 0` (this is the anti-hang regression).
- `::test_gau_native_error_exit_is_reported` — `gau_fail` → `status: "error"`, error text captured.
- `::test_gau_live_smoke` — marker `live`, skipped by default; runs the real binary only with `ATTACKBOT_LIVE=1`.

**Risks / failure modes** — a fake binary drifts from the real CLI (argument or output-format changes); mitigated by the live smoke in a weekly/CI lane. PATH manipulation must be monkeypatch-scoped (it is). The 30 s default is a policy choice — record it in the source manifest (the rewrite ships one [G §1.3]) so operators can tune it per source.

**Open questions** — none blocking; the `gau_native` module path is a READ.
---

## B. Decisions — options, consequences, recommendation, exact change

### B1. The 91 `protected` nodes (90 × 429, 1 × 403) and 3 × 523

**Verdict on premise** — confirmed. `validate.py:124` treats `429` as `PROTECTED_STATUSES`, so a rate-limited URL is "answered but refused" and then scored as strong evidence [B §2]; `score.py:375` passes `needs_review` only from `scope_state` and never passes `serving`, and `platform.scoring.evidence_state(verified_alive=False, needs_review=False, active=True)` returns `"actively_verified"` [B §2] — the same conflation gap doc R3 pinned at `score.py:367` (`verified = bool(node.props.get("alive"))`) with `merge.py:854` correctly defining `serving = state in {"verified","redirected"}` [G R3]. Measured: 94 nodes with `serving == false` yet `actively_verified`; the 3 × 523 are `actively_verified/high/85` [B §2; G R3 example node]. The engine never receives `evidence_state`: `EffectRequest.evidence_state` is forwarded to the escalation policy but the driver never sets it (`scheduler/driver.py:950`) [B §1].

**Options and consequences.**
- **(a) retry 429 with backoff inside `validate.py`** — converts transient rate limits into real verdicts, but every retry is traffic against a host that is *telling us to slow down* (stealth cost), and a hard rate limiter stays 429 regardless.
- **(b) new `rate_limited` validation + evidence state** — correct taxonomy (429 = pacing refusal, not authorisation refusal), ranks below verified, still seedable; needs a scoring band and a `from_graph` refuse-set decision.
- **(c) `_evidence_state` consults `serving`** — the R3 fix; `serving == false` can never be `actively_verified`; kills the `high/85` lie for all 94 nodes.
- **(d) propagate `Surface.evidence_state` into `EffectRequest`** — plumbing only; `Surface` (`kernel/technique.py:165` [B §1]) has no `evidence_state` field today, so (d) is a **technique-contract change** and is therefore *not* taken in B (parked with the C1-batched amendments, §E). Until then the engine's gate has the scope-level `needs_review` denial [B §1] but no evidence-state input — acceptable, because recon-side ranking is what actually decides what gets probed.

**Recommendation: (b) + (c) + a minimal, single-shot version of (a); (d) deferred to the C1 batch.** Nothing is silently excluded — all 94 stay in the pool with honest labels.

**Design — exact change.**
1. `url_endpoint/validate.py` — split `PROTECTED_STATUSES` (`:124`): `429` maps to a new validation state `rate_limited`; `401/403` remain `protected` (READ the current set contents at `:124` to keep any other members). At the end of the validation batch, re-validate the batch's `rate_limited` rows **once**, after a fixed 2 s pause (the batch's other URLs give natural cool-down; no exponential loop — one retry, terminal state whatever it returns).
2. `platform/scoring.py::evidence_state` + `graph_normalize/score.py::_evidence_state` (`:375`, R3's `:367` anchor for the same function family): the caller stops passing `alive` as the verification signal — `verified_alive = bool(serving and alive)` with `serving` per `merge.py:854`. Mapping after the change: `verified_alive ∧ active → actively_verified`; `active ∧ ¬verified → needs_review`; `needs_review` from scope stays `needs_review` (pass-through). New input state `rate_limited → evidence_state "rate_limited"` (new value in the graph's evidence vocabulary), band **low**, ranked below `verified`/`needs_review`, above `dead`.
3. The 3 × 523: already `errored`; after (c) they become `needs_review`/low (an origin-down page is a real, checkable URL that may serve later) — the `actively_verified/high/85` labels become impossible.
4. **401/403 seedability: yes, deliberately.** A 403 page is usually an authorisation boundary — often the most interesting surface. It becomes `needs_review` (downgraded from `actively_verified`), seedable, and its rank (not exclusion) decides whether it gets budget.
5. `from_graph`: the refuse set stays `{dead}` + `{historical unless --graph-include-historical}` [G E12]; `rate_limited` and `protected`-`needs_review` are *not* refused (READ `seed/from_graph.py` evidence filter to confirm `rate_limited` needs adding to the allowed set explicitly if the filter is an allowlist rather than a denylist).

**Tests**

- `tests/recon/test_url_validate.py::test_429_is_rate_limited_not_protected` — real validate on a 429 response (local fixture server) → validation state `rate_limited`; after the single retry still 429 → terminal `rate_limited`.
- `::test_429_retry_can_promote_to_verified` — first 429, then 200 on retry → state `verified`, one retry only.
- `::test_403_is_protected_and_seedable` — 403 → `protected`, evidence `needs_review`, not `actively_verified`.
- `tests/recon/test_graph_score.py::test_serving_false_is_never_actively_verified` — score a node with `alive: true, serving: false, http_status: 523` through the real `_evidence_state`/scoring path; assert `evidence_state == "needs_review"` and band ≠ high (the R3 regression).
- `tests/recon/test_graph_score.py::test_rate_limited_evidence_state_ranks_below_verified` — same-score comparison shows `rate_limited` < `needs_review` < `actively_verified` ordering.

**Risks / failure modes** — relabelling 91 nodes changes downstream comparisons between runs (release note). One extra request per rate-limited URL in the batch (bounded by the validation selection, 200 URLs [G R5] — at most +90 on this dataset). If `rate_limited` is accidentally excluded by a future `from_graph` allowlist, 90 URLs silently vanish — the seedability test is the guard. (d)'s absence means the escalation policy still sees no evidence state; harmless today because nothing consumes it [B §1].

**Open questions** — none blocking.

### B2. Target partitioning — 258 foreign nodes, 240 foreign rows, no `target` field

**Verdict on premise** — confirmed. `ValidationRecord` has no target field (measured [B §1]); `validate.py:862` loads all previous records from the single `url_validation.jsonl`, merges (`:747–760`) and rewrites (`:934`) with no target key [G R1]; the graph then reads the file wholesale [G R1]. Measured foreign: 258 URL nodes (218 `try.discourse.org`, 20 `api.hackerone.com`, 20 `www.hackerone.com`), 240 foreign validation rows [B §2] — the residue of a HackerOne-engagement run contaminating a qbsco graph [G R1].

**Options and consequences.**
- **(a) per-target artifact roots + run manifest** — the durable fix, but every pipeline is a plugin writing under its own fixed `output/` [G §1.1], so this changes the platform contract for all plugins plus a migration of all existing artifacts. Highest cost, slowest to land.
- **(b) add `target` to `ValidationRecord`, filter at merge** — smallest honest fix at the data layer; the writer stamps, the merger enforces.
- **(c) partition at seed time by registrable domain** — no artifact change, but the shared file keeps growing across engagements and `canonical_target("app.example.com") == "example.com"` collapses subdomain engagements that a program may deliberately split.

**Recommendation: (b) now, (c) as a seed-side belt at the *host* level, (a) as the structural follow-up after acceptance 1a is green.** The scope key is the **operator-declared engagement scope set** (the program's typed in/out-of-scope assets from the scraper [G §1.1]; the program-scope loader works [G §6]), matched with `www`-normalisation (`canonicalize_host` currently does neither registrable reduction nor `www` stripping — the one-flag footgun that classed every bare `hackerone.com` URL as foreign and still reported `ok: true` [G R6]). Exact host vs registrable domain is the wrong dichotomy: the program declares the boundary; `www`-normalisation is the only fuzz we add.

**Design — exact change.**
1. `ValidationRecord` gains `target: str`, stamped by `validate.py` from the run's target (READ how stages receive run context — the plugin/manifest config [G §1.1]).
2. Merge guard at `validate.py:747–760`: rows whose `target` differs from the current run's target are excluded from the merge and counted `foreign_rows_ignored` (never silently absorbed, never deleted).
3. `graph_normalize` reads only matching-target rows (second belt) — zero foreign nodes is acceptance 1a.
4. `seed/from_graph.py` host filter: surfaces are generated only for hosts inside the engagement scope set (the engine's scope engine already computes scope verdicts per host [G §1.2 invariant 2, §6]); out-of-scope-host surfaces are counted `dropped_host_out_of_scope` rather than armed and denied at the gate (cheaper, and the report explains itself). **Provenance vs probe-scope are distinct**: a CDN asset found on the target's pages is *foreign by host, in scope by provenance* — it keeps `target = qbsco.net`, stays in the graph, is not probed by the engine (scope verdict), and is not counted "foreign" for 1a.
5. Migration for existing artifacts: a one-off script (e.g. `scripts/repartition_validation.py`) partitions the legacy `url_validation.jsonl` by registrable-domain-vs-declared-scope match into per-target files; unmatchable rows are quarantined with `target: "unknown"`, excluded from every run, and reported. The already-mixed file cannot be re-provenanced perfectly — quarantine is honest, re-running recon per target is the cure (and the graph for target X is rebuilt from the partitioned rows).
6. Follow-up (a) — per-target roots `output/<target>/...` with a run manifest stamping provenance — is scheduled after 1a, not before; it is a platform-wide convention change and does not unblock the red check.

**Tests**

- `tests/recon/test_url_validate.py::test_foreign_rows_are_not_merged` — two consecutive real validate runs (target A, then target B); assert B's `url_validation.jsonl` contains only B rows and `foreign_rows_ignored` counts A's.
- `tests/recon/test_graph_merge.py::test_zero_foreign_nodes_for_target` — merge a partitioned artifact set; assert the resulting graph has zero URL nodes whose host is outside the declared scope set (acceptance 1a, real merge + score).
- `tests/vuln_engine/test_seed_from_graph.py::test_cdn_host_surface_not_seeded_but_kept_in_graph` — graph contains a CDN-host URL with target provenance; `from_graph` emits no surface for it and increments `dropped_host_out_of_scope`.
- `tests/recon/test_normalize.py::test_www_normalisation_in_scope_match` — `www.hackerone.com` target scope matches bare `hackerone.com` URLs (the R6 regression: no 97 % foreign classification, no silent `ok: true`).

**Risks / failure modes** — a wrong scope set silently shrinks the target (R6 showed the report lying with `ok: true`); mitigation: the run report gains loud counters `foreign_by_provenance` and `dropped_host_out_of_scope`, and `ok` becomes false for review when the dropped fraction exceeds a threshold (e.g. >50 %). The migration quarantine can strand rows that were legitimately in scope but host-mismatched — recoverable by re-running recon; documented. `www`-stripping must apply to scope *matching* only, never to stored hosts (the graph keeps the observed host).

**Open questions** — none blocking.

### B3. Body style — what a `where="body"` probe sends

**Verdict on premise** — confirmed. `Surface` has no `body_style` (`kernel/technique.py:165` field list [B §1]); zero body surfaces exist today [B §2] — `extract.py:194` hardcodes `"location": "query"` [G R4], so recon never produces one; `json_body_request` builds `{"param": value}`, which is not a form body [B §3 B3], and it is the only body builder techniques have — `ssti/probes.py:123–137` and `xss_reflected/probes.py:137–157` send a query-shaped request for `where="body"` today [G E6: "GET …/item?q=<payload> — no body, no POST"].

**Options and consequences.**
- **Probe both styles for every body surface (two probes)** — correct immediately, no schema change; costs 2× requests on body surfaces; honest per-probe accounting (each variant is its own `ProbeSpec` with its own id; per-probe cost is `noise.requests_per_surface` [B §1], so the ledger shows two charges, no lying).
- **Add `body_style` to `Surface`, inferred at validation** — the field's inference is weak: validation observes a GET response; a response's `Content-Type` says nothing certain about the *request* body the endpoint accepts, and no HTML is stored today [B §2]. Inference from the parameter name is worse than nothing. A contract change bought on top of weak inference is a bad trade now.
- **JS bundles only** — not a supply: the crawl fetched 0 of 11 bundles [B §2; G R7].

**Recommendation: probe both — ordered, POST-correct, no `Surface` change.** When the style is unknown (always, today), each technique's `_aim` for `where="body"` emits **two** probe specs: a form variant and a JSON variant. Revisit a `Surface.body_style` contract amendment only after B5 lands and measurements show the duplicate charge matters (parked in the C1 batch, §E).

**Design — exact change.**
1. `techniques/common.py` — add `form_body_request(url, param, value, *, extra=None, headers=None) -> dict`: POST, `Content-Type: application/x-www-form-urlencoded`, body `urlencode({param: value, **extra})` (use `urllib.parse.urlencode`, never string concatenation). Keep `json_body_request` as-is for the JSON variant (its `{"param": value}` is a correct JSON body; the defect was that it was the *only* builder and was even wrapped in `application/xml` by XXE [B §2; G E5]).
2. Every cheap technique's `_aim` (`ssti/probes.py:123–137`, `xss_reflected/probes.py:137–157` and siblings [G E6]) switches on `where`:
   - `query` → `with_parameter` (unchanged);
   - `body` → both `form_body_request` and `json_body_request` variants (distinct probe ids);
   - `path` → new `with_path_segment(url_template, param, value)` in `techniques/common.py`: substitutes the `{param}`/`:param` placeholder **in the path** (the missing builder [G E6]); payload physically in the path is the second half of acceptance check 2;
   - `header` → `header_request` (unchanged);
   - `url` → `with_url_parameter` (A1-guarded).
   Browser-confirmation probes are built from the same `_aim` output, so they follow automatically (today confirmation is mis-aimed too [G E6]).
3. B3's change set is what turns acceptance check 2 green (body payload physically in the body — POST + urlencoded/JSON; path payload physically in the path).

**Tests**

- `tests/vuln_engine/test_where_aiming.py::test_body_form_probe_is_post_urlencoded` — real `Ssti.probes` (and `XssReflected.probes`) for a `where="body"` surface; assert method POST, body decodes via `parse_qs` to `{param: [payload]}`, `Content-Type == "application/x-www-form-urlencoded"`.
- `::test_body_json_probe_is_post_json` — the JSON variant: body is valid JSON, `json.loads(body) == {param: payload}`, `Content-Type == "application/json"`.
- `::test_path_probe_puts_payload_in_the_path` — `where="path"` surface with template `https://t.example/users/{param}/profile`; assert the request path contains the payload value and the query string is empty (the E6 regression: path was never touched).

**Risks / failure modes** — 2× request cost on body surfaces, bounded (body surfaces are currently zero; B5 will add a modest number) and visible per probe in receipts. Endpoints that accept both styles can produce duplicate findings — dedupe at the verdict layer by (surface, technique, evidence class) as usual. Over-long path payloads may hit path-length limits (server 414s) — an honest negative, recorded. Mis-encoding of payload values in form bodies (spaces, `+`, `%`) is the classic false negative — the test asserts a round-trip decode.

**Open questions** — none blocking.

### B4. Budget shape — equal division starves 6-request techniques

**Verdict on premise** — confirmed. `host_budget` defaults: `DispatchPolicy.host_budget = 20` (`platform/dispatch.py:65`), `run_engine.Profile.host_budget = 50` passed at `run_engine.py:503` [B §1; G E2]; the default seed produces 120 arms [B §2]; per-probe declared cost is `noise.requests_per_surface` — `sqli_blind_time` declares 6, `ssti` 1 [B §1]. `Engine.run` iterates `registry.all()` sorted by name, technique-major, so on the qbsco run SSTI ran first and every later probe deferred [G E2].

**Options and consequences.**
- **Per-technique floor (reserve `requests_per_surface` per armed technique before ranking)** — guarantees each armed technique can complete at least one full surface; wastes budget if the technique's surfaces deny on scope later.
- **Surface-major vs technique-major ordering** — round-robin interleave spreads budget fairly across techniques; pure ordering fixes the alphabetical monopoly with zero policy change.
- **Per-technique budget envelopes** — proportional shares; explainable but rigid, and proportional-to-what is unclear when techniques have different costs.
- **Raising `host_budget`** — erodes stealth and hides the fairness bug [G E2's complaint]; rejected as a fix (a profile knob already exists, `profile.host_budget`).

**Recommendation: interleave (surface-major round-robin) + a one-surface floor check + A5's deferred/reasoned accounting.** Policy that is explainable in one sentence: *"Every armed technique gets one complete surface's worth of budget before anyone gets a second; a technique that cannot be seated at all is reported as deferred, never as no-finding."*

**Design — exact change** (driver-side; `platform/dispatch.py` budget enforcement unchanged — budgets stay per-host in the dispatcher [B §1]):
1. `scheduler/driver.py::Engine.run` (`:369` iteration [G E2]): replace technique-major with round-robin over (technique × surface) pairs — build the work list, interleave one probe decision per technique per pass.
2. Floor check: before submitting technique `t`'s first probe for host `h`, compare remaining host budget with `t.noise.requests_per_surface`; if `remaining < floor`, mark `t`'s remaining probes for `h` as `DEFER` with reason `host_budget_floor_unmet` (they are never submitted) — the technique appears in coverage as `outcome: "deferred", conclusive: false` (A5 vocabulary), with the reason string carrying the technique name and the floor. A starved technique is therefore *visible and named*, not silent [G E10].
3. Ledger in the report: per host `{technique: {reserved_floor, spent, deferred, reason}}` — the "does not lie about coverage" requirement: `spent` counts executed probes, `deferred` counts named shortfalls, and the two never sum into a fake "tested" number.
4. The retry interplay with A5: when a technique completes its surfaces for a host, its floor is released implicitly (the floor is a *check*, not a hold), so later rounds' defers can be re-decided against freed budget — the case where A5's round 2 actually rescues work.

**Tests**

- `tests/vuln_engine/test_budget.py::test_round_robin_spreads_budget_across_techniques` — real `Engine` + real gate, one host, `host_budget=50`, the real registry's `ssti` (cost 1) and `sqli_blind_time` (cost 6) armed over 40 surfaces; assert both techniques' probes appear in ALLOW receipts (vs today: SSTI monopolises, everything else defers [G E2]).
- `::test_unseatable_technique_is_deferred_with_named_reason` — `host_budget=5`, `sqli_blind_time` (floor 6) → all its probes `DEFER`, reason contains `host_budget_floor_unmet` and `sqli_blind_time`; coverage shows `outcome: "deferred", conclusive: false`.
- `::test_budget_ledger_sums_match_receipts` — per-host ledger `spent + deferred ==` submitted probes; no technique absent from coverage (the E10 regression, stated as a budget invariant).

**Risks / failure modes** — interleaving changes probe order; any test asserting today's alphabetical order needs updating (the 2,403-test suite is the census [G §2]). Round-robin increases time-to-first-finding per technique (breadth over depth — the deliberate choice). Floor checks against stale budget counters if the dispatcher's counters and the driver's view drift — the ledger test above is the guard (single source of truth remains the dispatcher's counters; READ how the driver queries remaining budget: `platform/dispatch.py::Dispatcher` budget counter accessor).

**Open questions** — none blocking.

### B5. Where forms and JSON parameters come from (acceptance 1b)

**Verdict on premise** — confirmed. The pipeline stores no HTML: `ValidationRecord` has no body, `extract.py` parses only URLs, `jscrawl.py` fetches JavaScript bundles only, and the last run fetched 0 of 11 [B §2]. There is no form-field, hidden-input, route-segment or JSON-key discovery anywhere [G R4]. Only 46 `(page, p)` pairs exist [B §2] — one distinct name; acceptance 1b wants ≥5.

**Options and consequences.**
- **(a) new enrichment stage re-fetching each 2xx page through `StealthSession`** — doubles page traffic, adds a second fetch path, and C3's invariant is one request path (the jscrawl fetcher already bypasses the dispatcher and is flagged for it [G R7]).
- **(b) derive inline in `validate.py`** — the response is already in hand; zero extra requests; couples validate to HTML parsing (stdlib `html.parser`, no dependency) and to a size/cost guard.
- **(c) JS bundles only** — currently broken (0/11) and API-shape parsing is not form supply [G R7]; C3 is the diagnosis item.

**Recommendation: (b)**, with strict extraction scope.

**Design — exact change.**
1. `url_endpoint/validate.py`, after the response is classified: if status is 2xx and `Content-Type` is `text/html` and body ≤ 2 MB, run a stdlib `HTMLParser` subclass extracting, per page: `<form action>` resolved against the page URL, method, and every `<input>/<select>/<textarea>` `name` (hidden inputs included — they are prime IDOR/CSRF surface names). If 2xx and `application/json` and the body parses as a JSON object, record top-level keys as candidate parameters, lower trust. Caps: 20 forms/page, 50 inputs/page, 5,000 new rows/run.
2. **Privacy rule**: store *names and locations only* — never values, never input defaults, never cookies, never raw bodies. `ValidationRecord` keeps its shape (no body field); the derived rows go to `parameters.jsonl`, whose rows are `(url, parameter, location, kind)` [B §1] and gain a `source` column: `archive_query` (existing rows, from `extract.py`), `form`, `response_shape`. Form fields get `location: "body"`, `kind: "page"`; JSON response keys get `location: "body"`, `kind: "api"` — the `api` kind A2's allowlist is waiting for.
3. `graph_normalize` merge: `observed_parameter` edges from these rows carry `props.source`; nothing else changes (edges already carry `location` and `kind` [B §1]).
4. Engine: `from_graph` turns `location: "body"` rows into `where="body"` surfaces (B3 arms the form+JSON pair for them). A2 widens its kind allowlist to `{"page", "api"}` at this point.
5. Request budget: **zero additional requests** — the derivation reuses the validation fetch; the 200-URL validation selection (R5's budget) is the gate. R5's priority fix (parameterized pages above `.well-known` and asset bundles) is the adjacent known issue — noted, not re-designed here (§E).
6. Expected effect on the qbsco-class target (WordPress): search/comment/login forms yield `s`, `q`, `comment`, `author`, `email`, `comment_post_ID`… — comfortably ≥5 distinct names; the acceptance check is measured after landing, and A2's counters will show exactly which sources produced them.

**Tests**

- `tests/recon/test_url_validate.py::test_html_form_fields_become_parameters` — real validate against the local fixture target (`test_target.py`, the Flask app with deliberately vulnerable endpoints [G §1.3]) or an in-process fixture response; assert `parameters.jsonl` gains `(url, "q", "body", "page", source="form")` rows, hidden inputs included, and **no** value/default column exists anywhere in the row.
- `::test_json_response_keys_recorded_as_api_kind` — JSON 2xx response → rows with `kind: "api"`, `source: "response_shape"`.
- `::test_no_body_is_persisted` — `ValidationRecord` output unchanged in shape (no body key); only derived rows are written.
- `tests/vuln_engine/test_seed_from_graph.py::test_form_rows_become_body_surfaces` — graph with a `form`-source `body` edge → `where="body"` surface reaches the registry (B3 arms two probes for it).

**Risks / failure modes** — response-JSON keys are weaker evidence (request schema may differ from response schema): mitigated by `kind: "api"` scoring lower and B4's fair budget; they are leads, not promises. CSRF-token names are legitimate surface observations but probing them is mostly noise — techniques' hypotheses decide, and the A2 tracker denylist catches the analytics subset. Artifact growth capped at 5,000 rows/run. Pages behind auth are fetched unauthenticated (same as today). HTMLParser is lenient with malformed HTML (fine); huge pages are skipped by the size cap.

**Open questions** — none blocking.
---

## C. Investigate and design

### C1. SSTI evaluation evidence — make the canary the expected evaluated constant

**Verdict on premise** — confirmed. `techniques/ssti/probes.py:51` sets `CANARY = "{{7*7}}<ssti-mark>"` [G E4]; an evaluated template yields `49<ssti-mark>` in the body, and `world/observe.py::find_reflection` then reports `reflected=False, transformed=True` [G E4]; `ssti/interpret.py:48` returns `[]` unless `payload.get("reflected")` [G E4; B §2]. The real observation payload from an evaluated response was `{'reflected': False, 'occurrences': 0, 'context': 'unknown', 'contexts': [], 'transformed': True}` [B §2]. `Reflection.to_payload()` (`world/observe.py:123`) records `prefix`/`suffix` only when `reflected` is true, and the transformed branch records neither an expected value nor an offset [B §2]. Raw-payload-byte matching is already refuted — it was tried and produced false positives [brief C1].

**Semantics of `find_reflection` as measured** (from E4's three-response table [G E4]): `reflected` = the canary literal was found; `occurrences` = count of canary occurrences (0 when only the mark survives); `transformed` = the mark was found **and** the canary was not. Both candidate designs below preserve these definitions and are pure; neither matches raw payload bytes.

**Design (i) — technique-local (recommended).** Make the canary the *expected evaluated constant*:

- `techniques/ssti/probes.py`: payload `{{7*7*977}}<ssti-mark>`, `CANARY = "47873"` (7×7×977, computed as a module constant — deterministic, pure), `MARK = "ssti-mark"` (unchanged). The brief's example `{{7*7*191}}` / `"9359"` [brief C1] works identically; the constant is a technique-internal choice, and a 5-digit non-round product is chosen to lower the natural-collision prior. Engines that render integer arithmetic with digit-group separators (rare) simply will not match — a false *negative*, the safe direction, documented as a limitation.
- `techniques/ssti/interpret.py` — the decision rule becomes: **candidate iff `reflected` is true (the expected constant is present) AND the occurrence is mark-adjacent**, i.e. the recorded `suffix` for some canary occurrence begins with the mark, allowing entity/percent encodings: `suffix` starts with `<ssti-mark`, `&lt;ssti-mark`, or `%3Cssti-mark`. The adjacency requirement is what kills the "number already on the page" false positive: a natural `47873` in a footer is not followed by our mark.
- **Requirement on `world/observe.py`** (world layer, not kernel, not technique): the adjacency check must be able to inspect **every** canary occurrence, not just the first — if `find_reflection`/`to_payload` (`:123`) currently record only the first occurrence's `prefix`/`suffix`, extend it to expose per-occurrence (or any-occurrence-mark-adjacent) suffixes. READ `world/observe.py::find_reflection` + `Reflection.to_payload` for the occurrence-handling detail. If the extension is not made, a page with a natural `47873` before the evaluated one would false-negative — a documented, bounded limitation, but the one-line occurrence scan is worth it.
- Case table (the E4 regression table, re-specified for the new canary — these are the assertions the tests make):

| Response body | `reflected` | `transformed` | candidates |
|---|---|---|---|
| `Hello, 47873<ssti-mark>!` (evaluated) | True (`47873` found) | False | **1** |
| `Hello, {{7*7*977}}<ssti-mark>!` (literal echo) | False | True (mark present, constant absent) | 0 |
| `Hello, 47873!` (evaluated, mark stripped) | True | False | 0 (honest: indistinguishable from a natural constant) |
| `See 47873 items; echo: {{7*7*977}}<ssti-mark>` (natural constant + literal echo) | True (natural) | False | 0 (adjacency discriminates — the row the raw-byte matcher got wrong) |

- `transformed` semantics under the new canary: `transformed=True` now means "mark survived, expected constant absent" = literal echo or mangle → for SSTI that is correctly **not** an evaluation signal (0 candidates). The E11-style downgrade-to-lead for *mangled reflections* is an `xss_reflected/interpret.py:52` behaviour [G E11], separate from SSTI, and is not folded in here (§E).

**Design (ii) — contract extension (not now).** Add `ProbeSpec.expects: tuple[str, ...]` (`kernel/technique.py:296` [B §1] — `ProbeSpec` has no `expects` today), threaded through the driver into `http_observations(..., expects=...)`, recording per expected token: present, offsets, contexts. It is strictly more general (SSTI/EL/SpEL share the pattern `${…}`, `#{…}` with their own constants), works when the mark is stripped, and the offset pair (expected token, mark token) gives adjacency arithmetic `|off_expected − off_mark| == len(expected)` — the same discriminator as (i), computed from richer data. Cost: a kernel contract change, a driver change, an observe change — touching the three files the acid test most protects, for a benefit no current second technique needs.

**Evaluation against the brief's five criteria.**

| Criterion | (i) technique-local | (ii) `expects` |
|---|---|---|
| Purity | fully pure (two constants + a rule) | pure (data flows unchanged) |
| Acid test | untouched outside `techniques/ssti/` (plus an optional world-layer occurrence scan) | edits `kernel/technique.py` + `scheduler/driver.py` + `world/observe.py` |
| False positives on page numbers | handled by mark-adjacency (row 4 of the table) | identical logic via offset pair |
| `transformed` semantics | preserved and now *means* "echo/mangle, not evaluation" | same, plus richer fields |
| Existing `Reflection` fields | uses `reflected`/`occurrences`/`prefix`/`suffix` as-is | adds fields to `to_payload()` |

**Recommendation: (i) now; (ii) parked in the contract-amendment batch** (§E) and reconsidered when a second constant-evaluating technique (EL/SpEL) enters the registry — at that point `expects` plus `Surface.body_style` (B3) and `Surface.evidence_state` (B1-d) can be one reviewed kernel change instead of three drips.

**Tests** — `tests/vuln_engine/techniques/test_ssti.py`, all against the real `find_reflection`/`Reflection.to_payload` and the real `Ssti.interpret`:

- `::test_evaluated_response_yields_one_candidate` — body `Hello, 47873<ssti-mark>!` → observation from the real `find_reflection`; real `interpret` → exactly 1 candidate (acceptance check 3).
- `::test_literal_echo_yields_zero` — body `Hello, {{7*7*977}}<ssti-mark>!` → 0 candidates (the E4 inversion regression: echo must not fire).
- `::test_mark_stripped_yields_zero` — body `Hello, 47873!` → 0.
- `::test_natural_constant_plus_echo_yields_zero` — the two-signal body (row 4) → 0.
- `::test_entity_encoded_mark_adjacency_counts` — body `Hello, 47873&lt;ssti-mark&gt;!` → 1 candidate.

**Risks / failure modes** — engines rendering numbers with separators (or engines that only evaluate in specific template contexts) false-negative — safe direction, documented. Multi-occurrence pages false-negative if the observe occurrence scan is not implemented (bounded; fix is one line in world). A page that legitimately contains `47873<ssti-mark>` pre-existing is a theoretically-possible collision bounded by the mark being attacker-chosen and constant-unusual; the risk is stated rather than eliminated, consistent with a lead-generating (not auto-verdict) technique.

**Open questions** — none blocking (one READ: `find_reflection` occurrence handling).

### C2. Capability-closure cost — measurement protocol before flipping the default

**Verdict on premise** — confirmed. Closure exists (`elicit/`, elicitors for all five capabilities) but runs only with `--elicit` (`run_engine.py:813`; `scheduler/driver.py:342`) [G E3]; a default graph-seeded run arms exactly 3 of 10 techniques [G E3; B §2: ssti, xss_dom, xss_reflected]; acceptance check 4 requires >3. Nobody has measured the request cost; the interaction with the 50-request host budget is unquantified [B §3 C2].

**Design — protocol.**

1. **Environment**: the local fixture target (`test_target.py`, the Flask app with deliberately vulnerable endpoints [G §1.3]) — a measurement protocol must not run against a live engagement target; it is hermetic and repeatable.
2. **Seed**: the current 46-surface class (`(page, p)` surfaces [B §2]); on the fixture, an equivalent 46-surface seed (query-body-path mixed once B3/B5 land, so the cost is measured on the post-fix surface mix, not today's degenerate one).
3. **Runs**: A = default (closure off), B = `--elicit` (the `run_engine.py:813` path); same seed, same profile (`host_budget=50`), 3 repetitions each; the world log (append-only; replay recomputes decisions [G §1.2 invariant 2]) is the source of truth.
4. **What to count**:
   - `requests_total` per run — from transport receipts (every effect that reached the transport).
   - `requests_by_purpose` — elicitor probes vs technique probes; `ProbeSpec` carries `purpose` [B §1], and the world log records the decision path, so the split is a filter on logged purpose/kind (READ: confirm the elicitor-built probes flow through the same `ProbeSpec` → effect path and carry a distinguishable purpose — if they bypass `PolicyGate`, that is a **precondition violation** of invariant 2 (gate decides traffic [G §1.2]) and must be fixed before any measurement is trusted; `test_elicitor_traffic_is_dispatched` below asserts it).
   - Per-capability elicitor cost: requests attributable to each elicitor (reflection, timing, remote-fetch, storage, session-difference).
   - **"Armed a technique"** = `len(t.hypotheses(surface)) > 0` for a surface where it was 0 without closure — the exact property the E5 proof measured (`surfaces=1, hypotheses=0`) and the property acceptance 4 counts.
   - Deltas: `requests_B − requests_A` per surface; report median and p95.
5. **Decision rule for the default**: flip closure to on-by-default iff, on the fixture benchmark, median added requests per surface ≤ 2 AND p95 ≤ 5 AND ≥1 additional technique arms on ≥10 % of surfaces — **and** the budget arithmetic holds: `closure_total ≤ 25 % × host_budget`. The arithmetic is the binding constraint: 46 surfaces × median 2 = 92 added requests against a 50-request host budget would starve techniques (recreating E2 with closure as the monopolist). If the per-surface cost passes but the total fails, the default becomes **budget-capped closure**: elicit on surfaces until a closure budget of `min(0.25 × host_budget, surfaces × median_cost)` requests is spent (≈12 surfaces at median 2), the rest stay unelicited and are reported as `closure_not_run: n`. If the per-surface cost fails, closure stays opt-in with the measurement published in the docs.
6. **Report**: the capability report (the one that already carries OOB availability [G E9]) gains a closure section: `{enabled, requests, budget_share, per_capability: {…}, techniques_armed_delta, closure_not_run}`.
7. **Effect on the 50-request host budget**: closure requests are charged to the same host budget (they are dispatched), B4's floor check accounts for closure demand in the round-robin work list, and the ledger (B4) shows the closure share explicitly — the run never "discovers" capabilities with requests the report does not show.

**Tests**

- `tests/vuln_engine/test_closure_protocol.py::test_elicitor_traffic_is_dispatched` — run B on the fixture; assert every elicitor effect appears in the receipts ledger (invariant-2 precondition).
- `::test_closure_counters_are_emitted_and_deterministic` — two identical fixture runs emit identical `{requests, per_capability, techniques_armed_delta}` (determinism of the measurement).
- `::test_budget_capped_closure_stops_at_quota` — fixture run where the closure budget is exhausted mid-seed; assert `closure_not_run == expected_count` and technique probes still received their B4 floors.

**Risks / failure modes** — measuring on the fixture only: fixture surfaces are friendlier (200s, reflective) than a real target; the protocol therefore adds a one-engagement confirmation before the default flips (criterion 5 in the decision rule). If elicitors bypass the gate today, the "cost" measured without the precondition fix is fiction — hence the precondition test. Flipping the default changes what a "default run" means for every downstream comparison — release note.

**Open questions** — none blocking; the READ (elicitor dispatch path) is a precondition check, not a design fork.

### C3. JS crawl root cause — instrument first, no new fetcher

**Verdict on premise** — confirmed. `jscrawl_report.json`: `js_bundles: 11, js_fetched: 0, js_failed: 11, js_endpoints: 0, js_parameters: 0, js_source_maps: 0`, no per-bundle failure reason recorded, and the stage reports `ok: true` [G R7]; the fetcher `main.py::_default_js_fetcher` uses `StealthSession` directly, bypassing the dispatcher and the active-policy accounting [G R7]; `main.py:180` swallows `StealthSession` exceptions into `log.debug` [B §2].

**Design — diagnostic plan (instrumentation + reproduction matrix, no fix yet).**

1. **Instrument** at `main.py:180`: replace the silent except with a per-bundle failure record — `{url, host, phase: "fetch"|"parse", exception_type, message, elapsed_ms}` — appended to a `js_failures` list in `jscrawl_report.json`; keep a debug log line but raise the visibility to warning with the row. Do not change `ok` semantics yet (that is a fix decision that must follow the diagnosis, not precede it).
2. **Reproduce hermetically, one request path** (the real `StealthSession`, the real fetcher — no new fetcher, per the brief's invariant):
   - (a) local static server serving a real `.js` bundle → success path (validates the fetcher end-to-end);
   - (b) `127.0.0.1` on a closed port → `ConnectError`;
   - (c) local server returning 404 → HTTP error;
   - (d) `https://127.0.0.1` with a self-signed cert → TLS verification error;
   - (e) slow server exceeding the session timeout → timeout, `elapsed_ms` recorded.
   These five produce the exception-type taxonomy that the real-run instrumentation is matched against.
3. **Hypotheses for the real 11**, ranked by what the counters already tell us: `js_failed = 11` with `js_scope_refused` present as a separate counter [B §3 C3] means the failures happened *inside* the fetch/parse call, not at pre-scope filtering [G R7]. Candidates: **(H1)** bundle URLs live on CDN hosts and something inside `StealthSession` refuses them (cross-check: B2's provenance-vs-probe-scope distinction; the bundles are archive-derived [G R4 context]); **(H2)** archive-era bundle URLs are dead/404; **(H3) TLS/UA handshake rejection** by the CDN; **(H4)** parse-phase failure (fetch succeeded, the JS parse raised — depends where the `js_failed` counter increments relative to the `:180` except scope; READ `jscrawl/main.py` counter placement). The exception-type distribution from step 1 decides H1–H4; no code change beyond instrumentation is proposed until then.
4. **What is logged**: bundle URL, resolved host, `exception_type`, message, elapsed, and a marker proving the request bypassed the dispatcher (the R7 accounting complaint — the instrumentation records it so the eventual fix can close it).
5. **Post-diagnosis fork (documented, not executed)**: if H1 — the fix is scope-provenance handling (B2), not the fetcher; if H2 — accept dead bundles as a fact of archive-derived URLs and report them as `dead`; if H3 — session settings (UA/TLS) tuning on the same path; if H4 — the parser, same path. In every fork the invariant is one request path: the fetcher joins the dispatcher-accounted path rather than growing a second one.

**Tests**

- `tests/recon/test_jscrawl.py::test_success_path_fetches_and_parses` — real stage against a local static `.js` fixture → `js_fetched == 1`, endpoints/parameters extracted.
- `::test_fetch_failure_is_recorded_with_reason` — real stage against a closed local port → `js_failures[0].exception_type` recorded with `phase == "fetch"` and `elapsed_ms` (the R7 observability regression).
- `::test_parse_failure_is_recorded_as_parse_phase` — a fixture bundle with invalid JS content → `phase == "parse"` row.

**Risks / failure modes** — instrumentation alone adds report size (11 rows — trivial). Fixing before diagnosing risks a second fetch path and another silent regression; the plan forbids it explicitly.

**Open questions** — none blocking (one READ: counter placement in `jscrawl/main.py`).

### C4. Two-gate — fold into closure, or retire?

**Verdict on premise** — insufficient data (the one item where the two documents do not describe `twogate/capability.py`'s actual measurements). What is established: `differential.response` / `differential.extraction` confirmations are produced only by the two-gate routines; the classic `run_engine.py` path never produces them [G E8]; `path_traversal` exists only as a routine (`twogate/routines.py`) and its payloads are sent as a parameter value, not into a path [G E8]; the two-gate prober is a separate binary (`run_twogate.py`) not wired into `run_engine.py` [G §1 table, E3]; `techniques/generic_differential` exists in the registry (10 techniques [G §1.2]); `kernel/verdict.py` rejects a confirmation that reuses the proposer's evidence class [G §1.2 invariant 3]; closure (`elicit/`) is capability elicitation on the proposer side [G E3].

**Design — decision procedure (the deliverable), then both migrations sketched.**

1. **READ list** (the three files that decide):
   - `service/vuln_engine/twogate/capability.py` — which probes it sends, which capabilities/evidence classes it measures, whether it proposes (capability claims) or confirms (verdicts).
   - `service/vuln_engine/twogate/routines.py` — the confirmation routines (`differential.response`, `differential.extraction`, `path_traversal`) and their evidence classes.
   - `service/vuln_engine/techniques/generic_differential/` (`hypothesis.py`, `probes.py`, `interpret.py`) — what it proposes and what confirmation kind its candidates request.
2. **Decision rules**:
   - If `twogate/capability.py` measures the *same* capability claims the `elicit/` elicitors produce → it is a second proposer; retire it — closure already owns elicitation, and two elicitors double the traffic for the same claims.
   - If twogate's routines produce *verifier-class* evidence (`differential.response`/`extraction` confirmations [G E8]) that `run_engine`'s verifier layer lacks → per invariant 3 (proposal and proof in different classes), the correct move is **not** folding into closure (different evidence class, different layer): port the routines into the verification layer (`verification/` — where the timing and authorization verifiers live [G E8's timing reference to `verification/timing_verifier.py`]) so `generic_differential`/`idor_differential` propose and the ported verifiers confirm through the normal `run_engine` path; retire `run_twogate.py` as an entry point.
   - If `generic_differential` and a twogate routine both *propose* response-difference on the same surface class → keep the technique (registry-shaped, acid-test-clean), retire the twogate proposal path.
   - `path_traversal` as built (parameter-value payloads [G E8]) is not a traversal test; do not port as-is. Either retire it, or re-aim it with B3's `with_path_segment` as a proper technique — a new-technique decision that belongs behind 1a–4 (§E, C5).
3. **My reading of the available evidence**: the fold-into-closure framing is likely wrong — closure is proposer-side elicitation, twogate produces proof-side differentials [G E8]; they are different evidence classes and invariant 3 exists to keep them apart. Expected outcome: retire the twogate CLI, port its differential confirmations into `verification/`, keep the techniques as proposers. That is a recommendation *conditional on the READ*, not a decision.

**Tests** (valid only after the decision lands):

- `tests/vuln_engine/test_twogate_migration.py::test_differential_confirmations_available_in_run_engine` — a `generic_differential` candidate with `confirm.kind == "differential.response"` is verifiable in a plain `run_engine.py` run against the fixture app (today impossible [G E8]).
- `::test_no_second_entry_point` — the regression that `run_twogate.py` no longer exists as a separate traffic path (all traffic dispatched and receipted in one run).

**Risks / failure modes** — porting routines into `verification/` without the class check would trip `kernel/verdict.py`'s proposer/proof independence [G §1.2]; the migration must re-map evidence classes explicitly. Retiring the binary loses any two-gate-only operational habit (operators invoking it manually) — release note.

**Open questions** — genuinely blocking by nature: the three READs in 1 are the decision input; the rules above make the outcome mechanical once they are answered.

### C5. Repeat stages, native resolver, file disclosure — scope calls

**Verdict on premise** — confirmed as scope questions, not bugs: `url_endpoint/contract.py:52` declares `repeat_stages=()`, so the URL layer never repeats during convergence and a round-2 subdomain never gets its URLs harvested [G R9]; active name discovery and permutation are Docker-only (`subdomain_domain_wildcards_image` missing, no native fallback; only passive name source works) [G R8]; "interesting files" are detected but have no consumer — the graph folds them into a `role` prop, `from_graph` skips parameterless URLs (`skipped_no_param` 400/2000), and no technique or verifier exists for exposed-file disclosure [G R10].

**Design — smallest viable slices, evidence each would produce, and ordering.**

1. **Repeat stages.** Smallest slice: declare the `url_endpoint` stages repeatable in `url_endpoint/contract.py:52` (one-line) plus a convergence guard (max rounds, per-round budget) in the runner. Evidence: historical URLs for late-discovered subdomains get harvested/validated/extracted — more `(page, p)`-class edges and validation coverage, i.e. supply multiplication. Ordering: **after 1a–4**, and hard-gated on B2 — before partitioning lands, repeating the URL stage multiplies cross-target contamination (R1) instead of supply. No red check needs it.
2. **Native resolver.** Smallest slice: a native wildcard-detection + resolution path for `names/active` and `names/permutation` using stdlib (`socket.getaddrinfo`; DNS wildcard A/AAAA comparison) — no `dnspython`, no new dependency. Evidence: in-scope subdomain names that only active discovery finds, feeding URL supply (which then needs 1). Ordering: **after 1a–4 and after repeat stages** — its output only matters when the URL layer repeats, and no red check touches name discovery (qbsco had 4 hosts, all passive [G R8]). The Docker image stays the accelerator, native the fallback — the same shape as the URL validation fix that already happened [G §1.3, R2-fixed per B §2's measured validation states].
3. **File-disclosure technique.** Smallest slice: (a) `from_graph` emits `where="url"` surfaces for `role`-tagged parameterless URL nodes (today skipped, `skipped_no_param` [G R10]); (b) a `file_disclosure` technique whose probes GET the interesting paths; (c) a response-content verifier (secret-shaped content: key grammars, config-file signatures) — a new confirmation class. Evidence: a whole finding class recon already pays for and discards [G R10]. Ordering: **last** — no red check, it depends on A1 (`where="url"` safety), B3-style builders, and a nontrivial verifier; also worthless until the interesting-file detector's priority is fixed (the real run's 19 hits were all `.well-known` noise [G R10]).

**Recommendation**: none of the three comes before 1a–4; each is sequenced above with its dependency. Designing any of them now would spend the effort where no red check can benefit, and two of the three would multiply today's data-quality defects before B1/B2 make the data trustworthy.

**Tests** — deferred with the designs; each slice above names its file, which is what the brief asks of a scope call at this stage.

**Risks / failure modes** — the risk is precisely doing them early: repeat stages before B2 (contamination ×N), native resolver before repeat stages (dead-end supply), file disclosure before the detector priority fix (19 `.well-known` probes per run of noise).

**Open questions** — none.
---

## D. Dependency-ordered implementation table

Order = landing order; "deps" must land first. Red checks: 1a zero foreign URL nodes; 1b ≥5 distinct parameter names; 2 body/path physical placement; 3 SSTI lead from an evaluated response; 4 default graph seed arms >3 techniques; 6th check = suite hygiene (hermetic, no live network — presumably the `gau` test; READ `test_glm_acceptance.py` for its name).

| # | Item | Files | Deps | Red check it turns green |
|---|---|---|---|---|
| 1 | A1 seed safety | `seed/validate.py`, `seed/from_graph.py`, `seed/from_manual.py`, `techniques/common.py` (`AimError`), `scheduler/driver.py` (`technique_probes` guard) | — | none directly; prerequisite for every `where` work item below |
| 2 | A4 manual seed | `seed/example_manual_surfaces.yaml` + new `.json`, `seed/from_manual.py` | 1 (shared validator) | none directly; unblocks manual testing of everything else |
| 3 | A2 parameter kind gate | `seed/from_graph.py` (`collect_candidates`) | — | enables 1b (with 11) |
| 4 | B3 body/path aiming | `techniques/common.py` (`form_body_request`, `with_path_segment`), `techniques/ssti/probes.py`, `techniques/xss_reflected/probes.py` + sibling `_aim`s | 1 | **2** |
| 5 | C1(i) SSTI oracle | `techniques/ssti/probes.py`, `techniques/ssti/interpret.py`, optional occurrence scan in `world/observe.py` | — | **3** |
| 6 | A3 XXE | `techniques/common.py` (`raw_body_request`), `techniques/xxe/probes.py`, `xxe/hypothesis.py`, `xxe/interpret.py` | 4 (raw-body helper) | contributes to **4** (measured capabilities must arm XXE) |
| 7 | B1 alive/serving + `rate_limited` | `url_endpoint/validate.py`, `platform/scoring.py`, `graph_normalize/score.py` (`_evidence_state`), `seed/from_graph.py` (evidence filter) | — | none directly; label truth that 1a/1b measurements rely on |
| 8 | B2 target partitioning | `url_endpoint/validate.py` (`ValidationRecord.target`, merge guard `:747–760`), `graph_normalize` belt, `seed/from_graph.py` (host filter), `normalize.py` (`canonicalize_host` www rule), new `scripts/repartition_validation.py` | 7 recommended (honest labels first), not hard | **1a** |
| 9 | A5 DEFER/DENY split | `scheduler/driver.py` (round loop, pending ledger), `platform/dispatch.py` (reason fields), engine report dataclasses | — | none directly; substrate for 10 and the E10 honesty fix |
| 10 | B4 budget fairness | `scheduler/driver.py` (`Engine.run` iteration `:369`, floor check), report ledger | 9 | none directly; the starvation-honesty half of **4** |
| 11 | B5 forms/JSON supply | `url_endpoint/validate.py` (derivation), `parameters.jsonl` (+`source`), `graph_normalize/merge.py`, `seed/from_graph.py` (widen kind gate to `api`) | 3, 4, 7 | **1b** |
| 12 | C2 closure measurement → default decision | `run_engine.py`, `scheduler/driver.py` (`:342` closure path), capability report | 6, 10 | **4** |
| 13 | A6 cloud verdicts | `graph_normalize/sources.py` (verdicts reader), `cloud_resource` report counters | — | none (R11 honesty) |
| 14 | A7 `sources_missing` | recon report builder (locate via `rg "sources_missing"`) | — | none (R12 observability) |
| 15 | A8 hermetic gau | `tests/recon/test_url_passive.py`, `gau_native` module (per-source timeout), pytest markers config | — | suite hygiene (6th check) |
| 16 | C3 jscrawl diagnosis | `jscrawl/main.py` (`:180` instrumentation) + repro tests | — | none (feeds the B5-complement decision) |
| 17 | C4 twogate decision | READ `twogate/capability.py`, `twogate/routines.py`, `techniques/generic_differential/` → migrate to `verification/` or retire | 12 timing (verifier-layer shape) | none (E8 class availability) |
| 18 | C5 trio (deferred) | `url_endpoint/contract.py:52` (repeat), stdlib resolver for `names/*`, `file_disclosure` technique + verifier | 8, 11, and 1a–4 green | none — deliberately after |

Notes on the ordering: 1–3 are small and unblock everything; 4–6 are the proof-seam fixes (checks 2 and 3); 7–8 make the data trustworthy and partitioned (check 1a); 9–10 make the budget honest; 11 is the supply fix (check 1b); 12 flips closure with evidence (check 4). 13–17 can land in parallel with anything after their deps; 18 waits for 1a–4 to be green, by design.

## E. Deliberately not proposed

1. **`ProbeSpec.expects` (C1-ii)** — contract extension parked; (i) turns check 3 green without touching the kernel. Reconsider when a second constant-evaluating technique (EL/SpEL) enters the registry, batched with the two amendments below.
2. **`Surface.body_style` (B3)** — both-variant probing costs 2× on a currently-empty surface class; a contract field bought on weak inference (no HTML stored, response `Content-Type` says nothing about accepted request bodies) is a bad trade. Revisit after B5 with measured duplication cost.
3. **`Surface.evidence_state` + `EffectRequest` plumbing (B1-d)** — a kernel amendment; recon-side ranking (B1 b+c) already stops the mislabels, and nothing consumes `EffectRequest.evidence_state` today [B §1]. Batched with 1–2.
4. **`Surface.claims()` sugar (A3)** — the inline predicate is identical and kernel-free; add the method only if the hypothesis-file sweep finds multiple `surface.capability ==` call sites.
5. **E1's surface dedup / host diversity / `DEFAULT_URL_LIMIT` pagination** — no red check pins it (120 arms execute today); it multiplies coverage and belongs to the iteration after B5 diversifies supply.
6. **Raising `host_budget` as a fix** — erodes stealth and hides the fairness defect [G E2]; B4 instead. The knob (`profile.host_budget`, `run_engine.py:503`) already exists for operators.
7. **"Harvest more URLs" as the 1b answer** — B5 (forms/JSON from already-fetched pages) is the supply fix; more archives yield more `ver` cache-busters [G R4].
8. **Native resolver, repeat stages, file-disclosure technique** — C5: none unblocks 1a–4; sequenced behind them.
9. **OOB collaborator redesign** — the repo already has `OobEffect` (`transports/oob.py`), gate wiring (`policy/gate.py:532`) and `profile.collaborator_public` [B §1]; only referenced, never redesigned here.
10. **New runtime dependencies** — none. PyYAML stays optional with a `ManualSeedError` fallback (A4); B5 uses stdlib `html.parser`; C5's resolver slice would use stdlib `socket`. No `dnspython`, no HTML library, no YAML hard dep.
11. **A jscrawl fix or new fetcher** — C3's invariant: diagnose first (instrument + reproduce); one request path. Same for R5's validation-priority fix (`.well-known` above parameterized pages [G R5]): noted in B5 as the adjacent constraint on validation budget, left as a one-line priority-weight follow-up, not re-designed here.
12. **E11's mangled-reflection downgrade-to-lead for `xss_reflected`** — separate from SSTI's `transformed` semantics (C1); `xss_reflected/interpret.py:52` [G E11]; no red check requires it; next iteration.
13. **Scraper / Postgres changes** — working and out of scope [G §6].
14. **Re-provenancing the already-mixed `url_validation.jsonl` by heuristic alone** — B2 quarantines instead; only a re-run per target produces trustworthy per-target data. Pretending to infer provenance post-hoc would be the third silent-corruption bug in this file's history.
