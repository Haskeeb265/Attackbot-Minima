# Recon Closure Plan — Merged

**Structure:** GLM's `recon_pipeline_closure_plan.pdf` (phases, per-item contract, exit-criteria adjudication).
**First two Phase A items:** the two measurement-integrity fixes from the Gemini review — fabricated measurement rows (0A) and stale evidence promotion (0B). Both are preconditions for every other item, because they decide what "measured" means.
**Corrections:** every premise in the GLM plan that no longer matches the tree is re-bound in §9, and the affected item is re-scoped in place.

| | |
|---|---|
| Branch | `attackbot/feature/vuln-engine` |
| HEAD | `c55dbae` (working tree dirty — see Phase 0) |
| Measured basis | live run 2026-12-11, `qbsco.net`, Docker daemon down, `output/live-2026-12-11/` |
| Code basis | this tree, re-read 2026-12-12. Not the `[D]` document's tree. |
| Status | design only; no code changed by this document |

---

## 1. Executive summary

Recon does not close because a rewrite is missing. It closes because three stages currently report numbers that are not measurements, and one scorer promotes unmeasured nodes to "actively verified". Fix those, and the remaining Phase A items are small, mostly-already-specified changes.

The merged plan differs from GLM's in four structural ways:

1. **Measurement integrity comes first, ahead of GLM's item 1.** GLM's item 1 (native validation) would make validation *run*; that is not enough, because the current stage writes a row for every candidate the tool failed to answer, and the scorer treats any node carrying a validation source as actively verified. Running native validation without fixing those two paths would produce fresh, plausible, fabricated evidence. So Phase A opens with:
   - **0A** — a zero-measurement run writes nothing.
   - **0B** — `actively_verified` requires a *fresh, this-run, answered* measurement.
2. **Item 1 shrinks.** The native validator GLM proposes to build already exists as an unmerged reference module (`native_validate.py`, restored from `c55dbae`). The work is porting it through the dispatcher, not designing it.
3. **Item 5 shrinks to a quarter of GLM's estimate.** The engine-side cache-buster gate GLM says to "land" is already landed in `service/vuln_engine/seed/from_graph.py` — kind allowlist (including `form`), asset-extension denylist, tracker denylist, and dropped counters. Only the recon-side advisory column remains, and it is optional.
4. **Item 7 is mostly already true.** `py -m service.recon_pipeline run -t <target>` with no `-p` already runs all six pipelines in `consumes` order, with `graph_normalize` last. The real gap is that the *other* entry point, `run_recon.py`, stops at five pipelines and emits no handoff receipt.

Net: Phase A is ~9–12 dev-days (GLM: 9–13), but the shape is different — two small fixes first, less new code for items 1 and 5, and a smaller reproducibility item.

---

## 2. Basis, evidence protocol, Phase 0

### 2.1 Evidence classes

- **[L]** — measured from the 2026-12-11 live run artifacts, or re-verified in this tree on 2026-12-12.
- **[T]** — a structural fact about the current tree, verified by reading code or running the CLI.
- **[D]** — carried from `Zai-Attackbot/attackbot_impl_design.md`. **This document is deleted in the working tree** (available at `c55dbae`). It was written against HEAD `41a2c12` with no repository access. Its item identifiers (`[D A6]`, `[D B1]`) are still usable as labels for design intent; **its line numbers and tree claims are not.** Re-bind every one before editing.
- **[READ]** — an identifier this plan needs but does not pin down.

### 2.2 Test baseline

GLM's carried-forward baseline (recon 1,554 passed / 1 skipped / 1 gau failure; engine 911 passed / 18 skipped) was not re-run for this revision. Phase 0 re-baselines it and records the numbers in the commit message; every item below adds tests and weakens none. Host is Windows + Git Bash; the Python entry point is `py`.

### 2.3 The measured baseline (corrected)

| Stage | Result | Time |
|---|---|---|
| url passive | 2,849 URLs (wayback 3,000, gau 3,000, urlscan 0); Common Crawl failed after 3 retries and fell back to a stale crawl id | 139 s |
| url extract | 2,576 endpoints, 3 params, 135 JS, 19 interesting | 0.2 s |
| url jscrawl | 135 bundles: 1 fetched / 134 failed; 0 params; counts only, no failure rows | 53 s |
| url forms | 1,429 pages: 22 fetched / 1,407 failed; 1 form page, 5 fields | 421 s |
| url validate | `selected 43`, `probed 43`, **`measured 0`**, `ok:false`, Docker unavailable — **and 43 rows written anyway** | 0.46 s |
| cloud harvest | 75 candidates, all `derived` (0 CNAME, 0 URL, 0 JS, 0 endpoint); names artifact missing | 0.2 s |
| cloud probe | 75 probes: 0 open, 72 `dangling`, 3 `nxdomain_absent` | 74 s |
| cloud takeover | stage executed, 0 claims, policy informational | 0.0 s |
| graph_normalize | 3,374 nodes / 3,607 edges (3,362 url, 8 parameter, 4 domain); 324 `observed_parameter` edges; **445 `actively_verified`**; `seconds: 0.0`, `sources_read 1`, `sources_missing 1` | < 1 s |
| engine seed | 40 surfaces, all `public_param`; `remote_fetch_claims 0` | n/a |

Parameter reality: 324 rows, 8 unique names — `ver` 272 (asset cache-busters), `p` 46 (WordPress post IDs), `rsd` 1, and 5 contact-form fields (`email`, `message`, `name`, `phone`, `subject`). Observed-parameter edge kinds: **184 css, 88 js, 47 page, 5 form**. All 324 are `location=query`.

Two numbers GLM conflates, corrected here:
- **84% is the `ver` share** (272/324), not a death rate.
- Measured death is 994/1,262 validation records (`dead` 730 + `unreachable` 264, of which 43 are the fabricated rows); direct fetch success where it matters is **22/1,429** pages and **1/135** bundles.

### 2.4 Phase 0 — land the working tree (re-scoped)

**Evidence [T].** GLM says "two local edits are uncommitted". The tree has **7 modified, 49 deleted, 2 untracked**: the cloud `takeover` stage in `contract.py` with its parity/routing tests and README/docs updates, `curl_cffi` added to `requirements.txt`, and the deletion of the entire `Zai-Attackbot/**` advisory bundle (8,594 lines, including the unmerged `native_validate.py` this plan wants). `dnspython` is **already** pinned at `requirements.txt:41`; it is not an addition.

**Proposed change.** One deliberate commit, not a two-file hygiene commit:
1. Commit the cloud `takeover` contract change, its tests, and the doc rows that name the new stage.
2. Commit `curl_cffi` with its explanatory comment.
3. Commit the `Zai-Attackbot/**` deletion — **after** copying `attackbot_fixes/P0_recon/01_native_validation/native_validate.py` and its test into the working area for item 1, and recording in the commit message that the bundle is preserved at `c55dbae`.
4. Decide the two untracked artifacts: `RECON_REVIEW_PACKET.md` and `recon_pipeline_closure_plan.pdf` are review inputs, not code. Keep them out of the commit and add them to `.gitignore`, or commit them under `docs/reviews/`. Recommendation: keep `RECON_REVIEW_PACKET.md` (it is the audit trail) and ignore the PDF.

**Acceptance.** `git status` clean; both suites re-baselined and green on the pushed HEAD; the takeover parity/routing tests run from the branch, not from one machine.

**Risk.** The deletion commit is the one irreversible-looking step; it is not, because `c55dbae` holds the bundle. Do not delete `native_validate.py` before item 1's port is landed — copy first.

---

## 3. Phase A — Measurement integrity (P0, pre-pivot bar)

### 3.1 Item 0A — a zero-measurement run must write nothing

**Evidence [L, T].** The validation report for the live run says `measured: 0`, `ok: false`, note "validation tool failed: Docker is not available" — and `url_validation.jsonl` gained **43 rows dated 2026-12-11**, every one `state=unreachable`, `error="no response line from the validation tool"`. The code path is `validate.py:912–930`: any selected URL missing from the tool's stdout is appended as an unreachable record, unconditionally, before `probe.error` is consulted. Graph then consumes those rows (`merge.py:832`) as measurements: `https://app.qbsco.net/` scores 20 with `validation_state=unreachable` and the audit line "live validation measured it unreachable" — from a run that measured nothing.

The distinction the code loses is real and must be kept:
- **the tool answered and reported failure** (a JSON line with `failed:true`) → `unreachable` is a measurement;
- **the tool reported nothing at all** → no measurement, no row.
The existing test `test_a_failed_probe_is_unreachable_and_never_assumed_alive` covers only the first case; nothing covers the second.

**Proposed change.**
1. In `run_validate_stage`, only synthesize `unreachable` rows when the probe actually produced output for the batch. Concretely: if `probe.error` is set, or `probe.stdout` is empty while candidates were selected, write **no new records**, leave the existing file untouched, set `report.ok=false`, and add a `report.notes` entry naming the tool failure. Record `measured: 0` and `preserved: <n>` in `counts`.
2. Distinguish per-URL silence inside a successful batch from batch failure: with a non-empty stdout and no `probe.error`, a selected URL absent from it is a genuine tool omission and keeps today's `unreachable` row, but the row carries `measurement_source="tool-omission"` so the provenance is inspectable.
3. Repair the existing artifact: remove the 43 rows dated `2026-12-11` with `error="no response line from the validation tool"` from `url_endpoint/output/url_validation.jsonl`, then re-run `graph_normalize` so `graph_state.json` stops carrying them. Do this with a small idempotent helper under `scripts/` that takes the run's `validation.json` and refuses to act unless `counts.measured == 0` — i.e. the repair uses the same rule the fix enforces.
4. Add the regression: a fixture probe result with `error="Docker is not available"` and empty stdout, a pre-existing validation file, and an assertion that the file is byte-identical afterwards and the report is `ok:false`, `measured:0`, `preserved:<n>`. Add the complement: empty stdout, no error, one missing URL → exactly one `unreachable` row tagged `tool-omission`.

**Acceptance.** Offline: the two new tests pass; the repair helper removes exactly 43 rows and is a no-op on a second run; re-emitting the graph changes `nodes`/`edges` only through the removed rows. Live (after item 1): a Docker-stopped run produces `measured 43` and zero `tool-omission` rows.

**Risk.** The stage becomes quieter on partial tool failures — mitigated by the `preserved` counter and the note, both in the report. Do not "fix" this by making the stage fatal: a validation run is allowed to measure nothing, it is not allowed to invent.

**Effort.** 0.5 day code + tests, 0.25 day repair and re-emit.

---

### 3.2 Item 0B — `actively_verified` requires fresh, this-run, answered evidence

**Evidence [L, T].** 445 nodes carry `evidence_state=actively_verified`:
- **355 have no `validated_at`, no `validation_state`, no `alive`** — they are redirect *targets*, created by `merge.py`'s redirect path, carrying the `url_endpoint:validation` source label but no measurement of their own. Example: `https://qbsco.net/about`, score 85, audit "floor: 85 (source: live URL validation (this run))", only evidence is "the final URL of `https://qbsco.net/about/` (redirect target)".
- **90 have a `validated_at` from 2026-09-18/19/30** — stale, but scored and worded as "this run".
- **3 have `validation_state=errored`** (e.g. 523 Cloudflare) and still score 85/high as actively verified.

The mechanism is `platform/scoring.py:153–188`: `active=True` returns `EVIDENCE_ACTIVELY_VERIFIED` before any measurement is considered; `score.py:_evidence_state` passes `active = CATEGORY_ACTIVE in categories`, and the validation source is in the active category. So *any* node touched by a validation row — including a redirect target with no row — is promoted. `score.py:117/182` additionally grants the `url-validated-live` weight (85 floor) to every one of those nodes regardless of age or state.

**Proposed change.**
1. **Freshness floor at merge.** `merge._merge_url_validations` computes `fresh = validated_at >= validation_run_started_at`, where the floor comes from `url_endpoint/output/validation.json`'s `started_at` (the report already exists and is written by the same stage). Pass `fresh` into the node as `props.validation_fresh`. Rows older than the floor still contribute their history and their `dead`/`unreachable` state (a 2019 measurement that the URL is gone is still evidence), but never the live-confirmation weight.
2. **Serving, not merely active.** In `score._evidence_state` for URL nodes, stop passing `active=` on its own. `verified_alive = validation_fresh and serving`, `verified_dead = validation_fresh and state in {dead, unreachable}`, and everything else falls through to provenance (`historical`/`passive`). Redirect targets get no measurement props at all (they have none today) and therefore cannot be `verified_alive`.
3. **Weight follows freshness.** `score.py` maps `url-validated-live` only when `validation_fresh`; a stale validation contributes a `url-validated-stale` signal at the historical weight, with audit text naming the date. The `"this run"` string becomes true by construction.
4. **Errored/protected fresh rows** are not actively verified and not dead: they fall to provenance. A fresh 523 is a measured wall, and the graph's job is to say so, not to promote it to 85/high.

**Acceptance.**
- Fixture tests: a redirect target with the validation source and no row → `historical`; a row dated 30 days before the floor, `state=verified` → `historical`, audit names the stale date, score below 85; a fresh `state=verified` row → `actively_verified`, score 85; a fresh `state=errored` (523) row → not `actively_verified`, not `dead`; a stale `dead` row → `dead` (negatives survive staleness).
- On the archived graph after 0A's repair and a re-emit: `actively_verified` **drops from 445 to 0** (there is no fresh serving row in the dataset — the only 2026-12-11 rows are the fabricated ones), `dead` drops by the 43 removed rows, and the high band no longer contains a 523. Zero is the correct answer here and the honest one; item 1 is what makes it non-zero.
- `tests/vuln_engine/test_seed_from_graph.py` is unaffected: the seed refuses non-alive surfaces independently.

**Risk.** Two consumers read `evidence_state` — the graph reader and the engine seed's surface selection. A drop from 445 to 0 will look like a regression to anyone reading the delta; the release note must state that 445 was never a measurement. Expect engine surface counts to change only after item 1 produces fresh evidence, not before.

**Effort.** 1 day including fixtures.

---

### 3.3 Item 1 — native validation path and a run-start prerequisite gate

**Evidence [L, T].** Docker is the only reason validation measured nothing, and `validate.py` is one of exactly three Docker-bound tool invocations (`validate.py` → `platform/common/docker_tool.py::require_docker`; `subdomain_domain_wildcards/active/tools.py::puredns`; `port_service_host/active/tools.py::naabu`). Passive URL harvest already runs natively (2,849 URLs with the daemon down).

**Correction to GLM's F5.** The native validator is not missing, and it was not reverted. It exists as an unmerged reference module:
`Zai-Attackbot/attackbot_fixes/P0_recon/01_native_validation/native_validate.py` (available at `c55dbae`), with `classify_response`, `is_serving`, `ValidatorUnavailable`, `pick_backend`, `run_validation`, and `apply_to_graph` — and it already encodes the two rules this plan needs: a loud `ValidatorUnavailable` (ok:false, measured:0, `preserve_state`) and "alive is not serving" (523 → errored). Port it; do not re-derive it.

**Proposed change.**
1. **Move the reference module in** as `url_endpoint/validate_native.py`, keeping `classify_response`/`is_serving` semantics, and route its HTTP through the existing dispatcher + `StealthSession` rather than a bare client — the reference's injected `fetch` seam is exactly where the transport goes.
2. **Backend selection in `validate.py`:** Docker runner when available, native otherwise, with `pick_backend`'s preference order and the choice recorded in the stage report (`backend: docker|native`). The native path writes the identical `ValidationRecord` schema.

   **One semantic conflict to settle during the port:** the current tree treats 429 as `protected` (`validate.py:124`, `PROTECTED_STATUSES = {401, 403, 407, 429}` — "answered, but the request was refused"), while the reference module lists 429 in `_ERRORED_STATUSES`. The tree's reading is the correct one and is what item 2's prefilter assumes (rate-limited rows are a refusal, not an outage). Drop 429 from the native path's errored set; keep the parity test asserting both backends classify it `protected`.
3. **Preflight:** the platform runner gains a run-start capability probe. Each stage that needs Docker declares it (additive flag on the stage contract); the runner probes once before stage 1 and either aborts naming the affected stages (default) or, with `--allow-degraded`, proceeds and writes `skipped(reason=docker_unavailable)` rows for the Docker-only stages into the run summary. After this item, the only Docker-only stage is `port_service_host/scan`; validation and names have native paths.
4. **Names:** `puredns` stays Docker-bound for now; `dnspython` is already a dependency and already used for resolvers/wildcards, so a native resolver slice for `active` is a later, optional change (D2). Do not hand-roll DNS.

**Acceptance.** With Docker stopped: default mode aborts at start naming only `port_service_host`; `--allow-degraded` completes, reports the skip, and validation reports `measured 43` with per-state counts. A parity test drives one fixture batch through the injected Docker runner and the native path and asserts identical records, including 429 → `protected`. Tests for the preflight abort and the degraded skipped rows.

**Risk.** The native prober's fingerprint differs from the httpx container — that is the point, since it goes through the stealth session. Per-host pacing and the selection cap bound the burn. A static parity test enumerates `require_docker` call sites and asserts the declared capability map matches, so the map cannot drift silently.

**Effort.** 1.5–2 days (port + dispatch + parity + preflight), down from GLM's 3–4.

---

### 3.4 Item 2 — validation-driven prefiltering for forms and jscrawl

**Evidence [L].** forms: 1,429 attempts, 22 successes, 1,407 failures, 421 s. jscrawl: 135 attempts, 1 success, 53 s. Validation selects 43. Six dead bundle URLs replay identically through `RequestsTransport` and `CurlCffiTransport`, so transport is not the failure cause — dead inputs are. jscrawl writes counts only; per-bundle failure rows do not exist.

**Correction to GLM's framing.** The "84 percent dead" figure is not a death rate; it is the `ver` cache-buster share of parameters (§2.3). Use the direct fetch ratios as the baseline: 22/1,429 and 1/135.

**Proposed change.** As GLM specifies, with three additions:
- Selection reads `url_validation.jsonl` and admits `verified`/`redirected` rows **that satisfy 0B's freshness floor**; stale "verified" rows do not qualify. Rate-limited (`protected`) rows are excluded.
- When validation is absent or measured nothing (0A's case), fall back to today's input set and mark `input_selection=fallback_unvalidated` with a reason in the stage report. 0A makes this path common, so it must be first-class and tested, not an afterthought.
- Per-host caps (forms 40, jscrawl 25) and per-item failure rows (`url, host, phase, exception_type, elapsed_ms`) in both stage reports, plus `attempted/succeeded/failed_by_reason`.

**Acceptance.** Dockerless re-run: forms attempts only fresh-validated pages within the cap, reports the success ratio, and drops from 421 s to under ~90 s; jscrawl writes failure rows; the fallback marker appears when validation is unavailable; routing test asserts verdict-driven input.

**Risk.** The prefilter cannot lose attainable recall — the 1,407 failures returned zero pages. The real risk is starvation when validation measured nothing; the fallback marker is the mitigation and Phase A's validation work is the cure.

**Effort.** 1.5–2 days.

---

### 3.5 Item 3 — cloud verdicts reach the graph, with evidence classes

**Evidence [L, T].** `graph_normalize/sources.py:238–246` reads only `output/buckets.jsonl` and `output/dangling.jsonl`, both empty by design; the 75 verdicts (72 `dangling`, 3 `nxdomain_absent`) live in `output/verdicts.jsonl`, which the graph never opens. Cloud therefore contributes zero nodes and its source row reads `rows_read: 0` — which the report then counts as `sources_missing` (item 14).

**Correction.** The stream cannot be called `verdicts`: `sources.py:40` already declares `verdicts` for the ports pipeline (`cdn_classified.jsonl`, `sources.py:190`), and `merge.py:47` labels it `port_service_host:classify`. Adding a second `verdicts` stream would merge two different fact sets under one name. Use **`cloud_verdicts`**.

**Proposed change.** Extend `read_cloud` with a `cloud_verdicts` stream over `output/verdicts.jsonl`. Rows with `evidence_class=derived` become a counter (`derived_guesses`), never a node. Rows with provider evidence (an existing bucket, or a CNAME-claimed absence once item 4 lands) become cloud nodes: existing bucket → `evidence_state=passive`; CNAME-claimed dangling → `needs_review`. Add `cloud_candidates.jsonl` so the 72 remain inspectable as data, and narrow the cloud report's `dangling` counter to CNAME-claimed rows only.

**Acceptance.** Fixture `verdicts.jsonl` with 2 derived + 1 provider-dangling row and empty buckets/dangling files → exactly 1 cloud node, `needs_review`, `derived_guesses 2`, `dangling 1`; a bucket row → passive node. On the live re-run: `derived_guesses 72`, `dangling 0`, node count unchanged by derived rows, engine seed unchanged, and the 72 visible in `cloud_candidates.jsonl`.

**Risk.** `counts.dangling` changes meaning; release note. The derived rows are not takeover candidates for the target — that is the exit-criterion dispute (D4), not an implementation question.

**Effort.** 0.5–1 day.

---

### 3.6 Item 4 — a CNAME source for the cloud pipeline

**Evidence [L].** Harvest produced 0 CNAME observations because every candidate was derived and the names artifact was missing: the names stage is Docker-bound and did not run. Takeover executed with 0 claims and policy informational, so the claim path has never been exercised on real input.

**Correction to GLM's D3.** GLM frames this as "hand-rolled stdlib DNS vs a new dnspython dependency". `dnspython` is already a declared dependency (`requirements.txt:41`) and already imported by `subdomain_domain_wildcards/active/resolvers.py`, `passive/wildcard.py`, `active/axfr.py`, and `port_service_host/passive/rdap.py`. Writing a UDP CNAME client by hand to avoid a dependency the project already has is unnecessary risk. Use `dns.resolver` with system resolvers by default and an explicit `--resolver` override.

**Proposed change.** `platform/common/dns_cname.py` (or extend the existing resolver helpers) exposing a CNAME chain lookup with chain-following, TCP fallback, and a timeout. `cloud_resource/harvest` gains a `cname_observed` source: resolve program-scope hosts, the apex, and the passive names list when present; match final targets against the provider suffixes already in the cloud contract; emit `evidence_class=provider` candidates with the full chain recorded. This is the same resolver slice `[D C5-2]` specified for the names stage — factor once.

**Corrections to the source list.** RDAP returns registration data, not DNS records. CT logs return certificate SAN names, not CNAME mappings. Both are *candidate-name feeders* for this resolver (CT feeds Phase C's recall), never CNAME evidence. AXFR is dropped: near-zero yield on any competent public zone and a noisy request against third-party nameservers.

**Acceptance.** Fixture DNS responder returning chains, including one terminating at a claimable suffix → `cname_observed` candidates with chains recorded. Live: any target with a cloud-fronted subdomain yields at least one `cname_observed` candidate. Claim-path exercise requires item 9's policy plus D5's controlled target.

**Risk.** Split-horizon resolvers can hide public CNAMEs; the `--resolver` override mitigates. No new third-party service is used by default.

**Effort.** 1–1.5 days (down from 1.5–2.5: no hand-rolled client).

---

### 3.7 Item 5 — cache-buster classification (re-scoped: engine half already landed)

**Evidence [T].** `service/vuln_engine/seed/from_graph.py` already implements the gate GLM assigns to this item:
- `NON_INPUT_KINDS = {css, js, font, image, media, static}` (lines 133–135)
- `INPUT_KINDS = {page, form}` (line 143)
- `ASSET_EXTENSIONS` denylist for mislabelled `page` edges (lines 150–155)
- `TRACKER_PARAMS` denylist (lines 160–164)
- counters `dropped_by_kind`, `dropped_by_extension`, `dropped_tracker` (lines 303–305), incremented at 432–440.

The live seed's 40 surfaces are all `public_param`, which is this gate plus the data — not an absence of it. `form` is *not* excluded from the allowlist; it is in `INPUT_KINDS`.

GLM's numbers are stale: it cites 255 `observed_parameter` edges (145 css / 64 js / 46 page) from an earlier graph. Current: **324 (184 css / 88 js / 47 page / 5 form)**.

**Proposed change.** Only the optional recon-side half remains: add an advisory `classification` column (`cache_buster|tracker|semantic`) to `parameters.jsonl` and the edge props, computed from name + edge kind + path extension. Nothing is deleted; the raw observation stays. Do **not** re-implement the engine gate — it exists, and rewriting it would risk weakening it.

**Acceptance.** Advisory-column tests: `ver` on a css path → `cache_buster`; `p` on a page → `semantic`; a `utm_`-prefixed name → `tracker`; `parameters.jsonl` still carries all 324 rows. No change to seed behavior is expected; the existing seed tests remain the guard.

**Risk.** Low. If the column is skipped entirely, nothing breaks — which is why it is the last item in Phase A.

**Effort.** 0.25–0.5 day.

---

### 3.8 Item 6 — artifacts inside the run namespace, plus a latest pointer

**Evidence [L, T].** The runner already creates `output/live-2026-12-11/runs/qbsco.net/20261211_023926/` and siblings, each with `stages/` and `summary.json`. But **pipeline artifacts do not land there**: `url_validation.jsonl`, `parameters.jsonl`, `graph_state.json`, etc. are still written to the fixed `pipelines/<name>/output/` directories, which successive runs overwrite (the live run needed a manual backup). There is no `latest.json` (verified: none under `output/`).

**Proposed change.** Thread the run-level output base into each pipeline's artifact resolution so a run writes `<run-dir>/<pipeline>/output/...`; keep the fixed directory as the default only when no run context exists (direct module invocation and the test suite). Make inter-stage readers run-context-relative — the audit target is `graph_normalize/sources.py` and `cloud_resource`'s sibling reads. Add:
- `latest.json` per target (plain file, not a symlink) → newest run directory;
- `manifest.json` per run: target, program, engagement id, git revision, timestamps, stage list, degraded flags, output base;
- `baseline.json` per run: node/edge/surface counts by class, for re-run comparison.

**Acceptance.** Two consecutive canonical runs produce two directories with zero overwritten artifacts; `latest.json` resolves to the newer; graph reads from the run root; a routing test asserts every pipeline's outputs land under the run root and every sibling reader reads from it; the existing suites pass against their temp roots.

**Risk.** Hidden fixed-path assumptions outside the runner — audit with a repo search for `output/` literals in reader code. Consumers of `graph_state.json` should take the path from item 7's receipt rather than a default.

**Effort.** 1 day (GLM: 1–1.5).

---

### 3.9 Item 7 — one command ends in the handoff (re-scoped: the CLI already does)

**Evidence [T].** GLM's premise — "one orchestration entry point does not run graph_normalize" — is false for the canonical CLI. `py -m service.recon_pipeline run -t <target>` with no `-p` sets `selected = self._registry.names()` (`runner.py:226`) and orders by `consumes`; `graph_normalize` consumes all five siblings (`contract.py:40–46`), so it runs last. Verified with `py -m service.recon_pipeline list` (six pipelines).

It **is** true for the other entry point: `run_recon.py` invokes exactly five pipeline modules (`SDW_MODULE` … `CLOUD_MODULE`, lines 87–91) and assembles its markdown report without ever running graph_normalize.

**Proposed change.**
1. Make `run_recon.py` delegate to the platform runner (one code path, dependency order, graph last) instead of shelling the five modules, or add `graph_normalize` as stage 6. Recommendation: delegate — two orchestrators is the defect.
2. At run end, emit a **handoff receipt**: absolute `graph_state.json` path, node/edge/surface counts by class, and the exact engine consumption command. Write it into the run directory and print it.
3. Record `graph_normalize` in the manifest and assert it is last and present exactly once in both orchestration and single-pipeline modes.

**Acceptance.** One canonical command produces `graph_state.json` + receipt without a second invocation. `run_recon.py -t <target>` produces the same graph. A routing/parity test asserts plan uniqueness and last position. An engine smoke test loads the produced graph through `platform/graph/reader.py` (`JsonFileBackend`) and the seed with no manual steps.

**Risk.** `run_recon.py` has operator-facing knobs (`--skip-*`, `--program`, `--until-converged`); delegating must preserve them. This is the item most likely to grow — timebox it and keep the markdown report assembly as-is.

**Effort.** 0.5 day.

---

### 3.10 Item 14 — reporting correctness in timing and source accounting

**Evidence [L, T].** `graph_normalize/report.json` says `seconds: 0.0` while `started_at == finished_at` — the pipeline's elapsed time is never set on the platform path, so the field is a constant, not a measurement. And `main.py:216–218` defines `sources_read = count(rows_read)` and `sources_missing = count(not rows_read)`; cloud is enabled and read 0 rows, so it is counted as *missing*. `sources_missing: 1` while nothing is missing is exactly the dishonesty this plan exists to remove.

**Proposed change.** Give every source a status: `ok | empty | missing | error`. `sources_missing` counts only planned sources whose artifact is absent; a source that ran and legitimately found nothing is `empty`. Set `seconds` from the stage timer (the platform timing utility already exists; `Runner` measures wall time). Land the three `[D A7]` tests.

**Acceptance.** Re-emit: `seconds > 0`, cloud row `status: empty`, `sources_missing: 0`, `sources_read` counts only non-empty sources. Tests: zero-row source → empty; absent planned artifact → missing; fatal stage → error, distinct from both.

**Risk.** Alerting keyed on `sources_missing` changes meaning; release note.

**Effort.** 0.5 day.

---

## 4. Phase B — Fidelity (P1, can trail)

Unchanged in substance from GLM; corrected only where it inherited stale facts.

| Item | Change | Note |
|---|---|---|
| 8 Request templates | `forms.py` row gains method/enctype/resolved action + input inventory (names and locations only, never values); edge props carry them into `graph_state.json`. Engine half is pivot work | Still valid: `forms.py` parses method/enctype but the emitted row omits them; the live form is GET-by-default, so no regression |
| 9 Program-driven takeover policy | `informational|claim|never`, default informational, decision logged | Still valid, and still must land before any claim exercise |
| 10 Path-scoped URL scope | optional path prefix in scope entries; matching, selection, and the engine's `dropped_host_out_of_scope` become path-aware | Unchanged |
| 11 Organization resolution | RDAP slice → org node + `belongs_to` | **Correction:** RDAP is already used by `port_service_host/passive/rdap.py`; reuse it rather than adding a stdlib client |
| 12 Proxy affinity / stop-on-challenge | pin per host until block; challenge stops requests | Unchanged; no measured block data, so still deferrable |
| 13 Quarantine + Redis worker | audit first, then fix | Unchanged |

---

## 5. Phase C — Recall backlog (P2, non-blocking)

Unchanged from GLM: archive resilience (per-source timeouts, runtime Common Crawl index id instead of a stale fallback, alternate hosts), the unbuilt S-collectors behind a per-adapter template, and the three liveness-first expansion picks (robots/sitemaps, response-link harvesting, CT-log names as resolver input). CT and account-based sources remain third-party decisions.

**One correction:** the `84% dead` framing in GLM's Phase C introduction is wrong (§2.3). The deficit is liveness (22/1,429) and parameter diversity (8 names), not volume.

---

## 6. Phase boundary — what must land before the pivot

| Item | Phase | Lands |
|---|---|---|
| Phase 0 working tree | 0 | Before anything |
| **0A zero-measurement writes nothing** | **A** | **First — every measurement claim depends on it** |
| **0B fresh evidence for `actively_verified`** | **A** | **First — same reason** |
| 1 preflight + native validation | A | Before pivot |
| 2 validation-driven prefilter | A | Before pivot (needs 0B, 1) |
| 3 cloud verdicts into graph | A | Before pivot |
| 4 CNAME source | A | Source before pivot; live claim exercise at pivot start |
| 5 cache-buster classification | A | Before pivot, last; advisory only |
| 6 run-namespaced artifacts + latest | A | Before pivot |
| 7 single orchestration + receipt | A | Before pivot (needs 6) |
| 14 reporting correctness | A | Before pivot; rides with 3 and 7 |
| 9 takeover policy | A/B | Before any claim exercise |
| 8 request templates, recon half | A/B | Before pivot |
| 8 engine half | pivot | First engine work |
| 10, 11, 12, 13 | B | Deferred; trails into engine sprints |
| 15, 16, 17 | C | Backlog |

**Phase exit (one demonstration).** With Docker stopped: `py -m service.recon_pipeline run -t qbsco.net` (degraded mode) produces measured validation counts, prefiltered forms/jscrawl with success ratios and failure rows, cloud verdicts with `derived_guesses 72` and `dangling 0`, CNAME-claimed nodes where evidence exists, a graph with **zero** `actively_verified` nodes that were not measured this run, `seconds > 0`, `sources_missing 0`, all artifacts inside one run directory, a `latest.json`, a handoff receipt, and an engine seed that loads the result without manual steps.

---

## 7. Exit criteria adjudication

| # | Criterion | Verdict |
|---|---|---|
| 1 | No Docker-shaped zeros | Achievable with amendment: two-mode preflight (abort by default, `--allow-degraded` for skipped rows) |
| 2 | Active consumers use verified URLs | Achievable with amendment: the `fallback_unvalidated` marker when validation measured nothing |
| 3 | Cloud reaches the graph | First half achievable (items 3/4); "the 72 visible as nodes" is the wrong unit → counters + `cloud_candidates.jsonl` (D4) |
| 4 | Takeover exercised for real | Wrong bar as written; needs a controlled fixture and program authorization (D5, item 9) |
| 5 | Request fidelity survives | Split: recon half is a gate; "engine can run it" is engine acceptance |
| 6 | One reproducible command | Achievable; comparison at counts level (`baseline.json`) |
| 7 | Docs match shipped code | Achievable; audit documents that *claim* currency, leave dated logs historical |
| 8 | Recall backlog itemized | Satisfied by §5 |

**New criterion this plan adds (0).** *No stage writes a measurement row for a candidate it did not measure, and no node is labelled actively verified without a fresh, this-run, answered probe.* This is the criterion both review rounds found violated and neither plan's criteria list contained. It is the gate for the other eight.

**Criterion 3 note.** The 72 derived rows are name guesses with no CNAME evidence. Giving them nodes would make the engine see 72 speculations as takeover candidates — the bloat pattern the previous round rejected. Criterion's reworded form: *cloud findings are visible as measured counts and a summary artifact; CNAME-claimed dangling becomes `needs_review` nodes seedable by the engine.*

**Criterion 4 note.** Reworded: *takeover is exercised end to end against an engagement-owned fixture with a deliberately dangling CNAME, under program metadata that authorizes claims; live-target claims stay gated by item 9.*

---

## 8. Open decisions

| # | Question | Recommendation | Change from GLM |
|---|---|---|---|
| D1 | Degraded-mode default | Fail fast; `--allow-degraded` opt-in | Unchanged |
| D2 | Native-path scope | Validation yes (item 1), names yes later via the existing `dnspython` resolver slice, ports no | **Narrowed:** validation is a port, not a build |
| D3 | CNAME resolver implementation | **`dnspython`** (already a dependency and already imported by four modules) | **Reversed:** GLM's "hand-rolled stdlib, dnspython excluded" is wrong |
| D4 | The 72 derived findings | Counters + `cloud_candidates.jsonl`; nodes reserved for provider evidence | Unchanged |
| D5 | Takeover fixture target | Yes: an owned domain with a dangling CNAME + authorizing program metadata | Unchanged; needs a domain/account decision |
| D6 | Baseline comparison depth | Counts via `baseline.json` | Unchanged |
| D7 | Un-park `Surface.body_style` | Keep parked; both-variant probing | Unchanged |
| D8 | Redis/quarantine scheduling | Audit now, fix post-pivot unless data loss | Unchanged |
| D9 | Unvalidated-URL leak quota for forms | No leak initially; revisit if the validated pool measures small | Unchanged, but with 0A the "measures small" case is now visible |
| **D10** | Which state a fresh but non-serving measurement gets | `historical` (provenance), not `actively_verified`, not `dead`; a 523 is a wall, not a success | **New**, forced by 0B |

---

## 9. Corrections to GLM's basis

Every row is a place where GLM's plan, followed literally, would implement the wrong thing or re-implement something already present.

| # | GLM says | Tree says | Effect on the plan |
|---|---|---|---|
| C1 | Phase 0 = "two local edits" | 7 modified, 49 deleted (the `Zai-Attackbot/**` bundle, 8,594 lines), 2 untracked | Phase 0 becomes a decision (§2.4), including not deleting `native_validate.py` before item 1 |
| C2 | `dnspython` is a new dependency / "deliberately excluded" | Pinned at `requirements.txt:41`; imported by `active/resolvers.py`, `passive/wildcard.py`, `active/axfr.py`, `passive/rdap.py` | Item 4 uses it; D3 reverses |
| C3 | Native validation "landed and lost or reverted"; item 1 = build it | Full reference module at `c55dbae:.../native_validate.py`, including loud-fail and 523-is-not-serving | Item 1 → port + dispatch + preflight; effort 3–4 → 1.5–2 days |
| C4 | 255 parameter edges (145 css / 64 js / 46 page); "2,054-node graph" | 324 edges (184 css / 88 js / 47 page / 5 form); graph 3,374 nodes / 3,607 edges | Item 5 numbers and acceptance restated |
| C5 | "No single orchestration command runs graph_normalize" | `run` with no `-p` runs all six in `consumes` order, graph last; `run_recon.py` is the entry point that stops at five | Item 7 → fix `run_recon.py` + add receipt; 0.5 day |
| C6 | "84 percent dead" | 84% = `ver` share (272/324); direct fetch 22/1,429 and 1/135 | Item 2 and Phase C baselines restated |
| C7 | Cloud source reads `verdicts.jsonl` (implied stream name) | `verdicts` is already the ports stream (`cdn_classified.jsonl`); `sources.py:40,190` | Stream named `cloud_verdicts` |
| C8 | Item 5: "land [D A2]'s engine gate" | Gate already in `from_graph.py`: `NON_INPUT_KINDS`, `INPUT_KINDS` (incl. `form`), `ASSET_EXTENSIONS`, `TRACKER_PARAMS`, counters | Item 5 = optional recon annotation; 1 day → 0.25–0.5 |
| C9 | Item 6: "artifacts are fixed per pipeline; the run overwrote prior outputs" | Run dirs `runs/<target>/<stamp>/` already exist with `stages/` + `summary.json`; artifacts still go to fixed pipeline dirs; no `latest.json` | Item 6 = move artifacts into the run root + pointer/manifest |
| C10 | `[D]` anchors with line numbers (`validate.py:124`, `merge.py:854`) | `attackbot_impl_design.md` is deleted from the tree and was written without repo access against `41a2c12` | All `[D]` line numbers are unusable; re-bind before editing |
| C11 | Test baseline 1,554 / 911 passed | Not re-run for this revision | Phase 0 re-baselines; no item may land on an unmeasured baseline |
| C12 | Item 14 as "trivial" | `sources_missing` counts any zero-row enabled source (`main.py:217`); `seconds` is never set on the platform path | Keep item 14, but it is a reporting contract change with a release note, not a one-liner |

**The one thing both reviews found and both plans under-weight.** The fabrication is not only in validation. Any stage that synthesizes a "measured" row from a tool's silence has the same bug class. Items 0A and 0B are written to set the rule for the pipeline, not just to patch two files: **silence is not a measurement, and age is not this run.**

---

## 10. Appendix — landing order and effort

### 10.1 Order

1. Phase 0 (commit/deletion decision, re-baseline suites).
2. **0A** (no-write) and **0B** (freshness) — same day, before anything reads validation data.
3. **1** (native validation + preflight), then **14** (reporting) since both touch stage reports.
4. **2** (prefilter) — depends on 0B and 1.
5. **3** and **4** (cloud readers/inputs), then **9** (claim gate).
6. **6** (run namespaces), then **7** (single orchestration + receipt).
7. **5** (advisory classification) last in Phase A.
8. Phase B and C as scheduled; item 13's audit can start any time.

### 10.2 Effort

| Phase | Items | Effort |
|---|---|---|
| 0 | Working-tree commit + re-baseline | 0.5–1 day |
| A | **0A 0.75**, **0B 1**, 1: 1.5–2, 2: 1.5–2, 3: 0.5–1, 4: 1–1.5, 5: 0.25–0.5, 6: 1, 7: 0.5, 14: 0.5 | **~9–12 days** |
| B | 8 recon half, 10–13 | 6–10 days |
| C | 15–17 | 0.5–1 day per adapter, open-ended |

### 10.3 Constraint compliance

- **No registry-shape change:** item 7 changes orchestration only; item 1's capability flag is additive and parity-tested against `require_docker` call sites.
- **No collector rewrite:** every change is a stage-internal module, a reader, a runner namespace, or a platform utility.
- **No weakened tests:** every item adds tests. The two rules in 0A/0B are new assertions, not relaxed ones.
- **No new third-party service without asking:** D5's fixture domain, Censys/SecurityTrails accounts, and CT queries remain decisions. Item 4 now uses an existing dependency instead of adding one.
- **No fabricated numbers in this document:** every `[L]`/`[T]` figure was read from the artifacts or the tree on 2026-12-12. `[D]`-derived figures are labelled and were re-checked; where they were stale, the correction is in §9.
