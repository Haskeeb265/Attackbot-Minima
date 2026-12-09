# Recon Pipeline Gap Analysis

## Summary

The recon pipeline's passive URL harvest stage produces **zero parameterized URLs** against live targets. Without URLs, there are no surfaces, and without surfaces, the vuln engine's `--from-graph` mode has nothing to derive. The gap is at the data-collection layer, not at the vuln engine or graph normalization layer — both of which are implemented and validated.

## What the pipeline is supposed to produce

The passive URL stage (`service/recon_pipeline/pipelines/url_endpoint/passive/pipeline.py`) runs four sources and writes `passive/output/urls.txt` — a canonical, in-scope, deduplicated union of URLs that the extract stage consumes to find parameterized URLs. Those URLs flow through the active probe stage, then into graph normalization, which writes `graph_state.json`. The vuln engine reads `graph_state.json` via `seed/from_graph.py` to derive `(url, parameter, where, capability)` surfaces.

## What actually happened — per source

| Source | Kind | Result | Reason |
|--------|------|--------|--------|
| wayback | HTTP | Failed | HTTP 503 from web.archive.org CDX endpoint |
| commoncrawl | HTTP | Failed | ConnectionError fetching `collinfo.json` |
| urlscan | HTTP | Unknown | Not confirmed; no successful run observed |
| gau | Docker | Skipped | Docker daemon unavailable on this host |

The passive pipeline tolerates individual source failures — it merges only sources that succeeded in this run. When all sources fail or are skipped, `urls.txt` is empty and the extract stage has no input.

## Consequences downstream

1. **No parameterized URLs**: The extract stage (which parses `urls.txt` for `?param=value` patterns) has nothing to extract.
2. **No `graph_state.json`**: The graph_normalize pipeline writes this document from the model built by earlier stages. With no URLs, the model is empty and no graph state document exists.
3. **`--from-graph` is a no-op**: `service/vuln_engine/seed/from_graph.py` reads graph nodes through `GraphBackend` (reader only — `platform/graph/ingest.py` raises `NotImplementedError` for writes). With no `graph_state.json`, `derive_surfaces()` returns an empty list. The vuln engine starts with zero surfaces and produces zero findings.

## What is NOT a gap

- **Vuln engine techniques**: SSTI and XXE are implemented (`techniques/ssti/`, `techniques/xxe/`), discoverable by the registry, and validate with empty problem lists. No kernel changes were needed — SSTI reuses `browser.run`, XXE reuses `oob.read`.
- **Graph vocabulary**: `graph_normalize/vocabulary.py` defines the complete node/edge taxonomy including program-intelligence kinds (PROGRAM, SCOPE_RULE, POLICY, WEAKNESS_CLASS) that come from the scraper via PostgreSQL.
- **Scraper ingestion**: The HackerOne bounty ingestion path works end-to-end — verified by ingesting the `security` program (34 scopes, 21 exclusions, 125 weaknesses) into PostgreSQL. 26 programs are already in the database.
- **Database**: PostgreSQL on `localhost:5433`, database `attackbot_db`, tables `bounty_master`, `bounty_detail`, `bounty_weaknesses`, `bounty_exclusion` all exist and accept writes.

## What needs to happen to close the gaps

1. **Fix or replace the failing passive sources**:
   - Wayback HTTP 503: may be rate-limiting or blocking; add retry/backoff or an alternate archive source.
   - Common Crawl ConnectionError: `collinfo.json` is unreachable; verify network access or use the index API directly.
   - Docker unavailable: install Docker or remove `gau` from the source list so the stage doesn't wait on it.

2. **Run the full recon pipeline end-to-end** against a real target to produce `graph_state.json`, then verify `derive_surfaces()` returns non-empty surfaces.

3. **Add a fallback seed path** for the vuln engine so it can run with operator-declared surfaces even when recon has produced nothing (Phase 1 behavior — honest but manual).

## Revert safety

Deleting `techniques/ssti/`, `techniques/xxe/`, and `docs/vuln_engine_docs/CATALOG_TRIAGE.md` reverts all vuln-engine changes with zero impact on the rest of the system. The recon pipeline gaps are operational (sources failing), not code gaps — nothing to revert there.
