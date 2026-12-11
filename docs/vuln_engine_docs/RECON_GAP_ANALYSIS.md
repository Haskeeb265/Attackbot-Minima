# Recon Pipeline Gap Analysis

**Status:** current as of 2026-12-11. The original version of this document
(2026-10) described a run that produced zero parameterized URLs and therefore an
empty graph. The graph and the bridge have since been exercised end to end; the
remaining gaps are listed below, and the historical failure is kept at the end
because its root cause still applies.

## What the pipeline produces now

```
collectors ──► artifacts ──► graph_normalize ──► graph_state.json ──► vuln engine
(names, ports,     (files)      (files; --push-neo4j         (seed/from_graph.py)
 URLs, ASN,                     loads Neo4j)
 cloud)
```

- `url_endpoint` declares five stages — `passive`, `extract`, `jscrawl`, `forms`,
  `validate` — so the JS-bundle crawl (S24) and the form/body-parameter crawl run
  through the canonical pipeline. Their observations merge into
  `parameters.jsonl` with a `location` (`query`, `body`, `path`, `header`).
- `graph_normalize` consumes all five collectors, including `cloud_resource`, and
  emits `graph_state.json` with provenance, trust class, score/band, scope
  verdict and an integrity check. `--push-neo4j` loads it into Neo4j.
- `run_engine.py --from-graph` derives surfaces from `url`, `service` and `cloud`
  nodes; it hard-filters `dead` evidence, skips `historical` unless opted in,
  maps `observed_parameter.location` verbatim, and carries every derivable
  capability.

Latest measured artifact (2026-12-09, `qbsco.net`): 4 908 nodes / 4 778 edges,
2 804 URL nodes, 255 parameter observations, 2 parameter nodes, 30 service
nodes, 0 cloud nodes; 452 nodes `actively_verified`, 1 432 `historical`, 932
`dead`, 2 058 `needs_review`. The engine derivation produced **75 surfaces** (45
parameterized candidates + 30 services), every one carrying only
`public_param`.

## Remaining gaps

1. **Passive URL supply is still the weak link.** Wayback can return 503,
   Common Crawl's index can be unreachable, and `gau` needs a Docker image or a
   native binary. The stage degrades honestly (failed is recorded, not empty),
   but when the sources fail the URL union shrinks and the graph with it.
2. **Only one capability claim is observable.** Recon still cannot measure
   reflection, timing, remote fetch, storage/read-back or two-identity access
   from the graph. Two of ten techniques can fire from graph surfaces alone;
   the rest need an operator declaration or the two-gate prober.
3. **No request templates.** Surfaces carry URL, parameter and location — not
   method, headers, body field types/defaults, companions or `read_back`.
4. **No session/auth material** in the graph; both differential techniques need
   it.
5. **Fixed artifact paths.** Collectors and `graph_state.json` write to fixed
   `output/` paths, so a multi-domain program overwrites its previous
   engagement. The document records the target, not the program handle.
6. **Coverage collectors still missing:** content discovery, reverse-WHOIS,
   cert/favicon/JARM clustering, code-host dorks/secrets, mobile, SaaS
   footprint. The dangling-bucket takeover detector exists
   (`cloud_resource/takeover.py`).

## Historical failure (2026-10) — root cause still worth knowing

The passive URL stage ran four sources and all of them failed or were skipped:

| Source | Kind | Result | Reason |
|--------|------|--------|--------|
| wayback | HTTP | Failed | HTTP 503 from the CDX endpoint |
| commoncrawl | HTTP | Failed | `ConnectionError` fetching `collinfo.json` |
| urlscan | HTTP | Unknown | not confirmed on that host |
| gau | Docker | Skipped | Docker daemon unavailable |

With an empty URL union the extract stage had nothing to parse, `graph_state.json`
described an empty surface, and `--from-graph` returned no surfaces. The
lesson is unchanged: the pipeline degrades correctly, but **the surface is only
as wide as the sources that answered**. Source redundancy and verified fallbacks
remain the highest-value next step.

## What is *not* a gap

- The vuln engine's techniques: ten are registered and discoverable with zero
  manifest problems.
- The graph vocabulary: ten kinds, twelve claim-typed edges, plus the program
  layer; the Neo4j backend enforces it.
- Scraper ingestion: HackerOne → PostgreSQL works end to end, including
  `in_scope`, `eligible_for_bounty`/`eligible_for_submission` and per-scope
  severity.
