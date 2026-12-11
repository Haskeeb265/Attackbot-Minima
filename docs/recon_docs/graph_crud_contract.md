# Graph Write Contract — Identity, Labels and Relationships

> **Status: superseded, then replaced.** The pre-run multi-label schema and its
> `repository.py`/`schema.py`/`client.py` were removed on 2026-09-19 because they
> predated the first recon run. The current writer contract is the one below; it
> is implemented by `platform/graph/neo4j_backend.py` (asset snapshots) and
> `platform/graph/program_graph.py` (the scraper's program layer). The old
> repository revision is in git history for reference.

**Applies to:** every graph writer — the asset snapshot (`graph_normalize
--push-neo4j`) and the program loader.

## 1. One canonical identity per asset

A node's id is `kind:identity` (for example `domain:api.example.com`,
`ip:203.0.113.10`, `cloud:aws:acme-assets`). Writers **merge on that id**, so
reloading a snapshot or replaying a journal upserts rather than duplicates.

The rule the removed contract got right still applies: identity is stable across
writes. Two spellings that canonicalisation maps to the same value are one node;
two values that happen to look alike are not.

## 2. The vocabulary is the schema

Node labels and relationship types are not free-form. They come from
`service/recon_pipeline/pipelines/graph_normalize/vocabulary.py`:

- fourteen node kinds: ten asset kinds (`domain`, `wildcard`, `ip`, `service`,
  `url`, `parameter`, `asn`, `network`, `organization`, `cloud`) plus the
  program layer (`program`, `scope_rule`, `vulnerability_policy`,
  `weakness_class`);
- seventeen relationship types: twelve asset edges (`resolves_to`,
  `cname_points_to`, `has_url`, `observed_parameter`, `redirects_to`,
  `wildcard_covers`, `exposes_service`, `in_network`, `belongs_to_asn`,
  `announced_by`, `owned_by`, `hosted_by`) and five program edges
  (`has_scope_rule`, `declares`, `has_policy`, `eligible_class`,
  `ineligible_class`).

`neo4j_backend.py` checks every relationship type against the whitelist and
fails loudly on an unknown type. A store that silently invented a relationship
would be worse than no store.

## 3. Time and merge semantics

- `first_seen` is write-once (`coalesce`).
- `last_seen` ratchets forward (a `CASE` max).
- Every other property is latest-wins.
- Re-running a load is idempotent: no duplicate nodes, no duplicate edges.

A graph that spans runs is the point of a database; a graph that duplicates on
every load is a file with extra steps.

## 4. What is not built

- **Incremental writes.** `GraphSink` (`platform/graph/ingest.py`) journals
  every offered write; nothing merges those offers into Neo4j. The existing
  writers are snapshot loaders.
- **A versioned migration history.** The vocabulary is code, not a migration
  chain; changing it is a code change plus a reload, not a schema migration.

## Evidence

- `service/recon_pipeline/platform/graph/neo4j_backend.py`
- `service/recon_pipeline/platform/graph/program_graph.py`
- `service/recon_pipeline/platform/graph/ingest.py`
- `service/recon_pipeline/pipelines/graph_normalize/vocabulary.py`
- `tests/recon/test_graph_neo4j_backend.py`
