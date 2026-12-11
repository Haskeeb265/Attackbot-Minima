# Concerns

Current, verified gaps. Everything here was checked against the code on
2026-12-11. Items that older revisions of this document listed and that no
longer apply are noted at the bottom — do not re-add them without checking.

## Blocking

*(none — the collection-blocking scraper test was fixed on 2026-09-16; see
"Resolved" at the bottom)*

### 2. Dependencies are declared but unpinned

`requirements.txt` now declares the full runtime manifest (httpx, requests,
playwright, psycopg, neo4j, redis, dnspython, pytest, and the rest). There is no
lockfile, so a fresh install takes whatever each index serves that day.

**Impact:** a fresh checkout can be installed from the manifest, but two
installs on different dates can resolve different versions. Pin the offender
with a comment when an upgrade breaks a run.

## High

### 3. No rate-limit or retry handling against the HackerOne API

`shared/connectors/` contains no retry, backoff, `sleep` or 429 handling, and
`config.py` has no rate-limit settings despite the plans describing centrally
managed limits.

**Impact:** a transient API error drops that program (per-program `try/except`) or
fails the run during the program-list fetch; sustained rate limiting means partial
ingestion with no backoff to absorb it.

### 4. The asset model has a consumer and a writer, but no incremental path

`graph_normalize` fuses the five collectors' artifacts into one node/edge model
with provenance, trust classes, scope verdicts and **an S2 score and band on
every claimed node**, and emits the whole thing as `graph_state.json` — the
handoff document for the vulnerability engine. That handoff is now consumed by
`run_engine.py --from-graph` / `--graph-neo4j`, which derive surfaces from URL,
service and cloud nodes with evidence-state and scope filtering. The model also
has a database path: `graph_normalize --push-neo4j` and the program loader
(`platform/graph/program_graph.py`) both write through
`platform/graph/neo4j_backend.py`. What remains:

* there is **no general incremental write path** — the loader bulk-loads a
  finished document (merge-on-identity), and `GraphSink` still journals offered
  writes rather than merging them; the `publish` stage calls the sink, but the
  sink's database writer is not wired;
* organisations are not reconciled — one real organisation appears as several
  `organization` nodes (Cymru's name, RDAP's name, the handle), which is the one
  place the model is knowingly fragmentary;
* the scraper now persists `eligible_for_bounty` / `eligible_for_submission`
  and `max_severity`, but `platform/programs.py` does not filter on
  bounty-eligibility and no severity cap shapes recon effort;
* a multi-domain program still shares fixed per-pipeline `output/` directories
  and one fixed `graph_state.json` path, so engagements can overwrite each
  other's artifacts (see #9c).

**Impact:** the model is consumable as one JSON document or as a Neo4j snapshot,
but it is not a live graph of record: every reload is a full-file pass, and a
consumer cannot assume the file describes the target it is scoped to (the
document records the target, not the program handle).

### 4b. The stealth layer has a static proxy pool, not a managed one

`service/recon_pipeline/platform/stealth/` shapes traffic, detects blocks,
quarantines and now rotates through a configured egress pool (`STEALTH_PROXIES`
or `STEALTH_PROXY_FILE`, one proxy per request, bounded retries on failure or a
407). What is **not** built: proxy procurement, health scoring, geo selection,
CAPTCHA solving, and Redis-backed shared quarantine (state is a JSON file).
`curl_cffi` is supported but **not installed** in this tree, so the run report
honestly says `tls_impersonation: false`; TLS impersonation only happens
through the httpx CLI (`-tlsi`) path. With no proxies configured, every request
still leaves from this host's IP.

**Impact:** a target that blocks by IP is survivable only if the operator
supplies a proxy pool; otherwise the single exit node is exhausted. The
capability report (`transport.proxies`) in each run's `report.json` is the place
to check what actually ran.

## Medium

### 5. `docker/` is empty and the root `Dockerfile` is 0 bytes

`docs` and older notes refer to a container definition; there is none. The
application runs from the host, only datastores and the recon toolchain are
containerised.

### 6. No CI

No workflow configuration exists, so the hermetic recon tests are never run
automatically. The suite is now ~1 554 tests (2026-12-11) and mostly
network-free, which makes it the cheapest thing to wire into CI first.

### 7. Config/code drift for planned subsystems

`REDIS_URL` is genuinely read (`platform/cache.py`, `platform/queueing.py`) and
both degrade cleanly when Redis is down, but the **worker pool that would drain
`asm:stream:*` does not exist** — publishes land in the DLQ/spool and stay there,
so "Redis queues are built" overstates what runs today. `requirements.txt` now
declares the dependencies (see #2). No LLM key is configured in this tree, so
`platform/enrich.py` reports `available=False`; the vuln engine's own advisory
junctions are separately key-gated on `VULN_ENGINE_LLM_API_KEY` and run
deterministically without one.

### 8. The graph schema exists, but only as a snapshot contract

The pre-run schema guess was removed on 2026-09-19, and the replacement was
designed from `graph_state.json`: the settled vocabulary lives in
`pipelines/graph_normalize/vocabulary.py`, and `platform/graph/neo4j_backend.py`
enforces it as a relationship whitelist. It is tested hermetically, plus the
program loader and snapshot push exercise the write path. What it still is not
is a versioned, migration-bearing schema for incremental writes — every load is
a merge-checked document, not a transaction against a live graph.

### 9. Graph writes must merge on identity, whatever the schema says

The one sharp lesson the earlier design contributed: `MERGE` matches on the
full label set, so writing the same `(asset_type, canonical_value)` under a
different set of labels would duplicate or violate instead of update. The
requirement — one canonical identity per asset, stable across writes — survives
the schema change; the journal already records exactly that identity pair.

### 9b. A full collector run takes ~22 minutes before the active URL crawls, and the names stage is the slow part by design

Measured end to end on `qbsco.net` (2026-09-18), all stages succeeding:

| Pipeline | Time | Note |
|---|---|---|
| names (`passive,active,permutation`) | **1 123.6 s** | passive 105.8 s, active 107.0 s, **permutation 910.9 s** |
| ports (`port_service_host`) | 105.4 s | |
| URLs (`url_endpoint`) | 94.2 s | commoncrawl unreachable from this host (recorded failed, not empty) |

The permutation stage is not hanging — it is **pacing itself**: 12 539 permuted
names over 34 resolvers exceeds the stealth DNS budget, so the plan spreads them
across 26 batches (up to 621 names per resolver, ~11 hourly windows' worth of
budget). The log says so (`dns plan … [OVER BUDGET]`) and the stage still
completes. The first `run_recon.py` attempt also left a **zero-byte** log,
because a piped child block-buffers its stdout until 8 KiB accumulate —
`run_recon.py` now invokes every stage with `-u`, so a long run streams and an
interrupted one still leaves a readable log.

`url_endpoint`'s `jscrawl` and `forms` stages now also fetch in-scope JS
bundles and pages through the stealth session, so the canonical URL pipeline's
cost is no longer the passive harvest alone. Both are capped
(`JSCRAWL_MAX_BUNDLES`, `FORMS_MAX_PAGES`) and record what they skipped.

**Impact:** an operator who expects "run the recon script" to finish in one
sitting needs a ~25 min budget before the new crawls, most of it permutation
pacing. Run the stages individually (each is independently runnable and writes
its own `output/`), or widen the resolver pool / shrink the permutation wordlist
to bring the names stage down.

### 9c. Engagement artifacts share fixed paths

Collector pipelines write to fixed `output/` directories and `graph_normalize`
emits one fixed `graph_state.json` (`settings.OUTPUT_DIR`), while the platform's
run registry records separate runs. A program with several declared domains runs
one engagement per domain (`--program HANDLE`), so the second engagement
overwrites the first's URLs, parameters, ports and graph. The state document
records the target but not the program handle, so the engine cannot verify that
a graph belongs to the scope it is about to probe.

**Impact:** multi-domain programs are not safely re-runnable; run one engagement
at a time, copy the artifacts between runs, or wait for per-target namespacing.

## Low

### 10. Stray and unreferenced files in the repo root

- `subdomains.txt` — tracked, 0 bytes, nothing reads or writes it (outputs live
  under each stage's `output/`).
- `package.json` / `package-lock.json` — a single dev-tooling dependency
  (`freebuff`), unrelated to the application; confusing next to
  `requirements.txt`.
- `tests/recon/test_qbsco.sh` and `tests/recon/test_tools.sh` — untracked,
  gitignored scratch scripts that reference an image name
  (`attackbot/subdomain-wildcards-tools:latest`) which no longer exists and write
  a `test.md`; superseded by the stage CLIs and `commands.txt`.
- `service/scraper/helpers/` contains only `__init__.py`.

### 11. Schema exists in two places

`db/init/001_schema.sql` (fresh containers) and the Alembic chain
(`db/migrations/versions/0001`–`0003`, existing databases) must be kept in step by
hand; `db/init/models.py` mirrors the schema for autogenerate. They agree today
(verified for `hackerone_weakness_id` and the `bounty_weaknesses` naming), but
nothing enforces it.

### 12. Line endings and shell assumptions

Some files are CRLF and some LF, and the documented commands assume a POSIX shell
(Git Bash on Windows). The recon stages handle the Windows path-mangling case
themselves (`MSYS_NO_PATHCONV=1`); ad-hoc Docker commands need it set manually.

## Resolved — do not re-list

These appeared in earlier revisions of this document and are fixed or were never
true of the current code:

- **The scraper test suite did not collect** (2026-09-16) —
`test_hackerone_mapper.py` opened a fixture at import time and aborted `pytest`
collection for the whole tree. It is now a skipping pytest test; the suite ran
cleanly at the time (1 373 passed, 1 skipped) and has since grown.
- **`DATABASE_URL` printed to stdout** — `config.py` has no print statement.
- **Missing per-program transaction boundary** — `ingest_program()` wraps each
  program in `db.atomic(conn)` inside a run-scoped connection, with failures
  caught per program.
- **`weakness_id` sourced from the wrong field** — the API's top-level `id` is
  stored in `weakness_id`; the CWE identifier goes to `hackerone_weakness_id`.
- **`max_severity` computed by equality** — no severity ranking logic exists any
  more: per-scope severity comes straight from the API (`_map_scopes`) and there
  is no aggregate computation to get wrong.
- **Empty README** — the root README is written (2026-09-16).
- **`LABEL_WEAKNESSSES` typo**, **`program_weaknesses` table name**, **`is_active`
  cascade gap**, **smoke test calling non-existent functions** — all fixed; see
  `docs/scraper_docs/schema.md` §Known issues.
- **`service/recon-pipeline` (hyphen) paths** — the package is
  `service/recon_pipeline`; all references in `docs/` were corrected.

## Evidence

- `python -m pytest tests/recon -q` → `1 554 passed, 1 skipped, 1 failed` (2026-12-11; the failure is an environment-dependent live `gau` test, not a code failure)
- `requirements.txt`, `config.py`, `shared/connectors/*`, `service/scraper/*`
- `Dockerfile` (0 bytes), `docker/` (empty), `docker-compose.yml`
- `service/recon_pipeline/platform/graph/*` and `tests/recon/test_graph_neo4j_backend.py`
- `service/recon_pipeline/platform/stealth/*` and its README (§4 knobs, §5 measured cost, §6 not-built list)
- `git ls-files subdomains.txt`, `git check-ignore -v tests/recon/test_qbsco.sh`
- §9b timings: `run_recon.py -t qbsco.net --skip-subdomain` (ports 105.4 s, URLs 94.2 s, report 376 692 bytes) and a direct full names run `--stages passive,active,permutation` → 1 123.6 s, 4 live hosts, permutation 910.9 s
