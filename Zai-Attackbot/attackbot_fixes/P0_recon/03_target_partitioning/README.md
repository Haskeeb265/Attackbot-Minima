# P0-3 (R1): every artifact partitioned by target

## The gap

Pipelines write to one fixed `output/`. `url_endpoint/validate.py:862` loads **all** previous records from a
single `url_validation.jsonl`, merges (747–760), rewrites (934) — no target key. Measured consequences in the
qbsco graph: `www.a5s.hackerone-ext-content.com`, `autoauctionsjacksonville.com`, `evcgroup.com`,
`topsindia.com` as domains; 2 054 network nodes from an ASN run; `url_validation.jsonl` holding
`try.discourse.org` parameters (`track_visit`, `loadedAllPosts`, `post_ids[]`). A qbsco engagement was scored
and budgeted against other people's surface.

## What this patch provides

`artifacts.py`:

- `registrable_domain` / `canonical_target` / `strip_www` — target identity: `www.hackerone.com` and
  `hackerone.com` are the same engagement (also closes the R6 footgun where `-t www.hackerone.com` classified
  48 489 bare URLs as foreign). Offline multi-label suffix table included; swap in `tldextract` later if you
  want the full PSL — it is a one-function change.
- `artifact_path(root, pipeline, target, name)` — `<root>/<pipeline>/<target-slug>/<name>`.
- `append_jsonl` / `read_jsonl(path, target)` — every record carries `target`; readers filter and return an
  audit dict counting every foreign/unattributed skip. **Loud skips, not silent blends.**
- `merge_records(existing, incoming, key, target, on_foreign)` — the drop-in for the validate.py:747–760
  merge: foreign records are skipped-and-counted (or raise `TargetMismatch` in `raise` mode for call sites
  that must never see foreign data).
- `split_legacy_jsonl` — one-time migration of the existing shared file into per-target files, quarantining
  unattributable records instead of dropping them.

## Integration into the real tree

1. Every pipeline's output path helper → `artifact_path(...)`. The stage's `-t <target>` argument is the key.
2. `url_endpoint/validate.py:747-760, 862, 934` → `merge_records(..., target=run_target)`; the merged
   write goes to the partitioned path, not the shared file.
3. `graph_normalize/sources.py` → `read_jsonl(path, target=run_target)` for every source it reads; the
   audit counts go into the run report (`foreign_records_skipped: n`).
4. Run `split_legacy_jsonl` once on the existing `url_validation.jsonl` (dry-run its report first) so the
   migration loses nothing.
5. Defense in depth: in `graph_normalize`, reject nodes whose host's registrable domain does not match the
   run target (`is_foreign_host`), counting them — that is the "graph_state.json for target X contains zero
   nodes from any other target" acceptance check, enforced at graph build, not just at read.

## Tests

```
python3 -m pytest P0_recon/03_target_partitioning -q
```

Key regressions: `test_merge_skips_and_counts_foreign_records` (discourse params never enter a qbsco merge),
`test_www_target_and_bare_records_are_the_same_engagement` (the 48 489 foreign.txt URLs), and
`test_split_legacy_file_loses_nothing`.

## Acceptance mapping

- PLAN.md acceptance check 3 (zero foreign nodes in target X's graph) — enforced by the reader + the
  graph-build guard.
