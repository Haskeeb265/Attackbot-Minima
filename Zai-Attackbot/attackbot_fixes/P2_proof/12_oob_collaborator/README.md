# P2-12 (E9): standalone OOB collaborator + startup gate for blind classes

## The gap

`oob: {available: false, dns: false, reason: "ConnectError WinError 10061"}`, `public_base:
http://127.0.0.1:9009`. SSRF and XXE (any blind class) require the collaborator, which requires
`docker compose up fixture_app oob_collaborator`, defaults to a loopback base unreachable by a remote
target, and has no startup gate — the run fails verification late, after spending its budget.

## What this patch provides (per your chosen design: standalone script, no compose)

### `collaborator.py` — single file, stdlib asyncio, no Docker, no compose

- **HTTP** (`--http-port`, default 8090): every request is logged as an interaction;
  `GET /_admin/interactions?marker=<token>` is the query API verifiers poll.
- **DNS** (`--dns-port`, default 53; use 5353 unprivileged): minimal RFC1035 UDP responder — answers every
  A query with a configurable IP (`--dns-answer`) and logs `{qname, qtype, src}`. For real targets, point a
  wildcard domain's NS at this host; `--dns-suffix oob.yourhost.tld` names it.
- **`interactions.jsonl`** — append-only, replayable interaction store; in-memory query by marker.
- **`oob_base.json`** — manifest with `public_base`, `dns_suffix` and usage strings, so the engine picks
  the base up automatically.
- **`--public-base`**: for a remote target, run this on any host you control and pass the PUBLIC base
  (`http://your-host:8090`); the manifest records both loopback and public forms.
- CLI: `python collaborator.py --http-port 8090 --dns-port 53 --public-base http://your-host:8090
  --dns-suffix oob.yourhost.tld`

### `oob_gate.py` — the engine-side startup gate

- `check_oob(base_url, timeout)` — any HTTP answer counts as available (the collaborator answers
  everything); only transport failures count as down, reason preserved (the WinError 10061 case).
- `gate_blind(availability, armed)` — blind techniques (`oob_fetch`, `xxe`) become
  `unprobeable: <reason>` **before** the driver loop runs; in-band classes are untouched.
- `startup_report(...)` — the report block matching your existing capability-report shape
  (`oob: {available, reason}` + per-technique honesty), so coverage shows "not executed: oob unavailable"
  instead of silence (the E10 lesson applied to E9).
- `load_base(manifest)` / `resolve_and_gate(...)` — manifest/env → availability → gated technique list.

## Integration into the real tree

1. Run the collaborator wherever your targets can reach it; keep the loopback default for fixture/DVWA runs
   (your `127.0.0.1` SSRF demo already works this way).
2. `run_engine.py` startup — after arming, before the driver loop:
   `availability = resolve_and_gate(manifest_path, base_url_from_cli)`; remove `oob_fetch`/`xxe` from the
   armed list when gated as unprobeable; print `startup_report(...)`.
3. The OOB verifier — poll `GET <base>/_admin/interactions?marker=<token>` (the token the probe embedded);
   the interaction record is the confirmation evidence (`OOB interaction` class, independent of the
   proposal class, per `kernel/verdict.py`).
4. Retire the compose-only collaborator path or keep it as an alternative backend — but never a requirement.

## Tests

```
python3 -m pytest P2_proof/12_oob_collaborator -q
```

Hermetic: DNS codec tests are pure; the live tests bind loopback ephemeral ports in a daemon thread — no
Docker, no external DNS, no internet. Key regressions: `test_dns_answers_queries_on_loopback`,
`test_collaborator_records_and_serves_interactions`,
`test_gate_blind_marks_only_blind_techniques_unprobeable`.

## Acceptance mapping

- PLAN.md acceptance check 12 (standalone collaborator, no compose; availability as a startup gate;
  operator-supplied public base).
