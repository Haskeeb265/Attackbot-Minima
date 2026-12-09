# P2-11 (E7): a manual seed path that works out of the box

## The gap

The shipped path created specifically to unblock the engine while recon is broken was itself inert:

- `seed/example_manual_surfaces.yaml` declares `capability: "ssti"` and `"xxe"` — **not in the CAPABILITIES
  vocabulary**; with those surfaces loaded, all 10 techniques arm zero.
- The loader needs PyYAML for `.yaml`, but PyYAML is neither installed nor in `requirements.txt`;
  loading the shipped example raises `ManualSeedError: PyYAML not installed`.
- Its docstring points at `python -m service.vuln_engine.run` — a module that does not exist
  (the CLI is `run_engine.py`).

## What this patch provides

- `example_manual_surfaces.json` — the canonical example, JSON: real capabilities only
  (`public_param`, `http_response_reflects_input`, `can_influence_remote_fetch`,
  `access_differs_by_session`), all five positions demonstrated, placeholders present where
  `where=path/url` require them. No new dependency; nothing to add to `requirements.txt`.
- `manual_seed_loader.py`:
  - `load(path, yaml_module=None)` — JSON canonical; `.yaml` still loads **if** PyYAML happens to be
    installed (`yaml_module=False` pins the no-PyYAML path; a module can be injected for tests); the
    no-PyYAML error tells you to use JSON instead of dead-ending.
  - Total validation at load: unknown capabilities, unknown `where`, missing placeholders, bad header
    names, `body_style` typos — every refusal names the surface and the allowed values, reusing patch 08's
    `validate_seed_surfaces` (refused at assembly, never a mid-run crash).
  - Docstring/README reference the real CLI entry point (`run_engine.py`).

## Integration into the real tree

1. `seed/from_manual.py` — adopt the loader (or diff it against yours: the deltas are the closed-vocabulary
   check, the position check and the injected-yaml parameter).
2. Delete or replace `seed/example_manual_surfaces.yaml` with the JSON example (keep YAML support only if
   you also add `PyYAML` to `requirements.txt` — pick one, not both halves).
3. Fix any docstring still pointing at `service.vuln_engine.run`.

## Tests

```
python3 -m pytest P2_proof/11_manual_seed -q
```

Key regressions: `test_old_ssti_capability_is_refused_with_valid_list` (the shipped-example bug, with the
vocabulary in the message), `test_yaml_without_pyyaml_tells_you_to_use_json`,
`test_placeholderless_path_surface_refused_at_load_not_midrun`.

## Acceptance mapping

- PLAN.md acceptance check 11 (real capabilities, JSON shipped, YAML optional-or-dropped, correct CLI
  reference).
