# P2-9 (E4): SSTI oracle — evaluation is the signal, echo is the negative

## The gap

`techniques/ssti/probes.py:51` sends `CANARY = "{{7*7}}<ssti-mark>"`. If the engine evaluates, the body
contains `49<ssti-mark>` and `world/observe.py:find_reflection` reports `reflected=False, transformed=True`.
But `ssti/interpret.py:48` returns `[]` unless `payload.get("reflected")`. Reproduced table from your
analysis:

| Response body | reflected | transformed | candidates (old) |
|---|---|---|---|
| `Hello, 49<ssti-mark>!` (SSTI evaluated) | False | True | **0** |
| `Hello, {{7*7}}<ssti-mark>!` (echo, no SSTI) | True | False | **1** |
| `Hello, 49!` (evaluated, mark stripped) | False | False | 0 |

SSTI fires only on a target that echoes the raw canary — i.e. NOT SSTI. CATALOG_TRIAGE's "free win" is a
negative win.

## What this patch provides

`ssti_oracle.py`:

- `classify(body, variant)` — the corrected oracle, in order: full canary present → `ECHO` (definitively
  not SSTI); mark absent → `NONE` (no lineage); expression still present but unevaluated
  (`7*7<ssti-mark>`) → `NONE`; expected value present → `CANDIDATE`. Nothing else is a candidate.
- `CANARY_VARIANTS` — multi-engine canaries sharing one mark: Jinja/Twig `{{7*7}}`, FreeMarker/Velocity
  `${7*7}`, ERB `<%= 7*7 %>`; `interpret` picks the variant from the observation. One probe round covers
  the common template families.
- `interpret(hypothesis, observations)` — drop-in shaped for `techniques/ssti/interpret.py`: candidates
  carry `evidence_class: "semantic"` (a computed value is semantic evidence; the browser verifier stays an
  independent class per `kernel/verdict.py`), plus engine hint and a body excerpt.
- `find_reflection(body, canary)` — reference of the observe-layer semantics, so tests here run standalone;
  in the real tree keep calling the real `world/observe`.
- **E11 companion, `downgrade_transformed_lead`** — for the XSS siblings
  (`xss_reflected/interpret.py:52`, xss_stored the same): transformed-but-not-reflected becomes a
  low-confidence **lead** instead of `[]`. For SSTI that same branch means "not evaluated" and stays a
  non-event — the two techniques get opposite semantics from the same observation shape, which is exactly
  where the shared code inverted one while silencing the other. Included here because it is the same
  function shape; applying it to the XSS interpreters is a three-line change each.

## Integration into the real tree

1. `techniques/ssti/interpret.py:48` — replace the `reflected`-gated return with `classify()` (or the
   `interpret()` wrapper). Probes stay unchanged — the payload was never the problem, the interpretation was.
2. Optionally extend `techniques/ssti/probes.py` to arm one canary per `CANARY_VARIANTS` (each arm's
   observation carries `canary_sent` so interpret classifies against the right engine).
3. `xss_reflected/interpret.py:52` + `xss_stored/interpret.py` — add the `downgrade_transformed_lead`
   branch so mangled reflections stop producing silence.

## Tests

```
python3 -m pytest P2_proof/09_ssti_oracle -q
```

Key regression: `test_the_three_response_table` — your table, verbatim, including the flags the observe
layer produces. Acceptance: evaluated expression → 1 lead; literal echo → 0.

## Acceptance mapping

- PLAN.md acceptance check 9 (SSTI: evaluated → 1 lead; echo → 0), plus the E11 lead-downgrade.
