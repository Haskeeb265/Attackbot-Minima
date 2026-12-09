# P2-10 (E5): XXE that sends XML, arms on measured facts, reports honestly

## The gap (three defects)

1. `xxe/probes.py` for `where="body"` builds `json_body_request(...)` — the JSON object `{"xml": "<xml…>"}` —
   then overrides `Content-Type: application/xml`. An XML parser rejects the body before resolving any
   entity. **Blind XXE over body could never work as built.**
2. `xxe/hypothesis.py:24` requires `surface.capability == CAP_INFLUENCE_REMOTE_FETCH` while `Xxe.surfaces()`
   accepts the wider `capabilities` set. Proven: `capability=public_param` + remote-fetch in capabilities →
   surfaces=1, hypotheses=0. A measured remote-fetch fact (what closure produces) never armed XXE.
3. `xxe/interpret.py` emits a candidate for any HTTP answer ("the target answered") — "candidates" is a
   meaningless count for this technique, and the OOB verifier then refuses them.

## What this patch provides

`xxe_fixes.py`:

- `build_inband_xxe()` — raw XML document with an internal marker entity (`&probe;` → `XXE_MARKER`) and an
  external entity (`&xxe;` → `file:///etc/passwd` by default, signature `root:`). Built with patch 08's
  `xml_body_request`: `application/xml`, raw body, byte-for-byte the XML string — never a JSON wrapper.
- `build_blind_xxe(collaborator_base, token)` — entity URL `http://base/<token>` (one token per probe) plus
  the DNS-egress variant for hosts that filter HTTP but not DNS.
- `hypotheses(surface)` — the E5 fix: arms on the **capability set** (`can_influence_remote_fetch in
  surface.capabilities`), not the singular field. The proven failure case now yields its hypothesis.
- `interpret(observations, arm)` — the honest classifier: OOB interaction → candidate
  (`evidence_class: hypothesis`, awaiting the independent OOB verifier); expansion marker or file signature
  in the body → candidate (`semantic`); XML parser error strings → **lead** (the endpoint parses XML; low
  confidence, recorded — not a fake candidate); a merely-completed exchange → **nothing**.

## Integration into the real tree

1. `techniques/xxe/probes.py` — replace `json_body_request` for `where="body"` with the builders above
   (via `techniques/common.py`'s new `xml_body_request`). The request url comes from the surface, not the
   placeholder in the builder's default.
2. `techniques/xxe/hypothesis.py:24` — key on the capability set (`surface.claims(...)` / `capabilities`).
3. `techniques/xxe/interpret.py` — replace "the target answered" with the evidence classes above.
4. Blind arm needs the collaborator from patch 12: token per probe, poll the interaction log, feed
   `oob_hit` into the observation.

## Tests

```
python3 -m pytest P2_proof/10_xxe -q
```

Key regressions: `test_the_proven_failure_now_arms` (surface=1, hypotheses=0 → hypotheses=1),
`test_inband_xxe_body_is_raw_xml_with_doctype` (never valid JSON), `test_plain_http_answer_produces_nothing`
(the "candidate for any answer" fix), `test_parser_error_is_a_lead_not_a_candidate`.

## Acceptance mapping

- PLAN.md acceptance check 10 (send a raw XML body; hypothesis uses the capability set; no candidate for a
  merely-completed exchange).
