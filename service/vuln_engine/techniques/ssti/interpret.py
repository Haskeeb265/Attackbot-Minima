"""Interpretation: turning typed observations into candidates a verifier can act on.

Pure, and deliberately unambitious. Three outcomes:

* **nothing to say** — the value did not come back. No candidate.
* **a lead** — the template expression was evaluated (``{{7*7}}`` came back as
  ``49``) but the output landed in a context nothing can be confirmed from.
  Emitted with **no confirmation spec**: a lead, recorded, not promoted.
* **a candidate worth a browser** — the evaluated output came back inside an
  executable context. The candidate carries the payload, the marker, and a
  reproducible URL, and the *verifier* runs the loud half.

The evidence this module attaches is the proposer's, never a finding grade:
``semantic`` when the template output's context was parsed, ``reflection`` when
it was not. ``execution`` is reserved for the verifier, by construction and by
``verdict.check_independence``.
"""

from __future__ import annotations

from ...kernel.evidence import EVIDENCE_REFLECTION, EVIDENCE_SEMANTIC, Evidence
from ...kernel.observation import CONTEXT_UNKNOWN, OBS_REFLECTION, Observation
from ...kernel.technique import Hypothesis
from ...kernel.verdict import Candidate
from ..common import surface_id_prefix
from . import probes as probe_grammar
from .manifest import POSTCONDITION_TEMPLATE_EXECUTION

#: What an evaluated template leaves immediately after our constant: our mark,
#: possibly written by the target in an escaped form. **Adjacency is the
#: discriminator** — the canary is a plain number, so a page that merely
#: contains that number is not evidence; a page whose number is immediately
#: followed by the mark we attached to the expression is.
ADJACENT_MARK_PREFIXES: tuple[str, ...] = (
    probe_grammar.MARK,
    "<" + probe_grammar.MARK,
    "&lt;" + probe_grammar.MARK,
    "&#60;" + probe_grammar.MARK,
    "%3C" + probe_grammar.MARK,
    "%3c" + probe_grammar.MARK,
)


def _adjacent_index(payload: dict) -> int | None:
    """The index of the first canary occurrence followed by our mark, or ``None``.

    The observation layer records one suffix per occurrence when it can; a
    payload from an older log carries only the first occurrence's suffix, which
    this reads as a one-element list — an honest, bounded false-negative rather
    than a guess about the other occurrences.
    """
    suffixes = payload.get("suffixes")
    if not isinstance(suffixes, list) or not suffixes:
        suffix = payload.get("suffix")
        suffixes = [suffix] if isinstance(suffix, str) else []
    for index, suffix in enumerate(suffixes):
        if not isinstance(suffix, str):
            continue
        if suffix.startswith(ADJACENT_MARK_PREFIXES):
            return index
    return None

NAME = "ssti"


def _template_evaluation(observations: list[Observation]) -> Observation | None:
    """The last reflection observation, or ``None`` when there was none."""
    found = [item for item in observations if item.kind == OBS_REFLECTION]
    return found[-1] if found else None


def candidates(hypothesis: Hypothesis, observations: list[Observation]) -> list[Candidate]:
    """Candidates this hypothesis's observations support. Usually zero or one."""
    reflection = _template_evaluation(observations)
    if reflection is None:
        return []
    payload = reflection.payload
    if payload.get("escaped_verbatim"):
        # The bytes came back only in escaped form: the template engine did not
        # evaluate our expression. Negative result, not a lead.
        return []
    if not payload.get("reflected"):
        return []
    adjacent = _adjacent_index(payload)
    if adjacent is None:
        # The evaluated constant is not there, or it is there for a reason that
        # has nothing to do with our payload (a page number, a price). Both are
        # honest negatives: the canary alone cannot tell an evaluation from an
        # ordinary page that contains the number.
        return []

    surface = hypothesis.surface
    # The context of the *adjacent* occurrence, not blindly the first: a page
    # that mentions our number before evaluating our expression must not have
    # the candidate's context taken from the mention.
    per_offset = list(payload.get("offset_contexts") or ())
    context = str(
        (per_offset[adjacent] if adjacent < len(per_offset) else "")
        or payload.get("context")
        or CONTEXT_UNKNOWN
    )
    occurrences = int(payload.get("occurrences") or 0)
    grade = EVIDENCE_REFLECTION if context == CONTEXT_UNKNOWN else EVIDENCE_SEMANTIC
    surface_dict = {
        "url": surface.url,
        "param": surface.param,
        "where": surface.where,
        "host": surface.host,
    }
    candidate_id = surface_id_prefix(NAME, surface)

    spec = probe_grammar.execution_spec_for(hypothesis, context)
    if spec is None:
        # Evaluated but not in an executable context: a lead, never a finding.
        summary = (
            f"parameter {surface.param!r} is processed by a server-side template "
            f"engine ({occurrences} time(s) evaluated) in a {context.replace('_', ' ')} "
            "context; Phase 1 has no confirmation payload for that context"
        )
        return [
            Candidate(
                id=candidate_id,
                technique=NAME,
                vuln_class="ssti",
                surface=surface_dict,
                summary=summary,
                evidence=Evidence(
                    kind=OBS_REFLECTION,
                    grade=grade,
                    payload=dict(payload),
                    probe=reflection.probe,
                    at=reflection.at,
                ),
                confirm={},
            )
        ]

    markers = dict(spec.detail.get("markers") or {})
    url = str(spec.detail.get("url") or "")
    return [
        Candidate(
            id=candidate_id,
            technique=NAME,
            vuln_class="ssti",
            surface=surface_dict,
            summary=(
                f"parameter {surface.param!r} is processed by a server-side template "
                f"engine ({occurrences} time(s) evaluated) inside a "
                f"{context.replace('_', ' ')} context, which a script tag can break out of"
            ),
            evidence=Evidence(
                kind=OBS_REFLECTION,
                grade=grade,
                payload=dict(payload),
                probe=reflection.probe,
                at=reflection.at,
            ),
            confirm={
                "kind": "browser.run",
                "url": url,
                "markers": markers,
                "context": context,
                "dialog": probe_grammar.DIALOG_TEXT,
            },
            payload=spec.payload,
            repro_url=url,
        )
    ]


#: The name the driver and the tests use for this function.
interpret = candidates


__all__ = ["NAME", "candidates", "interpret", "POSTCONDITION_TEMPLATE_EXECUTION"]
