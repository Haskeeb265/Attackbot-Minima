"""``ssti`` — the technique folder, and therefore the registration.

Same four-file shape as ``xss_reflected``: manifest, hypothesis, probes,
interpret. Adding SSTI required no change anywhere outside this folder, which is
what the acid test means in practice.
"""

from __future__ import annotations

from ...kernel.observation import Observation
from ...kernel.technique import (
    CAP_PUBLIC_PARAM,
    CAP_RESPONSE_REFLECTS_INPUT,
    EngagementSeed,
    Hypothesis,
    ProbeGrammar,
    ProbeSpec,
    Surface,
)
from ...kernel.verdict import Candidate
from . import hypothesis as hypothesis_mod
from . import interpret as interpret_mod
from . import probes as probe_grammar
from .manifest import MANIFEST, NAME


class Ssti:
    """Server-side template injection: propose from evaluated template output,
    never confirm it."""

    manifest = MANIFEST

    #: What ``surfaces()`` actually reads — parameterised surfaces only, gated on
    #: the declared ``public_param`` claim (or a measured reflection).
    gate_capabilities = (CAP_PUBLIC_PARAM, CAP_RESPONSE_REFLECTS_INPUT)

    CANARY_WHERE = ("query", "body", "path", "header", "url")

    def surfaces(self, seed: EngagementSeed) -> list[Surface]:
        """Parameterised surfaces, in the order the operator declared them."""
        return [
            surface
            for surface in seed.surfaces
            if surface.param
            and surface.where in self.CANARY_WHERE
            and (
                surface.capability in ("", CAP_PUBLIC_PARAM)
                or surface.claims(CAP_PUBLIC_PARAM)
                or surface.claims(CAP_RESPONSE_REFLECTS_INPUT)
            )
        ]

    def hypotheses(self, surface: Surface) -> list[Hypothesis]:
        return hypothesis_mod.hypotheses(surface)

    def probes(self, hypothesis: Hypothesis) -> list[ProbeSpec]:
        return probe_grammar.probes(hypothesis)

    def interpret(
        self, hypothesis: Hypothesis, observations: list[Observation]
    ) -> list[Candidate]:
        return interpret_mod.candidates(hypothesis, observations)

    def synthesis_grammar(self) -> ProbeGrammar:
        """What the Phase 3 synthesis junction may reuse, as an argument."""
        from . import probes as grammar

        return ProbeGrammar(
            technique_name=NAME,
            mark=grammar.MARK,
            script_body_for=grammar.script_body,
            breakout_prefix_for=grammar._payload_prefix,
            stock_payload_for=grammar.payload_for,
        )


TECHNIQUE = Ssti()

__all__ = ["MANIFEST", "NAME", "TECHNIQUE", "Ssti"]
