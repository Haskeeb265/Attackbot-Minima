"""``xxe`` — the technique folder, and therefore the registration.

Same four-file shape as ``oob_fetch``: manifest, hypothesis, probes,
interpret. Adding XXE required no change anywhere outside this folder, which is
what the acid test means in practice.
"""

from __future__ import annotations

from ...kernel.observation import Observation
from ...kernel.technique import (
    CAP_INFLUENCE_REMOTE_FETCH,
    EngagementSeed,
    Hypothesis,
    ProbeSpec,
    Surface,
)
from ...kernel.verdict import Candidate
from . import hypothesis as hypothesis_mod
from . import interpret as interpret_mod
from . import probes as probe_grammar
from .manifest import MANIFEST, NAME


class Xxe:
    """XML External Entity injection: proposed from an echo, confirmed by a listener."""

    manifest = MANIFEST

    def surfaces(self, seed: EngagementSeed) -> list[Surface]:
        """Surfaces with an established remote-fetch capability — declared or measured."""
        return [
            surface
            for surface in seed.for_capability(CAP_INFLUENCE_REMOTE_FETCH)
            + [
                candidate
                for candidate in seed.with_param()
                if candidate.capabilities
                and CAP_INFLUENCE_REMOTE_FETCH in candidate.capabilities
            ]
            if surface.param
        ]

    def hypotheses(self, surface: Surface) -> list[Hypothesis]:
        return hypothesis_mod.hypotheses(surface)

    def probes(self, hypothesis: Hypothesis) -> list[ProbeSpec]:
        return probe_grammar.probes(hypothesis)

    def interpret(
        self, hypothesis: Hypothesis, observations: list[Observation]
    ) -> list[Candidate]:
        return interpret_mod.candidates(hypothesis, observations)


TECHNIQUE = Xxe()

__all__ = ["MANIFEST", "NAME", "TECHNIQUE", "Xxe"]
