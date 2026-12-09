"""What ``ssti`` declares about itself.

Server-side template injection: a parameter's value is embedded into a
server-side template and rendered. If a template expression comes back
evaluated, the server is executing user-supplied code in a template context —
a lead. If that output lands in an executable HTML context, a browser run
confirms that a payload's script actually executed (SSTI-to-XSS), which is the
finding-grade proof.

This technique reuses the existing ``browser.run`` verifier — no new verifier,
no kernel change. The acid test: nothing outside ``techniques/ssti/`` needs to
change, and deleting this folder leaves the engine unchanged.
"""

from __future__ import annotations

from ...kernel.evidence import EVIDENCE_EXECUTION, EVIDENCE_REFLECTION, EVIDENCE_SEMANTIC
from ...kernel.manifest import NoiseProfile, TechniqueManifest
from ...kernel.technique import CAP_PUBLIC_PARAM, CAP_SCRIPT_EXECUTION, KIND_BROWSER, KIND_HTTP

NAME = "ssti"

#: The postcondition: server-side template execution was established. A
#: postcondition spelling is open vocabulary (not a kernel constant), so this
#: lives here rather than in ``kernel/technique.py``.
POSTCONDITION_TEMPLATE_EXECUTION = "server_side_template_executed"

MANIFEST = TechniqueManifest(
    name=NAME,
    vuln_class="ssti",
    title="Server-side template injection",
    description=(
        "A parameter's value is embedded into a server-side template and "
        "rendered. Proposed from a template expression coming back evaluated "
        "(reflection/semantic evidence); confirmed by a browser recording that "
        "the rendered output executed as script (SSTI-to-XSS)."
    ),
    preconditions=(CAP_PUBLIC_PARAM,),
    gate_where=("query", "body", "path", "header", "url"),
    postconditions=(POSTCONDITION_TEMPLATE_EXECUTION, CAP_SCRIPT_EXECUTION),
    produces=(EVIDENCE_REFLECTION, EVIDENCE_SEMANTIC),
    verification_needs=EVIDENCE_EXECUTION,
    noise=NoiseProfile(
        requests_per_surface=1,
        burstiness=0.0,
        fingerprint_distance=0.0,
        requires_browser=False,
    ),
    transports=(KIND_HTTP, KIND_BROWSER),
)

__all__ = ["MANIFEST", "NAME", "POSTCONDITION_TEMPLATE_EXECUTION"]
