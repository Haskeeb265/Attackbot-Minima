"""P1-7 (E3): capability closure ON by default — measure, don't assume.

Reference drop-in for the elicitation seam in the engine
(``run_engine.py:813`` — closure runs only with ``--elicit``;
``driver.py:342`` — the same gate; the two-gate prober is a separate binary
``run_twogate.py``, not wired into the main CLI).

Problem being fixed (gap analysis E3):
  Graph-seeded runs supply only ``public_param`` (plus a name-guessed
  ``can_influence_remote_fetch`` for URL-shaped names in from_graph.py).
  The elicitation layer exists and has elicitors for all five facts, but it
  is opt-in. Result: a default graph-seeded run can arm exactly 3 of 10
  techniques (xss_reflected, xss_dom, ssti). SQLi, command injection, SSRF,
  XXE, IDOR, stored XSS and generic differential are structurally
  unreachable — not because they are absent, but because nobody measured
  reflection/timing/storage on the surfaces.

Contract implemented here:
  * ``resolve_elicit_policy`` — closure is ON by default for graph-seeded
    runs (the CLI flag can only turn it OFF, not on). This is the polarity
    flip the gap analysis asks for.
  * ``should_elicit`` — any surface with a parameter whose facts are not
    yet measured gets measured before techniques arm.
  * ``auto_elicit`` — orchestrates the elicitors behind an injected
    transport (in the real tree: the dispatcher, so elicitor traffic is
    policy-gated and budgeted — same lesson as R7).
  * ``apply_measurements`` / ``armable_techniques`` — measured facts open
    technique doors. A measured reflection + timing on a public_param
    surface arms 5 techniques (the acceptance check is "> 3").

Reference elicitors (pure given an injected transport):
  * reflection — canary echo check (the fact xss_reflected/ssti care about)
  * timing — baseline distribution vs param-bearing request; delayed only
    on a consistent, large margin (the fact sqli_blind_time and
    command_injection care about)
  * storage — submit a unique marker, read back, look for it (xss_stored)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping, Optional

# The closed vocabulary (gap analysis 1.2) — keep in one place, import it
# from the kernel in the real tree.
CAPABILITIES = (
    "public_param",
    "http_response_reflects_input",
    "can_influence_remote_fetch",
    "delayed_response",
    "server_stores_input",
    "access_differs_by_session",
    "cross_account_readable",
    "script_execution",
)

# What each technique needs to arm (any-of per technique). Mirrors the
# current corpus of 10 techniques.
TECHNIQUE_REQUIREMENTS: dict[str, frozenset[str]] = {
    "xss_reflected": frozenset({"public_param"}),
    "xss_dom": frozenset({"public_param"}),
    "ssti": frozenset({"public_param"}),
    "sqli_blind_time": frozenset({"delayed_response"}),
    "command_injection": frozenset({"delayed_response"}),
    "oob_fetch": frozenset({"can_influence_remote_fetch"}),
    "xxe": frozenset({"can_influence_remote_fetch"}),
    "xss_stored": frozenset({"server_stores_input"}),
    "idor_differential": frozenset({"access_differs_by_session", "cross_account_readable"}),
    "generic_differential": frozenset({"access_differs_by_session", "cross_account_readable"}),
}

# Which capabilities elicitation can MEASURE (the others come from scope
# context: sessions/accounts are operator-supplied facts).
MEASURABLE = ("http_response_reflects_input", "delayed_response", "server_stores_input")

ELICITOR_FOR = {
    "http_response_reflects_input": "reflection",
    "delayed_response": "timing",
    "server_stores_input": "storage",
}


# ---------------------------------------------------------------------------
# Surface duck-typing (dict or object, like the rest of this bundle)
# ---------------------------------------------------------------------------


def surface_capabilities(surface: Any) -> set[str]:
    caps: set[str] = set()
    multi = getattr(surface, "capabilities", None) or (surface.get("capabilities") if isinstance(surface, Mapping) else None) or ()
    for cap in multi:
        caps.add(str(cap))
    single = getattr(surface, "capability", None) or (surface.get("capability") if isinstance(surface, Mapping) else None)
    if single:
        caps.add(str(single))
    return caps


def surface_param(surface: Any) -> Optional[str]:
    return getattr(surface, "param", None) or (surface.get("param") if isinstance(surface, Mapping) else None)


def surface_url(surface: Any) -> str:
    return str(getattr(surface, "url", None) or (surface.get("url") if isinstance(surface, Mapping) else "") or "")


# ---------------------------------------------------------------------------
# Policy: closure ON by default (the polarity flip)
# ---------------------------------------------------------------------------


def resolve_elicit_policy(cli_disable: bool = False, cli_enable: Optional[bool] = None, run_mode: str = "graph") -> bool:
    """Elicitation default: ON for graph-seeded runs.

    The old flag polarity was ``--elicit`` to turn it ON, so default runs
    never measured anything. New polarity: closure is on unless explicitly
    disabled with ``--no-elicit`` (``cli_disable``). Hand-declared surfaces
    (run_mode="manual") already carry their capabilities and skip closure.
    """
    if cli_enable is True:
        return True
    if cli_disable:
        return False
    return run_mode == "graph"


def should_elicit(surface: Any) -> bool:
    """A parameterized surface with unmeasured facts needs closure."""
    caps = surface_capabilities(surface)
    if "public_param" not in caps:
        return False
    return any(cap not in caps for cap in MEASURABLE)


# ---------------------------------------------------------------------------
# Reference elicitors: pure given an injected transport
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TransportResponse:
    status: Optional[int] = None
    body: str = ""
    elapsed: float = 0.0
    error: Optional[str] = None


# transport(url, param, value, method) -> TransportResponse
Transport = Callable[..., TransportResponse]

REFLECTION_CANARY = "zq7x-closure-mark"
TIMING_MARGIN_RATIO = 3.0
TIMING_MARGIN_SECONDS = 0.5
STORAGE_MARKER = "closure-store-4f2a91c3"


def measure_reflection(surface: Any, transport: Transport) -> bool:
    """True when the target echoes a canary from the parameter back."""
    url, param = surface_url(surface), surface_param(surface)
    if not url or not param:
        return False
    resp = transport(url, param, REFLECTION_CANARY, "GET")
    return bool(resp.status and 200 <= resp.status < 400 and REFLECTION_CANARY in (resp.body or ""))


def measure_timing(surface: Any, transport: Transport) -> bool:
    """True when a param-bearing request is consistently and heavily slower.

    Two baselines without the parameter vs one with a long value: the
    capability is claimed only when the param request exceeds both the
    ratio margin AND the absolute margin. Conservative on purpose — a
    claimed ``delayed_response`` arms two techniques.
    """
    url, param = surface_url(surface), surface_param(surface)
    if not url or not param:
        return False
    baselines = [transport(url, None, None, "GET").elapsed for _ in range(2)]
    heavy = transport(url, param, "a" * 512, "GET").elapsed
    if not baselines or max(baselines) <= 0:
        return False
    return heavy > max(baselines) * TIMING_MARGIN_RATIO and (heavy - max(baselines)) > TIMING_MARGIN_SECONDS


def measure_storage(surface: Any, transport: Transport) -> bool:
    """True when a submitted marker survives a read-back (submit + GET)."""
    url, param = surface_url(surface), surface_param(surface)
    if not url or not param:
        return False
    submitted = transport(url, param, STORAGE_MARKER, "POST")
    if not submitted.status or submitted.status >= 400:
        return False
    readback = transport(url, None, None, "GET")
    return STORAGE_MARKER in (readback.body or "")


REFERENCE_ELICITORS: dict[str, Callable[[Any, Transport], bool]] = {
    "reflection": measure_reflection,
    "timing": measure_timing,
    "storage": measure_storage,
}


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def auto_elicit(
    surface: Any,
    transport: Transport,
    elicitors: Optional[Mapping[str, Callable[[Any, Transport], bool]]] = None,
) -> dict[str, bool]:
    """Measure the missing facts; return {capability: measured}."""
    elicitors = elicitors or REFERENCE_ELICITORS
    caps = surface_capabilities(surface)
    measurements: dict[str, bool] = {}
    for capability, elicitor_name in ELICITOR_FOR.items():
        if capability in caps:
            continue  # already measured/declared — never re-measure
        elicitor = elicitors.get(elicitor_name)
        if elicitor is None:
            continue
        try:
            measurements[capability] = bool(elicitor(surface, transport))
        except Exception:
            measurements[capability] = False
    return measurements


def apply_measurements(surface: Any, measurements: Mapping[str, bool]) -> set[str]:
    """Union of declared and measured capabilities (measurements can only add)."""
    caps = surface_capabilities(surface)
    for capability, measured in measurements.items():
        if measured and capability in CAPABILITIES:
            caps.add(capability)
    return caps


def armable_techniques(capabilities: Iterable[str]) -> list[str]:
    """Techniques whose requirement any-of is satisfied by the set."""
    caps = set(capabilities)
    return sorted(
        name for name, requires in TECHNIQUE_REQUIREMENTS.items() if requires & caps
    )
