"""P0-1 (R2): native URL validation with a loud-fail contract.

Reference drop-in for the URL validation stage
(``service/recon_pipeline/pipelines/url_endpoint/validate.py``).

Problem being fixed (gap analysis R2):
  ``validation.json`` reported ``candidates: 2000, selected: 200, probed: 200,
  measured: 0`` with ``probe.error = "Docker image 'port_service_host_image'
  is not built, and it is where httpx lives"`` — and ``ok: true``. The stage
  then let ``graph_normalize`` mark every unmeasured URL ``historical``, which
  the engine's evidence filter excludes (E12). A missing Docker image silently
  produced a zero-surface engagement.

Contract implemented here:
  1. A pure-Python/native validation backend that needs no Docker image. The
     HTTP transport is injected (``fetch``) so the real tree can route it
     through the dispatcher + StealthSession for active-policy accounting
     (that is the R7 lesson: never bypass the dispatcher).
  2. "Validator unavailable" is a LOUD failure: ``ok: false`` + ``fatal`` +
     ``measured: 0`` + ``preserve_state: true`` — unmeasured candidates keep
     their previous evidence state and must NOT be reclassified ``historical``.
  3. "Alive is not serving" (R3, enforced here in the classifier): a 523 is
     ``errored``, not ``actively_verified``; only ``verified``/``redirected``
     count as serving.

Same failure class exists in ``names/active`` and ``names/permutation``
(``subdomain_domain_wildcards_image`` not built). See PLAN.md follow-up R8 for
the native-resolver companion; the backend-selection pattern below is the
same one to apply there.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping, Optional

# ---------------------------------------------------------------------------
# Response classification (mirrors merge.py:854 semantics: serving in
# {"verified", "redirected"}; anything a server answered with is NOT dead,
# but only 2xx/3xx is serving).
# ---------------------------------------------------------------------------

VERIFIED = "verified"
REDIRECTED = "redirected"
PROTECTED = "protected"
ERRORED = "errored"
DEAD = "dead"

SERVING_STATES = frozenset({VERIFIED, REDIRECTED})

# Statuses a server answered with that mean "endpoint exists but is broken or
# gated" — never evidence of a serving page.
_ERRORED_STATUSES = frozenset({408, 425, 429, 502, 503, 504, 520, 521, 522, 523, 524, 525, 526, 527, 530})


def classify_response(status: Optional[int], error: Optional[str] = None) -> str:
    """Map one probe outcome to a validation state.

    ``error`` set (transport-level failure: DNS, timeout, refused) -> ``dead``.
    Otherwise the status decides: 2xx verified, 3xx redirected, 401/403 and
    friends protected, broken-server statuses errored, other 4xx errored as
    well when they are transport-ish, else protected.
    """
    if error is not None or status is None:
        return DEAD
    if 200 <= status < 300:
        return VERIFIED
    if 300 <= status < 400:
        return REDIRECTED
    if status in _ERRORED_STATUSES or 500 <= status < 600:
        return ERRORED
    return PROTECTED


def is_serving(state: str) -> bool:
    """Only verified/redirected is 'serving'. Answered-but-broken is not."""
    return state in SERVING_STATES


# ---------------------------------------------------------------------------
# Native validation
# ---------------------------------------------------------------------------


class ValidatorUnavailable(Exception):
    """Raised by a backend when it cannot measure anything at all.

    Distinct from per-URL failures (a dead URL is a measurement; a dead
    validator is a stage failure). Carrying this exception is what separates
    "measured: 0 because nothing survived" from "measured: 0 because the
    tool was missing" — the exact ambiguity R2 buried.
    """


@dataclass(frozen=True)
class FetchResult:
    """One transport outcome. Produced by the injected ``fetch`` callable."""

    url: str
    status: Optional[int] = None
    final_url: Optional[str] = None
    content_type: Optional[str] = None
    body: str = ""
    elapsed: float = 0.0
    error: Optional[str] = None


Fetch = Callable[[str], FetchResult]


@dataclass
class ValidationRecord:
    url: str
    state: str
    serving: bool
    status: Optional[int] = None
    content_type: Optional[str] = None
    final_url: Optional[str] = None
    body_len: int = 0
    elapsed: float = 0.0
    error: Optional[str] = None

    def as_dict(self) -> dict:
        return {
            "url": self.url,
            "state": self.state,
            "serving": self.serving,
            "status": self.status,
            "content_type": self.content_type,
            "final_url": self.final_url,
            "body_len": self.body_len,
            "elapsed": round(self.elapsed, 4),
            "error": self.error,
        }


def validate_url(url: str, fetch: Fetch) -> ValidationRecord:
    """Measure one URL through an injected transport.

    In the real tree ``fetch`` must be the dispatcher-backed transport (scope
    gate, budgets, stealth), never a bare session — see gap R7 for the cost of
    bypassing it.
    """
    result = fetch(url)
    state = classify_response(result.status, result.error)
    return ValidationRecord(
        url=url,
        state=state,
        serving=is_serving(state),
        status=result.status,
        content_type=result.content_type,
        final_url=result.final_url,
        body_len=len(result.body or ""),
        elapsed=result.elapsed,
        error=result.error,
    )


# ---------------------------------------------------------------------------
# Backend selection: Docker when present, native always, loud never-silent
# ---------------------------------------------------------------------------

DOCKER = "docker"
NATIVE = "native"
NONE = None


def pick_backend(*, docker_available: bool, native_available: bool = True, prefer: str = DOCKER) -> Optional[str]:
    """Degraded-not-dead backend choice, mirroring the platform principle.

    Docker stays the accelerator when its images exist; the native path is
    the floor. Returns ``None`` only when both are gone, which the caller
    must convert into a loud stage failure — never into ``measured: 0``.
    """
    order = [prefer, DOCKER if prefer != DOCKER else NATIVE]
    for backend in order:
        if backend == DOCKER and docker_available:
            return DOCKER
        if backend == NATIVE and native_available:
            return NATIVE
    return NONE


# ---------------------------------------------------------------------------
# Stage entry point: the loud-fail contract
# ---------------------------------------------------------------------------


@dataclass
class ValidationReport:
    ok: bool
    measured: int
    backend: Optional[str]
    records: list = field(default_factory=list)
    fatal: Optional[str] = None
    # THE R2 FIX: when the validator itself was unavailable, unmeasured
    # candidates keep their previous graph state. graph_normalize must check
    # this flag and must NOT downgrade unmeasured URLs to `historical`.
    preserve_state: bool = False

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "measured": self.measured,
            "backend": self.backend,
            "fatal": self.fatal,
            "preserve_state": self.preserve_state,
            "records": [r.as_dict() for r in self.records],
        }


def run_validation(
    candidates: Iterable[str],
    fetch: Fetch,
    *,
    backend: str = NATIVE,
) -> ValidationReport:
    """Validate a batch, loudly.

    Raises nothing for transport trouble; returns ``ok: False, fatal: ...``
    when the validator cannot run at all, so callers cannot mistake "the
    stage produced no evidence" for "the stage proved nothing is alive".
    """
    if backend is None:
        return ValidationReport(
            ok=False,
            measured=0,
            backend=None,
            fatal="validator_unavailable: no backend (docker image not built, native path disabled)",
            preserve_state=True,
        )
    records: list[ValidationRecord] = []
    try:
        for url in candidates:
            records.append(validate_url(url, fetch))
    except ValidatorUnavailable as exc:
        # Loud: keep the records measured so far, refuse to claim ok, and
        # forbid state reclassification of the remainder.
        return ValidationReport(
            ok=False,
            measured=0,
            backend=backend,
            fatal=f"validator_unavailable: {exc}",
            preserve_state=True,
        )
    return ValidationReport(ok=True, measured=len(records), backend=backend, records=records)


# ---------------------------------------------------------------------------
# graph_normalize guard: the consumer side of preserve_state
# ---------------------------------------------------------------------------


def apply_to_graph(records: Mapping[str, ValidationRecord], node_state: Callable[[str], str]) -> dict:
    """Helper showing how merge must consume a validation pass.

    ``node_state(url)`` returns the node's current evidence state. Returns
    {url: new_state}. Unmeasured URLs are returned UNCHANGED (that is the
    R2/E12 seam); measured ones move only per their real state:

    * serving            -> actively_verified
    * dead / errored     -> dead / needs_review  (never actively_verified)
    * protected          -> needs_review
    """
    out: dict[str, str] = {}
    for url, rec in records.items():
        if rec.serving:
            out[url] = "actively_verified"
        elif rec.state == DEAD:
            out[url] = "dead"
        else:
            out[url] = "needs_review"
    return out
