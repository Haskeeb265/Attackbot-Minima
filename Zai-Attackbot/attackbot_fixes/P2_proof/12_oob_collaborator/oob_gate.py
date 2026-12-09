"""P2-12 (E9), part 2: the engine-side startup gate for blind techniques.

Reference drop-in for the engine startup path (``run_engine.py``): the gap
analysis asks that OOB availability be a STARTUP gate, so blind classes are
marked unprobeable before any probing happens — instead of the run failing
verification at the end with ``oob: {available: false, reason: "ConnectError
WinError 10061"}`` after spending its budget.

Usage in run_engine.py, right after arming:

    availability = check_oob(oob_base)
    armed = gate_blind(availability, armed_techniques)
    # techniques in armed[tech] == "unprobeable" are excluded from the
    # technique list BEFORE the driver loop; coverage records
    # "not executed: oob collaborator unavailable" for them (E10 honesty).

The collaborator itself is ``collaborator.py`` in this folder.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Iterable, Optional

# Techniques whose confirmation needs an out-of-band channel.
BLIND_TECHNIQUES = ("oob_fetch", "xxe")

DEFAULT_TIMEOUT = 3.0
DEFAULT_MANIFEST = "oob_base.json"


def check_oob(base_url: str, timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Is the collaborator reachable at ``base_url``?

    Any HTTP answer (200, 404, 500 — anything) counts as available: the
    collaborator answers everything. Only transport failures (refused,
    timeout, DNS) count as unavailable, with the reason preserved.
    """
    base_url = (base_url or "").rstrip("/")
    if not base_url:
        return {"available": False, "reason": "no OOB base configured"}
    try:
        req = urllib.request.Request(base_url + "/_probe", method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {
                "available": True,
                "reason": f"collaborator answered (HTTP {resp.status})",
                "status": resp.status,
            }
    except urllib.error.HTTPError as exc:
        # An HTTP error still means the collaborator is there.
        return {"available": True, "reason": f"collaborator answered (HTTP {exc.code})"}
    except Exception as exc:  # URLError, timeout, ConnectionError, ...
        return {"available": False, "reason": f"{type(exc).__name__}: {exc}"}


def load_base(manifest_path: str | Path = DEFAULT_MANIFEST) -> Optional[str]:
    """Read the base URL from the collaborator's manifest, if present."""
    path = Path(manifest_path)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    return data.get("public_base") or data.get("http_base")


def gate_blind(availability: dict, armed_techniques: Iterable[str]) -> dict:
    """Map every armed technique to armed / unprobeable BEFORE the run.

    The shape mirrors the existing capability-report block so the run report
    gains an explicit oob section instead of a late verification error.
    """
    armed = list(armed_techniques)
    out = {tech: "armed" for tech in armed}
    if availability.get("available"):
        return out
    reason = availability.get("reason") or "oob collaborator unavailable"
    for tech in BLIND_TECHNIQUES:
        if tech in out:
            out[tech] = f"unprobeable: {reason}"
    return out


def startup_report(availability: dict, gated: dict) -> dict:
    """The block the run report prints first, matching the current shape:

    oob: {available: <bool>, reason: <str>} plus per-technique honesty so an
    operator reading coverage sees "not executed: oob unavailable" rather
    than silence (the E10 lesson applied to E9).
    """
    return {
        "oob": {
            "available": bool(availability.get("available")),
            "reason": availability.get("reason"),
        },
        "techniques": gated,
    }


def resolve_and_gate(manifest_path: str | Path = DEFAULT_MANIFEST, base_url: Optional[str] = None) -> dict:
    """Convenience: manifest/env -> availability -> gated blind techniques.

    The two-gate prober and run_engine call this once at startup with the
    armed technique list.
    """
    base = base_url or load_base(manifest_path)
    if not base:
        availability = {"available": False, "reason": "no OOB base configured (start collaborator.py or pass --oob-base)"}
    else:
        availability = check_oob(base)
    return availability
