"""P2-11 (E7): a manual seed loader that actually works out of the box.

Reference drop-in for ``seed/from_manual.py`` + the shipped example
``seed/example_manual_surfaces.yaml``.

Problem being fixed (gap analysis E7):
  * The shipped example declared ``capability: "ssti"`` and ``"xxe"`` —
    values that are NOT in the closed CAPABILITIES vocabulary. With those
    surfaces loaded, all 10 techniques armed zero. This was the path
    created specifically to unblock the engine while recon was broken.
  * The loader requires PyYAML for ``.yaml`` but PyYAML is neither
    installed nor in requirements.txt; loading the shipped example raised
    ``ManualSeedError: PyYAML not installed``.
  * Its docstring told the reader to run ``python -m service.vuln_engine.run``
    — a module that does not exist (the CLI is ``run_engine.py``).

Decisions implemented here:
  * JSON is the canonical manual-seed format (stdlib, no new dependency).
    A ``requirements.txt`` line is no longer needed. YAML still loads IF
    PyYAML happens to be installed — the loader takes the yaml module as an
    injectable so the no-PyYAML path is testable — but the error tells you
    to use JSON instead of dead-ending.
  * Validation is total: unknown capabilities, unknown where-positions,
    missing placeholders for path/url surfaces, bad header names, invalid
    body_style — all refused AT LOAD with messages that name the allowed
    values, reusing patch 08's ``validate_seed_surfaces``.
  * CLI reference is correct: the engine entry point is ``run_engine.py``
    (repo root), not a nonexistent ``service.vuln_engine.run`` module.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

try:
    from http_aims import validate_seed_surfaces  # patch 08; real tree: techniques/common.py
except ImportError:  # bundle layout: http_aims sits in the 08 patch folder
    import sys as _sys
    from pathlib import Path as _Path

    _sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "08_where_positions"))
    from http_aims import validate_seed_surfaces

# The closed vocabulary (gap analysis 1.2). One definition point; in the
# real tree import from the kernel alongside the technique registry.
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
POSITIONS = ("query", "body", "path", "header", "url")

_CORRECT_CLI = "python run_engine.py --seed-file <file> (adjust to your CLI flags; the engine entry point is run_engine.py at the repo root)"


class ManualSeedError(Exception):
    """The manual seed file cannot be used; the message is actionable."""


def _validate_capability_list(values: Iterable[str], where: Path) -> None:
    bad = [v for v in values if v not in CAPABILITIES]
    if bad:
        raise ManualSeedError(
            f"{where}: capabilities {bad!r} are not in the closed vocabulary; "
            f"valid capabilities: {list(CAPABILITIES)}"
        )


def _normalize_surface(surface: Mapping[str, Any], where: Path) -> dict:
    caps: list[str] = []
    single = surface.get("capability")
    if isinstance(single, str):
        caps.append(single)
    multi = surface.get("capabilities") or []
    if isinstance(multi, str):
        multi = [multi]
    caps.extend(multi)
    _validate_capability_list(caps, where)
    if "where" in surface and surface["where"] not in POSITIONS:
        raise ManualSeedError(
            f"{where}: where {surface['where']!r} is not one of {list(POSITIONS)}"
        )
    out = dict(surface)
    if caps:
        out["capabilities"] = sorted(set(caps))
        out["capability"] = caps[0]
    return out


def load(path: str | Path, yaml_module: Optional[Any] = None) -> list[dict]:
    """Load a manual seed file (.json canonical; .yaml if PyYAML available).

    ``yaml_module``: ``None`` = auto-detect an installed PyYAML; ``False``
    = treat PyYAML as absent (useful for pinning the error path); a module
    = use that module (test injection).

    Usage (see the module docstring): the engine entry point is run_engine.py.
    """
    path = Path(path)
    if not path.exists():
        raise ManualSeedError(f"seed file not found: {path}")
    suffix = path.suffix.lower()
    if suffix == ".json":
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ManualSeedError(f"{path}: invalid JSON ({exc})") from exc
    elif suffix in (".yaml", ".yml"):
        yaml = _try_import_yaml() if yaml_module is None else (yaml_module or None)
        if yaml is None:
            raise ManualSeedError(
                f"{path}: YAML support needs PyYAML, which is not installed and "
                "not in requirements.txt. Use the JSON format instead — see "
                "example_manual_surfaces.json shipped next to this loader."
            )
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    else:
        raise ManualSeedError(f"{path}: unsupported seed format {suffix!r}; use .json")

    surfaces = data.get("surfaces") if isinstance(data, Mapping) else data
    if not isinstance(surfaces, list) or not surfaces:
        raise ManualSeedError(
            f"{path}: expected a top-level 'surfaces' list (or a bare list), got "
            f"{type(surfaces).__name__}"
        )
    normalized = [_normalize_surface(s, path) for s in surfaces if isinstance(s, Mapping)]
    if len(normalized) != len(surfaces):
        raise ManualSeedError(f"{path}: every surface entry must be a mapping")

    valid, refused = validate_seed_surfaces(normalized)
    if refused:
        detail = "; ".join(
            f"surface {entry['surface'].get('url', '?')}: {'; '.join(entry['problems'])}"
            for entry in refused
        )
        raise ManualSeedError(
            f"{path}: {len(refused)} of {len(normalized)} surfaces refused at "
            f"assembly (refused, not crashed): {detail}"
        )
    return valid


def _try_import_yaml() -> Optional[Any]:
    try:
        import yaml  # noqa: F401  (PyYAML is intentionally optional)

        return yaml
    except ImportError:
        return None
