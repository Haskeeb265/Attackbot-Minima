"""Manual/operator-declared surface seed for vuln_engine.

Sibling to service/vuln_engine/seed/from_graph.py, same output contract:
derive_surfaces() -> list[Surface].  Uses the real Surface class from
kernel/technique.py so the output drops straight into the engine's seed
pipeline alongside graph-derived surfaces.

Why this exists: SSTI and XXE are implemented and validated, but
derive_surfaces() (from graph_state.json) has had nothing to read -- no
end-to-end recon run has produced graph_state.json yet.  This file breaks
that dependency: declare surfaces for a known in-scope target by hand, run
the vuln engine against them today, and exercise the full pipeline against
a live target independent of whether Wayback, Common Crawl, gau, and
urlscan cooperate on a given run.

This is the honest-but-manual Phase 1 path -- a stopgap that becomes a
permanent recon-independent regression test for the vuln engine.

Usage:
    python run_engine.py --seed-file service/vuln_engine/seed/example_manual_surfaces.json ...

Both an example ``.yaml`` and its guaranteed-loadable ``.json`` twin ship
alongside this file. JSON needs nothing extra; YAML needs PyYAML, and the
error says so instead of dying on an import.
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit
from ..kernel.technique import CAPABILITIES, Surface

try:  # PyYAML is optional: the shipped JSON seed needs nothing installed
    import yaml  # noqa: F401

    _yaml_available = True
except ImportError:  # pragma: no cover - environment-dependent
    yaml = None  # type: ignore[assignment]
    _yaml_available = False

#: The positions a surface may declare. Read by the loader so a typo is refused
#: with the vocabulary rather than surviving assembly.
WHERE_VALUES: tuple[str, ...] = ("body", "header", "path", "query", "url")


def _check_capabilities(row: dict, index: int, path: Path) -> tuple[str, frozenset[str]]:
    """The row's ``(capability, capabilities)``, validated against the vocabulary.

    The vocabulary is *imported* from the kernel, never re-typed here: the
    shipped example used technique names (``"ssti"``, ``"xxe"``) as
    capabilities, so every technique armed zero and the run looked empty rather
    than misconfigured.
    """
    capability = str(row.get("capability") or "")
    raw_set = row.get("capabilities")
    if raw_set is None:
        capabilities = frozenset({capability}) if capability else frozenset()
    elif isinstance(raw_set, (list, tuple, set)):
        capabilities = frozenset(str(item) for item in raw_set)
        if capability:
            capabilities = capabilities | {capability}
    else:
        raise ManualSeedError(
            f"{path} surface {index} (url={row.get('url')}): 'capabilities' must be a list"
        )
    for token in sorted(capabilities):
        if token not in CAPABILITIES:
            raise ManualSeedError(
                f"{path} surface {index} (url={row.get('url')}): unknown capability "
                f"{token!r}; valid capabilities: "
                f"{', '.join(sorted(CAPABILITIES))}"
            )
    strongest = capability or (sorted(capabilities)[0] if capabilities else "")
    return strongest, frozenset(capabilities)


class ManualSeedError(Exception):
    """Raised when the seed file cannot be read or is malformed."""


def derive_surfaces(seed_file: str | Path) -> list[Surface]:
    """Load operator-declared surfaces from a YAML or JSON file.

    Expected shape (YAML or JSON, same schema):
        surfaces:
          - url: "https://target.example/render"
            parameter: "template"
            where: "body"
            capability: "public_param"
            label: "manual:ssti"
          - url: "https://target.example/api/import"
            parameter: "xml"
            where: "body"
            capability: "can_influence_remote_fetch"
            label: "manual:xxe"

    ``parameter`` is the canonical key (the repo's vocabulary); ``param`` is
    accepted as an alias and normalised. Both spellings at once must agree.
    """
    path = Path(seed_file)
    if not path.exists():
        raise ManualSeedError(f"seed file not found: {path}")

    text = path.read_text(encoding="utf-8")
    if path.suffix in (".yaml", ".yml"):
        if not _yaml_available:
            raise ManualSeedError(
                f"{path}: PyYAML is not installed (import yaml failed). Install it "
                "(pip install pyyaml) or use the JSON example: "
                "seed/example_manual_surfaces.json"
            )
        data = yaml.safe_load(text)
    elif path.suffix == ".json":
        data = json.loads(text)
    else:
        raise ManualSeedError(
            f"unsupported seed file extension: {path.suffix} (use .yaml or .json)"
        )

    if not isinstance(data, dict):
        raise ManualSeedError(f"seed file {path} must contain a mapping at top level")

    raw_surfaces = data.get("surfaces", [])
    if not raw_surfaces:
        raise ManualSeedError(f"seed file {path} has no 'surfaces' entries -- nothing to derive")

    surfaces: list[Surface] = []
    for i, row in enumerate(raw_surfaces):
        if not isinstance(row, dict):
            raise ManualSeedError(f"surfaces[{i}] must be a mapping, got {type(row).__name__}")
        if "url" not in row:
            raise ManualSeedError(f"{path} surface {i}: missing required key 'url'")
        has_parameter = "parameter" in row
        has_param = "param" in row
        if not has_parameter and not has_param:
            raise ManualSeedError(
                f"{path} surface {i} (url={row.get('url')}): missing required key "
                "'parameter' (alias accepted: 'param')"
            )
        if has_parameter and has_param and str(row["parameter"]) != str(row["param"]):
            raise ManualSeedError(
                f"{path} surface {i} (url={row.get('url')}): 'parameter' and 'param' "
                f"disagree ({row['parameter']!r} != {row['param']!r})"
            )
        where = str(row.get("where", "query"))
        if where not in WHERE_VALUES:
            raise ManualSeedError(
                f"{path} surface {i} (url={row.get('url')}): 'where' must be one of: "
                f"{', '.join(WHERE_VALUES)} (got {where!r})"
            )
        capability, capabilities = _check_capabilities(row, i, path)
        surfaces.append(
            Surface(
                url=str(row["url"]),
                host=(urlsplit(str(row["url"])).hostname or "").lower(),
                param=str(row["parameter"] if has_parameter else row["param"]),
                where=where,
                capability=capability,
                label=str(row.get("label", f"manual[{i}]")),
                companions={k: str(v) for k, v in (row.get("companions") or {}).items()},
                read_back=str(row.get("read_back", "")),
                capabilities=capabilities,
            )
        )
    return surfaces
