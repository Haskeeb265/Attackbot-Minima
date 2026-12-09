"""Manual seed loading: real vocabulary, canonical key, remediation on failure.

The shipped example used technique names as capabilities, so every technique
armed zero and the run looked empty rather than misconfigured; and a YAML seed
died on an import when PyYAML was absent. Both are pinned here against the real
loader and the real registry.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from service.vuln_engine.kernel.technique import CAPABILITIES
from service.vuln_engine.registry import TechniqueRegistry
from service.vuln_engine.seed import from_manual
from service.vuln_engine.seed.from_manual import ManualSeedError, derive_surfaces

SEED_DIR = Path(__file__).resolve().parents[2] / "service/vuln_engine/seed"


def _write(tmp_path: Path, payload: dict, suffix: str = ".json") -> Path:
    path = tmp_path / f"seed{suffix}"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _row(**overrides: object) -> dict:
    row = {
        "url": "https://t.example/search",
        "parameter": "q",
        "where": "query",
        "capability": "public_param",
    }
    row.update(overrides)
    return row


def test_the_shipped_json_example_loads_and_arms_techniques() -> None:
    surfaces = derive_surfaces(SEED_DIR / "example_manual_surfaces.json")
    assert surfaces
    for surface in surfaces:
        assert surface.capability in CAPABILITIES
        assert surface.capabilities <= frozenset(CAPABILITIES)

    registry = TechniqueRegistry.discover(strict=False)
    from service.vuln_engine.kernel.technique import EngagementSeed

    seed = EngagementSeed(target="target.example", surfaces=tuple(surfaces))
    armed = sum(
        len(registration.technique.hypotheses(surface))
        for registration in registry.all()
        for surface in registration.technique.surfaces(seed)
    )
    assert armed >= 4


def test_the_shipped_yaml_example_uses_only_real_capabilities() -> None:
    if not from_manual._yaml_available:  # pragma: no cover - environment-dependent
        pytest.skip("PyYAML is not installed; the JSON twin is the loadable example")
    surfaces = derive_surfaces(SEED_DIR / "example_manual_surfaces.yaml")
    assert surfaces
    for surface in surfaces:
        assert surface.capability in CAPABILITIES


def test_unknown_capability_is_refused_with_the_vocabulary(tmp_path: Path) -> None:
    path = _write(tmp_path, {"surfaces": [_row(capability="ssti")]})
    with pytest.raises(ManualSeedError) as excinfo:
        derive_surfaces(path)
    message = str(excinfo.value)
    assert "unknown capability 'ssti'" in message
    assert "valid capabilities:" in message
    assert "public_param" in message


def test_param_alias_normalises_onto_the_same_surface(tmp_path: Path) -> None:
    canonical = derive_surfaces(_write(tmp_path, {"surfaces": [_row()]}))
    aliased = derive_surfaces(
        _write(
            tmp_path,
            {"surfaces": [{"url": "https://t.example/search", "param": "q", "capability": "public_param"}]},
        )
    )
    assert canonical == aliased


def test_conflicting_parameter_and_param_is_refused(tmp_path: Path) -> None:
    path = _write(tmp_path, {"surfaces": [_row(param="other")]})
    with pytest.raises(ManualSeedError, match="disagree"):
        derive_surfaces(path)


def test_a_missing_parameter_names_the_alias(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        {"surfaces": [{"url": "https://t.example/search", "capability": "public_param"}]},
    )
    with pytest.raises(ManualSeedError) as excinfo:
        derive_surfaces(path)
    assert "parameter" in str(excinfo.value)
    assert "param" in str(excinfo.value)


def test_an_unbuildable_where_is_refused(tmp_path: Path) -> None:
    path = _write(tmp_path, {"surfaces": [_row(where="cookie")]})
    with pytest.raises(ManualSeedError, match="'where' must be one of"):
        derive_surfaces(path)


def test_yaml_without_pyyaml_gives_remediation(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "seed.yaml"
    path.write_text("surfaces: []\n", encoding="utf-8")
    monkeypatch.setattr(from_manual, "_yaml_available", False)
    with pytest.raises(ManualSeedError) as excinfo:
        derive_surfaces(path)
    message = str(excinfo.value)
    assert "PyYAML is not installed" in message
    assert "example_manual_surfaces.json" in message


def test_capabilities_list_widens_the_claim_set(tmp_path: Path) -> None:
    (surface,) = derive_surfaces(
        _write(
            tmp_path,
            {
                "surfaces": [
                    _row(
                        capability="public_param",
                        capabilities=["public_param", "can_influence_remote_fetch"],
                    )
                ]
            },
        )
    )
    assert surface.capability == "public_param"
    assert surface.claims("can_influence_remote_fetch")
