"""P2-11 (E7) tests: the shipped example works; the old one is refused loudly."""

import json
from pathlib import Path

import pytest

from manual_seed_loader import CAPABILITIES, ManualSeedError, load

HERE = Path(__file__).parent


# ---------------------------------------------------------------------------
# The shipped example loads and validates — the "inert out of the box" fix
# ---------------------------------------------------------------------------

def test_shipped_example_loads_with_every_surface_valid():
    surfaces = load(HERE / "example_manual_surfaces.json")
    assert len(surfaces) == 5
    # Every surface carries at least one REAL capability:
    for surface in surfaces:
        caps = surface.get("capabilities") or [surface.get("capability")]
        assert caps and all(c in CAPABILITIES for c in caps), surface


def test_shipped_example_covers_all_five_positions():
    surfaces = load(HERE / "example_manual_surfaces.json")
    assert {s["where"] for s in surfaces} == {"query", "body", "path", "header", "url"}


def test_shipped_example_placeholders_are_present():
    surfaces = load(HERE / "example_manual_surfaces.json")
    by_where = {s["where"]: s for s in surfaces}
    assert "{id}" in by_where["path"]["url"]
    assert "{to}" in by_where["url"]["url"]


# ---------------------------------------------------------------------------
# The old example is refused with a message naming the vocabulary
# ---------------------------------------------------------------------------

def test_old_ssti_capability_is_refused_with_valid_list(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"surfaces": [
        {"url": "http://127.0.0.1:9009/render", "param": "tpl", "where": "query", "capability": "ssti"},
    ]}), encoding="utf-8")
    with pytest.raises(ManualSeedError) as exc:
        load(bad)
    msg = str(exc.value)
    assert "ssti" in msg
    assert "public_param" in msg  # the message lists valid capabilities


def test_old_xxe_capability_is_refused(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"surfaces": [
        {"url": "http://127.0.0.1:9009/api", "param": "p", "where": "body", "capability": "xxe"},
    ]}), encoding="utf-8")
    with pytest.raises(ManualSeedError) as exc:
        load(bad)
    assert "can_influence_remote_fetch" in str(exc.value)


def test_unknown_where_is_refused(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"surfaces": [
        {"url": "http://127.0.0.1:9009/a", "param": "p", "where": "cookie", "capability": "public_param"},
    ]}), encoding="utf-8")
    with pytest.raises(ManualSeedError) as exc:
        load(bad)
    assert "cookie" in str(exc.value)


def test_placeholderless_path_surface_refused_at_load_not_midrun(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"surfaces": [
        {"url": "http://127.0.0.1:9009/users/42", "param": "id", "where": "path", "capability": "public_param"},
    ]}), encoding="utf-8")
    with pytest.raises(ManualSeedError) as exc:
        load(bad)
    assert "placeholder" in str(exc.value)
    # And the message says refused at assembly, not a mid-run crash:
    assert "refused at assembly" in str(exc.value)


# ---------------------------------------------------------------------------
# YAML: optional, never a dead end
# ---------------------------------------------------------------------------

def test_yaml_without_pyyaml_tells_you_to_use_json(tmp_path):
    yml = tmp_path / "seeds.yaml"
    yml.write_text("surfaces:\n  - url: http://127.0.0.1:9009/a\n    param: p\n    where: query\n    capability: public_param\n", encoding="utf-8")
    with pytest.raises(ManualSeedError) as exc:
        load(yml, yaml_module=False)  # pin "PyYAML absent", even if installed here
    msg = str(exc.value)
    assert "PyYAML" in msg and "JSON" in msg


def test_yaml_with_pyyaml_still_works(tmp_path):
    yml = tmp_path / "seeds.yaml"
    yml.write_text(
        "surfaces:\n"
        "  - url: http://127.0.0.1:9009/a\n"
        "    param: p\n"
        "    where: query\n"
        "    capability: public_param\n",
        encoding="utf-8",
    )

    class FakeYaml:
        @staticmethod
        def safe_load(text):
            return {
                "surfaces": [
                    {"url": "http://127.0.0.1:9009/a", "param": "p", "where": "query", "capability": "public_param"}
                ]
            }

    surfaces = load(yml, yaml_module=FakeYaml)
    assert len(surfaces) == 1 and surfaces[0]["param"] == "p"


# ---------------------------------------------------------------------------
# Misc: file handling
# ---------------------------------------------------------------------------

def test_missing_file_is_actionable(tmp_path):
    with pytest.raises(ManualSeedError) as exc:
        load(tmp_path / "nope.json")
    assert "not found" in str(exc.value)


def test_bare_list_is_accepted(tmp_path):
    f = tmp_path / "bare.json"
    f.write_text(json.dumps([
        {"url": "http://127.0.0.1:9009/a", "param": "p", "where": "query", "capability": "public_param"},
    ]), encoding="utf-8")
    assert len(load(f)) == 1


def test_empty_surfaces_refused(tmp_path):
    f = tmp_path / "empty.json"
    f.write_text(json.dumps({"surfaces": []}), encoding="utf-8")
    with pytest.raises(ManualSeedError):
        load(f)


def test_docstring_points_at_the_real_cli():
    """The old docstring said `python -m service.vuln_engine.run`, which
    does not exist. The loader must reference run_engine.py."""
    source = (HERE / "manual_seed_loader.py").read_text(encoding="utf-8")
    assert "service.vuln_engine.run\"" not in source.replace("service.vuln_engine.run`, a module", "")
    assert "run_engine.py" in source
