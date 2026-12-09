"""Run GLM's bundle tests against the real attackbot models.

This replaces ``attackbot_fixes/conftest.py``: instead of putting the patch
folders on ``sys.path`` and letting each test invent its own dict schema, every
test here imports the real ``service.*`` types. The patch modules are still
importable under their bare names (``native_validate``, ``budget``, ...), so a
test can compare a GLM function's output with the repo contract it claims to
satisfy.

The tests are split by *kind* of claim:

* ``test_repo_claims.py``       — the gaps GLM says exist (asserted, so green).
* ``test_patch_compatibility.py`` — whether GLM's modules are consumable by the
  real pipeline (characterisation; green where the answer is "no").
* ``test_patch_strengths.py``   — the parts that genuinely work (green).
* ``test_glm_acceptance.py``    — GLM's own acceptance checks against the real
  tree. These are expected to fail where the tree does not meet them; the
  failures are the evidence, not a broken suite.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
GLM = REPO / "Zai-Attackbot" / "attackbot_fixes"
ARTIFACTS = REPO / "service" / "recon_pipeline" / "pipelines"

GRAPH = ARTIFACTS / "graph_normalize" / "output" / "graph_state.json"
GRAPH_REPORT = ARTIFACTS / "graph_normalize" / "output" / "report.json"
VALIDATIONS = ARTIFACTS / "url_endpoint" / "output" / "url_validation.jsonl"

#: The patch folders ship single-file modules with bare names.
for _dir in sorted(GLM.glob("P*/*")):
    if any(_dir.glob("*.py")):
        sys.path.insert(0, str(_dir))

if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))


def _json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _jsonl(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


@pytest.fixture(scope="session")
def graph_state() -> dict:
    if not GRAPH.is_file():
        pytest.skip(f"missing recon artifact: {GRAPH}")
    return _json(GRAPH)


@pytest.fixture(scope="session")
def graph_report() -> dict:
    if not GRAPH_REPORT.is_file():
        pytest.skip(f"missing recon artifact: {GRAPH_REPORT}")
    return _json(GRAPH_REPORT)


@pytest.fixture(scope="session")
def validation_rows() -> list[dict]:
    if not VALIDATIONS.is_file():
        pytest.skip(f"missing recon artifact: {VALIDATIONS}")
    return _jsonl(VALIDATIONS)


@pytest.fixture(scope="session")
def registry():
    from service.vuln_engine.registry import TechniqueRegistry

    return TechniqueRegistry.discover()


@pytest.fixture(scope="session")
def repo_graph_backend():
    """The real backend the CLI builds from ``graph_state.json``."""
    import types

    import run_engine

    args = types.SimpleNamespace(
        graph_neo4j=False, from_graph=str(GRAPH)
    )
    return run_engine._build_graph_backend(args)
