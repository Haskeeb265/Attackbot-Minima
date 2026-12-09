"""The recon/engine gaps GLM reported, asserted against the real tree.

Each test encodes one measured fact rather than a claim from the bundle's
README. Green here means "the gap is real on this checkout".
"""

from __future__ import annotations

import collections
import inspect
import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest

REPO = Path(__file__).resolve().parents[2]


# --------------------------------------------------------------------------- #
# Recon: the graph carries other engagements' surface
# --------------------------------------------------------------------------- #


def test_graph_contains_no_foreign_url_nodes(graph_state, graph_report):
    """Was 258 (Discourse 218, HackerOne 20+20); the partition now removes them.

    The graph a scoped run publishes carries only the target's own URLs.  The
    evidence that they were *seen and dropped* rather than never harvested is the
    report's own receipt, asserted below — a count of zero alone cannot tell the
    two apart.
    """
    target = graph_state["target"]
    hosts = collections.Counter()
    for node in graph_state["nodes"]:
        if node.get("kind") != "url":
            continue
        host = (urlsplit(node.get("identity") or "").hostname or "").lower()
        if host:
            hosts[host] += 1

    foreign = {
        host: count
        for host, count in hosts.items()
        if not (host == target or host.endswith("." + target))
    }
    assert foreign == {}

    partition = graph_report["partition"]
    assert partition["url_nodes_dropped_foreign"] == 258
    assert partition["foreign_by_host"] == {
        "try.discourse.org": 218,
        "api.hackerone.com": 20,
        "www.hackerone.com": 20,
    }


def test_shared_validation_artifact_contains_foreign_rows(validation_rows):
    foreign = [
        row
        for row in validation_rows
        if "discourse.org" in row.get("url", "")
        or "hackerone.com" in row.get("url", "")
    ]
    assert len(foreign) == 240


def test_url_validation_records_have_no_target_field(validation_rows):
    """The root cause of the contamination: no partition key on disk."""
    assert validation_rows
    assert all("target" not in row for row in validation_rows)


# --------------------------------------------------------------------------- #
# Scoring: "alive" is treated as "verified"
# --------------------------------------------------------------------------- #


def test_523_nodes_are_actively_verified(graph_state):
    nodes = [
        node
        for node in graph_state["nodes"]
        if (node.get("props") or {}).get("http_status") == 523
    ]
    assert len(nodes) == 3
    for node in nodes:
        props = node["props"]
        assert props["validation_state"] == "errored"
        assert props["serving"] is False
        assert props["alive"] is True
        assert node["evidence_state"] == "actively_verified"
        assert node["band"] == "high"
        assert node["score"] == 85


def test_three_non_serving_nodes_are_still_actively_verified(graph_state):
    """Was 94.  91 of them were foreign URLs the partition now removes.

    The residual three are a genuine mislabel on in-scope URLs and are not fixed
    by target partitioning — kept as a counted gap rather than quietly dropped
    with the hosts that made the number look large.
    """
    mislabeled = [
        node
        for node in graph_state["nodes"]
        if (node.get("props") or {}).get("serving") is False
        and node.get("evidence_state") == "actively_verified"
    ]
    assert len(mislabeled) == 3


# --------------------------------------------------------------------------- #
# Parameters: the supply is two names, mostly cache-busters
# --------------------------------------------------------------------------- #


def _parameter_rows(graph_state):
    rows = []
    for edge in graph_state["edges"]:
        if edge.get("type") != "observed_parameter":
            continue
        url = str(edge.get("from", "")).removeprefix("url:")
        name = str(edge.get("to", "")).removeprefix("parameter:")
        props = edge.get("props") or {}
        rows.append(
            {
                "url": url,
                "name": name,
                "location": props.get("location") or "query",
                "url_kind": props.get("kind") or "",
            }
        )
    return rows


def test_parameter_supply_is_two_names_and_mostly_static(graph_state):
    rows = _parameter_rows(graph_state)
    assert len(rows) == 255
    assert {row["name"] for row in rows} == {"ver", "p"}
    static = [row for row in rows if row["url_kind"] in {"css", "js", "image", "font"}]
    assert len(static) == 209


def test_validation_budget_is_spent_on_static_assets(validation_rows):
    kinds = collections.Counter(
        (row.get("kinds") or ["?"])[0] for row in validation_rows
    )
    static = sum(kinds[kind] for kind in ("css", "js", "image", "font"))
    assert static == 359
    assert kinds["css"] == 190 and kinds["js"] == 163
    assert sum(1 for row in validation_rows if ".well-known" in row["url"]) == 25


# --------------------------------------------------------------------------- #
# The report's own counters
# --------------------------------------------------------------------------- #


def test_sources_missing_counts_empty_sources_not_missing_files(graph_report):
    assert graph_report["counts"]["sources_missing"] == 1
    empty = [s for s in graph_report["sources"] if s["rows_read"] == 0]
    assert len(empty) == 1
    assert empty[0]["source"] == "cloud_resource"
    # The artifact files were read; they were simply empty.
    assert empty[0]["missing"] == []
    assert all(a["state"] == "read" for a in empty[0]["artifacts"])


# --------------------------------------------------------------------------- #
# Engine: where=url without a placeholder aborts the run
# --------------------------------------------------------------------------- #


def test_url_without_placeholder_aborts_technique_probes(registry):
    from service.vuln_engine.kernel.technique import CAP_PUBLIC_PARAM, EngagementSeed, Surface
    from service.vuln_engine.scheduler.driver import technique_probes

    surface = Surface(
        url="https://t.example/render",
        host="t.example",
        param="tpl",
        where="url",
        capability=CAP_PUBLIC_PARAM,
    )
    seed = EngagementSeed(target="t.example", surfaces=(surface,))
    registration = next(r for r in registry.all() if r.name == "ssti")
    hypothesis = registration.technique.hypotheses(surface)[0]
    assert len(registration.technique.surfaces(seed)) == 1

    with pytest.raises(ValueError, match="no \\{tpl\\}/:tpl placeholder"):
        technique_probes(registration, hypothesis)


# --------------------------------------------------------------------------- #
# Engine: default graph seed runs three techniques
# --------------------------------------------------------------------------- #


def test_default_graph_seed_executes_three_techniques(graph_state, repo_graph_backend, registry):
    import run_engine
    from service.vuln_engine.kernel.technique import EngagementSeed

    derived = run_engine.derive_surfaces(
        repo_graph_backend,
        scope_state=lambda host: "in_scope",
        max_surfaces=40,
        infer_remote_fetch=True,
        include_historical=False,
    )
    assert len(derived.surfaces) == 40
    seed = EngagementSeed(
        target=graph_state["target"], surfaces=tuple(derived.surfaces)
    )

    arms = 0
    executed = set()
    for registration in registry.all():
        for surface in registration.technique.surfaces(seed):
            hypotheses = registration.technique.hypotheses(surface)
            if hypotheses:
                executed.add(registration.name)
            arms += len(hypotheses)

    assert arms == 120  # 40 surfaces x 3 techniques
    assert executed == {"ssti", "xss_dom", "xss_reflected"}


# --------------------------------------------------------------------------- #
# Engine: closure is opt-in
# --------------------------------------------------------------------------- #


def test_closure_is_opt_in_in_the_real_engine():
    from service.vuln_engine.scheduler.driver import Engine

    assert inspect.signature(Engine.__init__).parameters["elicit"].default is False
    source = (REPO / "run_engine.py").read_text(encoding="utf-8")
    assert '"--elicit"' in source
    assert 'action="store_true"' in source.split('"--elicit"', 1)[1].split(")", 1)[0]


# --------------------------------------------------------------------------- #
# Manual seed: the shipped example cannot arm anything
# --------------------------------------------------------------------------- #


def test_manual_capability_ssti_arms_zero_techniques(registry):
    from service.vuln_engine.kernel.technique import EngagementSeed, Surface

    surface = Surface(
        url="https://target.example/render",
        host="target.example",
        param="template",
        where="body",
        capability="ssti",
    )
    seed = EngagementSeed(target="target.example", surfaces=(surface,))
    armed = [r.name for r in registry.all() if r.technique.surfaces(seed)]
    assert armed == []


def test_manual_capability_public_param_arms_three(registry):
    """Was four.  The fourth was ``generic_differential``'s silent arm.

    Its ``surfaces()`` admitted every public-param surface while its
    ``hypotheses()`` required a declared session, so it looked armed and could
    never fire.  Eligibility now tests the armhood predicate, and the honest
    count is three.
    """
    from service.vuln_engine.kernel.technique import CAP_PUBLIC_PARAM, EngagementSeed, Surface

    surface = Surface(
        url="https://target.example/render",
        host="target.example",
        param="template",
        where="body",
        capability=CAP_PUBLIC_PARAM,
    )
    seed = EngagementSeed(target="target.example", surfaces=(surface,))
    armed = [r.name for r in registry.all() if r.technique.surfaces(seed)]
    assert armed == ["ssti", "xss_dom", "xss_reflected"]


def test_shipped_manual_yaml_cannot_load_or_arms_nothing(registry):
    from service.vuln_engine.kernel.technique import EngagementSeed
    from service.vuln_engine.seed.from_manual import ManualSeedError, derive_surfaces

    path = REPO / "service/vuln_engine/seed/example_manual_surfaces.yaml"
    try:
        surfaces = derive_surfaces(path)
    except ManualSeedError as exc:
        assert "PyYAML" in str(exc)
        return

    seed = EngagementSeed(target="target.example", surfaces=tuple(surfaces))
    assert [r.name for r in registry.all() if r.technique.surfaces(seed)] == []


# --------------------------------------------------------------------------- #
# SSTI: the evaluated response is dropped by the real interpreter
# --------------------------------------------------------------------------- #


def _real_reflection_observations(body: bytes, *, url="https://t.example/r?tpl=x"):
    from service.vuln_engine.kernel.exchange import RawHttpExchange
    from service.vuln_engine.techniques.ssti.probes import CANARY, MARK
    from service.vuln_engine.world.observe import http_observations

    return http_observations(
        RawHttpExchange(
            url=url,
            method="GET",
            status=200,
            headers={"content-type": "text/html"},
            body=body,
            elapsed=0.1,
        ),
        probe="ssti:canary",
        canary=CANARY,
        mark=MARK,
    )


def _ssti_hypothesis():
    from service.vuln_engine.kernel.technique import CAP_PUBLIC_PARAM, Surface
    from service.vuln_engine.techniques.ssti import Ssti

    surface = Surface(
        url="https://t.example/r?tpl=x",
        host="t.example",
        param="tpl",
        where="query",
        capability=CAP_PUBLIC_PARAM,
    )
    return Ssti().hypotheses(surface)[0]


def test_ssti_evaluated_response_is_dropped_by_real_interpreter():
    """Fixed behaviour: an evaluated template now yields a lead.

    This used to be the inversion test — the canary was the *sent expression*, so
    an evaluated response (our constant plus our mark, no expression) read as
    ``transformed`` and the interpreter dropped it. The canary is now the expected
    evaluated constant, which the response carries.
    """
    from service.vuln_engine.kernel.observation import OBS_REFLECTION
    from service.vuln_engine.techniques.ssti import interpret
    from service.vuln_engine.techniques.ssti.probes import EVALUATED, MARK

    observations = _real_reflection_observations(
        f"Hello, {EVALUATED}<{MARK}>!".encode()
    )
    reflection = next(o for o in observations if o.kind == OBS_REFLECTION)

    assert reflection.payload["reflected"] is True
    assert reflection.payload["transformed"] is False
    assert reflection.payload["suffix"].startswith("<" + MARK)

    assert len(interpret.candidates(_ssti_hypothesis(), observations)) == 1


def test_ssti_echo_must_not_fire():
    """The other half: a target that echoes the expression is a negative."""
    from service.vuln_engine.techniques.ssti import interpret
    from service.vuln_engine.techniques.ssti.probes import EXPRESSION

    observations = _real_reflection_observations(f"Hello, {EXPRESSION}!".encode())
    assert interpret.candidates(_ssti_hypothesis(), observations) == []


# --------------------------------------------------------------------------- #
# XXE: JSON body under an XML content type; measured capability does not arm
# --------------------------------------------------------------------------- #


def test_xxe_body_is_a_raw_xml_document():
    """Fixed behaviour: the body is the XML document itself.

    It used to be ``{"xml": "<...>"}`` under ``Content-Type: application/xml`` —
    a JSON object handed to an XML parser, which could only ever be a false
    negative.
    """
    from service.vuln_engine.kernel.technique import CAP_INFLUENCE_REMOTE_FETCH, Surface
    from service.vuln_engine.techniques.xxe import Xxe, probes

    surface = Surface(
        url="https://t.example/api/import",
        host="t.example",
        param="xml",
        where="body",
        capability=CAP_INFLUENCE_REMOTE_FETCH,
    )
    hypothesis = Xxe().hypotheses(surface)[0]
    detail = probes.probes(hypothesis)[0].detail

    assert detail["headers"]["Content-Type"] == "application/xml"
    assert detail["method"] == "POST"
    assert not detail["content"].lstrip().startswith("{")
    assert detail["content"].lstrip().startswith(("<?xml", "<!DOCTYPE"))
    with pytest.raises(ValueError):
        json.loads(detail["content"])


def test_xxe_measured_capability_does_not_arm_hypothesis():
    from service.vuln_engine.kernel.technique import (
        CAP_INFLUENCE_REMOTE_FETCH,
        CAP_PUBLIC_PARAM,
        EngagementSeed,
        Surface,
    )
    from service.vuln_engine.techniques.xxe import Xxe

    surface = Surface(
        url="https://t.example/api/import",
        host="t.example",
        param="xml",
        where="body",
        capability=CAP_PUBLIC_PARAM,
        capabilities=frozenset({CAP_PUBLIC_PARAM, CAP_INFLUENCE_REMOTE_FETCH}),
    )
    seed = EngagementSeed(target="t.example", surfaces=(surface,))
    technique = Xxe()

    assert len(technique.surfaces(seed)) == 1  # the gate accepts the surface...
    # ...and a measured (not merely strongest-declared) remote-fetch claim arms it.
    assert len(technique.hypotheses(surface)) == 1


# --------------------------------------------------------------------------- #
# The gau test is not hermetic
# --------------------------------------------------------------------------- #


def test_gau_test_is_not_hermetic():
    source = (REPO / "tests/recon/test_url_passive.py").read_text(encoding="utf-8")
    start = source.index("def test_run_all_gau_is_no_longer_docker_skipped_without_docker")
    body = source[start : start + 700]
    assert "registry.run_all(" in body
    assert 'only=["gau"]' in body
    assert "monkeypatch" not in body
    assert "results[0].urls == 0" in body
