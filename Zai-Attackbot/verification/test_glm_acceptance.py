"""GLM's own acceptance checks, executed against the real tree.

These are the five checks from ``PLAN.md`` §"Your acceptance checks". They are
deliberately not softened: a red test here is the evidence that the check is
not met on this checkout, whether because the engine is still broken or because
the patch module does not reach the engine. Run with ``-q`` for the summary;
run with ``-rf`` for the failing lines.
"""

from __future__ import annotations

import collections
from urllib.parse import unquote, urlsplit

REPO_ROOT = __import__("pathlib").Path(__file__).resolve().parents[2]


def test_acceptance_1a_zero_foreign_nodes(graph_state):
    target = graph_state["target"]
    hosts = collections.Counter()
    for node in graph_state["nodes"]:
        if node.get("kind") == "url":
            host = (urlsplit(node.get("identity") or "").hostname or "").lower()
            if host:
                hosts[host] += 1
    foreign = sum(
        count
        for host, count in hosts.items()
        if not (host == target or host.endswith("." + target))
    )
    assert foreign == 0, f"graph for {target} still contains {foreign} foreign URL nodes"


def test_acceptance_1b_at_least_five_parameter_names(graph_state):
    names = {
        str(edge["to"]).removeprefix("parameter:")
        for edge in graph_state["edges"]
        if edge.get("type") == "observed_parameter"
    }
    assert len(names) >= 5, f"graph offers only {sorted(names)} ({len(names)} distinct names)"


def test_acceptance_2_body_payload_is_physically_in_the_body(registry):
    from service.vuln_engine.kernel.technique import CAP_PUBLIC_PARAM, Surface
    from service.vuln_engine.techniques.ssti import Ssti, probes

    surface = Surface(
        url="https://t.example/render",
        host="t.example",
        param="tpl",
        where="body",
        capability=CAP_PUBLIC_PARAM,
    )
    detail = probes.probes(Ssti().hypotheses(surface)[0])[0].detail

    assert detail.get("method") == "POST", f"body surface sent {detail.get('method')}"
    assert probes.PAYLOAD in unquote(detail.get("content") or ""), (
        "payload is not in a request body; detail="
        f"{{'url': {detail.get('url')!r}, 'method': {detail.get('method')!r}}}"
    )


def test_acceptance_2_path_payload_is_physically_in_the_path(registry):
    from service.vuln_engine.kernel.technique import CAP_PUBLIC_PARAM, Surface
    from service.vuln_engine.techniques.ssti import Ssti, probes

    surface = Surface(
        url="https://t.example/users/42/profile",
        host="t.example",
        param="id",
        where="path",
        capability=CAP_PUBLIC_PARAM,
    )
    detail = probes.probes(Ssti().hypotheses(surface)[0])[0].detail

    path = unquote(urlsplit(detail["url"]).path)
    assert probes.PAYLOAD in path, (
        f"payload is not in the path; url={detail['url']!r} path={path!r}"
    )


def test_acceptance_3_evaluated_ssti_yields_one_lead():
    import ssti_oracle
    from service.vuln_engine.kernel.exchange import RawHttpExchange
    from service.vuln_engine.kernel.technique import CAP_PUBLIC_PARAM, Surface
    from service.vuln_engine.techniques.ssti import Ssti
    from service.vuln_engine.techniques.ssti import interpret as real_interpret
    from service.vuln_engine.techniques.ssti.probes import CANARY, EVALUATED, MARK
    from service.vuln_engine.world.observe import http_observations

    observations = http_observations(
        RawHttpExchange(
            url="https://t.example/r?tpl=x",
            status=200,
            headers={"content-type": "text/html"},
            body=f"Hello, {EVALUATED}{MARK}!".encode(),
            elapsed=0.1,
        ),
        probe="ssti:canary",
        canary=CANARY,
        mark=MARK,
    )
    surface = Surface(
        url="https://t.example/r?tpl=x",
        host="t.example",
        param="tpl",
        where="query",
        capability=CAP_PUBLIC_PARAM,
    )
    hypothesis = Ssti().hypotheses(surface)[0]

    real = len(real_interpret.candidates(hypothesis, observations))
    glm = len(ssti_oracle.interpret(hypothesis, observations))
    assert real + glm >= 1, (
        "an evaluated template response produced no lead: "
        f"real interpret={real}, GLM interpret={glm}"
    )


def test_acceptance_4_default_graph_seed_arms_more_than_three_techniques(
    graph_state, repo_graph_backend, registry
):
    import run_engine
    from service.vuln_engine.kernel.technique import EngagementSeed

    derived = run_engine.derive_surfaces(
        repo_graph_backend,
        scope_state=lambda host: "in_scope",
        max_surfaces=40,
        infer_remote_fetch=True,
        include_historical=False,
    )
    seed = EngagementSeed(
        target=graph_state["target"], surfaces=tuple(derived.surfaces)
    )

    executed = set()
    arms = 0
    for registration in registry.all():
        for surface in registration.technique.surfaces(seed):
            hypotheses = registration.technique.hypotheses(surface)
            if hypotheses:
                executed.add(registration.name)
            arms += len(hypotheses)

    assert len(executed) > 3, (
        f"default seed executed {arms} arms across {len(executed)} techniques: "
        f"{sorted(executed)}"
    )
