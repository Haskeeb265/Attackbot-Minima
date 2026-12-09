"""Whether GLM's modules are consumable by the real pipeline.

This is a characterisation suite: each test asserts what actually happens when
a patch module is handed a real ``service.*`` object. Where the answer is "the
patch silently does nothing", the test asserts that outcome explicitly so the
review has executable evidence instead of an opinion.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]


def _parameter_rows(graph_state):
    rows = []
    for edge in graph_state["edges"]:
        if edge.get("type") != "observed_parameter":
            continue
        props = edge.get("props") or {}
        rows.append(
            {
                "url": str(edge["from"]).removeprefix("url:"),
                "name": str(edge["to"]).removeprefix("parameter:"),
                "location": props.get("location") or "query",
                "url_kind": props.get("kind") or "",
            }
        )
    return rows


# --------------------------------------------------------------------------- #
# P0-4: the records do not match what merge reads
# --------------------------------------------------------------------------- #


def test_glm_parameter_records_are_dropped_by_real_merge(graph_state):
    import param_quality as pq
    from service.recon_pipeline.pipelines.graph_normalize import merge as gn_merge
    from service.recon_pipeline.pipelines.graph_normalize import normalize as norm

    built = [
        rec
        for rec in (
            pq.build_observation(r["url"], r["name"], None, r["location"], r["url_kind"] or None)
            for r in _parameter_rows(graph_state)
        )
        if rec
    ]
    assert len(built) == 46  # 255 observations, 209 static-asset noise removed

    result = gn_merge.MergeResult(model=norm.Model())
    source = gn_merge.SourceFacts(name="url_endpoint")
    source.streams["parameter_observations"] = built
    gn_merge._merge_parameter_observations(
        result, source, max_nodes=None, max_edges=None, max_evidence=10
    )

    # merge reads row["parameter"], which the patch never writes.
    assert result.parameter_observations == 0
    assert result.model.edges == {}


def test_renaming_two_keys_reconciles_the_patch_with_real_merge(graph_state):
    """The constructive half: the policy is right, only the spelling is wrong."""
    import param_quality as pq
    from service.recon_pipeline.pipelines.graph_normalize import merge as gn_merge
    from service.recon_pipeline.pipelines.graph_normalize import normalize as norm

    renamed = []
    for record in (
        pq.build_observation(r["url"], r["name"], None, r["location"], r["url_kind"] or None)
        for r in _parameter_rows(graph_state)
    ):
        if not record:
            continue
        record["parameter"] = record["name"]
        record["kind"] = record["url_kind"] or ""
        renamed.append(record)

    result = gn_merge.MergeResult(model=norm.Model())
    source = gn_merge.SourceFacts(name="url_endpoint")
    source.streams["parameter_observations"] = renamed
    gn_merge._merge_parameter_observations(
        result, source, max_nodes=None, max_edges=None, max_evidence=10
    )

    assert result.parameter_observations == 46
    assert len(result.model.edges) == 46


# --------------------------------------------------------------------------- #
# P1-5: ranking/filtering expects fields production does not provide
# --------------------------------------------------------------------------- #


def _real_candidate(url, param="ver", where="query"):
    """Exactly the shape from_graph._candidates_for_url_node emits."""
    return {
        "node_id": "url:" + url,
        "url": url,
        "host": "qbsco.net",
        "param": param,
        "where": where,
        "capability": "public_param",
        "capabilities": frozenset({"public_param"}),
        "score": 85,
        "band": "high",
    }


def test_glm_surface_selector_kind_filter_is_inert_on_real_candidates():
    import surface_selection as ss

    css = _real_candidate("https://qbsco.net/wp-content/app.css?ver=1")
    page = _real_candidate("https://qbsco.net/?p=1", param="p")
    report = ss.select_surfaces([css, page], max_surfaces=10)

    # No "kind" key exists in a real candidate, so the static filter never runs.
    assert {c["url"] for c in report.kept} == {css["url"], page["url"]}
    assert "static_asset_kind" not in report.drop_counts

    # Supplying the field by hand makes the advertised behaviour appear.
    css_with_kind = {**css, "kind": "css"}
    filtered = ss.select_surfaces([css_with_kind, page], max_surfaces=10)
    assert filtered.drop_counts.get("static_asset_kind") == 1


def test_glm_surface_selector_collapses_a_query_surface_and_a_body_surface():
    import surface_selection as ss

    candidates = [
        _real_candidate("https://qbsco.net/api", param="q", where="query"),
        _real_candidate("https://qbsco.net/api", param="q", where="body"),
    ]
    report = ss.select_surfaces(candidates, max_surfaces=10)
    assert len(report.kept) == 1
    assert report.kept[0]["where"] == "query"


# --------------------------------------------------------------------------- #
# P0-2: policy right, API incompatible
# --------------------------------------------------------------------------- #


def test_glm_evidence_state_policy_matches_but_api_does_not(graph_state):
    import evidence_state as es
    from service.recon_pipeline.pipelines.graph_normalize import normalize as norm
    from service.recon_pipeline.pipelines.graph_normalize import score as gn_score
    from service.recon_pipeline.pipelines.graph_normalize import vocabulary as vocab

    node = norm.Node(
        kind=vocab.URL,
        identity="https://qbsco.net/broken",
        props={
            "alive": True,
            "serving": False,
            "validation_state": "errored",
            "http_status": 523,
        },
        sources=["url_endpoint:validation"],
    )
    assert gn_score._evidence_state(node) == "actively_verified"

    # GLM returns a 3-tuple; the real function returns a state string.
    state, band, _audit = es.evidence_state(node.props, validated_this_run=True)
    assert (state, band) == ("needs_review", "low")

    # And the one-line "use serving instead of alive" is NOT sufficient: the
    # scoring engine's `active` fallback still yields actively_verified.
    from service.recon_pipeline.platform import scoring as engine

    assert (
        engine.evidence_state(
            verified_alive=False,
            verified_dead=False,
            needs_review=False,
            active=True,
        )
        == "actively_verified"
    )
    assert (
        engine.evidence_state(
            verified_alive=False,
            verified_dead=False,
            needs_review=True,
            active=True,
        )
        == "needs_review"
    )


# --------------------------------------------------------------------------- #
# P0-1: classifier and failure semantics disagree with the pipeline
# --------------------------------------------------------------------------- #


def test_glm_classifier_contradicts_repo_status_vocabulary():
    import native_validate as nv
    from service.recon_pipeline.pipelines.url_endpoint.validate import state_for

    # The repo calls a gone resource dead; the patch calls it protected.
    assert state_for(404) == "dead"
    assert nv.classify_response(404) == nv.PROTECTED
    # The repo calls 429 a refusal (protected); the patch calls it a server error.
    assert state_for(429) == "protected"
    assert nv.classify_response(429) == nv.ERRORED
    # No transport answer is "unreachable" in the repo, "dead" in the patch.
    assert state_for(None) == "unreachable"
    assert nv.classify_response(None, error="timeout") == nv.DEAD


def test_glm_fatal_path_loses_already_measured_records():
    import native_validate as nv

    class RaisesOnSecond:
        def __init__(self):
            self.calls = 0

        def __call__(self, url):
            self.calls += 1
            if self.calls == 2:
                raise nv.ValidatorUnavailable("validator vanished")
            return nv.FetchResult(url=url, status=200, body="ok")

    report = nv.run_validation(["https://a/", "https://b/"], RaisesOnSecond())
    assert report.ok is False
    assert report.measured == 0
    assert report.records == []  # the first measurement is discarded

    def explodes(url):
        raise RuntimeError("transport exploded")

    with pytest.raises(RuntimeError):
        nv.run_validation(["https://a/"], explodes)


# --------------------------------------------------------------------------- #
# P2-8: seed validation is stricter than the engine's own seed model
# --------------------------------------------------------------------------- #


def test_glm_seed_validation_rejects_param_less_endpoint_surfaces():
    import http_aims
    from service.vuln_engine.seed.from_graph import _to_surface

    candidate = {
        "node_id": "service:1",
        "url": "http://127.0.0.1:8080/",
        "host": "127.0.0.1",
        "param": "",
        "where": "query",
        "capability": "public_param",
        "capabilities": frozenset({"public_param"}),
        "score": 40,
        "band": "medium",
    }
    assert _to_surface(candidate).param == ""  # legitimate in the real model

    problems = http_aims.validate_seed_surface(candidate)
    assert "missing param" in problems


# --------------------------------------------------------------------------- #
# P2-11: the loader changes the seed key and drops Surface fields
# --------------------------------------------------------------------------- #


def test_glm_manual_loader_rejects_the_repository_seed_key(tmp_path):
    import manual_seed_loader as loader

    path = tmp_path / "seed.json"
    path.write_text(
        json.dumps(
            {
                "surfaces": [
                    {
                        "url": "https://target.example/render",
                        "parameter": "template",
                        "where": "body",
                        "capability": "public_param",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(loader.ManualSeedError, match="missing param"):
        loader.load(path)


def test_glm_manual_loader_returns_dicts_not_surface_objects():
    import manual_seed_loader as loader
    from service.vuln_engine.kernel.technique import Surface

    rows = loader.load(
        REPO / "Zai-Attackbot/attackbot_fixes/P2_proof/11_manual_seed/example_manual_surfaces.json"
    )
    assert rows and isinstance(rows[0], dict)
    assert not isinstance(rows[0], Surface)
    assert "body_style" in rows[1]  # a field Surface does not have


# --------------------------------------------------------------------------- #
# P1-6 / P1-7: budget facts and closure table
# --------------------------------------------------------------------------- #


def test_glm_budget_warning_is_a_false_positive_in_the_run_path():
    import budget
    from service.recon_pipeline.platform import dispatch

    assert dispatch.DispatchPolicy().host_budget == 20
    value, warnings = budget.resolve_host_budget(profile=50, dispatch=20)
    assert value == 20 and warnings

    # run_engine always passes the profile value into the policy, so the
    # effective budget is 50 and the two class defaults never disagree at run time.
    source = (REPO / "run_engine.py").read_text(encoding="utf-8")
    assert source.count("host_budget=profile.host_budget") == 2

    ledger = budget.TechniqueShareLedger(
        20,
        [
            "command_injection",
            "generic_differential",
            "idor_differential",
            "oob_fetch",
            "sqli_blind_time",
            "ssti",
            "xss_dom",
            "xss_reflected",
            "xss_stored",
            "xxe",
        ],
    )
    assert ledger.share == 2
    from service.vuln_engine.techniques import sqli_blind_time

    # A share of two requests cannot complete a six-request timing probe.
    assert sqli_blind_time.MANIFEST.noise.requests_per_surface == 6


def test_glm_closure_table_matches_the_real_gate_for_public_param(registry):
    """The divergence this pinned is gone — because the tree was fixed, not the table.

    ``generic_differential`` used to appear armed on a public-param surface while
    its own arm path required a session claim.  With eligibility testing the
    armhood predicate, the real gate now agrees with the reference table exactly.
    """
    import closure
    from service.vuln_engine.kernel.technique import CAP_PUBLIC_PARAM, EngagementSeed, Surface

    surface = Surface(
        url="https://t.example/?q=1",
        host="t.example",
        param="q",
        where="query",
        capability=CAP_PUBLIC_PARAM,
    )
    seed = EngagementSeed(target="t.example", surfaces=(surface,))
    real = {r.name for r in registry.all() if r.technique.surfaces(seed)}
    glm = set(closure.armable_techniques({CAP_PUBLIC_PARAM}))

    assert real == {"ssti", "xss_dom", "xss_reflected"}
    assert glm == real


# --------------------------------------------------------------------------- #
# P2-9 / P2-10: the interpreters against real observations
# --------------------------------------------------------------------------- #


def _real_ssti_observations():
    from service.vuln_engine.kernel.exchange import RawHttpExchange
    from service.vuln_engine.techniques.ssti.probes import CANARY, MARK
    from service.vuln_engine.world.observe import http_observations

    return http_observations(
        RawHttpExchange(
            url="https://t.example/r?tpl=x",
            status=200,
            headers={"content-type": "text/html"},
            body=b"Hello, 49<ssti-mark>!",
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


def test_glm_ssti_oracle_false_positives_on_an_unrelated_49():
    import ssti_oracle

    # Mark survives, expression was stripped, and "49" happens to be on the
    # page for an unrelated reason: the oracle cannot tell the difference.
    assert ssti_oracle.classify("Your order 49 shipped <ssti-mark>") == ssti_oracle.CANDIDATE
    assert ssti_oracle.classify("Price 49 USD <ssti-mark> page") == ssti_oracle.CANDIDATE


def test_glm_ssti_interpreter_is_blind_to_real_observation_payloads():
    import ssti_oracle
    from service.vuln_engine.techniques.ssti import interpret as real_interpret

    observations = _real_ssti_observations()
    hypothesis = _ssti_hypothesis()

    assert real_interpret.candidates(hypothesis, observations) == []
    # GLM's interpreter promises the fix, but reads payload["body"], which the
    # real observation layer never writes.
    assert ssti_oracle.interpret(hypothesis, observations) == []
    # It only fires on the dict shape its own tests construct.
    assert len(ssti_oracle.interpret(hypothesis, [{"body": "Hello, 49<ssti-mark>!"}])) == 1


def test_glm_xxe_interpreter_removes_the_candidate_the_oob_verifier_needs():
    import xxe_fixes
    from service.vuln_engine.kernel.exchange import RawHttpExchange
    from service.vuln_engine.kernel.technique import CAP_INFLUENCE_REMOTE_FETCH, Surface
    from service.vuln_engine.techniques.xxe import Xxe, interpret as real_interpret, probes as xxe_probes
    from service.vuln_engine.world.observe import http_observations

    surface = Surface(
        url="https://t.example/api/import",
        host="t.example",
        param="xml",
        where="body",
        capability=CAP_INFLUENCE_REMOTE_FETCH,
    )
    hypothesis = Xxe().hypotheses(surface)[0]
    probe = xxe_probes.probe_id(hypothesis)
    observations = http_observations(
        RawHttpExchange(
            url="https://t.example/api/import",
            method="POST",
            status=200,
            headers={"content-type": "application/xml"},
            body=b"<ok/>",
            elapsed=0.1,
        ),
        probe=probe,
    )

    candidates = real_interpret.candidates(hypothesis, observations)
    assert len(candidates) == 1
    assert candidates[0].confirm["kind"] == "oob.read"  # the verifier's only entry point

    # GLM treats a completed exchange as "nothing", which removes the candidate
    # and therefore never invokes OobVerifier.
    assert xxe_fixes.interpret(observations) == []


# --------------------------------------------------------------------------- #
# P0-3: generic JSONL filtering vs multi-shape streams
# --------------------------------------------------------------------------- #


def test_glm_read_jsonl_drops_value_only_streams(tmp_path):
    import artifacts

    path = tmp_path / "networks.jsonl"
    path.write_text(
        '{"cidr": "104.16.0.0/12"}\n{"value": "AS13335"}\n', encoding="utf-8"
    )
    rows, audit = artifacts.read_jsonl(path, target="qbsco.net")
    assert rows == []
    assert audit["skipped_unattributed"] == 2


def test_glm_stamp_target_raises_on_a_real_foreign_record(validation_rows):
    import artifacts

    foreign = next(
        row for row in validation_rows if "discourse.org" in row.get("url", "")
    )
    with pytest.raises(artifacts.TargetMismatch):
        artifacts.stamp_target(foreign, "qbsco.net")


def test_glm_target_canonicalisation_merges_subdomain_scopes():
    import artifacts

    # A subdomain-scoped engagement is widened to the registrable domain.
    assert artifacts.canonical_target("app.example.com") == "example.com"
    assert artifacts.canonical_target("api.example.com") == "example.com"


# --------------------------------------------------------------------------- #
# P2-12: the collaborator is not readable by the engine's OOB client
# --------------------------------------------------------------------------- #


def test_glm_oob_manifest_is_loopback_and_the_documented_flag_does_not_exist(tmp_path):
    import collaborator

    config = collaborator.CollaboratorConfig(
        http_port=8090,
        state_path=str(tmp_path / "interactions.jsonl"),
        manifest_path=str(tmp_path / "oob_base.json"),
    )
    collaborator.write_manifest(config)
    manifest = json.loads((tmp_path / "oob_base.json").read_text(encoding="utf-8"))
    assert manifest["public_base"] == "http://127.0.0.1:8090"

    with pytest.raises(SystemExit) as exc:
        collaborator.main(["--public-base", "http://203.0.113.5:8090"])
    assert exc.value.code == 2


def test_glm_oob_collaborator_answer_is_unreadable_by_engine_oob(tmp_path):
    import httpx
    import collaborator
    from service.vuln_engine.transports.oob import OobEffect

    config = collaborator.CollaboratorConfig(
        http_host="127.0.0.1",
        http_port=0,
        dns_host="127.0.0.1",
        dns_port=0,
        state_path=str(tmp_path / "interactions.jsonl"),
        manifest_path=str(tmp_path / "oob_base.json"),
    )
    log = collaborator.InteractionLog(str(tmp_path / "interactions.jsonl"))
    ports: dict = {}

    def run():
        asyncio.run(collaborator.serve(config, log, ports=ports))

    threading.Thread(target=run, daemon=True).start()
    for _ in range(100):
        if ports:
            break
        time.sleep(0.05)
    assert ports, "collaborator did not start"

    base = f"http://127.0.0.1:{ports['http_port']}"
    httpx.get(base + "/oob/xxe:host:param", timeout=2.0)

    effect = OobEffect(public_base=base, local_base=base, timeout=2.0)
    assert effect.capabilities.available is True  # health works by accident
    fetched = effect.read("xxe:host:param")
    assert fetched.error == "collaborator returned no interaction list"
    assert fetched.interactions == ()
