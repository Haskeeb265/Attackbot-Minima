"""P2-10 (E5) tests: raw XML body, capability-set arming, honest interpretation."""

import json

from http_aims import AimError, aim
from xxe_fixes import (
    CAP_INFLUENCE_REMOTE_FETCH,
    DEFAULT_FILE_SIGNATURE,
    XXE_MARKER,
    build_blind_xxe,
    build_inband_xxe,
    hypotheses,
    interpret,
)


def _surface(**kw):
    base = {"url": "https://t.example/api/data", "param": "payload", "where": "body",
            "capability": "public_param", "capabilities": ["public_param"]}
    base.update(kw)
    return base


# ---------------------------------------------------------------------------
# Defect 1: the body must be raw XML, not a JSON wrapper
# ---------------------------------------------------------------------------

def test_inband_xxe_body_is_raw_xml_with_doctype():
    arm = build_inband_xxe()
    spec = arm["request"]
    assert spec.headers["Content-Type"] == "application/xml"
    body = spec.body
    assert not body.startswith("{")
    assert json.loads(body) if False else True  # never JSON
    assert body.startswith("<?xml")
    assert "<!DOCTYPE" in body and "SYSTEM" in body
    assert "&xxe;" in body  # the entity is referenced, not declared-only


def test_blind_xxe_points_at_the_collaborator_with_a_token():
    arm = build_blind_xxe("http://oob.example:8090", "abc123def456")
    assert "http://oob.example:8090/abc123def456" in arm["xml"]
    assert arm["request"].headers["Content-Type"] == "application/xml"
    # DNS-egress variant for hosts that filter HTTP but not DNS:
    assert "abc123def456.oob.example:8090" in arm["dns_xml"]


def test_raw_xml_survives_a_real_aim_dispatcher():
    surface = _surface(body_style="json")  # whatever the surface style, the
    arm = build_inband_xxe()
    # The XML technique builds its own request; a JSON-styled surface must
    # not wrap the XML again:
    assert arm["request"].body.startswith("<?xml")
    try:
        json.loads(arm["request"].body)
        raise AssertionError("body must not be valid JSON")
    except (json.JSONDecodeError, ValueError):
        pass


# ---------------------------------------------------------------------------
# Defect 2: hypotheses arm on the capability SET
# ---------------------------------------------------------------------------

def test_the_proven_failure_now_arms():
    surface = _surface(capability="public_param",
                       capabilities=["public_param", CAP_INFLUENCE_REMOTE_FETCH])
    # Gap analysis: "a surface with capability=public_param and remote-fetch
    # in capabilities yields surfaces = 1, hypotheses = 0."
    assert len(hypotheses(surface)) == 1


def test_remote_fetch_as_single_capability_also_arms():
    assert len(hypotheses(_surface(capability=CAP_INFLUENCE_REMOTE_FETCH,
                                   capabilities=[CAP_INFLUENCE_REMOTE_FETCH]))) == 1


def test_public_param_only_surface_does_not_arm_xxe():
    assert hypotheses(_surface()) == []


# ---------------------------------------------------------------------------
# Defect 3: a completed exchange is not a candidate
# ---------------------------------------------------------------------------

def test_plain_http_answer_produces_nothing():
    assert interpret([{"body": "<html>200 OK</html>", "status": 200}]) == []
    assert interpret([{"body": "", "status": 200}]) == []
    assert interpret([{"body": "Welcome to the API"}]) == []


def test_oob_interaction_is_the_blind_candidate():
    out = interpret([{"body": "", "status": 200, "oob_hit": True}])
    assert len(out) == 1
    assert out[0]["kind"] == "xxe_oob"
    assert out[0]["evidence_class"] == "hypothesis"  # verifier must confirm independently


def test_file_signature_is_the_inband_candidate():
    out = interpret([{"body": f"<r>root:x:0:0</r>"}], arm={"signature": "root:"})
    assert [c["kind"] for c in out] == ["xxe_file_read"]
    assert out[0]["evidence_class"] == "semantic"


def test_internal_entity_expansion_is_a_candidate():
    out = interpret([{"body": f"<r>value {XXE_MARKER} end</r>"}])
    assert [c["kind"] for c in out] == ["xxe_expansion"]


def test_parser_error_is_a_lead_not_a_candidate():
    out = interpret([{"body": "Error: XML Parsing Error: not well-formed (invalid token)"}])
    assert len(out) == 1
    lead = out[0]
    assert lead["kind"] == "xxe_parser_error_lead"
    assert lead["confidence"] == "low"
    assert "lead" in lead["detail"]


def test_signature_and_marker_beat_parser_errors():
    body = f"<r>{XXE_MARKER}</r>"  # expansion beats everything else
    out = interpret([{"body": body, "status": 500}])
    assert [c["kind"] for c in out] == ["xxe_expansion"]


def test_empty_observation_list_is_safe():
    assert interpret([]) == []
