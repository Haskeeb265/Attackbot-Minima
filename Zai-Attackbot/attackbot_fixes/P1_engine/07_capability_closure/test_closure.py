"""P1-7 (E3) tests: closure on by default, measured capabilities arm techniques."""

from closure import (
    REFLECTION_CANARY,
    STORAGE_MARKER,
    TransportResponse,
    armable_techniques,
    apply_measurements,
    auto_elicit,
    measure_reflection,
    measure_storage,
    measure_timing,
    resolve_elicit_policy,
    should_elicit,
    surface_capabilities,
)


def _surface(**kw):
    base = {"url": "https://t.example/item?id=42", "param": "id",
            "capability": "public_param", "capabilities": ["public_param"]}
    base.update(kw)
    return base


# ---------------------------------------------------------------------------
# Policy polarity: the default flips ON
# ---------------------------------------------------------------------------

def test_closure_is_on_by_default_for_graph_runs():
    assert resolve_elicit_policy() is True
    assert resolve_elicit_policy(run_mode="graph") is True


def test_closure_can_only_be_explicitly_disabled():
    assert resolve_elicit_policy(cli_disable=True) is False


def test_manual_surfaces_skip_closure():
    assert resolve_elicit_policy(run_mode="manual") is False
    assert resolve_elicit_policy(run_mode="manual", cli_enable=True) is True


# ---------------------------------------------------------------------------
# What needs measuring
# ---------------------------------------------------------------------------

def test_public_param_surfaces_need_closure():
    assert should_elicit(_surface()) is True


def test_fully_measured_surfaces_do_not_remeasure():
    assert should_elicit(_surface(capabilities=["public_param", "http_response_reflects_input", "delayed_response", "server_stores_input"])) is False


def test_surface_without_params_is_not_elicited():
    assert should_elicit({"url": "https://t.example/a", "capabilities": []}) is False


# ---------------------------------------------------------------------------
# Reference elicitors (injected transport)
# ---------------------------------------------------------------------------

def test_reflection_measured_from_canary_echo():
    surface = _surface()
    transport = lambda url, param, value, method: TransportResponse(
        status=200, body=f"<h1>{value}</h1>", elapsed=0.05
    )
    assert measure_reflection(surface, transport) is True
    no_echo = lambda url, param, value, method: TransportResponse(status=200, body="static", elapsed=0.05)
    assert measure_reflection(surface, no_echo) is False


def test_timing_requires_ratio_and_absolute_margin():
    surface = _surface()

    def slow(url, param, value, method):
        if param is None:
            return TransportResponse(status=200, body="", elapsed=0.1)
        return TransportResponse(status=200, body="", elapsed=1.0)  # 10x, +0.9s

    assert measure_timing(surface, slow) is True

    def slightly_slow(url, param, value, method):
        if param is None:
            return TransportResponse(status=200, body="", elapsed=0.4)
        return TransportResponse(status=200, body="", elapsed=0.5)  # +0.1s only

    assert measure_timing(surface, slightly_slow) is False


def test_storage_needs_roundtrip_of_marker():
    surface = _surface()
    seen = {"body": ""}

    def transport(url, param, value, method):
        if method == "POST":
            seen["body"] = f"stored {value}"
            return TransportResponse(status=201, body="", elapsed=0.05)
        return TransportResponse(status=200, body=seen["body"], elapsed=0.05)

    assert measure_storage(surface, transport) is True
    assert STORAGE_MARKER in seen["body"]


def test_auto_elicit_only_measures_missing_facts():
    surface = _surface(capabilities=["public_param", "http_response_reflects_input"])
    calls = []

    def transport(url, param, value, method):
        calls.append((param, method))
        if param is None:
            return TransportResponse(status=200, body="", elapsed=0.1)
        if method == "POST":
            return TransportResponse(status=201, body="", elapsed=0.1)
        return TransportResponse(status=200, body="echo " + (value or ""), elapsed=0.1)

    measurements = auto_elicit(surface, transport)
    # reflection already declared -> not re-measured (no GET-with-canary call
    # for it); timing and storage were measured.
    assert measurements["delayed_response"] is False  # 0.1s vs 0.1s: no margin
    assert measurements["server_stores_input"] is False  # readback body empty


def test_auto_elicit_failure_is_false_not_crash():
    def broken(url, param, value, method):
        raise RuntimeError("dispatcher refused")

    measurements = auto_elicit(_surface(), broken)
    assert measurements == {
        "http_response_reflects_input": False,
        "delayed_response": False,
        "server_stores_input": False,
    }


# ---------------------------------------------------------------------------
# The acceptance: a default graph run arms MORE than 3 techniques
# ---------------------------------------------------------------------------

def test_measured_facts_arm_more_than_three_techniques():
    surface = _surface()

    def transport(url, param, value, method):
        if param is None:
            return TransportResponse(status=200, body="", elapsed=0.1)
        if method == "POST":
            return TransportResponse(status=201, body="", elapsed=0.1)
        return TransportResponse(status=200, body=f"hello {value}", elapsed=1.2)

    measurements = auto_elicit(surface, transport)
    caps = apply_measurements(surface, measurements)
    armed = armable_techniques(caps)

    # The old default graph run armed exactly 3 (xss_reflected, xss_dom,
    # ssti). Measured reflection + timing arms 5:
    assert set(armed) >= {"xss_reflected", "xss_dom", "ssti", "sqli_blind_time", "command_injection"}
    assert len(armed) > 3


def test_remote_fetch_guess_still_arms_oob_and_xxe():
    caps = apply_measurements(_surface(capabilities=["public_param", "can_influence_remote_fetch"]), {})
    armed = armable_techniques(caps)
    assert {"oob_fetch", "xxe"} <= set(armed)


def test_storage_measurement_arms_stored_xss():
    caps = apply_measurements(_surface(), {"server_stores_input": True})
    assert "xss_stored" in armable_techniques(caps)


def test_session_facts_arm_differentials():
    armed = armable_techniques(["public_param", "access_differs_by_session"])
    assert {"idor_differential", "generic_differential"} <= set(armed)


def test_no_capability_means_no_techniques():
    assert armable_techniques([]) == []


def test_surface_capabilities_duck_typed():
    class Obj:
        capability = "public_param"
        capabilities = ("delayed_response",)

    assert surface_capabilities(Obj()) == {"public_param", "delayed_response"}
    assert surface_capabilities({"capability": "public_param"}) == {"public_param"}
