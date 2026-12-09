"""P2-12 (E9) tests: DNS codec, live loopback collaborator, startup gate.

Hermetic by design: loopback sockets on ephemeral ports only — no Docker,
no external DNS, no internet. The codec tests are pure.
"""

import asyncio
import json
import socket
import struct
import threading
import time
import urllib.request
from pathlib import Path

import pytest

import collaborator as collab
from oob_gate import BLIND_TECHNIQUES, check_oob, gate_blind, load_base, resolve_and_gate, startup_report


# ---------------------------------------------------------------------------
# DNS codec (pure)
# ---------------------------------------------------------------------------

def test_dns_query_round_trip():
    query = collab.encode_name("deadbeef.oob.example.com") + struct.pack("!HH", collab.QTYPE_A, 1)
    packet = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + query
    parsed = collab.parse_dns_query(packet)
    assert parsed["qname"] == "deadbeef.oob.example.com"
    assert parsed["qtype"] == collab.QTYPE_A
    assert parsed["question_section"] == query


def test_dns_response_answers_with_the_configured_ip():
    packet = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + collab.encode_name("a.oob.example.com") + struct.pack("!HH", 1, 1)
    parsed = collab.parse_dns_query(packet)
    response = collab.build_dns_response(parsed, "10.1.2.3")
    # QR set, one question, one answer:
    qid, flags, qd, an, _, _ = struct.unpack("!HHHHHH", response[:12])
    assert qid == 0x1234 and flags & 0x8000 and qd == 1 and an == 1
    # The answer RDATA is the configured IP at the tail:
    assert response[-4:] == bytes([10, 1, 2, 3])


def test_garbage_packets_are_ignored_not_fatal():
    assert collab.parse_dns_query(b"\x00" * 5) is None
    assert collab.parse_dns_query(b"\x00" * 12) is None  # no question


# ---------------------------------------------------------------------------
# Live collaborator on loopback (ephemeral ports, daemon thread)
# ---------------------------------------------------------------------------


class _Server:
    def __init__(self, tmp_path: Path):
        self.log = collab.InteractionLog(tmp_path / "interactions.jsonl")
        self.ports: dict = {}
        self.ready = threading.Event()
        self.config = collab.CollaboratorConfig(
            http_host="127.0.0.1",
            http_port=0,       # ephemeral: no privileged port in tests
            dns_host="127.0.0.1",
            dns_port=0,
            dns_suffix="oob.test",
            state_path=str(tmp_path / "interactions.jsonl"),
        )
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        asyncio.run(collab.serve(self.config, self.log, ready=self.ready, ports=self.ports))

    def __enter__(self):
        self.thread.start()
        assert self.ready.wait(5), "collaborator did not start"
        return self

    def __exit__(self, *exc):
        return False

    @property
    def http_base(self) -> str:
        return f"http://127.0.0.1:{self.ports['http_port']}"


def _http_get(url: str, timeout: float = 3.0) -> dict:
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def test_collaborator_records_and_serves_interactions(tmp_path):
    with _Server(tmp_path) as server:
        token = collab.new_token()
        # The blind probe: the TARGET makes this request, the collaborator logs it.
        assert _http_get(f"{server.http_base}/{token}") == {"ok": True}
        # The verifier polls:
        result = _http_get(f"{server.http_base}/_admin/interactions?marker={token}")
        hits = result["interactions"]
        assert len(hits) == 1
        assert hits[0]["kind"] == "http" and token in hits[0]["path"]


def test_interaction_log_persists_append_only(tmp_path):
    with _Server(tmp_path) as server:
        _http_get(f"{server.http_base}/tok1")
        _http_get(f"{server.http_base}/tok2")
    lines = (tmp_path / "interactions.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    assert "tok1" in lines[0] and "tok2" in lines[1]


def test_dns_answers_queries_on_loopback(tmp_path):
    with _Server(tmp_path) as server:
        dns_port = server.ports["dns_port"]
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3.0)
        query = struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + collab.encode_name("tok3.oob.test") + struct.pack("!HH", 1, 1)
        sock.sendto(query, ("127.0.0.1", dns_port))
        response, _ = sock.recvfrom(512)
        sock.close()
        parsed = collab.parse_dns_query(response)
        # parse works on the response too (question echoed first):
        assert parsed is not None and parsed["qname"] == "tok3.oob.test"
        assert response[-4:] == bytes([127, 0, 0, 1])
        # And the DNS interaction was logged with the marker label:
        hits = server.log.query("tok3")
        assert len(hits) == 1 and hits[0]["kind"] == "dns" and hits[0]["qname"] == "tok3.oob.test"


def test_manifest_written_with_usage(tmp_path):
    config = collab.CollaboratorConfig(manifest_path=str(tmp_path / "oob_base.json"))
    path = collab.write_manifest(config)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["dns_suffix"] == config.dns_suffix
    assert "http_base" in data and "poll" in data["usage"]


# ---------------------------------------------------------------------------
# Startup gate: blind classes are honest BEFORE the run
# ---------------------------------------------------------------------------

def test_check_oob_detects_a_live_collaborator(tmp_path):
    with _Server(tmp_path) as server:
        availability = check_oob(server.http_base)
        assert availability["available"] is True


def test_check_oob_reports_dead_base_with_reason():
    # A port nothing listens on:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    dead_port = sock.getsockname()[1]
    sock.close()
    availability = check_oob(f"http://127.0.0.1:{dead_port}", timeout=1.0)
    assert availability["available"] is False
    assert availability["reason"]  # "ConnectError ..." — the WinError 10061 case


def test_gate_blind_marks_only_blind_techniques_unprobeable():
    availability = {"available": False, "reason": "ConnectError: refused"}
    armed = ["ssti", "xss_dom", "xss_reflected", "oob_fetch", "xxe", "sqli_blind_time"]
    gated = gate_blind(availability, armed)
    assert gated["ssti"] == "armed"                      # in-band classes run
    assert gated["sqli_blind_time"] == "armed"
    assert gated["oob_fetch"].startswith("unprobeable")
    assert gated["xxe"].startswith("unprobeable")
    assert "ConnectError" in gated["xxe"]


def test_gate_blind_allows_everything_when_available():
    gated = gate_blind({"available": True, "reason": "up"}, ["oob_fetch", "xxe", "ssti"])
    assert set(gated.values()) == {"armed"}


def test_startup_report_shape_matches_capability_report():
    report = startup_report(
        {"available": False, "reason": "ConnectError 10061"},
        gate_blind({"available": False, "reason": "ConnectError 10061"}, ["oob_fetch", "ssti"]),
    )
    assert report["oob"] == {"available": False, "reason": "ConnectError 10061"}
    assert report["techniques"]["oob_fetch"].startswith("unprobeable")
    assert report["techniques"]["ssti"] == "armed"


def test_load_base_from_manifest(tmp_path):
    manifest = tmp_path / "oob_base.json"
    manifest.write_text(json.dumps({"public_base": "http://1.2.3.4:8090", "http_base": "http://127.0.0.1:8090"}), encoding="utf-8")
    assert load_base(manifest) == "http://1.2.3.4:8090"
    assert load_base(tmp_path / "missing.json") is None


def test_resolve_and_gate_without_manifest_is_loud():
    availability = resolve_and_gate(manifest_path="/nonexistent/oob_base.json")
    assert availability["available"] is False
    assert "no OOB base configured" in availability["reason"]
    gated = gate_blind(availability, list(BLIND_TECHNIQUES))
    assert all(v.startswith("unprobeable") for v in gated.values())
