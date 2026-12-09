"""P2-12 (E9): a standalone OOB collaborator — no compose, no Docker.

Single-file asyncio collaborator for blind-class confirmation (SSRF/XXE and
any future blind technique). This replaces the E9 story where the default
collaborator required ``docker compose up fixture_app oob_collaborator``,
defaulted to a loopback base that a remote target cannot reach, and had no
startup gate — the run just failed verification late, with a capability
report reading ``oob: {available: false, reason: "ConnectError WinError
10061"}``.

What this file provides:
  * A minimal RFC1035 DNS server (UDP): answers every A query with a
    configurable IP and logs the interaction. Point a wildcard domain's NS
    at this host for real targets.
  * A minimal HTTP/1.1 server: every request is logged as an interaction;
    ``GET /_admin/interactions?marker=<token>`` is the query API the
    verifiers poll.
  * ``interactions.jsonl`` on disk (append-only, replayable) and an
    ``oob_base.json`` manifest telling the engine which base to use.
  * No dependencies, no compose requirement, no privileged ports required:
    ``python collaborator.py --public-base http://your-host:8090
    --dns-suffix oob.your-host.tld``.

The engine-side startup gate lives in ``oob_gate.py`` (same folder): blind
techniques are marked unprobeable BEFORE the run when the collaborator is
down, instead of failing verification at the end.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import secrets
import struct
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


# ---------------------------------------------------------------------------
# Config / manifest / tokens
# ---------------------------------------------------------------------------


@dataclass
class CollaboratorConfig:
    http_host: str = "0.0.0.0"
    http_port: int = 8090
    dns_host: str = "0.0.0.0"
    dns_port: int = 53
    dns_suffix: str = "oob.example.com"
    dns_answer: str = "127.0.0.1"
    state_path: str = "interactions.jsonl"
    manifest_path: str = "oob_base.json"


def new_token() -> str:
    return secrets.token_hex(8)


def write_manifest(config: CollaboratorConfig) -> Path:
    path = Path(config.manifest_path)
    path.write_text(
        json.dumps(
            {
                "http_base": f"http://127.0.0.1:{config.http_port}",
                "public_base": f"http://127.0.0.1:{config.http_port}",
                "dns_suffix": config.dns_suffix,
                "dns_answer": config.dns_answer,
                "started_at": time.time(),
                "usage": {
                    "http_probe": "http://<public_base>/<token>",
                    "dns_probe": "<token>.<dns_suffix>",
                    "poll": "GET <public_base>/_admin/interactions?marker=<token>",
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return path


# ---------------------------------------------------------------------------
# Interaction log (append-only on disk, queryable in memory)
# ---------------------------------------------------------------------------


class InteractionLog:
    def __init__(self, state_path: str | Path = "interactions.jsonl"):
        self.state_path = Path(state_path)
        self._interactions: list[dict] = []

    def record(self, kind: str, **fields) -> dict:
        entry = {"ts": round(time.time(), 3), "kind": kind, **fields}
        self._interactions.append(entry)
        with self.state_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def query(self, marker: Optional[str] = None) -> list[dict]:
        if not marker:
            return list(self._interactions)
        marker = marker.lower()
        hits = []
        for entry in self._interactions:
            blob = " ".join(str(v) for v in entry.values()).lower()
            if marker in blob:
                hits.append(entry)
        return hits

    def __len__(self) -> int:
        return len(self._interactions)


# ---------------------------------------------------------------------------
# DNS: minimal RFC1035 codec + UDP responder
# ---------------------------------------------------------------------------

QTYPE_A = 1


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.strip(".").split("."):
        raw = label.encode("idna") if not label.isascii() else label.encode()
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def parse_dns_query(data: bytes) -> Optional[dict]:
    """Parse a DNS query: {id, qname, qtype, question_section}."""
    if len(data) < 12:
        return None
    qid = struct.unpack("!H", data[0:2])[0]
    qdcount = struct.unpack("!H", data[4:6])[0]
    if qdcount < 1:
        return None
    pos = 12
    labels: list[str] = []
    while pos < len(data):
        length = data[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0:  # compression pointer in a question: malformed
            return None
        pos += 1
        labels.append(data[pos : pos + length].decode("latin-1", "replace"))
        pos += length
    if pos + 4 > len(data):
        return None
    qtype, qclass = struct.unpack("!HH", data[pos : pos + 4])
    return {
        "id": qid,
        "qname": ".".join(labels),
        "qtype": qtype,
        "qclass": qclass,
        "question_section": data[12 : pos + 4],
    }


def build_dns_response(parsed: dict, answer_ip: str = "127.0.0.1") -> bytes:
    """Single-answer response: echo the question, append one A record."""
    header = struct.pack("!HHHHHH", parsed["id"], 0x8180, 1, 1, 0, 0)  # QR|AA|RD|RA
    answer = encode_name(parsed["qname"]) + struct.pack("!HHIH", QTYPE_A, parsed["qclass"], 60, 4) + bytes(int(b) for b in answer_ip.split("."))
    return header + parsed["question_section"] + answer


class DNSProtocol(asyncio.DatagramProtocol):
    def __init__(self, log: InteractionLog, answer_ip: str):
        self.log = log
        self.answer_ip = answer_ip
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        parsed = parse_dns_query(data)
        if parsed is None:
            return
        self.log.record(
            "dns",
            src=f"{addr[0]}:{addr[1]}",
            qname=parsed["qname"],
            qtype=parsed["qtype"],
        )
        if self.transport is not None:
            self.transport.sendto(build_dns_response(parsed, self.answer_ip), addr)


# ---------------------------------------------------------------------------
# HTTP: minimal server + interaction logging + query API
# ---------------------------------------------------------------------------


async def handle_http(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, log: InteractionLog) -> None:
    try:
        request_line = await asyncio.wait_for(reader.readline(), timeout=10)
        if not request_line:
            return
        parts = request_line.decode("latin-1", "replace").strip().split()
        if len(parts) < 2:
            return
        method, target = parts[0], parts[1]
        headers: dict[str, str] = {}
        while True:
            line = await asyncio.wait_for(reader.readline(), timeout=5)
            if line in (b"\r\n", b"\n", b""):
                break
            name, _, value = line.decode("latin-1", "replace").partition(":")
            headers[name.strip().lower()] = value.strip()

        if target.startswith("/_admin/interactions"):
            from urllib.parse import parse_qs, urlsplit

            marker = (parse_qs(urlsplit(target).query).get("marker") or [None])[0]
            body = json.dumps({"interactions": log.query(marker)})
            status = "200 OK"
        else:
            log.record(
                "http",
                method=method,
                path=target,
                host_header=headers.get("host", ""),
                user_agent=headers.get("user-agent", ""),
            )
            body = json.dumps({"ok": True})
            status = "200 OK"

        payload = body.encode("utf-8")
        writer.write(
            (
                f"HTTP/1.1 {status}\r\n"
                "Content-Type: application/json\r\n"
                f"Content-Length: {len(payload)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("latin-1")
            + payload
        )
        await writer.drain()
    except (asyncio.TimeoutError, ConnectionError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# The server
# ---------------------------------------------------------------------------


async def serve(
    config: CollaboratorConfig,
    log: InteractionLog,
    ready: Optional[asyncio.Event] = None,
    ports: Optional[dict] = None,
) -> None:
    """Run HTTP + DNS until cancelled. Used by main() and by tests."""
    http_server = await asyncio.start_server(
        lambda r, w: handle_http(r, w, log), config.http_host, config.http_port
    )
    dns_transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: DNSProtocol(log, config.dns_answer),
        local_addr=(config.dns_host, config.dns_port),
    )
    try:
        if ports is not None:
            ports["http_port"] = http_server.sockets[0].getsockname()[1]
            ports["dns_port"] = dns_transport.get_extra_info("sockname")[1]
        if ready is not None:
            ready.set()
        async with http_server:
            await http_server.serve_forever()
    finally:
        dns_transport.close()


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Standalone OOB collaborator (HTTP + DNS, no compose).")
    parser.add_argument("--http-host", default=CollaboratorConfig.http_host)
    parser.add_argument("--http-port", type=int, default=CollaboratorConfig.http_port)
    parser.add_argument("--dns-host", default=CollaboratorConfig.dns_host)
    parser.add_argument("--dns-port", type=int, default=CollaboratorConfig.dns_port)
    parser.add_argument("--dns-suffix", default=CollaboratorConfig.dns_suffix)
    parser.add_argument("--dns-answer", default=CollaboratorConfig.dns_answer)
    parser.add_argument("--state", default=CollaboratorConfig.state_path)
    parser.add_argument("--manifest", default=CollaboratorConfig.manifest_path)
    args = parser.parse_args(argv)

    config = CollaboratorConfig(
        http_host=args.http_host,
        http_port=args.http_port,
        dns_host=args.dns_host,
        dns_port=args.dns_port,
        dns_suffix=args.dns_suffix,
        dns_answer=args.dns_answer,
        state_path=args.state,
        manifest_path=args.manifest,
    )
    manifest = write_manifest(config)
    print(
        f"collaborator: manifest {manifest}; "
        f"http {config.http_host}:{config.http_port}; dns {config.dns_host}:{config.dns_port} "
        f"(suffix {config.dns_suffix}); state {config.state_path}",
        file=sys.stderr,
    )
    try:
        asyncio.run(serve(config, InteractionLog(config.state_path)))
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
