"""Live URL validation without Docker, through the project's own HTTP transports.

``httpx`` (the Go CLI) is the preferred validator: it is fast, it emits the exact
JSON the parser already understands, and it carries the session's impersonation
profile.  But it lives inside the ports stage's Docker image, and when that image
is missing the stage used to report ``ok: true`` with zero measurements — a
silent zero.

This module is the fallback that makes a zero-measurement run unnecessary.  It
sends one GET per canonical URL through :mod:`platform.stealth.transport` — the
same dispatcher-level backends (`curl_cffi` first, `requests` otherwise) the rest
of the active pipeline uses — and emits the **same line shape** ``httpx -json``
does, so the parser, the state classifier and the merge stay the one
implementation.  The only difference a consumer sees is
``validation_tool: "native:<transport>"``, which is deliberate: an artifact must
say which backend measured it.

What it cannot do, and does not pretend to:

* no redirect *chain* (the transport follows redirects and reports the final URL
  only), so ``redirect_chain`` stays empty while ``final_url`` is still recorded;
* no page title, technology fingerprints or resolved IP (no ``-td``/``-tech``/
  ``-irh`` equivalent), so those fields are empty rather than guessed;
* no browser ClientHello unless ``curl_cffi`` is installed — and when it is not,
  ``transport`` in the line says ``requests`` so a reader can weight it.

Selection and policy are not re-decided here: by the time a URL arrives it has
already passed the scope engine and the escalation policy, exactly as for the
Docker path.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from service.recon_pipeline.platform.stealth.transport import (
    Request,
    Response,
    select_transport,
)

log = logging.getLogger("url.active.native")

NAME = "native"

#: A ``fetch`` is any callable taking a URL and returning a :class:`Response` —
#: the seam tests inject, and the one the transport adapter satisfies.
Fetch = Callable[[str], Response]


class NativeUnavailable(RuntimeError):
    """No usable Python HTTP backend is installed."""


@dataclass
class NativeProbe:
    """What one native validation pass produced."""

    ok: bool = True
    seconds: float = 0.0
    lines: list[dict] = field(default_factory=list)
    tool: str = NAME
    error: str = ""
    skipped: str = ""

    def stdout(self) -> str:
        """The stream in the same JSON-lines form the Docker tool writes."""
        return "".join(json.dumps(line, sort_keys=True) + "\n" for line in self.lines)


def _transport():
    """The strongest installed backend, or :class:`NativeUnavailable`."""
    try:
        return select_transport(timeout=15.0).transport
    except Exception as exc:  # noqa: BLE001 - any import/runtime failure is "unavailable"
        raise NativeUnavailable(f"no Python HTTP backend is usable: {exc}") from exc


def fetch_via_transport(
    transport,
    *,
    session: object | None = None,
) -> Fetch:
    """Adapt a transport to ``fetch(url) -> Response`` with the run's identity."""

    def fetch(url: str) -> Response:
        identity = None
        if session is not None:
            try:
                identity = session.identity_for(url)  # type: ignore[attr-defined]
            except Exception:  # noqa: BLE001 - identity is an enhancement, never a gate
                identity = None
        return transport.send(Request(url=url, method="GET"), identity=identity)

    return fetch


def _header(response: Response, name: str) -> str:
    for key, value in (response.headers or {}).items():
        if key.lower() == name:
            return str(value)
    return ""


def _line(url: str, response: Response, tool: str) -> dict[str, Any]:
    """One validation line, in the shape ``httpx -json`` uses.

    ``failed`` is set only for a genuine transport failure (no status at all), so
    the parser's ``failed and status is None`` branch classifies it unreachable —
    the same rule the Docker path's output obeys.
    """
    status = response.status
    final = str(response.url or "")
    return {
        "input": url,
        "url": final or url,
        "final_url": final,
        "status_code": status,
        "failed": status is None,
        "error": str(response.error or ""),
        "content_type": _header(response, "content-type"),
        "webserver": _header(response, "server"),
        "title": "",
        "host_ip": "",
        "tech": [],
        "tool": tool,
    }


def probe(
    urls: list[str],
    *,
    fetch: Fetch | None = None,
    session: object | None = None,
    timeout: float = 15.0,
) -> NativeProbe:
    """Measure every URL, sequentially, and report what each answered.

    Sequential on purpose: the Docker path parallelises inside the tool, while
    this path exists to be *correct* under adversity, and one request at a time
    keeps a struggling host from being turned into a self-inflicted flood.
    """
    targets = [str(url) for url in urls if str(url).strip()]
    if not targets:
        return NativeProbe(ok=True, skipped="no URL to measure")

    own_transport = None
    if fetch is None:
        transport = _transport()
        own_transport = transport
        fetch = fetch_via_transport(transport, session=session)
    tool = f"{NAME}:{getattr(own_transport, 'name', '') or 'injected'}"

    started = time.monotonic()
    lines: list[dict] = []
    try:
        for url in targets:
            try:
                response = fetch(url)
            except Exception as exc:  # noqa: BLE001 - a probe failure is a measurement
                response = Response(url=url, error=f"{type(exc).__name__}: {exc}")
            lines.append(_line(url, response, tool))
    finally:
        if own_transport is not None:
            close = getattr(own_transport, "close", None)
            if callable(close):
                close()

    if not lines:
        return NativeProbe(
            ok=False,
            seconds=time.monotonic() - started,
            tool=tool,
            error="the native validator produced no result",
        )
    log.info("native validation: %d URL(s) measured", len(lines))
    return NativeProbe(
        ok=True,
        seconds=time.monotonic() - started,
        lines=lines,
        tool=tool,
    )


__all__ = [
    "Fetch",
    "NAME",
    "NativeProbe",
    "NativeUnavailable",
    "fetch_via_transport",
    "probe",
]
