"""gau passive source — native binary, no Docker.

gau is a single static Go binary. It never needed a container:
    go install github.com/lc/gau/v2/cmd/gau@latest
or download a prebuilt release binary from
https://github.com/lc/gau/releases and put it on PATH.

This removes Docker-daemon-availability as a failure mode for this source
entirely.
"""

from __future__ import annotations

import logging
import shutil
import subprocess

from ..settings import DEFAULT_SOURCE_TIMEOUT
from .errors import SourceUnavailable

log = logging.getLogger("url.passive.gau_native")

NAME = "gau"

GAU_BINARY_CANDIDATES = ("gau", "gauplus")


def _find_gau_binary() -> str | None:
    for name in GAU_BINARY_CANDIDATES:
        path = shutil.which(name)
        if path:
            return path
    return None


def fetch(
    apex: str,
    *,
    timeout: float = DEFAULT_SOURCE_TIMEOUT,
) -> list[str]:
    """Raw URLs gau has archived for *apex*.

    Raises :class:`SourceUnavailable` when the binary is missing or cannot
    run, so the pipeline records a failed source instead of an ``ok`` with
    zero URLs.  Returns an empty list only when gau ran and found nothing.
    """
    binary = _find_gau_binary()
    if binary is None:
        raise SourceUnavailable(
            "gau binary not found on PATH - install with "
            "`go install github.com/lc/gau/v2/cmd/gau@latest` or download a "
            "release binary from https://github.com/lc/gau/releases"
        )

    try:
        proc = subprocess.run(
            [binary, "--subs", apex],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise SourceUnavailable(f"gau timed out after {timeout}s for {apex}")
    except OSError as exc:
        raise SourceUnavailable(f"gau failed to start for {apex}: {exc}")

    if proc.returncode != 0:
        raise SourceUnavailable(
            f"gau exited {proc.returncode} for {apex}: "
            f"{proc.stderr.strip()[:500]}"
        )

    urls = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    log.info("gau: %d raw URL(s) for %s", len(urls), apex)
    return urls
