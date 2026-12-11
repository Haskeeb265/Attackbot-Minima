"""Run-start capability preflight: can the selected pipelines actually work?

A pipeline declares what it needs in its manifest (``requires`` for capabilities
without which it cannot run at all, ``optional`` for ones whose absence removes
depth rather than function).  This module resolves those declarations *before*
stage 1 and reports them, so a run cannot spend twenty minutes discovering that
its Docker image was never built.

The distinction matters, and the 2026-12-11 live run is why:

* ``port_service_host`` without ``port_service_host_image`` produces no scans.
  Running it anyway yields an empty ports artifact that reads exactly like "there
  are no open ports" — the silent zero this preflight exists to prevent.
* ``url_endpoint`` without the same image loses the httpx validator's fidelity
  and the browser-grade crawls, but its native validator still measures URLs.
  That is a *degradation*: named in the report, not a reason to abort.

Capabilities are strings so a manifest needs no imports:

``docker``
    the Docker CLI can reach a running daemon
``docker:<image>``
    the daemon is reachable **and** *image* is present locally

Resolution is injectable (``docker_ok`` / ``image_ok``) so the rules above can be
tested without a daemon, and so a caller that has already probed does not pay for
a second round trip.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Protocol

from .common.docker_tool import docker_available, image_exists

CAPABILITY_DOCKER = "docker"
CAPABILITY_IMAGE_PREFIX = "docker:"


class CapabilityError(RuntimeError):
    """The run cannot start: a selected pipeline needs a missing capability."""

    def __init__(self, report: "PreflightReport") -> None:
        self.report = report
        lines = [
            "refusing to start: the selected pipelines need capabilities this "
            "environment does not have.",
            "",
        ]
        for name, readiness in report.pipelines.items():
            if readiness.blocked:
                lines.append(f"  {name}: missing {', '.join(readiness.missing)}")
                for requirement in readiness.missing:
                    capability = report.capabilities.get(requirement)
                    if capability is not None and capability.reason:
                        lines.append(f"    - {capability.reason}")
        lines += [
            "",
            "Build the missing image(s), or re-run with --allow-degraded to run the "
            "pipelines that can still work and record the rest as skipped.",
        ]
        super().__init__("\n".join(lines))


@dataclass(frozen=True)
class Capability:
    """One resolvable environment capability."""

    name: str
    ready: bool
    reason: str = ""
    #: How it was established (``docker``, ``image``, ``probe``) — for the report.
    kind: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "ready": self.ready,
            "reason": self.reason,
            "kind": self.kind,
        }


@dataclass
class PipelineReadiness:
    """What one pipeline can and cannot do in this environment."""

    pipeline: str
    #: Requirements absent, and therefore blocking (unless degraded).
    missing: list[str] = field(default_factory=list)
    #: Optional capabilities absent: the pipeline runs, with less depth.
    degraded: list[str] = field(default_factory=list)
    reasons: dict[str, str] = field(default_factory=dict)

    @property
    def blocked(self) -> bool:
        return bool(self.missing)

    @property
    def ok(self) -> bool:
        return not self.missing

    def skip_reason(self) -> str:
        """A one-line reason usable as a stage skip note."""
        if not self.missing:
            return ""
        return "missing capability: " + ", ".join(self.missing)

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "ready": self.ok,
            "missing": list(self.missing),
            "degraded": list(self.degraded),
        }
        if self.reasons:
            payload["reasons"] = dict(self.reasons)
        return payload


@dataclass
class PreflightReport:
    """The whole run's readiness, as measured before stage 1."""

    capabilities: dict[str, Capability] = field(default_factory=dict)
    pipelines: dict[str, PipelineReadiness] = field(default_factory=dict)
    #: True when the operator chose to run what is possible.
    degraded_allowed: bool = False

    @property
    def blocked(self) -> list[str]:
        """Pipelines that cannot run in this environment, in declaration order."""
        return [name for name, item in self.pipelines.items() if item.blocked]

    @property
    def ready(self) -> bool:
        return not self.blocked

    def to_dict(self) -> dict[str, object]:
        return {
            "ok": self.ready,
            "degraded_allowed": self.degraded_allowed,
            "blocked": self.blocked,
            "capabilities": {
                name: capability.to_dict()
                for name, capability in self.capabilities.items()
            },
            "pipelines": {
                name: item.to_dict() for name, item in self.pipelines.items()
            },
        }


class _DeclaresRequirements(Protocol):
    """The slice of ``contract.Manifest`` this module reads."""

    name: str
    requires: tuple[str, ...]
    optional: tuple[str, ...]


def resolve(
    name: str,
    *,
    docker_ok: bool | None = None,
    image_ok: Callable[[str], bool] | None = None,
) -> Capability:
    """Resolve one capability string.

    An unknown string is *not ready* rather than silently ignored: a typo in a
    manifest must surface as a blocking capability, not as a pipeline that runs
    with a requirement nobody checked.
    """
    if name == CAPABILITY_DOCKER:
        ready = docker_available() if docker_ok is None else docker_ok
        return Capability(
            name=name,
            ready=ready,
            reason=(
                ""
                if ready
                else "Docker is not reachable (is the daemon running?)"
            ),
            kind="docker",
        )
    if name.startswith(CAPABILITY_IMAGE_PREFIX):
        image = name[len(CAPABILITY_IMAGE_PREFIX) :]
        daemon = docker_available() if docker_ok is None else docker_ok
        if not daemon:
            return Capability(
                name=name,
                ready=False,
                reason=f"Docker is not reachable, so image {image!r} cannot be used",
                kind="image",
            )
        present = image_exists(image) if image_ok is None else image_ok(image)
        return Capability(
            name=name,
            ready=present,
            reason=(
                ""
                if present
                else (
                    f"image {image!r} is not built; build it or the stage that "
                    "needs it produces an empty artifact"
                )
            ),
            kind="image",
        )
    return Capability(
        name=name,
        ready=False,
        reason=f"unknown capability {name!r} declared by a manifest",
        kind="unknown",
    )


def check(
    manifests: Iterable[_DeclaresRequirements],
    *,
    docker_ok: bool | None = None,
    image_ok: Callable[[str], bool] | None = None,
    degraded_allowed: bool = False,
    reported: dict[str, Capability] | None = None,
) -> PreflightReport:
    """Resolve every selected pipeline's declared requirements."""
    report = PreflightReport(degraded_allowed=degraded_allowed)
    cache: dict[str, Capability] = dict(reported or {})
    for manifest in manifests:
        readiness = PipelineReadiness(pipeline=manifest.name)
        for requirement in manifest.requires:
            capability = cache.get(requirement) or resolve(
                requirement, docker_ok=docker_ok, image_ok=image_ok
            )
            cache[requirement] = capability
            if not capability.ready:
                readiness.missing.append(requirement)
                readiness.reasons[requirement] = capability.reason
        for requirement in manifest.optional:
            capability = cache.get(requirement) or resolve(
                requirement, docker_ok=docker_ok, image_ok=image_ok
            )
            cache[requirement] = capability
            if not capability.ready:
                readiness.degraded.append(requirement)
                readiness.reasons[requirement] = capability.reason
        report.pipelines[manifest.name] = readiness
    report.capabilities = dict(cache)
    return report


def summarise(report: PreflightReport) -> str:
    """One-line human summary; empty when everything is ready."""
    parts: list[str] = []
    for name, readiness in report.pipelines.items():
        if readiness.missing:
            parts.append(f"{name}: blocked ({', '.join(readiness.missing)})")
        elif readiness.degraded:
            parts.append(f"{name}: degraded ({', '.join(readiness.degraded)})")
    return "; ".join(parts)


__all__ = [
    "CAPABILITY_DOCKER",
    "CAPABILITY_IMAGE_PREFIX",
    "Capability",
    "CapabilityError",
    "PipelineReadiness",
    "PreflightReport",
    "check",
    "resolve",
    "summarise",
]
