"""Read the sibling pipelines' artifacts — the model's only input.

Nothing here imports sibling *code*.  The four pipelines communicate through
files (that is the contract the platform documents), so this module reads those
files and nothing else: a pipeline can be re-run, absent, or half-written
without this one knowing anything about how it works internally.

Two disciplines, both learned from the siblings' own source modules:

* **Missing is a state, not an error.**  A sibling that has not run yet means
  fewer facts, and the run report says exactly which artifacts were absent.  A
  model built from two of four pipelines is a smaller model, not a failure.
* **Empty is not missing, and corrupt is neither.**  ``ptr.jsonl`` existing with
  zero rows is "we asked and found no PTR names"; an absent file is "we did not
  ask"; a line that will not parse is counted per line and reported, because
  silently dropping it would hide a producer bug behind a smaller number.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from service.recon_pipeline.platform.common.io import read_text

#: Stream names — the vocabulary the merge stage reads.  One name per artifact,
#: so the report can say which artifact fed which part of the model.
STREAM_NAMES = (
    # names pipeline
    "hosts",
    "records",
    "subdomains",
    "wildcards",
    "wildcard_suppressed",
    # ports pipeline
    "ownership",
    "open_ports",
    "passive_intel",
    "verdicts",
    "ptr",
    # URL pipeline
    "urls",
    "url_hosts",
    "endpoints",
    "javascript",
    "interesting",
    "parameters",
    "parameter_observations",
    "url_validations",
    # network pipeline
    "networks",
    "asns",
    # cloud pipeline
    "buckets",
    "dangling",
    # Every probe the cloud stage made, including the ones that found nothing.
    # Without this stream the 75 derived candidates a run probes were dropped
    # entirely: neither a node nor a count, so "we asked 75 times and the answer
    # was absent" was indistinguishable from "the stage never ran".
    "cloud_verdicts",
)


@dataclass
class Artifact:
    """What happened when we read one file."""

    stream: str
    path: Path
    exists: bool = False
    rows: int = 0
    malformed: int = 0

    @property
    def state(self) -> str:
        """``read``, ``empty`` or ``missing`` — the producer's own answer.

        ``empty`` and ``missing`` are different facts and are now different words:
        an artifact with zero rows means we asked and found nothing; an absent one
        means we never asked.  Collapsing them made "the ports stage found no open
        ports" indistinguishable from "the ports stage never ran".
        """
        if not self.exists:
            return "missing"
        return "read" if self.rows else "empty"

    def to_dict(self) -> dict[str, object]:
        return {
            "stream": self.stream,
            "path": str(self.path),
            "state": self.state,
            "rows": self.rows,
            **({"malformed": self.malformed} if self.malformed else {}),
        }


@dataclass
class SourceFacts:
    """One sibling pipeline's contribution to the model."""

    name: str
    enabled: bool = True
    skipped_reason: str = ""
    artifacts: list[Artifact] = field(default_factory=list)
    streams: dict[str, list[dict]] = field(default_factory=dict)
    #: Facts *about* the artifacts rather than rows in them — the run window of
    #: a producing stage, for instance, which is what makes freshness provable.
    meta: dict[str, object] = field(default_factory=dict)

    def add(self, artifact: Artifact, rows: list[dict]) -> None:
        self.artifacts.append(artifact)
        self.streams[artifact.stream] = rows

    @property
    def rows_read(self) -> int:
        return sum(artifact.rows for artifact in self.artifacts)

    @property
    def missing(self) -> list[str]:
        return [artifact.stream for artifact in self.artifacts if not artifact.exists]

    @property
    def malformed(self) -> int:
        return sum(artifact.malformed for artifact in self.artifacts)

    @property
    def status(self) -> str:
        """The pipeline's own status, in the same four words the report counts.

        ``skipped``: the source was switched off for this run.
        ``read``:    at least one artifact contributed rows.
        ``empty``:   the artifacts exist and every one of them is empty.
        ``missing``: none of the artifacts exists.
        """
        if not self.enabled:
            return "skipped"
        if self.rows_read:
            return "read"
        if any(artifact.exists for artifact in self.artifacts):
            return "empty"
        return "missing"

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.name,
            "enabled": self.enabled,
            **({"skipped_reason": self.skipped_reason} if self.skipped_reason else {}),
            "status": self.status,
            "rows_read": self.rows_read,
            **({"missing": self.missing} if self.missing else {}),
            "malformed_lines": self.malformed,
            "artifacts": [artifact.to_dict() for artifact in self.artifacts],
        }


# --------------------------------------------------------------------------- #
# readers
# --------------------------------------------------------------------------- #


def _json_object(path: Path) -> dict:
    """Read a small JSON report; absent or unreadable is an empty object."""
    if not path.is_file():
        return {}
    try:
        payload = json.loads(read_text(path))
    except (json.JSONDecodeError, ValueError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _jsonl(stream: str, path: Path) -> tuple[Artifact, list[dict]]:
    """Read JSON-lines, counting malformed lines instead of hiding them."""
    artifact = Artifact(stream=stream, path=path)
    if not path.is_file():
        return artifact, []
    artifact.exists = True
    rows: list[dict] = []
    for line in read_text(path).splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            payload = json.loads(stripped)
        except (json.JSONDecodeError, ValueError):
            artifact.malformed += 1
            continue
        if isinstance(payload, dict):
            rows.append(payload)
        else:
            artifact.malformed += 1
    artifact.rows = len(rows)
    return artifact, rows


def _lines(stream: str, path: Path) -> tuple[Artifact, list[dict]]:
    """Read a plain word list, one token per line, into single-field dicts."""
    artifact = Artifact(stream=stream, path=path)
    if not path.is_file():
        return artifact, []
    artifact.exists = True
    rows: list[dict] = []
    for line in read_text(path).splitlines():
        token = line.split("#", 1)[0].strip()
        if token:
            rows.append({"value": token})
    artifact.rows = len(rows)
    return artifact, rows


def read_names(root: Path, *, enabled: bool = True) -> SourceFacts:
    """The names pipeline: live hosts, DNS records, known names, wildcards."""
    facts = SourceFacts(name="subdomain_domain_wildcards", enabled=enabled)
    if not enabled:
        facts.skipped_reason = "GN_INCLUDE_NAMES is off"
        return facts
    for stream, relative, reader in (
        ("hosts", "output/live_hosts.txt", _lines),
        ("records", "active/output/records.jsonl", _jsonl),
        ("subdomains", "passive/output/subdomains.txt", _lines),
        ("wildcards", "passive/output/wildcards.txt", _lines),
        ("wildcard_suppressed", "passive/output/wildcard_suppressed.txt", _lines),
    ):
        artifact, rows = reader(stream, root / relative)
        facts.add(artifact, rows)
    return facts


def read_ports(root: Path, *, enabled: bool = True) -> SourceFacts:
    """The ports pipeline: ownership, scanned and passive ports, CDN verdicts."""
    facts = SourceFacts(name="port_service_host", enabled=enabled)
    if not enabled:
        facts.skipped_reason = "GN_INCLUDE_PORTS is off"
        return facts
    for stream, relative, reader in (
        ("ownership", "output/ownership.jsonl", _jsonl),
        ("open_ports", "output/openports.jsonl", _jsonl),
        ("passive_intel", "output/passive_intel.jsonl", _jsonl),
        ("verdicts", "output/cdn_classified.jsonl", _jsonl),
        ("ptr", "output/ptr.jsonl", _jsonl),
    ):
        artifact, rows = reader(stream, root / relative)
        facts.add(artifact, rows)
    return facts


def read_urls(root: Path, *, enabled: bool = True) -> SourceFacts:
    """The URL pipeline: the canonical URL set and everything derived from it."""
    facts = SourceFacts(name="url_endpoint", enabled=enabled)
    if not enabled:
        facts.skipped_reason = "GN_INCLUDE_URLS is off"
        return facts
    for stream, relative, reader in (
        ("urls", "output/urls.jsonl", _jsonl),
        ("url_hosts", "output/hosts.txt", _lines),
        ("endpoints", "output/endpoints.txt", _lines),
        ("javascript", "output/javascript.txt", _lines),
        ("interesting", "output/interesting.txt", _lines),
        ("parameters", "output/parameters.txt", _lines),
        # The provenance-bearing forms.  Missing is normal (the validation stage
        # may have been skipped, or the extract stage predates
        # ``parameters.jsonl``), and the report says which artifact was absent
        # rather than pretending the model is complete.
        ("parameter_observations", "output/parameters.jsonl", _jsonl),
        ("url_validations", "output/url_validation.jsonl", _jsonl),
    ):
        artifact, rows = reader(stream, root / relative)
        facts.add(artifact, rows)
    # The validation stage's own report is the *only* defensible freshness floor:
    # a row is "this run" when it was measured at or after the run that produced
    # it.  Without the report there is no floor, so nothing is fresh — silence is
    # not evidence of recency.
    report = _json_object(root / "output/validation.json")
    started = str(report.get("started_at", "") or "")
    if started:
        facts.meta["validation_run_started_at"] = started
    return facts


def read_networks(root: Path, *, enabled: bool = True) -> SourceFacts:
    """The network pipeline: discovered networks and the ASNs behind them."""
    facts = SourceFacts(name="asn_cidr", enabled=enabled)
    if not enabled:
        facts.skipped_reason = "GN_INCLUDE_NETWORKS is off"
        return facts
    for stream, relative, reader in (
        ("networks", "output/networks.jsonl", _jsonl),
        ("asns", "output/asns.jsonl", _jsonl),
    ):
        artifact, rows = reader(stream, root / relative)
        facts.add(artifact, rows)
    return facts


def read_cloud(root: Path, *, enabled: bool = True) -> SourceFacts:
    """The cloud pipeline: probed buckets and the CNAME-claimed absent ones."""
    facts = SourceFacts(name="cloud_resource", enabled=enabled)
    if not enabled:
        facts.skipped_reason = "GN_INCLUDE_CLOUD is off"
        return facts
    for stream, relative, reader in (
        ("buckets", "output/buckets.jsonl", _jsonl),
        ("dangling", "output/dangling.jsonl", _jsonl),
        ("cloud_verdicts", "output/verdicts.jsonl", _jsonl),
    ):
        artifact, rows = reader(stream, root / relative)
        facts.add(artifact, rows)
    return facts


def read_all(
    *,
    names_root: Path,
    ports_root: Path,
    urls_root: Path,
    networks_root: Path,
    cloud_root: Path | None = None,
    include_names: bool = True,
    include_ports: bool = True,
    include_urls: bool = True,
    include_networks: bool = True,
    include_cloud: bool = True,
) -> list[SourceFacts]:
    """Every configured source, in the order the model is built.

    ``cloud_root=None`` omits the cloud source entirely rather than reading an
    empty one — for a caller that has no cloud pipeline root to offer, "we did
    not look" and "the pipeline produced nothing" stay distinct reports.
    """
    facts = [
        read_names(names_root, enabled=include_names),
        read_ports(ports_root, enabled=include_ports),
        read_urls(urls_root, enabled=include_urls),
        read_networks(networks_root, enabled=include_networks),
    ]
    if cloud_root is not None:
        facts.append(read_cloud(cloud_root, enabled=include_cloud))
    return facts
