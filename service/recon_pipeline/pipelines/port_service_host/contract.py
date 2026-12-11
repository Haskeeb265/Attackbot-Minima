"""Pipeline contract module — the only registration point for this pipeline.

The ports pipeline's *implementation* module is ``pipeline.py`` (its historical
name); this contract module adapts it to the platform.
"""

from __future__ import annotations

from typing import Any

from service.recon_pipeline.platform.contract import BasePipeline, Manifest, RunContext, Stage

MANIFEST = Manifest(
    name="port_service_host",
    title="Ports/services pipeline — what is listening",
    asset_types=("IP", "Service", "Host"),
    description=(
        "Addresses from the names pipeline's DNS records + declared scope -> "
        "passive intel -> CDN classification -> L0-L3 scan ladder -> services."
    ),
    provides=("IP", "Service", "Host"),
    consumes=("subdomain_domain_wildcards",),
    stages=(
        Stage("scan", "seed, classify, ladder-scan and fingerprint services"),
    ),
    passive_only=False,
    #: Addresses this stage reached — the frontier the network pipeline and the
    #: next round's scan set both grow from.
    frontier_artifacts=("output/ips_raw.txt", "output/hosts.txt"),
    #: A second round exists to scan addresses round 1 did not know about.  Known
    #: addresses are re-scanned on the way, because there is still no scan
    #: *receipt* (an address scanned with nothing open stays indistinguishable
    #: from one never scanned); the convergence ledger is the first half of that
    #: receipt, and the stage does not consult it yet.
    repeat_stages=("scan",),
    #: Packets are spent for *addresses*.  A round that discovered only names (not
    #: yet resolved) or URLs nothing is listening on owes this stage nothing, so a
    #: converged run re-scans only when the address set actually grew.
    repeat_on=("ip",),
    #: The scan runs out of the stage's all-in-one image.  Without it the stage
    #: emits an empty ports artifact that is indistinguishable from "nothing open",
    #: so this is a *requirement*, not a preference.
    requires=("docker:port_service_host_image",),
)


class PortsPipeline(BasePipeline):
    def run(self, stage: str, context: RunContext) -> dict[str, Any]:
        from .pipeline import run_port_service_host_stage

        # A program run's declared CIDR/IP file (S4): the runner writes it beside
        # the run's artifacts; the stage merges it with its own scope settings,
        # so an operator's PSH_SCOPE_FILE still applies alongside the program's.
        scope_files: tuple[str, ...] = ()
        program_scope_file = (context.program or {}).get("scope_file")
        if program_scope_file:
            scope_files = (str(program_scope_file),)

        # Run-scoped artifacts, and the seed records read from *this run's* names
        # stage rather than whatever the fixed folder last held.
        scoped: dict[str, Any] = {}
        base = context.artifact_base("port_service_host")
        if base is not None:
            scoped["output_dir"] = base / "output"
        names = context.artifact_base("subdomain_domain_wildcards")
        if names is not None:
            records = names / "active" / "output" / "records.jsonl"
            if records.is_file():
                scoped["records_file"] = records
        summary = run_port_service_host_stage(
            target=context.target, scope_files=scope_files, **scoped
        )
        return {
            "ok": bool(getattr(summary, "ok", True)),
            "counts": dict(getattr(summary, "counts", {}) or {}),
            "seconds": float(getattr(summary, "seconds", 0.0)),
        }


PIPELINE = PortsPipeline()
