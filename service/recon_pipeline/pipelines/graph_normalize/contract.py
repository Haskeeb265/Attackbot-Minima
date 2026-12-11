"""Pipeline contract module — the only registration point for this pipeline.

Unlike the sibling pipelines this one has genuinely separable stages, so each
declared stage does one thing and keeps its output for the next: ``collect``
reads the artifacts, ``merge`` builds the model, ``emit`` writes it.  Asking for
a later stage on its own runs the earlier ones first (and says so in its
``note``), so ``-s emit`` is never a half-run.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from service.recon_pipeline.platform.contract import BasePipeline, Manifest, RunContext, Stage

MANIFEST = Manifest(
    name="graph_normalize",
    title="Graph normalization — four pipelines' artifacts → one node/edge model",
    asset_types=("Correlation",),
    description=(
        "Reads the sibling pipelines' artifacts (files only) and normalises every "
        "row into one model of typed nodes and edges, each carrying its "
        "provenance, its trust class and (when a scope engine is present) its "
        "scope verdict. Emits files only — no graph writes, because the schema is "
        "not final."
    ),
    provides=(
        "Domain",
        "Subdomain",
        "Wildcard",
        "IP",
        "Service",
        "URL",
        "Parameter",
        "ASN",
        "CIDR",
        "Organization",
    ),
    consumes=(
        "subdomain_domain_wildcards",
        "port_service_host",
        "url_endpoint",
        "asn_cidr",
        "cloud_resource",
    ),
    stages=(
        Stage("collect", "read every configured sibling artifact"),
        Stage("merge", "normalise rows into nodes and edges, annotate scope"),
        Stage(
            "emit",
            "write nodes.jsonl / edges.jsonl / vocabulary.json / scoring.json / "
            "graph_state.json / report.json",
        ),
        Stage(
            "publish",
            "feed the settled model through the platform's graph sink "
            "(context.graph) — journaled per write while no database is wired",
        ),
    ),
    passive_only=True,
    #: A model reader: it consumes the frontier, it does not feed one.  Its own
    #: front-matter is the node set, which the convergence driver does not need to
    #: look at — the collectors' artifacts say the same thing more cheaply.
    frontier_artifacts=(),
    #: Rebuilt every round, always: the whole point of the handoff document is to
    #: describe the surface *as it ended up*, not as it looked after round 1.  It is
    #: pure file reading over artifacts, measured at 0.5–0.8 s.
    repeat_stages=("collect", "merge", "emit", "publish"),
    #: Rebuilt whenever *anything* new appeared.  When nothing did, the last round's
    #: document already describes the current surface and re-emitting it would be
    #: churn, so the loop skips this too.
    repeat_on=("host", "ip", "url", "net"),
)


class GraphNormalizePipeline(BasePipeline):
    """Stage-wise adapter over :mod:`~.main`'s pure functions."""

    def __init__(self) -> None:
        self._facts: list[Any] | None = None
        self._result: Any = None

    def reset(self) -> None:
        """Re-collect from scratch, so a convergence round rebuilds the model.

        ``collect``/``merge``/``emit`` share one pass's intermediate state; kept
        across rounds it would re-emit round 1's model while the round's fresh
        artifacts sat unread — the handoff document would describe a surface that
        no longer exists.
        """
        self._facts = None
        self._result = None

    # ------------------------------------------------------------------ #

    def run(self, stage: str, context: RunContext) -> dict[str, Any]:
        if stage == "collect":
            return self._collect(context)
        if stage == "merge":
            prelude = self._collect(context) if self._facts is None else {}
            return {**self._merge(context), **prelude}
        if stage == "emit":
            earlier: dict[str, Any] = {}
            if self._facts is None:
                earlier = self._collect(context)
            if self._result is None:
                earlier = {**earlier, **self._merge(context)}
            return {**earlier, **self._emit(context)}
        if stage == "publish":
            prior: dict[str, Any] = {}
            if self._facts is None:
                prior = self._collect(context)
            if self._result is None:
                prior = {**prior, **self._merge(context)}
            return {**prior, **self._publish(context)}
        raise ValueError(
            f"graph_normalize has no stage {stage!r}; declared: collect, merge, emit, publish"
        )

    # ------------------------------------------------------------------ #

    def _collect(self, context: RunContext) -> dict[str, Any]:
        from .main import collect

        self._facts = collect(**self._dir_options(context.options))
        rows = sum(source.rows_read for source in self._facts)
        missing = sum(1 for source in self._facts for _ in source.missing)
        return {
            "ok": True,
            "counts": {
                "sources": len(self._facts),
                "rows_read": rows,
                "artifacts_missing": missing,
            },
        }

    def _merge(self, context: RunContext) -> dict[str, Any]:
        from . import merge as merge_mod

        assert self._facts is not None  # _collect ran immediately before
        self._result = merge_mod.build_model(
            self._facts, target=context.target, scope=context.scope
        )
        model = self._result.model
        stats = self._result.score_stats
        return {
            "ok": True,
            "counts": {
                "nodes": len(model.nodes),
                "edges": len(model.edges),
                "scope_annotated": self._result.scope_applied,
                "unlinked_parameters": len(self._result.unlinked),
                "nodes_scored": getattr(stats, "scored", 0),
                "core_band": getattr(stats, "by_band", {}).get("core", 0),
            },
        }

    def _emit(self, context: RunContext) -> dict[str, Any]:
        from . import main, settings

        assert self._result is not None  # _merge ran immediately before
        output_dir = Path(context.options.get("output_dir") or settings.OUTPUT_DIR)

        # One report shape *and one writer* for both entry points: the standalone
        # run and this contract build the report with the same function and write
        # the same artifact set with the same function, so neither can drift into
        # producing a partial output directory.
        report = main.build_report(
            context.target,
            facts=self._facts or [],
            result=self._result,
            max_orphans=settings.MAX_ORPHANS,
        )
        outputs = main.write_outputs(output_dir, self._result.model, report)
        return {
            "ok": report.ok,
            "counts": {
                "nodes": len(self._result.model.nodes),
                "edges": len(self._result.model.edges),
                "orphan_nodes": report.counts.get("orphan_nodes"),
                "scope_annotated": report.counts.get("scope_annotated"),
            },
            "outputs": outputs,
            "notes": report.notes,
        }


    def _publish(self, context: RunContext) -> dict[str, Any]:
        """Offer every node and edge to ``context.graph`` — the consumer seam.

        The sink is the platform's, not this pipeline's: when it is absent
        (standalone run) publishing is skipped with a note, never an error. Each
        write is one call — identity pair plus payload — and the sink decides
        what a write means (today: journal it; tomorrow: merge it into a
        database). This stage never needs re-running between two emitters of the
        same model, so its report counts what it offered, honestly.
        """
        assert self._result is not None  # _merge ran immediately before
        sink = context.graph
        if sink is None:
            return {
                "ok": True,
                "counts": {"graph_offered": 0},
                "notes": ["publish: no graph sink in this run context — skipped"],
            }
        model = self._result.model
        offered = 0
        for node in model.sorted_nodes():
            sink.write(node.kind, node.identity, node.to_dict(), source="graph_normalize:model")
            offered += 1
        for edge in model.sorted_edges():
            sink.write(
                edge.type,
                f"{edge.source_id}->{edge.target_id}",
                edge.to_dict(),
                source="graph_normalize:model",
            )
            offered += 1
        health = getattr(sink, "health", None)
        return {
            "ok": True,
            "counts": {
                "graph_offered": offered,
                "graph_available": bool(getattr(sink, "available", False)),
                "graph_journaled": getattr(health, "journaled", 0),
            },
            "notes": [
                f"publish: {offered} write(s) offered to the graph sink"
                + (
                    f" ({getattr(health, 'reason', '')})" if health else ""
                ),
            ],
        }

    @staticmethod
    def _dir_options(options: dict[str, str]) -> dict[str, Any]:
        """Let ``--set <stream>_dir=…`` point the readers at another checkout."""
        mapping = {
            "names": "names_dir",
            "ports": "ports_dir",
            "urls": "urls_dir",
            "networks": "networks_dir",
        }
        resolved: dict[str, Path] = {}
        for key, argument in mapping.items():
            value = options.get(f"{key}_dir")
            if value:
                resolved[argument] = Path(value)
        return resolved


PIPELINE = GraphNormalizePipeline()
