"""Pipeline contract module — the only registration point for this pipeline."""

from __future__ import annotations

from typing import Any

from service.recon_pipeline.platform.contract import BasePipeline, Manifest, RunContext, Stage

MANIFEST = Manifest(
    name="url_endpoint",
    title="URLs/endpoints pipeline — what was exposed over HTTP",
    asset_types=("URL", "Endpoint", "Parameter", "JavaScript"),
    description=(
        "Historical-URL harvest (Wayback, Common Crawl, urlscan, gau) into a "
        "canonical union, then endpoint/parameter/JS/finding extraction, then the "
        "two surface-widening fetches — the JS-bundle crawl (S24) and the "
        "form/body-parameter crawl — then a policy-gated live HTTP validation of "
        "the candidates that deserve it. The first two stages read other people's "
        "archives; jscrawl, forms and validate send packets, each through the "
        "run's stealth session and only to in-scope hosts."
    ),
    provides=("URL", "Endpoint", "Parameter"),
    consumes=("subdomain_domain_wildcards",),
    stages=(
        Stage("passive", "keyless archives + gau -> canonical URL union"),
        Stage("extract", "URLs -> endpoints, parameters, JS, source maps, findings"),
        Stage(
            "jscrawl",
            "S24: fetch in-scope JS bundles -> API surface and parameter observations",
        ),
        Stage(
            "forms",
            "fetch in-scope pages -> form/body parameter observations",
        ),
        Stage(
            "validate",
            "policy-gated live HTTP check of URL candidates -> url_validation.jsonl",
        ),
    ),
    # Jscrawl, forms and validate all send real requests, so this is an active
    # pipeline.  Saying so here is what makes the platform's safety checks and
    # the report honest.  Operators who want the passive-only behaviour set
    # URL_JSCRAWL=off / URL_FORMS=off / URL_VALIDATE=off (or ask for stages
    # ``passive,extract``), and each stage records that it was switched off.
    passive_only=False,
    #: The URLs, endpoints and JS bundles this pipeline found — what the cloud
    #: pipeline harvests bucket names out of, and what the model counts as surface.
    frontier_artifacts=(
        "passive/output/urls.txt",
        "output/endpoints.txt",
        "output/javascript.txt",
        "output/hosts.txt",
    ),
    #: Empty on purpose, and worth stating: every source is queried **per domain**
    #: (Wayback's ``matchType=domain``, Common Crawl's per-domain index, urlscan,
    #: ``gau``), so a second pass asks the same question of the same archive and
    #: gets the same union — the cost of the URL stage is real (94–393 s measured)
    #: and the answer cannot change.  The JS crawl and form crawl read the URLs
    #: that union produced, so they inherit the same property: no new union, no
    #: new input.  Declaring nothing is what makes that a decision rather than a
    #: default.
    repeat_stages=(),
    #: httpx lives in the ports stage's image; without it validation falls back to
    #: the native validator, which measures URLs correctly but with a Python TLS
    #: fingerprint and no browser-grade crawls.  A degradation, never a block —
    #: and one the report and every record's ``validation_tool`` name.
    optional=("docker:port_service_host_image",),
)


class UrlEndpointPipeline(BasePipeline):
    def run(self, stage: str, context: RunContext) -> dict[str, Any]:
        from .main import _default_js_fetcher, run_pipeline

        # The platform's own services are handed to the active stage rather than
        # rebuilt inside it: the scope engine is the run's declared scope (not a
        # fresh ``from_domain``), and the dispatcher is the run's gate, so the URL
        # validation stage is budgeted and audited exactly like every other active
        # step in the engagement.  The JS and form crawls fetch through the same
        # stealth session, so their pacing, identity and quarantine are the run's
        # — not a second, unshaped request path.
        fetcher = _default_js_fetcher(context.stealth)
        # Run-scoped artifacts: inside a platform run every artifact lands under
        # ``<run-dir>/artifacts/url_endpoint/…``, so a second run cannot overwrite
        # the first.  Outside one (direct module invocation, tests) the arguments
        # are omitted and the pipeline keeps its fixed folder.
        base = context.artifact_base("url_endpoint")
        scoped = (
            {
                "output_dir": base / "output",
                "passive_output_dir": base / "passive" / "output",
            }
            if base is not None
            else {}
        )
        summary = run_pipeline(
            context.target,
            stages=[stage],
            scope=context.scope,
            validation_dispatcher=context.dispatcher,
            validation_session=context.stealth,
            js_fetcher=fetcher,
            forms_fetcher=fetcher,
            **scoped,
        )
        return {
            "ok": bool(summary.ok),
            "counts": dict(summary.counts),
            "seconds": summary.seconds,
            "outputs": {k: str(v) for k, v in summary.outputs.items()},
        }


PIPELINE = UrlEndpointPipeline()
