"""apkscan command line interface."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import click

from . import __version__
from .config import (
    INDEX_MODES,
    Config,
    find_registry_dir,
)
from .logging_util import configure, get_logger
from .p1_extract.extract import (
    ScanError,
    extract_apk,
    load_dex_only,
    load_extra_dex,
    write_extraction_report,
)
from .p2_disasm.disasm import Disassembly
from .p4_mapping.mapping import map_hits
from .p5_manifest.consistency import (
    check_declared_unverified_consistency,
    completeness,
    compute_consistency,
    declared_unverified,
)
from .p1_extract.native import find_packers
from .p1_extract.static_unpack import decrypt_payload
from .p5_manifest.manifest import (
    component_package_prefixes,
    declared_class_names,
    parse_manifest,
    read_package,
)
from .p5_manifest.roles import app_role_hints
from .p5_manifest.signals import evaluate_signals
from .p6_indicators.indicators import evaluate_indicators
from .p7_args.args import analyze_arguments
from .p7_args.droppers import analyze_behaviors, dropper_verdict
from .p7_intent.intent import analyze_intent
from .p7_uri.uri import analyze_provider_access
from .p8_primitives.primitives import evaluate_primitives
from .p11_reach.reach import analyze_reachability, annotate_hits
from .p12_dynamic.dynamic import (
    api_kind_map,
    detect_dynamic_loading,
    incomplete_reasons,
)
from .p9_engine.engine import Engine
from .p10_report.report import build_report, write_reports
from .p3_apimatch.matcher import OriginClassifier
from .registry.api_index import ApiIndex
from .registry.feature_index import FeatureIndex
from .registry.loader import load_registries
from .registry.validator import dump_issues, validate

log = get_logger(__name__)


def _pipelines(
    extracted,
    outdir: Path,
    config: Config,
    registries_dir: Path,
    json_only: bool,
    parent_sha256: str = "",
    depth: int = 0,
) -> int:
    registries = load_registries(registries_dir)
    # Provider and intent sinks are matched like API signatures (same origin,
    # contract and reachability annotation); phase 7b/7c add the argument
    # resolution on top of the resulting hit.
    api_index = ApiIndex(
        [
            *registries.api_entries,
            *registries.sink_entries,
            *registries.intent_sink_entries,
        ]
    )
    feature_index = FeatureIndex(registries)
    issues = validate(registries, feature_index)
    # B4: only write the issues file when there is something to say; the
    # summary always goes into report.json.
    if issues:
        dump_issues(
            outdir / "registry_issues.json",
            issues,
            {
                "api_registry_file": registries.api_registry_name,
                "feature_registry_file": registries.feature_registry_name,
                "api_registry": registries.api_meta.get("catalog_version", ""),
                "feature_registry": registries.meta.get("catalog_version", ""),
            },
        )
    registry_issue_summary = {
        "count": len(issues),
        "errors": sum(1 for issue in issues if issue.severity == "error"),
        "warnings": sum(1 for issue in issues if issue.severity == "warning"),
        "file": "registry_issues.json" if issues else "",
    }
    errors = [issue for issue in issues if issue.severity == "error"]
    click.echo(
        f"registry: {registries.api_registry_name}, {registries.feature_registry_name}"
    )
    click.echo(
        f"registry: {len(registries.api_entries)} APIs, "
        f"{len(registries.provider_sinks)} provider sinks, "
        f"{len(registries.intent_sinks)} intent sinks, "
        f"{len(registries.features)} features, "
        f"{len(registries.techniques)} techniques ({len(errors)} errors, {len(issues) - len(errors)} notes)"
    )

    package = read_package(extracted.manifest_xml)
    origin_prefixes = component_package_prefixes(extracted.manifest_xml)
    declared_names = declared_class_names(extracted.manifest_xml)
    click.echo("phase 2: disassembling and matching APIs")
    disasm = Disassembly(outdir, registries, api_index, config).run(
        extracted.dex_files, package, origin_prefixes, protected_classes=declared_names
    )
    if disasm.renamed_libraries:
        click.echo(
            "  renamed libraries: "
            + ", ".join(
                f"{finding.root}~{finding.family}" for finding in disasm.renamed_libraries
            )
        )
    click.echo(
        f"  {disasm.classes} classes, {disasm.methods} methods, "
        f"{disasm.instructions} instructions, {disasm.hits} API hits"
    )
    if disasm.errors:
        (outdir / "disasm_errors.json").write_text(
            json.dumps(disasm.errors, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    for dup in getattr(disasm, "duplicate_classes", []) or []:
        extracted.finding(
            "duplicate_class_across_dex",
            f"{dup['class']}: defined in {dup['first_source']} and {dup['duplicate_source']}",
            path=dup.get("duplicate_dex", ""),
            severity="info",
            first_source=dup.get("first_source", ""),
            duplicate_source=dup.get("duplicate_source", ""),
            duplicate_smali_file=dup.get("duplicate_smali_file", ""),
        )
    if getattr(disasm, "duplicate_classes", None):
        write_extraction_report(extracted, outdir)
    disasm_error_summary = {
        "count": len(disasm.errors),
        "error_limit_reached": disasm.error_limit_reached,
        "file": "disasm_errors.json" if disasm.errors else "",
    }

    click.echo("phase 3: manifest evidence")
    manifest = parse_manifest(extracted, registries, config)
    if manifest.available:
        manifest.write(outdir / "manifest_evidence.json")
        click.echo(
            f"  package {manifest.package or '?'}, {len(manifest.permissions)} permissions, "
            f"{len(manifest.components)} components"
        )
    else:
        click.echo(f"  manifest unavailable: {manifest.error}")
    if manifest.available:
        # Phase 1 predates the manifest; fill in the sample metadata it could
        # not know yet so extraction_report.json matches report.json.
        extracted.sample.package = manifest.package
        extracted.sample.version_name = manifest.version_name or None
        extracted.sample.version_code = manifest.version_code or None
        extracted.sample.min_sdk = manifest.min_sdk or None
        extracted.sample.target_sdk = manifest.target_sdk or None
        write_extraction_report(extracted, outdir)

    # CHANGE 4/5/6: manifest-versus-DEX consistency, completeness and overlay
    # signals.  None of these changes a technique status.
    consistency = compute_consistency(manifest, disasm.class_names)
    verdict, verdict_reasons = completeness(
        consistency, extracted.findings, analyst_supplied=bool(extracted.extra_dex)
    )
    packer_findings = find_packers(
        extracted.native_libraries,
        [str(asset.get("path") or "") for asset in extracted.assets],
        registries.packer_fingerprints,
    )
    if packer_findings and any(
        library.is_jni for library in extracted.native_libraries
    ):
        verdict_reasons.append("native shell with JNI exports detected")
    encrypted_payloads = [
        row
        for row in extracted.payload_inventory
        if row.get("outcome") == "encrypted_or_unknown"
    ]
    if packer_findings and encrypted_payloads:
        verdict_reasons.append(
            "an encrypted payload and a native loader are present; the declared "
            "components probably live in the encrypted payload"
        )
    native_assets = any(
        library.source == "asset" for library in extracted.native_libraries
    )
    signals = evaluate_signals(
        registries.manifest_signals,
        manifest,
        class_names=disasm.class_names,
        library_prefixes=registries.library_prefixes,
        native_assets=native_assets,
    )
    click.echo(
        f"  consistency: {len(consistency.present)}/{len(consistency.declared)} declared "
        f"classes present, analysis completeness={verdict}, {len(signals)} manifest signal(s)"
    )

    # FIX 1 + phase 3.5: one classifier for indicators and reachability, with
    # the renamed-library roots and method signatures found in phase 2.
    origins = OriginClassifier(
        registries,
        package,
        origin_prefixes,
        disasm.renamed_prefixes,
        structural_ancestors=registries.structural_ancestors,
        hierarchy=disasm.hierarchy,
        class_signatures=disasm.class_signatures,
        library_method_signatures=registries.library_method_signatures,
        declared_classes={
            "L" + name.replace(".", "/") + ";" for name in declared_names
        },
        class_strings=disasm.class_strings,
        library_characteristic_strings=(
            registries.library_characteristic_strings
        ),
    )
    # Dynamic code loading is detected in both modes: it needs no graph and
    # decides whether an unseen entry point could reach "dead" code.
    dynamic = detect_dynamic_loading(
        disasm.dynamic_calls, origins, api_kind_map(registries.api_entries)
    )
    live_native_loader = bool(packer_findings) and any(
        library.is_jni for library in extracted.native_libraries
    )

    def _incompleteness() -> str:
        return "; ".join(
            incomplete_reasons(
                dynamic,
                encrypted_payloads=bool(encrypted_payloads),
                native_loader=live_native_loader,
                declared_components_missing=len(consistency.missing),
            )
        )

    # --call-graph is the only way phase 3.5 runs.  --no-reachability stays a
    # deprecated alias: in normal mode it has nothing to disable.
    use_graph = config.call_graph and not config.no_reachability
    if config.no_reachability:
        click.echo("  note: --no-reachability is deprecated; unreachable analysis is opt-in")
    reach = None
    reach_counts = {
        "reachable": 0,
        "library_driven": 0,
        "unreachable": 0,
        "unknown": 0,
    }
    if use_graph:
        click.echo("phase 4: call graph and reachability")
        declared_descriptors = [
            "L" + name.replace(".", "/") + ";" for name in declared_names
        ]
        # A4 pipeline order: provisional graph -> annotate dynamic sites ->
        # recompute completeness -> finalize reachability.  A loader call is a
        # real loader only when app code can reach it (B2/B3).
        provisional = analyze_reachability(
            method_nodes=disasm.method_nodes,
            edges=disasm.edges,
            reflection_strings=disasm.reflection_strings,
            hierarchy=disasm.hierarchy,
            origins=origins,
            manifest=manifest,
            declared_descriptors=declared_descriptors,
            config=config,
            incomplete_reason="",
        )
        dynamic.annotate(provisional)
        reach_incomplete = _incompleteness()
        reach = analyze_reachability(
            method_nodes=disasm.method_nodes,
            edges=disasm.edges,
            reflection_strings=disasm.reflection_strings,
            hierarchy=disasm.hierarchy,
            origins=origins,
            manifest=manifest,
            declared_descriptors=declared_descriptors,
            config=config,
            incomplete_reason=reach_incomplete,
        )
        reach_counts = annotate_hits(disasm.hits_path, reach)
        dynamic.annotate(reach)
        if config.debug:
            (outdir / "reachability.json").write_text(
                json.dumps(reach.to_json(), indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
        click.echo(
            f"  {len(reach.entries)} entry points, {len(reach.reached)} reachable "
            f"methods; hits app_reachable={reach_counts['reachable']}, "
            f"library_driven={reach_counts['library_driven']}, "
            f"unreachable={reach_counts['unreachable']}, "
            f"unknown={reach_counts['unknown']}"
        )
        if reach.incomplete:
            click.echo(f"  reachability incomplete: {reach.incomplete_reason}")
    else:
        # A loader call cannot be decided without a graph: presence is reported,
        # reachability is not_evaluated, and no incompleteness is claimed.
        click.echo("phase 4: reachability not analysed (pass --call-graph to enable)")
    if (
        dynamic.present
        or dynamic.library_call_sites
        or dynamic.call_sites
        or dynamic.reflection_sites
        or dynamic.ordinary_native_loading
    ):
        click.echo(f"  dynamic code loading: {dynamic.summary()}")

    click.echo("phase 5: mapping APIs onto techniques")
    mapping = map_hits(disasm.hits_path, registries, feature_index, config)
    mapping.write(outdir / "preliminary_features.json")
    click.echo(f"  {mapping.mapped_hits}/{mapping.total_hits} hits mapped to techniques")

    click.echo("phase 6: string indicators")
    # E: a declared accessibility service only counts when its class is app
    # code and really extends AccessibilityService; the engine gates the
    # accessibility techniques on this annotation.
    for service in manifest.accessibility_services:
        descriptor = "L" + str(service.get("name") or "").replace(".", "/") + ";"
        service["app_origin"] = origins.classify(descriptor) == "app"
        service["extends_accessibility_service"] = (
            "Landroid/accessibilityservice/AccessibilityService;"
            in disasm.hierarchy.ancestors(descriptor)
        )
    indicators = evaluate_indicators(
        disasm.strings_path, registries, origins, extracted, config
    )
    indicators.write(outdir / "indicators.json")
    click.echo(f"  {len(indicators.hits)} indicator hits")

    click.echo("phase 7: argument analysis")
    launchers = [
        component["name"]
        for component in manifest.components
        if component["type"] in ("activity", "activity-alias")
        and "android.intent.action.MAIN" in component["actions"]
    ]
    arguments = analyze_arguments(
        mapping, extracted, registries, package, launchers, config
    )
    arguments.write(outdir / "arg_results.json")
    click.echo(
        f"  {arguments.resolved} resolved, {arguments.partial} partial, "
        f"{arguments.unresolved} unresolved"
    )

    click.echo("phase 7b: content-provider URI resolution")
    provider_access = analyze_provider_access(
        disasm.hits_path, extracted, registries, config
    )
    provider_access.write(outdir / "provider_access.json")
    click.echo("  " + provider_access.summary())

    click.echo("phase 7c: intent destination resolution")
    intent_result = analyze_intent(
        disasm.hits_path,
        extracted,
        registries,
        config,
        package=package,
        own_components=declared_names,
    )
    intent_result.write(outdir / "intent_findings.json")
    click.echo("  " + intent_result.summary())

    click.echo("phase 8: shared primitives")
    primitives = evaluate_primitives(disasm.hits_path, registries, manifest)
    primitives.write(outdir / "primitives.json")
    click.echo(
        "  " + ", ".join(
            f"{key}={value['status']}" for key, value in primitives.primitives.items()
        )
    )

    # FIX 6: report-only dropper/decryptor/installer locator.  It never changes
    # a technique status; the trace was recorded during disassembly.
    behaviors = analyze_behaviors(
        disasm.behavior_tracer, extracted, manifest, config
    )
    dropper = dropper_verdict(behaviors, verdict, extracted)
    behavior_json = behaviors.to_json()
    if not behaviors.empty:
        click.echo(
            "  behaviour locator: "
            f"{len(behaviors.payload_decryption)} decrypt chain(s), "
            f"{len(behaviors.installer_session)} installer chain(s), "
            f"{len(behaviors.component_toggle)} component toggle(s), "
            f"verdict={dropper}"
        )

    click.echo("phase 9: rule engine")
    engine = Engine(
        registries,
        feature_index,
        mapping,
        manifest,
        indicators,
        primitives,
        arguments,
        config,
        payload_unresolved=bool(encrypted_payloads) and verdict != "complete",
        reachability=reach,
        provider_access=provider_access,
        intent_result=intent_result,
    )
    features, techniques = engine.run()
    consistency_problems = check_declared_unverified_consistency(techniques, manifest)
    if consistency_problems:
        # E3: a hostile or unusual manifest must never abort the analysis.
        # Record the inconsistency as an analysis limitation instead.
        for problem in consistency_problems:
            verdict_reasons.append(
                "declared_unverified consistency limitation: " + problem
            )
        click.echo(
            "  limitation: " + "; ".join(consistency_problems)
        )
    detected = [feature for feature in features if feature.status == "detected"]
    click.echo(f"  {len(detected)} detected features of {len(features)}")

    click.echo("phase 10: reports")
    coverage = _coverage(extracted, manifest, disasm, reach, verdict)
    report = build_report(
        extracted,
        manifest,
        disasm,
        mapping,
        indicators,
        arguments,
        primitives,
        features,
        techniques,
        issues,
        registries,
        config,
        consistency=consistency,
        manifest_signals=signals,
        intent_result=intent_result,
        analysis_completeness=verdict,
        completeness_reasons=verdict_reasons,
        declared_unverified=declared_unverified(techniques, manifest),
        app_role_hints=app_role_hints(manifest),
        renamed_libraries=[finding.to_json() for finding in disasm.renamed_libraries],
        native_libraries=[library.to_json() for library in extracted.native_libraries],
        packer_findings=packer_findings,
        payload_inventory=extracted.payload_inventory,
        behavior_findings=behavior_json,
        dropper_verdict=dropper,
        parent_sha256=parent_sha256,
        reachability=reach,
        dynamic_loading=dynamic,
        coverage=coverage,
        registry_issue_summary=registry_issue_summary,
        disasm_error_summary=disasm_error_summary,
    )
    write_reports(
        outdir,
        report,
        disasm,
        config,
        json_only=json_only,
        intent_findings=[finding.model_dump() for finding in intent_result.findings],
        payload_blobs=extracted.payload_blobs,
    )
    if config.try_static_decrypt and not behaviors.empty:
        children =     _static_decrypt(
            extracted,
            behaviors,
            outdir,
            config,
            registries_dir,
            json_only,
            depth,
            report,
        )
        # Rewrite even when nothing decrypted: the failure entries and the
        # extraction finding are part of the report.
        report.children = children
        write_reports(
        outdir,
        report,
        disasm,
        config,
        json_only=json_only,
        intent_findings=[finding.model_dump() for finding in intent_result.findings],
        payload_blobs=extracted.payload_blobs,
    )
    _prune_debug_outputs(outdir, config)
    click.echo(f"report: {outdir / 'report.json'}")
    if not json_only:
        click.echo(f"html:   {outdir / 'report.html'}")
    if detected:
        click.echo("detected: " + ", ".join(sorted(feature.feature_id for feature in detected)))
    return 0


def _coverage(extracted, manifest, disasm, reach, verdict: str) -> dict:
    """A6: one coverage record per analysis layer, separate from reachability."""
    inventory = extracted.payload_inventory
    outcomes = {row.get("outcome") for row in inventory}
    return {
        "analysis": verdict,
        "extraction": {
            "status": "partial" if extracted.findings else "complete",
            "entries": extracted.entry_count,
            "findings": len(extracted.findings),
        },
        "manifest": {
            "status": "available" if manifest.available else "unavailable",
            "reason": manifest.error or "",
        },
        "dex": {
            "status": "partial" if disasm.errors else "complete",
            "files": len(extracted.dex_files),
            "classes": disasm.classes,
            "methods": disasm.methods,
            "errors": len(disasm.errors),
            "error_limit_reached": disasm.error_limit_reached,
        },
        "native": {
            "status": "analysed",
            "libraries": len(extracted.native_libraries),
        },
        "payloads": {
            "status": "partial" if "encrypted_or_unknown" in outcomes else "complete",
            "total": len(inventory),
            "encrypted_or_unknown": sum(
                1 for row in inventory if row.get("outcome") == "encrypted_or_unknown"
            ),
        },
        "graph": (
            {
                "status": "incomplete" if reach.incomplete else "analysed",
                "nodes": len(reach.graph_nodes),
                "reason": reach.incomplete_reason,
            }
            if reach is not None and reach.enabled
            else {"status": "not_analysed", "reason": "--call-graph not passed"}
        ),
        "runtime_execution": "not_evaluated",
    }


#: Per-phase working files that are internal unless ``--debug`` (B4).
_DEBUG_ONLY = (
    "evaluation.json",
    "preliminary_features.json",
    "provider_access.json",
    "api_matches.jsonl",
    "api_matches.json",
    "arg_results.json",
    "indicators.json",
    "primitives.json",
    "manifest_evidence.json",
    "reachability.json",
    "disassembly_index.jsonl",
    "strings.jsonl",
    "extraction_report.json",
)


def _prune_debug_outputs(outdir: Path, config: Config) -> None:
    """Keep the default output small; everything else is behind --debug."""
    if config.debug:
        return
    for name in _DEBUG_ONLY:
        path = outdir / name
        try:
            if path.is_file():
                path.unlink()
        except OSError:  # pragma: no cover - read-only output dir
            pass


def _static_decrypt(
    extracted,
    behaviors,
    outdir: Path,
    config: Config,
    registries_dir: Path,
    json_only: bool,
    depth: int,
    report,
) -> list[dict]:
    """FIX 7: decrypt literal-key payloads and analyze them as child samples.

    Opt-in (``--try-static-decrypt``), bounded to a recursion depth of two and
    64 MB per payload.  Only validated DEX/ZIP payloads get a child report; a
    validated ELF is linked without running the DEX pipeline on it.
    """
    entries = report.behavior_findings.setdefault("static_decrypt", [])
    children: list[dict] = []
    apk_path = Path(extracted.sample.path)
    for finding in behaviors.payload_decryption:
        if depth >= 2:
            entry = dict(finding.to_json())
            entry.update(
                {
                    "status": "static_decrypt_failed",
                    "reason": "maximum recursion depth (2) reached",
                }
            )
            entries.append(entry)
            continue
        outcome = decrypt_payload(finding, apk_path, outdir, config)
        entries.append(outcome.to_json())
        if not outcome.ok or outcome.path is None:
            extracted.finding(
                "static_decrypt_failed",
                f"{finding.asset or finding.class_name}: {outcome.reason}",
                path=finding.asset,
                severity="info",
                reason=outcome.reason,
            )
            continue
        child = {
            "sha256": outcome.sha256,
            "kind": outcome.magic,
            "asset": finding.asset,
            "path": str(outcome.path),
            "report": "",
        }
        if outcome.magic == "elf":
            # A native payload has no DEX pipeline; link it without analysis.
            children.append(child)
            continue
        child_dir = outdir / "child" / outcome.sha256
        try:
            child_dir.mkdir(parents=True, exist_ok=True)
            if outcome.magic == "zip":
                child_extracted = extract_apk(outcome.path, child_dir, config)
            else:
                child_extracted = load_dex_only(outcome.path, child_dir, config)
            _pipelines(
                child_extracted,
                child_dir,
                config,
                registries_dir,
                json_only,
                parent_sha256=extracted.sample.sha256,
                depth=depth + 1,
            )
            child["report"] = str(child_dir / "report.json")
        except ScanError as exc:
            extracted.finding(
                "static_decrypt_failed",
                f"{finding.asset}: child analysis failed: {exc}",
                path=finding.asset,
                severity="info",
                reason=str(exc),
            )
            continue
        children.append(child)
    write_extraction_report(extracted, outdir)
    report.extraction["findings"] = [
        item.model_dump() for item in extracted.findings
    ]
    return children


def _sample_outdir(outdir: Path, sha256: str) -> Path:
    """Pick a sample output directory, honoring the Windows path budget."""
    outdir = Path(outdir)
    try:
        resolved = outdir.resolve()
    except OSError:
        resolved = outdir
    if sys.platform.startswith("win") and len(str(resolved)) + 150 >= 255:
        click.echo(
            f"apkscan: warning: output directory is too deep for Windows "
            f"({len(str(resolved))} chars); using a shorter work dir name.",
            err=True,
        )
        return outdir / sha256[:12]
    return outdir / sha256


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="apkscan")
@click.option("--verbose", is_flag=True, help="Debug logging.")
def main(verbose: bool) -> None:
    """Static Android APK capability analyzer (never executes the sample)."""
    configure(verbose)


@main.command()
@click.argument("apk", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("-o", "--outdir", required=True, type=click.Path(path_type=Path))
@click.option("--no-manifest", is_flag=True, help="Skip manifest analysis.")
@click.option(
    "--call-graph",
    is_flag=True,
    help=(
        "Opt in to the call graph and entry-point reachability (default: off). "
        "Without it every DEX is scanned and matched exactly as before, and no "
        "reachability is computed or reported."
    ),
)
@click.option(
    "--no-reachability",
    is_flag=True,
    help="Deprecated: reachability is opt-in via --call-graph.",
)
@click.option(
    "--debug",
    is_flag=True,
    help="Write debug artefacts (reachability.json with --call-graph).",
)
@click.option("--max-class-errors", type=int, default=50, show_default=True)
@click.option("--json-only", is_flag=True, help="Skip HTML and the smali viewer.")
@click.option(
    "--payload-save-max-bytes",
    type=int,
    default=20 * 1024 * 1024,
    show_default=True,
    help="Save a raw payload blob only when it is at most this many bytes.",
)
@click.option(
    "--payload-save-total-bytes",
    type=int,
    default=200 * 1024 * 1024,
    show_default=True,
    help="Stop saving raw payload blobs after this many bytes in total.",
)
@click.option("--full", "full_report", is_flag=True, help="Report every technique.")
@click.option(
    "--index-mode",
    type=click.Choice(INDEX_MODES),
    default="hits-only",
    show_default=True,
    help="Disassembly index granularity: full, or only instructions with hits.",
)
@click.option(
    "--extra-dex",
    multiple=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Add an analyst-supplied unpacked DEX to the analysis (repeatable).",
)
@click.option("--registry-dir", type=click.Path(path_type=Path), default=None)
@click.option(
    "--try-static-decrypt",
    is_flag=True,
    help=(
        "Experimental: decrypt a literal-key payload found by the dropper "
        "locator and analyze the validated result as a child sample."
    ),
)
@click.option("--verbose", is_flag=True, help="Debug logging.")
def analyze(apk, outdir, no_manifest, call_graph, no_reachability, debug, max_class_errors, json_only, full_report, index_mode, registry_dir, extra_dex, try_static_decrypt, payload_save_max_bytes, payload_save_total_bytes, verbose):
    """Analyze an APK and write per-sample output under OUTDIR/<sha256>/."""
    configure(verbose)
    config = Config.from_cli(
        no_manifest=no_manifest,
        call_graph=call_graph,
        no_reachability=no_reachability,
        debug=debug,
        max_class_errors=max_class_errors,
        full_report=full_report,
        verbose=verbose,
        index_mode=index_mode,
        payload_save_max_bytes=payload_save_max_bytes,
        payload_save_total_bytes=payload_save_total_bytes,
    )
    config.try_static_decrypt = bool(try_static_decrypt)
    from .p1_extract.extract import hashes

    try:
        sha256, _, _ = hashes(apk.read_bytes())
        directory = _sample_outdir(outdir, sha256)
        directory.mkdir(parents=True, exist_ok=True)
        extracted = extract_apk(apk, directory, config)
        load_extra_dex(list(extra_dex), extracted, directory, config)
        raise SystemExit(
            _pipelines(
                extracted,
                directory,
                config,
                find_registry_dir(registry_dir),
                json_only,
            )
            or 0
        )
    except ScanError as exc:
        click.echo(f"apkscan: error: {exc}", err=True)
        sys.exit(2)
    except FileNotFoundError as exc:
        click.echo(f"apkscan: error: {exc}", err=True)
        sys.exit(2)


@main.command("analyze-dex")
@click.argument("dex", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("-o", "--outdir", required=True, type=click.Path(path_type=Path))
@click.option("--json-only", is_flag=True)
@click.option("--full", "full_report", is_flag=True)
@click.option(
    "--call-graph",
    is_flag=True,
    help="Opt in to the call graph and entry-point reachability.",
)
@click.option(
    "--no-reachability",
    is_flag=True,
    help="Deprecated: reachability is opt-in via --call-graph.",
)
@click.option(
    "--debug",
    is_flag=True,
    help="Write debug artefacts (reachability.json with --call-graph).",
)
@click.option(
    "--index-mode",
    type=click.Choice(INDEX_MODES),
    default="hits-only",
    show_default=True,
)
@click.option("--registry-dir", type=click.Path(path_type=Path), default=None)
@click.option("--verbose", is_flag=True)
def analyze_dex(dex, outdir, json_only, full_report, call_graph, no_reachability, debug, index_mode, registry_dir, verbose):
    """Analyze a single DEX file (manifest-dependent techniques are not evaluated)."""
    configure(verbose)
    config = Config.from_cli(
        no_manifest=True,
        call_graph=call_graph,
        no_reachability=no_reachability,
        debug=debug,
        full_report=full_report,
        verbose=verbose,
        index_mode=index_mode,
    )
    from .p1_extract.extract import hashes

    try:
        sha256, _, _ = hashes(dex.read_bytes())
        directory = _sample_outdir(outdir, sha256)
        directory.mkdir(parents=True, exist_ok=True)
        extracted = load_dex_only(dex, directory, config)
    except ScanError as exc:
        click.echo(f"apkscan: error: {exc}", err=True)
        sys.exit(2)
    except FileNotFoundError as exc:
        click.echo(f"apkscan: error: {exc}", err=True)
        sys.exit(2)
    try:
        raise SystemExit(
            _pipelines(
                extracted,
                directory,
                config,
                find_registry_dir(registry_dir),
                json_only,
            )
            or 0
        )
    except FileNotFoundError as exc:
        click.echo(f"apkscan: error: {exc}", err=True)
        sys.exit(2)



if __name__ == "__main__":  # pragma: no cover
    main()
