"""apkscan command line interface."""
from __future__ import annotations

import sys
from pathlib import Path

import click

from . import __version__
from .config import INDEX_MODES, Config, find_registry_dir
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
from .p8_primitives.primitives import evaluate_primitives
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
) -> int:
    registries = load_registries(registries_dir)
    api_index = ApiIndex(registries.api_entries)
    feature_index = FeatureIndex(registries)
    issues = validate(registries, feature_index)
    dump_issues(
        outdir / "registry_issues.json",
        issues,
        {
            "api_registry": registries.api_meta.get("catalog_version", ""),
            "feature_registry": registries.meta.get("catalog_version", ""),
        },
    )
    errors = [issue for issue in issues if issue.severity == "error"]
    click.echo(
        f"registry: {len(registries.api_entries)} APIs, {len(registries.features)} features, "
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
    (outdir / "disasm_errors.json").write_text(
        __import__("json").dumps(disasm.errors, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    click.echo("phase 4: mapping APIs onto techniques")
    mapping = map_hits(disasm.hits_path, registries, feature_index, config)
    mapping.write(outdir / "preliminary_features.json")
    click.echo(f"  {mapping.mapped_hits}/{mapping.total_hits} hits mapped to techniques")

    click.echo("phase 5: manifest evidence")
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

    click.echo("phase 6: string indicators")
    origins = OriginClassifier(registries, package, origin_prefixes)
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

    click.echo("phase 8: shared primitives")
    primitives = evaluate_primitives(disasm.hits_path, registries, manifest)
    primitives.write(outdir / "primitives.json")
    click.echo(
        "  " + ", ".join(
            f"{key}={value['status']}" for key, value in primitives.primitives.items()
        )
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
    )
    features, techniques = engine.run()
    consistency_problems = check_declared_unverified_consistency(techniques, manifest)
    if consistency_problems:  # pragma: no cover - internal invariant
        raise RuntimeError("; ".join(consistency_problems))
    detected = [feature for feature in features if feature.status == "detected"]
    click.echo(f"  {len(detected)} detected features of {len(features)}")

    click.echo("phase 10: reports")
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
        analysis_completeness=verdict,
        completeness_reasons=verdict_reasons,
        declared_unverified=declared_unverified(techniques, manifest),
        app_role_hints=app_role_hints(manifest),
        renamed_libraries=[finding.to_json() for finding in disasm.renamed_libraries],
        native_libraries=[library.to_json() for library in extracted.native_libraries],
        packer_findings=packer_findings,
        payload_inventory=extracted.payload_inventory,
    )
    write_reports(outdir, report, disasm, config, json_only=json_only)
    click.echo(f"report: {outdir / 'report.json'}")
    if not json_only:
        click.echo(f"html:   {outdir / 'report.html'}")
    if detected:
        click.echo("detected: " + ", ".join(sorted(feature.feature_id for feature in detected)))
    return 0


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
@click.option("--max-class-errors", type=int, default=50, show_default=True)
@click.option("--json-only", is_flag=True, help="Skip HTML and the smali viewer.")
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
@click.option("--verbose", is_flag=True, help="Debug logging.")
def analyze(apk, outdir, no_manifest, max_class_errors, json_only, full_report, index_mode, registry_dir, extra_dex, verbose):
    """Analyze an APK and write per-sample output under OUTDIR/<sha256>/."""
    configure(verbose)
    config = Config.from_cli(
        no_manifest=no_manifest,
        max_class_errors=max_class_errors,
        full_report=full_report,
        verbose=verbose,
        index_mode=index_mode,
    )
    from .p1_extract.extract import hashes

    try:
        sha256, _, _ = hashes(apk.read_bytes())
        directory = outdir / sha256
        directory.mkdir(parents=True, exist_ok=True)
        extracted = extract_apk(apk, directory, config)
        load_extra_dex(list(extra_dex), extracted, directory, config)
        raise SystemExit(_pipelines(extracted, directory, config, find_registry_dir(registry_dir), json_only) or 0)
    except ScanError as exc:
        click.echo(f"apkscan: error: {exc}", err=True)
        sys.exit(2)


@main.command("analyze-dex")
@click.argument("dex", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("-o", "--outdir", required=True, type=click.Path(path_type=Path))
@click.option("--json-only", is_flag=True)
@click.option("--full", "full_report", is_flag=True)
@click.option(
    "--index-mode",
    type=click.Choice(INDEX_MODES),
    default="hits-only",
    show_default=True,
)
@click.option("--registry-dir", type=click.Path(path_type=Path), default=None)
@click.option("--verbose", is_flag=True)
def analyze_dex(dex, outdir, json_only, full_report, index_mode, registry_dir, verbose):
    """Analyze a single DEX file (manifest-dependent techniques are not evaluated)."""
    configure(verbose)
    config = Config.from_cli(
        no_manifest=True, full_report=full_report, verbose=verbose, index_mode=index_mode
    )
    from .p1_extract.extract import hashes

    try:
        sha256, _, _ = hashes(dex.read_bytes())
        directory = outdir / sha256
        directory.mkdir(parents=True, exist_ok=True)
        extracted = load_dex_only(dex, directory, config)
    except ScanError as exc:
        click.echo(f"apkscan: error: {exc}", err=True)
        sys.exit(2)
    raise SystemExit(_pipelines(extracted, directory, config, find_registry_dir(registry_dir), json_only) or 0)


if __name__ == "__main__":  # pragma: no cover
    main()
