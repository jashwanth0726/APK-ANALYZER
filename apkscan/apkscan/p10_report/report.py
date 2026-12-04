"""Phase 10: assemble report.json, render report.html, emit an offline viewer."""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .. import __version__
from ..config import Config
from ..logging_util import get_logger
from ..models import (
    AnalysisStats,
    ApiHit,
    FeatureResult,
    Limitation,
    Report,
    RegistryIssue,
    TechniqueResult,
)
from ..p1_extract.extract import Extracted
from ..p2_disasm.disasm import DisasmResult
from ..p4_mapping.mapping import PreliminaryMapping
from ..p5_manifest.consistency import ConsistencyResult
from ..p5_manifest.manifest import ManifestInfo
from ..p5_manifest.roles import ROLE_HINT_NOTE
from ..p6_indicators.indicators import IndicatorResult
from ..p7_args.args import ArgAnalysis
from ..p8_primitives.primitives import PrimitiveResult
from ..p11_reach.reach import ReachResult
from ..registry.loader import Registries
from ..textutil import safe_text

log = get_logger(__name__)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
TEMPLATE_DIR = Path(__file__).parent / "templates"
_VIEWER_FILE_LIMIT = 300
#: Per-group API table cap in the HTML; report.json always keeps every hit.
_HIT_GROUP_CAP = 25
STATUS_LEGEND = {
    "detected": "detected (capability present)",
    "partial_evidence": "partial evidence",
    "context_required": "context required",
    "not_detected": "not detected",
    "not_evaluated": "not evaluated",
}
STATUS_LEGEND_NOTE = (
    "detected (capability present) means the technique's registry evidence rule "
    "is satisfied: the capability is present in the code. It is not a malware "
    "verdict, and an absent or partial result is not proof of absence."
)


def _distinct_api_ids(mapping: PreliminaryMapping) -> set[str]:
    ids: set[str] = set(mapping.by_api)
    for technique in mapping.techniques.values():
        for hits in technique.tiers.values():
            ids.update(hit.api_id for hit in hits)
    return ids


def _limitations(
    extracted: Extracted,
    disasm: DisasmResult,
    arguments: ArgAnalysis,
    techniques: list[TechniqueResult],
    mapping: PreliminaryMapping,
    hits: list[ApiHit],
    consistency: ConsistencyResult | None = None,
    reachability: ReachResult | None = None,
) -> list[Limitation]:
    limitations = [
        Limitation(
            kind="no_dynamic_analysis",
            message=(
                "Static analysis only: code is never executed, installed or emulated. "
                "Runtime behaviour, reflective dispatch and decrypted payloads are invisible."
            ),
        ),
        Limitation(
            kind="intra_procedural_arguments",
            message=(
                "Argument tracking is intra-procedural: values flowing through fields, "
                "method returns or inter-procedural helpers stay unresolved."
            ),
            count=arguments.unresolved,
        ),
    ]
    if arguments.partial:
        limitations.append(
            Limitation(
                kind="partial_arguments",
                message="Some call-site arguments resolved only partially.",
                count=arguments.partial,
            )
        )
    if disasm.errors:
        limitations.append(
            Limitation(
                kind="class_parse_errors",
                message="Classes or methods that failed to disassemble are skipped (see disasm_errors.json).",
                count=len(disasm.errors),
            )
        )
    inventory = extracted.payload_inventory
    if inventory:
        counts = {
            outcome: sum(1 for row in inventory if row.get("outcome") == outcome)
            for outcome in (
                "unpacked_valid_dex",
                "unpacked_other",
                "encrypted_or_unknown",
                "native_elf",
                "failed",
            )
        }
        unpacked = counts["unpacked_valid_dex"] + counts["unpacked_other"]
        limitations.append(
            Limitation(
                kind="packed_payload",
                message=(
                    "Payload inventory: "
                    f"{unpacked} unpacked, {counts['encrypted_or_unknown']} encrypted, "
                    f"{counts['native_elf']} native, {counts['failed']} failed. "
                    "Encrypted or packed code is not unpacked."
                ),
                count=len(inventory),
            )
        )
    fake_flag = [
        finding
        for finding in extracted.findings
        if finding.code == "fake_encryption_flag_all_entries"
    ]
    if fake_flag:
        ratio = fake_flag[0].detail.get("flagged_ratio")
        limitations.append(
            Limitation(
                kind="fake_encryption_flag",
                message=(
                    "Most ZIP entries set the encryption flag, which Android ignores; "
                    "the flag is not evidence of real encryption and payloads were "
                    "read with it cleared in memory."
                ),
                count=int(fake_flag[0].detail.get("flagged_entries") or 0),
                value=float(ratio) if ratio is not None else None,
            )
        )
    encrypted = [finding for finding in extracted.findings if finding.code == "encrypted_payload"]
    if encrypted:
        limitations.append(
            Limitation(
                kind="encrypted_payload",
                message=(
                    "Encrypted or packed payloads were found but not decrypted; "
                    "their code is not represented in this report."
                ),
                count=len(encrypted),
            )
        )
    capped = [item.technique_id for item in techniques if item.loader_context_capped]
    if capped:
        limitations.append(
            Limitation(
                kind="loader_context_capped",
                message=(
                    "Techniques whose only non-generic evidence comes from loader/"
                    "unpacker classes and is not backed by manifest evidence: "
                    + ", ".join(capped)
                ),
                count=len(capped),
            )
        )
    not_evaluated = [item.technique_id for item in techniques if item.status == "not_evaluated"]
    if not_evaluated:
        limitations.append(
            Limitation(
                kind="not_evaluated",
                message="Techniques whose detection layer was unavailable: " + ", ".join(not_evaluated),
                count=len(not_evaluated),
            )
        )
    generic_only = [item.technique_id for item in techniques if item.status == "context_required"]
    if generic_only:
        limitations.append(
            Limitation(
                kind="generic_only",
                message="Techniques with generic (library/weak) evidence only: " + ", ".join(generic_only),
                count=len(generic_only),
            )
        )
    if mapping.unmapped_hits:
        limitations.append(
            Limitation(
                kind="unmapped_api_hits",
                message="API hits that no technique references: " + str(mapping.unmapped_hits),
                count=mapping.unmapped_hits,
            )
        )
    if reachability is not None:
        dead = [
            hit
            for hit in hits
            if hit.origin == "app" and hit.reachable_from_entry is False
        ]
        if dead:
            limitations.append(
                Limitation(
                    kind="dead_code_evidence",
                    message=(
                        "App-origin API hits in methods no entry point reaches: "
                        "the code exists but is never executed on any analysed "
                        "path, so it never raises a technique status."
                    ),
                    count=len(dead),
                )
            )
        unknown = [
            hit
            for hit in hits
            if hit.origin == "app" and hit.reachable_from_entry is None
        ]
        if reachability.enabled and unknown:
            limitations.append(
                Limitation(
                    kind="reachability_unknown",
                    message=(
                        "App-origin API hits whose reachability could not be "
                        "decided (no entry point resolved, or the method is "
                        "outside the call graph); their techniques are capped at "
                        "partial_evidence."
                    ),
                    count=len(unknown),
                )
            )
    app_hits = [hit for hit in hits if hit.origin == "app"]
    if app_hits:
        low = sum(1 for hit in app_hits if hit.origin_confidence == "low")
        share = low / len(app_hits)
        if low == len(app_hits) and consistency is not None and consistency.present == 0:
            message = (
                f"All {len(app_hits)} app-origin API hits come from classes outside "
                "the manifest package, and none of the manifest's declared "
                "component classes are present in the analyzed DEX: these hits "
                "likely belong to a loader or unpacker rather than the app's "
                "visible code, so review them as loader context."
            )
        else:
            message = (
                f"{low} of {len(app_hits)} app-origin API hits ({share:.1%}) come "
                "from classes outside the manifest package and the declared "
                "component packages (origin_confidence=low); they count as "
                "app evidence under the obfuscation-tolerant policy but may "
                "belong to bundled third-party code, so review them first."
            )
        limitations.append(
            Limitation(
                kind="low_confidence_app_share",
                message=message,
                count=low,
                value=round(share, 4),
            )
        )
    return limitations


def _hit_sort_key(hit: ApiHit) -> tuple[Any, ...]:
    return (
        0 if hit.origin == "app" else 1,
        0 if hit.origin_confidence == "high" else 1,
        hit.calling_class,
        hit.api_id,
        hit.location.dex,
        hit.location.line,
    )


def technique_hit_groups(techniques: list[TechniqueResult]) -> dict[str, dict[str, list[ApiHit]]]:
    """Split each technique's hits into confirming and other, in display order."""
    groups: dict[str, dict[str, list[ApiHit]]] = {}
    for technique in techniques:
        confirming_ids = set(technique.confirming_apis)
        confirming = [hit for hit in technique.hits if hit.api_id in confirming_ids]
        other = [hit for hit in technique.hits if hit.api_id not in confirming_ids]
        groups[technique.technique_id] = {
            "confirming": sorted(confirming, key=_hit_sort_key),
            "other": sorted(other, key=_hit_sort_key),
        }
    return groups


def build_report(
    extracted: Extracted,
    manifest: ManifestInfo,
    disasm: DisasmResult,
    mapping: PreliminaryMapping,
    indicators: IndicatorResult,
    arguments: ArgAnalysis,
    primitives: PrimitiveResult,
    features: list[FeatureResult],
    techniques: list[TechniqueResult],
    issues: list[RegistryIssue],
    registries: Registries,
    config: Config,
    consistency: ConsistencyResult | None = None,
    manifest_signals: list[dict[str, Any]] | None = None,
    analysis_completeness: str = "complete",
    completeness_reasons: list[str] | None = None,
    declared_unverified: list[dict[str, Any]] | None = None,
    app_role_hints: list[str] | None = None,
    renamed_libraries: list[dict[str, Any]] | None = None,
    native_libraries: list[dict[str, Any]] | None = None,
    packer_findings: list[dict[str, Any]] | None = None,
    payload_inventory: list[dict[str, Any]] | None = None,
    behavior_findings: dict[str, Any] | None = None,
    dropper_verdict: str = "none",
    parent_sha256: str = "",
    reachability: ReachResult | None = None,
) -> Report:
    hits: list[ApiHit] = []
    for api_hits in mapping.by_api.values():
        for hit in api_hits:
            if hit not in hits:
                hits.append(hit)
    for technique_hits in mapping.techniques.values():
        for tier_hits in technique_hits.tiers.values():
            for hit in tier_hits:
                if hit not in hits:
                    hits.append(hit)
    hits.sort(key=lambda hit: (hit.location.smali_file, hit.location.line, hit.api_id))
    app_hits = [hit for hit in hits if hit.origin == "app"]
    reach_enabled = bool(reachability is not None and reachability.enabled)

    stats = AnalysisStats(
        dex_files=len(extracted.dex_files),
        classes=disasm.classes,
        methods=disasm.methods,
        instructions=disasm.instructions,
        api_hits=disasm.hits,
        distinct_api_ids=len(_distinct_api_ids(mapping)),
        indicator_hits=len(indicators.hits),
        class_errors=len(disasm.errors),
        app_origin_hits=len(app_hits),
        low_confidence_app_hits=sum(
            1 for hit in app_hits if hit.origin_confidence == "low"
        ),
        library_origin_hits=sum(1 for hit in hits if hit.origin == "library"),
        unknown_origin_hits=sum(1 for hit in hits if hit.origin == "unknown"),
        generic_only_techniques=sum(1 for item in techniques if item.status == "context_required"),
        not_evaluated_techniques=sum(1 for item in techniques if item.status == "not_evaluated"),
        unresolved_args=arguments.unresolved,
        entry_points=len(reachability.entries) if reach_enabled else 0,
        reachable_hits=sum(
            1
            for hit in app_hits
            if hit.reachable_from_entry is True and hit.reach_class != "library_driven"
        ),
        library_driven_hits=sum(
            1 for hit in hits if hit.reach_class == "library_driven"
        ),
        unreachable_hits=sum(
            1 for hit in app_hits if hit.reachable_from_entry is False
        ),
        unknown_reach_hits=(
            sum(1 for hit in app_hits if hit.reachable_from_entry is None)
            if reach_enabled
            else 0
        ),
    )
    sample = extracted.sample.model_copy(
        update={
            "package": manifest.package if manifest.available else None,
            "version_name": (manifest.version_name or None) if manifest.available else None,
            "version_code": (manifest.version_code or None) if manifest.available else None,
            "min_sdk": (manifest.min_sdk or None) if manifest.available else None,
            "target_sdk": (manifest.target_sdk or None) if manifest.available else None,
        }
    )
    # I: "why not detected" rows: the required clauses each partial/context
    # technique is still missing, plus the reason its status was capped.
    why_not_detected: list[dict[str, Any]] = []
    for technique in techniques:
        if technique.status not in ("partial_evidence", "context_required"):
            continue
        missing = [
            f"{clause.src}: {clause.detail}"
            for clause in technique.clause_results
            if not clause.satisfied and clause.role in ("required", "any_of")
        ]
        missing.extend(
            f"manifest.{item.kind} ({item.strength}): {item.detail}"
            for item in technique.manifest
            if item.strength == "required" and not item.satisfied
        )
        why_not_detected.append(
            {
                "feature_id": technique.feature_id,
                "technique_id": technique.technique_id,
                "technique_name": technique.technique_name,
                "status": technique.status,
                "missing": missing[:8]
                or [technique.cap_reason or "no required evidence clause satisfied"],
                "cap_reason": technique.cap_reason,
            }
        )

    report = Report(
        tool_version=__version__,
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        registry={
            "api_catalog": registries.api_meta.get("catalog_version", ""),
            "feature_catalog": registries.meta.get("catalog_version", ""),
            "api_entries": len(registries.api_entries),
            "features": len(registries.features),
            "techniques": len(registries.techniques),
            "indicator_sets": len(registries.indicator_sets),
            "primitives": len(registries.primitives),
            "manifest_signals": len(registries.manifest_signals),
        },
        sample=sample,
        analysis_completeness=analysis_completeness,  # type: ignore[arg-type]
        analysis_completeness_reasons=completeness_reasons or [],
        consistency=consistency.to_json() if consistency is not None else {},
        declared_unverified=declared_unverified or [],
        manifest_signals=manifest_signals or [],
        extraction={
            "entry_count": extracted.entry_count,
            "flagged_entries": extracted.flagged_entries,
            "dex_files": [dex.name for dex in extracted.dex_files],
            "dex_sources": {dex.name: dex.source for dex in extracted.dex_files},
            "extra_dex": extracted.extra_dex,
            "assets": len(extracted.assets),
            "libraries": len(extracted.libraries),
            "nested_entries": extracted.nested_entries[:500],
            "findings": [finding.model_dump() for finding in extracted.findings],
            "native_libraries": [library.to_json() for library in extracted.native_libraries],
            "payload_inventory": extracted.payload_inventory,
            "manifest_available": manifest.available,
        },
        manifest=manifest.to_json(),
        features=features,
        techniques=techniques,
        api_matches=hits,
        api_matches_truncated=False,
        indicator_hits=indicators.hits,
        argument_results=arguments.results[:5000],
        primitives=primitives.primitives,
        registry_issues=issues,
        limitations=_limitations(
            extracted,
            disasm,
            arguments,
            techniques,
            mapping,
            hits,
            consistency,
            reachability,
        ),
        app_role_hints=app_role_hints or [],
        renamed_libraries=renamed_libraries or [],
        native_libraries=(
            native_libraries
            if native_libraries is not None
            else [library.to_json() for library in extracted.native_libraries]
        ),
        packer_findings=packer_findings or [],
        payload_inventory=(
            payload_inventory if payload_inventory is not None else extracted.payload_inventory
        ),
        behavior_findings=behavior_findings or {},
        dropper_verdict=dropper_verdict,
        why_not_detected=why_not_detected,
        parent_sha256=parent_sha256,
        status_legend=dict(STATUS_LEGEND),
        status_legend_note=STATUS_LEGEND_NOTE,
        reachability=(
            reachability.to_json() if reachability is not None else {"enabled": False}
        ),
        stats=stats,
        scope="full" if config.full_report else "matched_technique_only",
    )
    return report


def _escape(value: Any) -> str:
    return html.escape(safe_text(value), quote=True)


def write_smali_viewer(outdir: Path, disasm_dir: Path, hits: Iterable[ApiHit]) -> str:
    """Render HTML copies of the smali files that have hits, with line anchors."""
    files = sorted({hit.location.smali_file for hit in hits if hit.location.smali_file})
    viewer_dir = outdir / "viewer"
    for rel in files[:_VIEWER_FILE_LIMIT]:
        source = disasm_dir / rel
        if not source.is_file():
            continue
        try:
            lines = source.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        target = viewer_dir / (rel + ".html")
        target.parent.mkdir(parents=True, exist_ok=True)
        body = [
            "<!doctype html><meta charset='utf-8'>",
            f"<title>{_escape(rel)}</title>",
            "<style>body{font:13px/1.45 ui-monospace,Consolas,monospace;background:#101418;color:#d7e0e8;margin:0;padding:16px}"
            "a{color:#7cc4ff;text-decoration:none}span.ln{display:inline-block;width:4.5em;color:#5d7184;text-align:right;margin-right:1em}"
            ":target{background:#2b3a48}</style>",
            f"<h1 style='font-size:14px'>{_escape(rel)}</h1><pre>",
        ]
        for number, line in enumerate(lines, start=1):
            body.append(
                f"<span id='L{number}'><span class='ln'>{number}</span>{_escape(line)}</span>"
            )
        body.append("</pre>")
        target.write_text("\n".join(body) + "\n", encoding="utf-8")
    return "viewer/<smali path>.html#L<line>"


def write_reports(
    outdir: Path,
    report: Report,
    disasm: DisasmResult,
    config: Config,
    json_only: bool = False,
) -> None:
    (outdir / "evaluation.json").write_text(
        json.dumps(
            {
                "features": [feature.model_dump() for feature in report.features],
                "techniques": [technique.model_dump() for technique in report.techniques],
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    hits_path = outdir / "api_matches.jsonl"
    if hits_path.is_file() and hits_path.stat().st_size <= config.json_array_max_bytes:
        entries = []
        with hits_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line:
                    entries.append(json.loads(line))
        (outdir / "api_matches.json").write_text(
            json.dumps(entries, indent=1, sort_keys=True) + "\n", encoding="utf-8"
        )
        report.api_matches_truncated = False
    else:
        report.api_matches_truncated = True

    (outdir / "report.json").write_text(
        json.dumps(report.model_dump(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    if json_only:
        return
    viewer_note = write_smali_viewer(outdir, disasm.disasm_dir, report.api_matches)
    if config.full_report:
        features = report.features
    else:
        features = [
            feature
            for feature in report.features
            if feature.status in ("detected", "partial_evidence", "context_required")
        ]
    features = sorted(
        features, key=lambda feature: (SEVERITY_ORDER.get(feature.severity, 9), feature.feature_id)
    )
    # FIX 5: context_required features whose strongest technique rests on
    # library-only evidence are collapsed into their own section.  They stay in
    # report.json untouched; this is presentation only.
    library_only = [
        feature
        for feature in features
        if feature.status == "context_required"
        and feature.evidence_origin_summary == "library_only"
    ]
    features = [feature for feature in features if feature not in library_only]
    techniques = {feature.feature_id: feature.techniques for feature in features}
    for technique_list in techniques.values():
        technique_list.sort(
            key=lambda item: (SEVERITY_ORDER.get(item.severity, 9), item.technique_id)
        )

    environment = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(["html"]),
    )
    template = environment.get_template("report.html.j2")
    rendered = template.render(
        report=report,
        features=features,
        library_only=library_only,
        techniques=techniques,
        hit_groups=technique_hit_groups(report.techniques),
        hit_group_cap=_HIT_GROUP_CAP,
        role_hint_note=ROLE_HINT_NOTE,
        viewer_note=viewer_note,
        status_order=["detected", "partial_evidence", "context_required"],
    )
    (outdir / "report.html").write_text(rendered, encoding="utf-8")
    log.info("reports written to %s", outdir)
