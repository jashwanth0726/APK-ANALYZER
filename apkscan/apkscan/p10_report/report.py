"""Phase 10: assemble report.json, render report.html, emit an offline viewer."""
from __future__ import annotations

import hashlib
import html
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote

from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup

from .. import __version__
from ..common.lines import split_lines
from ..config import Config
from ..evidence import eligible_api
from ..logging_util import get_logger
from ..models import (
    AnalysisStats,
    ApiHit,
    FeatureResult,
    Limitation,
    Report,
    RegistryIssue,
    TechniqueResult,
    node_label,
)
from ..p1_extract.extract import Extracted
from .. import evidence as evidence_policy
from ..p2_disasm.disasm import DisasmResult
from ..p4_mapping.mapping import PreliminaryMapping
from ..p5_manifest.consistency import ConsistencyResult
from ..p5_manifest.manifest import ManifestInfo
from ..p5_manifest.roles import ROLE_HINT_NOTE
from ..p6_indicators.indicators import IndicatorResult
from ..p7_args.args import ArgAnalysis
from ..p7_intent.intent import IntentResult, summarize_intent_types
from ..p8_primitives.primitives import PrimitiveResult
from ..p11_reach.reach import ReachResult
from ..p12_dynamic.dynamic import DynamicLoadingResult
from ..registry.loader import Registries
from ..textutil import safe_text

log = get_logger(__name__)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
TEMPLATE_DIR = Path(__file__).parent / "templates"
_VIEWER_FILE_LIMIT = 300
#: Hard ceiling for lazily written viewer pages.  The initial pre-generation
#: stops at ``_VIEWER_FILE_LIMIT``; a page an actually displayed finding still
#: needs is written on demand until this ceiling, so a link shown in the report
#: is not dead just because it arrived after the pre-generation budget.
_VIEWER_ON_DEMAND_LIMIT = 1500
#: Per-group API table cap in the HTML; report.json always keeps every hit.
_HIT_GROUP_CAP = 25
#: Maximum dynamic-loading findings shown in the HTML, across all five
#: collections combined.  Presentation only: report.json keeps everything.
_DYNAMIC_FINDING_CAP = 20
#: Payload tables in report.html show this many relevance-sorted rows; the
#: full list goes to viewer/payload-inventory.html and payload-analysis.html.
_PAYLOAD_ROW_CAP = 10
#: Below this many rows the full list is also nested in a <details> block.
_PAYLOAD_DETAILS_CAP = 200
STATUS_LEGEND = {
    "detected": "detected (capability present)",
    "partial_evidence": "partial evidence",
    "context_required": "context required",
    "not_detected": "not detected",
    "not_evaluated": "not evaluated",
}
STATUS_LEGEND_NOTE = (
    "detected (capability present) means the technique's registry evidence rule "
    "is satisfied by static evidence under the analysis assumptions. It does not prove runtime execution, authorization or malicious intent. It is not a malware "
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
        if finding.code in ("fake_encryption_flag_all_entries", "encryption_flags_prevalent")
    ]
    if fake_flag:
        ratio = fake_flag[0].detail.get("flagged_ratio")
        limitations.append(
            Limitation(
                kind="fake_encryption_flag",
                message=(
                    "Most ZIP entries set the encryption flag. Successful reads can establish misleading flags for individual entries, but aggregate flags do not prove that every payload is unencrypted."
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
        if reachability.incomplete:
            limitations.append(
                Limitation(
                    kind="reachability_incomplete",
                    message=(
                        "reachability incomplete: "
                        + reachability.incomplete_reason
                        + ". Methods no entry point reaches are reported as "
                        "unknown, never as dead code."
                    ),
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


_REPORT_STATUS_ORDER = {name: i for i, name in enumerate(("detected", "partial_evidence", "context_required", "not_detected", "not_evaluated"))}
_BASIS_ORDER = {"indicator_plus_api": 0, "mixed": 0, "api_primary": 1, "api_supporting": 2, "technique_chain": 3, "primitive": 3, "api_primary_partial": 3, "api_supporting_partial": 4, "api_contextual": 5, "manifest_only": 6, "indicator_only": 7, "api_generic": 8, "": 9}


def finding_sort_key(item: Any) -> tuple[Any, ...]:
    techniques = getattr(item, "techniques", [item])
    hits = (hit for technique in techniques if technique.status == item.status for hit in technique.hits)
    reachable = any(eligible_api(hit) and hit.reachable_from_entry is True for hit in hits)
    return (
        _REPORT_STATUS_ORDER.get(item.status, 9),
        _BASIS_ORDER.get(item.evidence_basis, 9),
        0 if reachable else 1,
        SEVERITY_ORDER.get(item.severity, 9),
        getattr(item, "technique_id", getattr(item, "feature_id", "")),
    )


def _hit_sort_key(hit: ApiHit) -> tuple[Any, ...]:
    return (
        0 if eligible_api(hit) else 1,
        0 if hit.reachable_from_entry is True else 1,
        0 if hit.origin_confidence == "high" else 1,
        hit.calling_class,
        hit.api_id,
        hit.location.dex,
        hit.location.line,
    )


#: HTML section order and headings for the five dynamic-loading collections.
_DYNAMIC_COLLECTIONS: tuple[tuple[str, str], ...] = (
    ("loader_call_sites", "Real loaders driven by app code (these raise the banner)"),
    ("call_sites", "Other app-origin dynamic calls (informational)"),
    ("reflection_sites", (
        "Informational reflection / class-loading sites (constant target or "
        "library/unknown origin; never raise the banner)"
    )),
    ("library_dynamic_loading", (
        "Library dynamic loading (reported separately, does not raise the banner)"
    )),
    ("ordinary_native_loading", (
        "Ordinary native library loads (packaged .so; a coverage note, not a "
        "dynamic-loading verdict)"
    )),
)


def _dynamic_priority(collection: str, row: dict[str, Any]) -> int:
    """Analyst usefulness rank; lower is shown first.

    1. App-origin DEX / executable payload loaders.
    2. Other app-reachable dynamic loading.
    3. App-origin class loading and reflection.
    4. Library-origin dynamic loading.
    5. Routine reflection and ordinary native library loading.
    """
    app = row.get("origin") == "app"
    reach = str(row.get("reach_class") or "")
    reachable = reach in ("app_reachable", "library_driven")
    kind = row.get("kind")
    real_loader = kind == "dex_loader" or (kind == "native_load" and not row.get("ordinary_native_loading") and not str(row.get("api", "")).endswith("->loadLibrary"))
    if collection == "ordinary_native_loading":
        return 5
    if real_loader and reachable:
        return 0
    if real_loader and app and not reach:
        return 1
    if real_loader:
        return 2
    if reachable and kind == "class_loader":
        return 3
    if app and kind in ("class_loader", "reflection"):
        return 4
    return 5


def dynamic_presentation(
    dynamic: dict[str, Any] | None, limit: int = _DYNAMIC_FINDING_CAP
) -> dict[str, Any]:
    """Select and order the dynamic findings the HTML shows.

    Presentation only: ``report.dynamic_code_loading`` and ``report.json`` keep
    every finding.  At most ``limit`` findings are selected across all five
    collections, deduplicated by call site and ordered by analyst usefulness,
    then grouped back into the existing sections for display.
    """
    loading = dynamic or {}
    rows: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    collection_index = {name: index for index, (name, _) in enumerate(_DYNAMIC_COLLECTIONS)}
    for name, _title in _DYNAMIC_COLLECTIONS:
        for raw in loading.get(name) or []:
            key = (
                raw.get("smali_file") or "",
                raw.get("line") or 0,
                raw.get("api") or raw.get("api_id") or "",
                raw.get("kind") or "",
                raw.get("class") or "",
                raw.get("method") or "",
            )
            if key in seen:
                continue
            seen.add(key)
            row = dict(raw)
            row["_collection"] = name
            row["_priority"] = _dynamic_priority(name, raw)
            rows.append(row)
    total = len(rows)
    rows.sort(
        key=lambda row: (
            row["_priority"],
            collection_index.get(row["_collection"], 9),
            str(row.get("kind") or ""),
            str(row.get("class") or ""),
            str(row.get("method") or ""),
            str(row.get("smali_file") or ""),
            int(row.get("line") or 0),
            str(row.get("api") or ""),
        )
    )
    shown = rows[:max(0, min(limit, _DYNAMIC_FINDING_CAP))]
    grouped: list[dict[str, Any]] = []
    for name, title in _DYNAMIC_COLLECTIONS:
        selected = [row for row in shown if row["_collection"] == name]
        if selected:
            grouped.append({"name": name, "title": title, "rows": selected})
    return {
        "rows": shown,
        "groups": grouped,
        "total": total,
        "shown": len(shown),
        "omitted": total - len(shown),
        "limit": limit,
    }


_PAYLOAD_CONTAINER_KINDS = frozenset(
    {"zip", "gzip", "bzip2", "xz", "zlib", "tar", "7z", "jar", "apk", "odex", "vdex"}
)
_RESOURCE_NAMES = frozenset({"AndroidManifest.xml", "resources.arsc"})


def _payload_size(row: dict[str, Any]) -> int:
    try:
        return int(row.get("size") or 0)
    except (TypeError, ValueError):
        return 0


def _payload_group(row: dict[str, Any]) -> int:
    """Relevance group: encrypted, DEX, native, nested container, rest."""
    outcome = str(row.get("outcome") or "")
    kind = str(row.get("kind") or "")
    if outcome == "encrypted_or_unknown" or kind == "blob":
        return 0
    if kind == "dex" or outcome == "unpacked_valid_dex":
        return 1
    if kind == "elf" or outcome == "native_elf":
        return 2
    if kind in _PAYLOAD_CONTAINER_KINDS:
        return 3
    return 4


def _is_resource_payload(row: dict[str, Any]) -> bool:
    """A plain resource entry inside a nested archive (never listed alone)."""
    path = str(row.get("path") or "")
    if "!" not in path:
        return False
    if str(row.get("kind") or "") in ("media", "xml", "axml"):
        return True
    name = path.rsplit("!", 1)[-1]
    return name in _RESOURCE_NAMES or name.startswith(("res/", "META-INF/"))


def payload_presentation(inventory: Iterable[dict[str, Any]] | None) -> dict[str, Any]:
    """The two payload tables: relevance-sorted rows and resource summaries.

    Rows are ordered by analyst relevance (encrypted/unknown blobs, then DEX,
    ELF, nested containers, then the rest; by size descending inside a group).
    Resource files inside a nested archive collapse into one summary row per
    container.  ``report.json`` keeps every unfiltered row.
    """
    rows: list[dict[str, Any]] = []
    resources: dict[str, dict[str, Any]] = {}
    inventory = list(inventory or [])
    for raw in inventory:
        if _is_resource_payload(raw):
            container = str(raw.get("path") or "").rsplit("!", 1)[0]
            entry = resources.setdefault(
                container, {"count": 0, "size": 0}
            )
            entry["count"] += 1
            entry["size"] += _payload_size(raw)
            continue
        rows.append(dict(raw))
    for container, entry in resources.items():
        rows.append(
            {
                "path": container,
                "layers": container,
                "kind": "resources",
                "size": entry["size"],
                "entropy": "",
                "outcome": "resources_collapsed",
                "summary": f"{entry['count']} resource files (not listed)",
            }
        )
    rows.sort(
        key=lambda row: (
            _payload_group(row),
            -_payload_size(row),
            str(row.get("path") or ""),
        )
    )
    counts = {
        "total": len(inventory),
        "dex": sum(1 for row in inventory if _payload_group(row) == 1),
        "native": sum(1 for row in inventory if _payload_group(row) == 2),
        "encrypted": sum(1 for row in inventory if _payload_group(row) == 0),
        "resources": sum(entry["count"] for entry in resources.values()),
    }
    shown = rows[:_PAYLOAD_ROW_CAP]
    return {
        "rows": shown,
        "all": rows,
        "total": len(rows),
        "shown": len(shown),
        "omitted": len(rows) - len(shown),
        "counts": counts,
        "details": len(rows) < _PAYLOAD_DETAILS_CAP,
    }


def _short_path(path: Any, head: int = 40, tail: int = 40) -> str:
    """A long path shortened to its first and last characters."""
    text = str(path or "")
    if len(text) > head + tail + 3:
        text = f"{text[:head]}...{text[-tail:]}"
    return text.replace("!", " -> ")


def _hex_dump(data: bytes, limit: int = 512) -> str:
    """A numbered hex and ASCII dump, 16 bytes per line."""
    chunk = bytes(data[:limit])
    if not chunk:
        return "<span class=\"muted\">no bytes available</span>"
    lines = []
    for offset in range(0, len(chunk), 16):
        block = chunk[offset : offset + 16]
        hex_part = " ".join(f"{byte:02x}" for byte in block)
        ascii_part = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in block)
        lines.append(f"{offset:08x}  {hex_part:<47}  |{ascii_part}|")
    return _escape("\n".join(lines))


def _write_bytes_file(target: Path, data: bytes) -> None:
    if sys.platform.startswith("win"):
        Path("\\\\?\\" + str(target.resolve())).write_bytes(data)
    else:
        target.write_bytes(data)


def _write_text_file(target: Path, text: str) -> None:
    if sys.platform.startswith("win"):
        Path("\\\\?\\" + str(target.resolve())).write_text(text, encoding="utf-8")
    else:
        target.write_text(text, encoding="utf-8")


def _location_pair(location: Any) -> list[Any] | None:
    if not isinstance(location, dict):
        return None
    rel = location.get("smali_file") or ""
    line = int(location.get("line") or 0)
    if not rel or line <= 0:
        return None
    return [rel, line]


def _intent_finding_row(row: dict[str, Any]) -> dict[str, Any]:
    """One finding as the report shows it: three locations and its flags."""
    return {
        "destination": _location_pair(row.get("destination_location")),
        "built": _location_pair(row.get("construction_location")),
        "call": _location_pair(row.get("sink_location") or row.get("location")),
        "explicitness": row.get("explicitness") or "",
        "kind": str(row.get("kind") or ""),
        "extras": list(row.get("extras_keys") or []),
    }


def _intent_key(row: dict[str, Any]) -> tuple[str, int, str]:
    """The identity of one Intent sink call: sink, line and DEX source."""
    return (
        str(row.get("sink_id") or ""),
        int(row.get("line") or 0),
        str(row.get("dex_source") or ""),
    )


def _dedupe_intent_rows(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per sink call, in file/line order.

    An Intent can be evidence for two techniques (a call-forwarding dial is
    both F10_T03 and F11_T03).  The report lists and counts it once.
    """
    unique: dict[tuple[str, int, str], dict[str, Any]] = {}
    for row in rows:
        unique.setdefault(_intent_key(row), row)
    return sorted(
        unique.values(),
        key=lambda row: (
            str(row.get("smali_file") or ""),
            int(row.get("line") or 0),
            str(row.get("sink_id") or ""),
        ),
    )


def intent_presentation(
    techniques: list[TechniqueResult],
    intent_findings: Iterable[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], str]:
    """The F10 section: a type summary, detail groups by type, internal intents.

    The section is built from one deduplicated list of sink calls (the same
    list ``intent_findings.json`` holds), so an Intent attached to two
    techniques is counted and listed once.  Without that list the technique
    rows are merged and deduplicated the same way.

    Each detail row carries three locations: the literal/field that names the
    destination, the construction call and the sink call.  A destination the
    resolver could not follow is never a row; the count is reported once.  An
    intent to the app itself is context only and sits in a collapsed block.
    """
    groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    internal: list[dict[str, Any]] = []
    unresolved = 0
    if intent_findings is not None:
        rows = _dedupe_intent_rows(intent_findings)
        unresolved = sum(
            1 for row in rows if str(row.get("resolution") or "") == "unresolved"
        )
    else:
        unresolved = max((int(item.intent_unresolved or 0) for item in techniques), default=0)
        rows = _dedupe_intent_rows(
            [
                row
                for item in techniques
                for row in [*(item.intent_findings or []), *(item.intent_internal or [])]
            ]
        )
    for row in rows:
        if not row.get("is_finding"):
            if str(row.get("intent_type") or "") == "internal":
                internal.append(
                    {
                        **_intent_finding_row(row),
                        "label": str(row.get("destination_label") or "own app"),
                    }
                )
            continue
        intent_type = str(row.get("intent_type") or "other_implicit")
        label = str(row.get("destination_label") or row.get("destination_scope") or "unknown")
        scope = str(row.get("destination_scope") or "unknown")
        key = (intent_type, label, scope)
        entry = groups.setdefault(
            key,
            {
                "type": intent_type,
                "label": label,
                "scope": scope,
                "action_data": [],
                "kinds": [],
                "findings": [],
            },
        )
        action_data: list[str] = []
        if row.get("action"):
            action_data.append(str(row["action"]))
        data = (row.get("data") or {}).get("uri") or ""
        if data:
            action_data.append(f"data: {data}")
        for value in action_data:
            if value not in entry["action_data"]:
                entry["action_data"].append(value)
        kind = str(row.get("kind") or "")
        if kind and kind not in entry["kinds"]:
            entry["kinds"].append(kind)
        entry["findings"].append(_intent_finding_row(row))
    ordered = sorted(
        groups.values(), key=lambda row: (row["type"], row["scope"], row["label"])
    )
    # One block per intent type, in the order the type table lists them.
    by_type: dict[str, list[dict[str, Any]]] = {}
    destinations: dict[str, set[str]] = {}
    counts: dict[str, int] = {}
    for row in ordered:
        by_type.setdefault(row["type"], []).append(row)
        destinations.setdefault(row["type"], set()).add(row["label"])
        counts[row["type"]] = counts.get(row["type"], 0) + len(row["findings"])
    order = sorted(counts, key=lambda name: (-counts[name], name))
    type_rows = [
        {
            "type": name,
            "count": counts[name],
            "destinations": sorted(destinations.get(name, set())),
        }
        for name in order
    ]
    type_groups = [{"type": name, "rows": by_type[name]} for name in order]
    summary = f"{unresolved} intents could not be resolved" if unresolved else ""
    return type_rows, type_groups, internal, summary


def technique_hit_groups(techniques: list[TechniqueResult]) -> dict[str, dict[str, list[ApiHit]]]:
    """Split each technique's hits into confirming and other, in display order."""
    groups: dict[str, dict[str, list[ApiHit]]] = {}
    for technique in techniques:
        confirming_ids = set(technique.confirming_apis)
        confirming, other = [], []
        for hit in technique.hits:
            (confirming if hit.api_id in confirming_ids and eligible_api(hit) else other).append(hit)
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
    intent_result: IntentResult | None = None,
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
    dynamic_loading: DynamicLoadingResult | None = None,
    coverage: dict[str, Any] | None = None,
    registry_issue_summary: dict[str, Any] | None = None,
    disasm_error_summary: dict[str, Any] | None = None,
) -> Report:
    from ..p2_disasm.disasm import iter_hits
    unique: dict[tuple, ApiHit] = {}
    def key(hit: ApiHit) -> tuple:
        loc = hit.location
        return (hit.api_id, loc.dex, loc.class_name, loc.method, loc.descriptor, loc.offset, loc.smali_file, loc.line, hit.match_type)
    for api_hits in mapping.by_api.values():
        for hit in api_hits:
            unique.setdefault(key(hit), hit)
    for technique_hits in mapping.techniques.values():
        for tier_hits in technique_hits.tiers.values():
            for hit in tier_hits:
                unique.setdefault(key(hit), hit)
    if disasm.hits_path.is_file():
        for hit in iter_hits(disasm.hits_path):
            unique.setdefault(key(hit), hit)
    hits = list(unique.values())
    hits.sort(key=lambda hit: (hit.location.smali_file, hit.location.line, hit.api_id))
    app_hits = [hit for hit in hits if hit.origin == "app"]
    reach_enabled = bool(reachability is not None and reachability.enabled)
    coverage_payload = dict(coverage or {})
    # A1: one contract per hit, with the registry tier unchanged by origin.
    # Registry relevance is independent of effective evidence eligibility.
    # The aggregate API record uses its strongest registered tier; technique
    # evidence remains specific to each technique's actual tier.
    tier_rank = {"primary": 0, "supporting": 1, "contextual": 2, "generic": 3}
    registry_tiers = {}
    for definition in registries.techniques.values():
        for tier, api_id in definition.api_ids():
            previous = registry_tiers.get(api_id, "")
            if tier_rank.get(tier, 9) < tier_rank.get(previous, 9):
                registry_tiers[api_id] = tier
    for hit in hits:
        tier = registry_tiers.get(hit.api_id, "")
        hit.registry_tier = tier
        evidence_policy.annotate(hit, coverage_payload, tier=tier)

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

    call_graph = bool(reachability is not None and reachability.enabled)
    completeness_reasons = list(completeness_reasons or [])
    if reachability is not None and reachability.incomplete:
        completeness_reasons.append(
            "reachability incomplete: " + reachability.incomplete_reason
        )
    report = Report(
        mode="call_graph" if call_graph else "normal",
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
        analysis_completeness_reasons=completeness_reasons,
        consistency=consistency.to_json() if consistency is not None else {},
        declared_unverified=declared_unverified or [],
        manifest_signals=manifest_signals or [],
        intent_summary=(
            summarize_intent_types(intent_result.findings)
            if intent_result is not None
            else {}
        ),
        extraction={
            "entry_count": extracted.entry_count,
            "flagged_entries": extracted.flagged_entries,
            "dex_files": [dex.name for dex in extracted.dex_files],
            # Keyed by the unique file actually written under ``dex/``.  A base
            # and a payload can both be named ``classes.dex``; the payload file
            # gets a hash suffix, so both entries stay visible.
            "dex_sources": {dex.file_name: dex.source for dex in extracted.dex_files},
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
            reachability.to_json() if call_graph and reachability is not None else {}
        ),
        dynamic_code_loading=(
            dynamic_loading.to_json() if dynamic_loading is not None else {}
        ),
        runtime_execution={
            "status": "not_evaluated",
            "note": (
                "Static analysis never executes, installs or emulates the sample. "
                "API presence and modelled reachability are not observed behaviour."
            ),
        },
        coverage=coverage_payload,
        registry_issue_summary=registry_issue_summary or {},
        disasm_error_summary=disasm_error_summary or {},
        stats=stats,
        scope="full" if config.full_report else "matched_technique_only",
    )
    return report


def _escape(value: Any) -> str:
    return html.escape(safe_text(value), quote=True)


def _anchor_script(title: str) -> str:
    """Focus the line named by the fragment and name it in the heading.

    The viewer cannot scroll server-side, so a tiny script centres the target
    band and writes ``<title> - line N`` into the heading.  Without a fragment
    the page is unchanged.
    """
    return (
        "<script>(function(){var m=/^L(\\d+)$/.exec(location.hash||'');"
        "if(!m)return;var el=document.getElementById('L'+m[1]);if(!el)return;"
        "var t=document.getElementById('title');"
        f"if(t)t.textContent={json.dumps(title)}+' - line '+m[1];"
        "el.scrollIntoView({block:'center'});})();</script>"
    )


_PAYLOAD_PAGE_STYLE = (
    "<style>body{font:13px/1.45 ui-monospace,Consolas,monospace;background:#101418;"
    "color:#d7e0e8;margin:0;padding:16px}a{color:#7cc4ff;text-decoration:none}"
    "table{border-collapse:collapse;width:100%}"
    "th,td{text-align:left;vertical-align:top;padding:4px 8px;"
    "border-bottom:1px solid #26323d;word-break:break-all}"
    "th{color:#8fa3b6;font-weight:500}pre{background:#0b1015;padding:10px;"
    "overflow:auto}.muted{color:#8fa3b6}</style>"
)


class PayloadLinks:
    """One viewer page per encrypted or suspicious payload blob.

    Pages are named by a short hash of the payload path, so a 300-character
    nested path never reaches the Windows path limit and no file name is too
    long.  A page is recorded only after it was written, so the report never
    links to a file that does not exist.  A raw blob is saved only inside the
    configured size budget.
    """

    def __init__(self, outdir: Path, config: Config) -> None:
        self.outdir = Path(outdir)
        self.viewer_dir = self.outdir / "viewer" / "payload"
        self.bin_dir = self.outdir / "payloads"
        self.max_blob = int(config.payload_save_max_bytes)
        self.max_total = int(config.payload_save_total_bytes)
        self.saved_bytes = 0
        #: Payload path -> short hashed page name (written pages only).
        self.names: dict[str, str] = {}

    def _name(self, path: str) -> str:
        if path in self.names:
            return self.names[path]
        digest = hashlib.sha256(path.encode("utf-8", "surrogatepass")).hexdigest()
        used = set(self.names.values())
        name = digest[:10]
        for size in (10, 12, 14, 16, 32):
            name = digest[:size]
            if name not in used:
                break
        return name

    def add(self, blob: dict[str, Any]) -> None:
        path = str(blob.get("path") or "")
        if not path or path in self.names:
            return
        name = self._name(path)
        data = blob.get("data")
        raw = bytes(data) if isinstance(data, (bytes, bytearray)) else b""
        head = blob.get("head") or raw[:512]
        bin_rel = ""
        if (
            raw
            and len(raw) <= self.max_blob
            and self.saved_bytes + len(raw) <= self.max_total
        ):
            try:
                self.bin_dir.mkdir(parents=True, exist_ok=True)
                _write_bytes_file(self.bin_dir / f"{name}.bin", raw)
                self.saved_bytes += len(raw)
                bin_rel = f"../../payloads/{name}.bin"
            except OSError as exc:
                log.warning("payload blob not saved: %s", exc)
        page = self.viewer_dir / f"{name}.html"
        try:
            page.parent.mkdir(parents=True, exist_ok=True)
            _write_text_file(page, self._page(blob, path, head, bin_rel))
        except OSError as exc:
            log.warning("payload viewer page not written: %s", exc)
            return
        self.names[path] = name

    @staticmethod
    def _page(
        blob: dict[str, Any], path: str, head: bytes, bin_rel: str
    ) -> str:
        rows = (
            ("Size", f"{blob.get('size', 0)} bytes"),
            ("Entropy", str(blob.get("entropy", ""))),
            ("First 16 magic bytes", str(blob.get("first_16_bytes") or "none")),
            ("SHA-256", str(blob.get("sha256") or "")),
            ("Container layers", str(blob.get("layers") or path)),
            ("Outcome", str(blob.get("outcome") or "")),
        )
        body = [
            '<!doctype html><meta charset="utf-8">',
            f"<title>{_escape(_short_path(path))}</title>",
            _PAYLOAD_PAGE_STYLE,
            "<h1 style='font-size:14px'>Encrypted or unknown payload</h1>",
            f"<p>{_escape(path)}</p>",
            "<table>",
        ]
        for label, value in rows:
            body.append(
                f"<tr><th>{_escape(label)}</th><td>{_escape(value)}</td></tr>"
            )
        body.append("</table>")
        if bin_rel:
            body.append(
                f"<p><a href=\"{_escape(bin_rel)}\">"
                f"{_escape(bin_rel.rsplit('/', 1)[-1])}</a></p>"
            )
        else:
            body.append('<p class="muted">raw bytes not saved</p>')
        body.append("<h2 style='font-size:13px'>First 512 bytes</h2>")
        body.append(f"<pre>{_hex_dump(head)}</pre>")
        body.append(
            '<p class="muted">Static analysis only: the bytes were neither '
            "decrypted nor executed.</p>"
        )
        return "\n".join(body) + "\n"

    def link(self, path: Any, prefix: str = "viewer/") -> Markup:
        text = _short_path(path)
        title = _escape(str(path or "")[:300])
        name = self.names.get(str(path or ""))
        if not name:
            return Markup(f'<span title="{title}">{_escape(text)}</span>')
        href = _escape(f"{prefix}payload/{name}.html")
        return Markup(f'<a href="{href}" title="{title}">{_escape(text)}</a>')


def _write_payload_index(
    outdir: Path,
    links: PayloadLinks,
    rows: Iterable[dict[str, Any]],
    *,
    title: str,
    note: str,
    analysis: bool,
) -> None:
    """Write viewer/payload-inventory.html or viewer/payload-analysis.html."""
    name = "payload-analysis.html" if analysis else "payload-inventory.html"
    target = outdir / "viewer" / name
    header = (
        "<tr><th>Path</th><th>Layers</th><th>Outcome</th></tr>"
        if analysis
        else "<tr><th>Payload</th><th>Kind</th><th>Size</th><th>Entropy</th>"
        "<th>Outcome</th></tr>"
    )
    body = [
        '<!doctype html><meta charset="utf-8">',
        f"<title>{_escape(title)}</title>",
        _PAYLOAD_PAGE_STYLE,
        f"<h1 style='font-size:15px'>{_escape(title)}</h1>",
        f"<p class='muted'>{_escape(note)}</p>",
        "<table>",
        header,
    ]
    for row in rows:
        path = str(row.get("path") or "")
        cell = str(links.link(path, prefix=""))
        if row.get("summary"):
            cell += " " + _escape(str(row["summary"]))
        outcome = _escape(str(row.get("outcome") or ""))
        if analysis:
            body.append(
                f"<tr><td>{cell}</td>"
                f"<td>{_escape(str(row.get('layers') or path))}</td>"
                f"<td>{outcome}</td></tr>"
            )
        else:
            body.append(
                f"<tr><td>{cell}</td><td>{_escape(str(row.get('kind') or ''))}</td>"
                f"<td>{_payload_size(row)}</td>"
                f"<td>{_escape(str(row.get('entropy') or ''))}</td>"
                f"<td>{outcome}</td></tr>"
            )
    body.append("</table>")
    body.append(
        "<p class='muted'>Static analysis only: no payload was decrypted or "
        "executed.</p>"
    )
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        _write_text_file(target, "\n".join(body) + "\n")
    except OSError as exc:
        log.warning("payload index page not written: %s", exc)


class ReportLinks:
    """Resolve report locations to per-class viewer pages, never a dead link.

    Only files the report actually references get a viewer page, so the default
    output stays small.  When a target cannot be written (missing smali file,
    path escape) the caller renders plain text instead of a broken anchor.
    """

    def __init__(self, outdir: Path, disasm_dir: Path) -> None:
        self.outdir = Path(outdir)
        self.disasm_dir = Path(disasm_dir)
        self.viewer_dir = self.outdir / "viewer"
        self.node_info: dict[str, dict[str, str]] = {}
        self._available: set[str] = set()
        #: Paths whose page could not be written; never retried.
        self._unavailable: set[str] = set()
        #: Line count of every written page, so an out-of-range anchor is
        #: rendered as plain text instead of a link to a non-existent line.
        self._line_counts: dict[str, int] = {}
        self._manifest = (self.outdir / "manifest.xml").is_file()
        self._manifest_text = ""
        self._manifest_view: Path | None = None
        #: ``android:name`` value -> manifest line, for component links.
        self._component_lines: dict[str, int] = {}
        #: ``value`` / ``attribute="value"`` -> line, for the other evidence
        #: items (permission, action, category, meta-data).
        self._manifest_values: dict[str, int] = {}
        #: ``<permission name>`` -> the line of its ``<uses-permission>``.
        self._permission_lines: dict[str, int] = {}
        if self._manifest:
            try:
                self._manifest_text = (self.outdir / "manifest.xml").read_text(
                    encoding="utf-8", errors="replace"
                )
            except OSError:
                self._manifest_text = ""
            self._index_manifest_lines()

    def _index_manifest_lines(self) -> None:
        """Index the decoded manifest's values by physical line.

        The viewer and the parser number the same text, so ``find`` here gives
        the line an evidence item sits on.  A value defined twice keeps the
        first line; the report links the first matching item.
        """
        for number, line in enumerate(split_lines(self._manifest_text), start=1):
            for match in re.finditer(r'android:name="([^"]+)"', line):
                self._component_lines.setdefault(match.group(1), number)
                self._manifest_values.setdefault(match.group(1), number)
            for match in re.finditer(r'android:(\w+)="([^"]+)"', line):
                self._manifest_values.setdefault(match.group(2), number)
            permission = re.search(r'<uses-permission[^>]*android:name="([^"]+)"', line)
            if permission:
                self._permission_lines.setdefault(permission.group(1), number)

    @staticmethod
    def normalize(rel: Any) -> str:
        value = str(rel or "").replace("\\", "/").strip()
        if not value or value.startswith("/") or ".." in value.split("/"):
            return ""
        return value

    def prepare(
        self,
        targets: Iterable[str],
        node_info: dict[str, dict[str, str]] | None = None,
    ) -> None:
        self.node_info = dict(node_info or {})
        for rel in sorted(targets):
            if len(self._available) >= _VIEWER_FILE_LIMIT:
                break
            normalized = self.normalize(rel)
            if normalized and normalized not in self._available:
                self._write(normalized)
        self._write_manifest_view()

    def _write(self, rel: str) -> None:
        if rel in self._unavailable:
            return
        try:
            source = (self.disasm_dir / rel).resolve()
            source.relative_to(self.disasm_dir.resolve())
        except (OSError, ValueError):
            self._unavailable.add(rel)
            return
        if not source.is_file():
            self._unavailable.add(rel)
            return
        try:
            lines = split_lines(
                source.read_text(encoding="utf-8", errors="replace")
            )
        except OSError:
            self._unavailable.add(rel)
            return
        target = self.viewer_dir / (rel + ".html")
        target.parent.mkdir(parents=True, exist_ok=True)
        body = [
            "<!doctype html><meta charset=\"utf-8\">",
            f"<title>{_escape(rel)}</title>",
            "<style>body{font:13px/1.45 ui-monospace,Consolas,monospace;background:#101418;color:#d7e0e8;margin:0;padding:16px}"
            "a{color:#7cc4ff;text-decoration:none}span.ln{display:inline-block;width:4.5em;color:#5d7184;text-align:right;margin-right:1em}"
            ":target{background:#2b3a48}</style>",
            f"<h1 id='title' style='font-size:14px'>{_escape(rel)}</h1><pre>",
        ]
        for number, line in enumerate(lines, start=1):
            body.append(
                f'<span id="L{number}"><span class="ln">{number}</span>{_escape(line)}</span>'
            )
        body.append("</pre>")
        body.append(_anchor_script(rel))
        _text = "\n".join(body) + "\n"
        if sys.platform.startswith("win"):
            Path("\\\\?\\" + str(target.resolve())).write_text(_text, encoding="utf-8")
        else:
            target.write_text(_text, encoding="utf-8")
        self._available.add(rel)
        self._line_counts[rel] = len(lines)

    def href(self, rel: Any, line: Any = 0) -> str:
        normalized = self.normalize(rel)
        if not normalized:
            return ""
        if normalized not in self._available:
            # The page was not pre-generated (the initial limit stopped first),
            # but a displayed finding needs it now.  Write it on demand.
            if len(self._available) >= _VIEWER_ON_DEMAND_LIMIT:
                return ""
            self._write(normalized)
            if normalized not in self._available:
                return ""
        # Forward slashes and percent-encoding work when the folder is opened
        # from disk on Windows and Linux (``$`` in ``Foo$1`` becomes ``%24``).
        url = "viewer/" + quote(normalized, safe="/") + ".html"
        try:
            number = int(line or 0)
        except (TypeError, ValueError):
            return ""
        if number < 0 or number > self._line_counts.get(normalized, 0):
            # The page exists but has no such line: never emit a broken anchor.
            return ""
        return f"{url}#L{number}" if number > 0 else url

    def link(self, rel: Any, line: Any = 0, label: str = "") -> Markup:
        text = label or (f"{rel}:{line}" if line else str(rel or ""))
        url = self.href(rel, line)
        if not url:
            return Markup(f'<span class="loc muted">{_escape(text)}</span>')
        return Markup(f'<a class="loc" href="{_escape(url)}">{_escape(text)}</a>')

    def frame(self, node: str) -> Markup:
        info = self.node_info.get(node) or {}
        return self.link(
            info.get("smali_file", ""), info.get("line", 0), node_label(node)
        )

    def _write_manifest_view(self) -> None:
        if "<manifest" not in self._manifest_text:
            # Binary AXML: the file cannot be shown as text, so evidence is
            # rendered as plain text rather than a link to unreadable bytes.
            return
        target = self.viewer_dir / "manifest.xml.html"
        target.parent.mkdir(parents=True, exist_ok=True)
        body = [
            "<!doctype html><meta charset=\"utf-8\">",
            "<title>manifest.xml</title>",
            "<style>body{font:13px/1.45 ui-monospace,Consolas,monospace;background:#101418;color:#d7e0e8;margin:0;padding:16px}"
            "span.ln{display:inline-block;width:4.5em;color:#5d7184;text-align:right;margin-right:1em}"
            ":target{background:#2b3a48;outline:1px solid #7cc4ff}"
            ":target .ln{color:#7cc4ff}</style>",
            "<h1 id='title' style='font-size:14px'>manifest.xml</h1><pre>",
        ]
        for number, line in enumerate(split_lines(self._manifest_text), start=1):
            body.append(
                f'<span id="L{number}"><span class="ln">{number}</span>{_escape(line)}</span>'
            )
        body.append("</pre>")
        body.append(_anchor_script("manifest.xml"))
        _text = "\n".join(body) + "\n"
        if sys.platform.startswith("win"):
            Path("\\\\?\\" + str(target.resolve())).write_text(_text, encoding="utf-8")
        else:
            target.write_text(_text, encoding="utf-8")
        self._manifest_view = target

    def _manifest_component_line(self, label: str) -> int:
        if not label:
            return 0
        for name, line in self._component_lines.items():
            if name == label or label.endswith(name) or name.endswith(label):
                return line
        return 0

    def _line_for_text(self, text: str) -> int:
        """The manifest line for a signal/precomputed text such as
        ``permission android.permission.READ_SMS``."""
        if not text:
            return 0
        for token in re.findall(r"[A-Za-z0-9_.$:/-]+", text):
            line = self._permission_lines.get(token) or self._manifest_values.get(token)
            if line:
                return line
        return self._manifest_component_line(text)

    def manifest_line(self, label: str = "", line: Any = 0) -> int:
        """The resolved manifest line for one evidence item (``0`` if unknown)."""
        try:
            number = int(line or 0)
        except (TypeError, ValueError):
            number = 0
        if number > 0:
            return number
        if label:
            return self._manifest_component_line(label) or self._line_for_text(label)
        return 0

    def manifest_link(self, label: str = "manifest.xml", line: Any = 0) -> Markup:
        """A link to the exact manifest line, or plain text when unreadable."""
        number = self.manifest_line(label, line)
        if self._manifest_view is not None:
            if number > 0:
                url = f"viewer/manifest.xml.html#L{number}"
                text = label if label and label != "manifest.xml" else f"manifest.xml line {number}"
                if line and label == "manifest.xml":
                    text = f"manifest.xml - line {number}"
                return Markup(
                    f'<a class="loc" href="{_escape(url)}">{_escape(text)}</a>'
                )
        return Markup(f'<span class="loc muted">{_escape(label)}</span>')

    def manifest_item_link(self, text: str, label: str = "") -> Markup:
        """Link one manifest-signal item (``permission X``) to its line."""
        number = self._line_for_text(text)
        shown = label or text
        if self._manifest_view is not None and number > 0:
            url = f"viewer/manifest.xml.html#L{number}"
            return Markup(
                f'<a class="loc" href="{_escape(url)}">{_escape(shown)}</a>'
            )
        return Markup(f'<span class="muted">{_escape(shown)}</span>')


def _reach_paths(
    report: Report, dynamic_rows: Iterable[dict[str, Any]] | None = None
) -> list[list[str]]:
    paths: list[list[str]] = []
    for hit in report.api_matches:
        if hit.reach_path:
            paths.append(hit.reach_path)
    for technique in report.techniques:
        for hit in technique.hits:
            if hit.reach_path:
                paths.append(hit.reach_path)
        for item in technique.evidence:
            if item.reach_path:
                paths.append(item.reach_path)
        for row in [*technique.library_evidence, *technique.dead_code_evidence]:
            path = row.get("reach_path")
            if path:
                paths.append(list(path))
    if dynamic_rows is None:
        loading = report.dynamic_code_loading or {}
        dynamic_rows = [
            row
            for name, _title in _DYNAMIC_COLLECTIONS
            for row in (loading.get(name) or [])
        ]
    for row in dynamic_rows:
        if row.get("reach_path"):
            paths.append(list(row["reach_path"]))
    return paths


def _report_targets(
    report: Report,
    node_info: dict[str, dict[str, str]],
    dynamic_rows: Iterable[dict[str, Any]] | None = None,
    intent_findings: Iterable[dict[str, Any]] | None = None,
) -> set[str]:
    """Every smali file the report links to (viewer pages are only these)."""
    targets: set[str] = set()

    def add(rel: Any) -> None:
        value = ReportLinks.normalize(rel)
        if value:
            targets.add(value)

    def add_location(location: Any) -> None:
        if location is not None and getattr(location, "dex", "") != "resources":
            add(location.smali_file)

    for hit in report.api_matches:
        add_location(hit.location)
    for hit in report.indicator_hits:
        add_location(hit.location)
    for technique in report.techniques:
        for hit in technique.hits:
            add_location(hit.location)
        for hit in technique.indicator_hits:
            add_location(hit.location)
        for item in technique.evidence:
            add_location(item.location)
        for row in [*technique.library_evidence, *technique.dead_code_evidence]:
            add(row.get("smali_file"))
        for row in technique.intent_findings:
            add(row.get("smali_file"))
            for key in ("destination_location", "construction_location", "sink_location"):
                location = row.get(key)
                if isinstance(location, dict):
                    add(location.get("smali_file"))
    if dynamic_rows is None:
        loading = report.dynamic_code_loading or {}
        dynamic_rows = [
            row
            for name, _title in _DYNAMIC_COLLECTIONS
            for row in (loading.get(name) or [])
        ]
    for row in intent_findings or []:
        add(row.get("smali_file"))
        for key in ("destination_location", "construction_location", "sink_location"):
            location = row.get(key)
            if isinstance(location, dict):
                add(location.get("smali_file"))
    for row in dynamic_rows:
        add(row.get("smali_file"))
    behaviors = report.behavior_findings or {}
    for key in ("payload_decryption", "installer_session", "component_toggle"):
        for row in behaviors.get(key) or []:
            add(row.get("smali_file"))
    for path in _reach_paths(report, dynamic_rows):
        for node in path:
            info = node_info.get(node) or {}
            add(info.get("smali_file"))
    return targets


def write_smali_viewer(outdir: Path, disasm_dir: Path, hits: Iterable[ApiHit]) -> str:
    """Backwards-compatible helper: render viewer pages for API hit files."""
    links = ReportLinks(outdir, disasm_dir)
    links.prepare({hit.location.smali_file for hit in hits if hit.location.smali_file})
    return "viewer/<smali path>.html#L<line>"


#: Fields that only exist in call-graph mode.  Normal-mode report.json omits
#: them entirely, so a consumer can tell the two layouts apart structurally.
_REACH_KEYS = frozenset(
    {
        "reachability",
    "reach_root_categories",
        "reachable_from_entry",
        "reach_entry",
        "reach_path",
        "reach_class",
        "reach_intent_frame",
        "reachable",
        "dead_code_evidence",
        "entry_points",
        "reachable_hits",
        "library_driven_hits",
        "unreachable_hits",
        "unknown_reach_hits",
    }
)


def _prune_reach(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _prune_reach(item)
            for key, item in value.items()
            if key not in _REACH_KEYS
        }
    if isinstance(value, list):
        return [_prune_reach(item) for item in value]
    return value


def write_reports(
    outdir: Path,
    report: Report,
    disasm: DisasmResult,
    config: Config,
    json_only: bool = False,
    intent_findings: Iterable[dict[str, Any]] | None = None,
    payload_blobs: Iterable[dict[str, Any]] | None = None,
) -> None:
    call_graph = report.mode == "call_graph"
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

    # B4: there is exactly one hit file (api_matches.jsonl, --debug only); the
    # duplicate api_matches.json is never written.
    report.api_matches_truncated = False

    if json_only:
        pass
    # Only the files this report links to get a viewer page; a location whose
    # page cannot be written renders as plain text instead of a dead link.
    node_info = disasm.method_nodes if call_graph else {}
    links = ReportLinks(outdir, disasm.disasm_dir)
    # The HTML shows a bounded, prioritised view of the dynamic findings; only
    # those displayed rows need viewer pages.  report.json keeps them all.
    dynamic_view = dynamic_presentation(report.dynamic_code_loading)
    intent_rows = list(intent_findings) if intent_findings is not None else None
    links.prepare(
        _report_targets(report, node_info, dynamic_view["rows"], intent_rows), node_info
    )
    # Record unwritten viewer files in Limitations.
    if getattr(links, "_unavailable", None):
        report.limitations.append(
            Limitation(
                kind="unwritten_viewer_files",
                message=(
                    "Viewer pages that could not be written are shown as plain "
                    "text instead of links."
                ),
                count=len(links._unavailable),
            )
        )
    payload = report.model_dump()
    if not call_graph:
        payload = _prune_reach(payload)
    (outdir / "report.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    if json_only:
        return
    # Payload pages: one per encrypted or suspicious blob, then the two full
    # lists the "Show all" buttons open.  report.html itself stays small.
    payload_links = PayloadLinks(outdir, config)
    for blob in payload_blobs or []:
        payload_links.add(blob)
    payload_view = payload_presentation(report.payload_inventory)
    if payload_view["total"]:
        _write_payload_index(
            outdir,
            payload_links,
            payload_view["all"],
            title="Payload inventory",
            note="Every packed, inflated, native or high-entropy payload the "
            "extractor followed, in relevance order.",
            analysis=False,
        )
        _write_payload_index(
            outdir,
            payload_links,
            payload_view["all"],
            title="Payload analysis",
            note="One row per payload entry followed into the sample, in "
            "relevance order.",
            analysis=True,
        )
    viewer_note = "viewer/<smali path>.html#L<line>"
    if config.full_report:
        features = report.features
    else:
        features = [
            feature
            for feature in report.features
            if feature.status in ("detected", "partial_evidence", "context_required")
        ]
    features = sorted(
        features, key=finding_sort_key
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
    techniques = {feature.feature_id: list(feature.techniques) for feature in features}
    for technique_list in techniques.values():
        technique_list.sort(
            key=finding_sort_key
        )

    # A8: the template is HTML, and ``report.html.j2`` does not match
    # ``select_autoescape(["html"])``.  Autoescape explicitly, unconditionally.
    environment = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=True,
    )
    # The HTML shows a short signal summary: name, status and at most three
    # matching items.  ``exclusions`` (framework/library items that were not
    # treated as evidence) stays in report.json for tooling and is never
    # rendered.
    manifest_signals_html = [
        {key: value for key, value in signal.items() if key != "exclusions"}
        for signal in report.manifest_signals
    ]
    (
        intent_type_rows,
        intent_groups,
        intent_internal,
        intent_summary,
    ) = intent_presentation(report.techniques, intent_rows)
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
        call_graph=call_graph,
        dynamic=report.dynamic_code_loading,
        dynamic_view=dynamic_view,
        loc=links.link,
        frame=links.frame,
        manifest_link=links.manifest_link,
        manifest_item_link=links.manifest_item_link,
        manifest_signals=manifest_signals_html,
        payload=payload_view,
        payload_path=payload_links.link,
        intent_type_rows=intent_type_rows,
        intent_groups=intent_groups,
        intent_internal=intent_internal,
        intent_summary=intent_summary,
        status_order=list(_REPORT_STATUS_ORDER),
        inactive_features=sorted([f for f in report.features if f.status in ("not_detected", "not_evaluated")], key=finding_sort_key) if not config.full_report else [],
    )
    (outdir / "report.html").write_text(rendered, encoding="utf-8")
    log.info("reports written to %s", outdir)
