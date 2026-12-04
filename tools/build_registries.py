#!/usr/bin/env python3
"""Expand the compact registry seeds into the canonical registry JSON files.

The seeds exist so the registry data can be reviewed and diffed as compact,
one-record-per-line text.  This script is the single place that knows the
seed encoding; the rest of apkscan only ever reads the generated JSON.

Run:  python tools/build_registries.py
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEEDS = ROOT / "registries" / "seeds"
OUT = ROOT / "registries"

MEMBER_TYPE = {
    "": "method",
    "mi": "method",
    "ci": "constructor",
    "fr": "field",
    "co": "callback",
    "cr": "class",
}
MATCH_TYPE = {
    "": "method_invocation",
    "mi": "method_invocation",
    "ci": "constructor_invocation",
    "fr": "field_read",
    "co": "callback_override",
    "cr": "class_reference",
}
NAME_KEY = {
    "method": "method_name",
    "field": "field_name",
    "callback": "callback_name",
    "constructor": "constructor_name",
}
API_SOURCE = {
    "": "android_sdk",
    "gms": "google_play_services",
    "jsl": "java_standard_library",
    "tps": "third_party_sdk",
    "androidx": "androidx",
    "ar": "android_runtime",
    "firebase": "firebase",
    "aha": "android_hidden_api",
}


def build_api_registry() -> dict:
    signatures = []
    for raw in (SEEDS / "api_registry.psv").read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        # A six-field line ending in a known source code omitted the empty
        # descriptors column: id|class|member|mt|mode|src.
        if len(parts) == 6 and parts[5] in API_SOURCE:
            parts = parts[:5] + [""] + [parts[5]]
        while len(parts) < 7:
            parts.append("")
        api_id, descriptor, member, mt_code, mode, desc, src = parts[:7]
        member_type = MEMBER_TYPE[mt_code]
        entry = {
            "api_id": f"API{int(api_id):06d}",
            "class_descriptor": descriptor,
            "member_type": member_type,
        }
        if member_type != "class" and member:
            entry[NAME_KEY[member_type]] = member
        entry["match_type"] = MATCH_TYPE[mt_code]
        entry["match_mode"] = mode or "all_overloads"
        if desc:
            entry["descriptors"] = [desc]
        entry["api_source"] = API_SOURCE[src]
        signatures.append(entry)
    return {
        "catalog_name": "Android APK Capability API and Feature Registry",
        "schema_version": "2.4.0",
        "catalog_version": "2.4.0",
        "platform": "Android",
        "analysis_type": "static_api_analysis",
        "feature_range": "F01-F55",
        "api_signatures": signatures,
    }


def expand_apis(spec: str) -> dict[str, list[str]]:
    """Expand ``p11,s13-21,g70`` (tier letter + id / id range) to api ids."""
    tiers: dict[str, list[str]] = {}
    if not spec:
        return tiers
    name = {"p": "primary", "s": "supporting", "c": "contextual", "g": "generic"}
    tier: str | None = None
    for token in spec.split(","):
        token = token.strip()
        if not token:
            continue
        match = re.match(r"^([pscg])(.*)$", token)
        if match:
            tier = name[match.group(1)]
            token = match.group(2)
        if tier is None:
            raise ValueError(f"api list must start with a tier letter: {spec!r}")
        if "-" in token:
            start, end = token.split("-")
            numbers = range(int(start), int(end) + 1)
        else:
            numbers = [int(token)]
        bucket = tiers.setdefault(tier, [])
        bucket.extend(f"API{number:06d}" for number in numbers)
    return tiers


def build_feature_registry(api_ids: set[str]) -> dict:
    meta = json.loads((SEEDS / "feature_registry_meta.json").read_text(encoding="utf-8"))
    features: list[dict] = []
    current: dict | None = None
    technique_count = 0
    referenced: set[str] = set()

    for raw in (SEEDS / "feature_registry.tsv").read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        kind = parts[0]

        if kind == "F":
            if len(parts) < 7:
                raise ValueError(f"short feature seed line: {line[:80]}")
            extras = json.loads(parts[6]) if parts[6].strip() else {}
            current = {
                "feature_id": parts[1],
                "feature_name": parts[2],
                "description": parts[5],
                "category": parts[3],
                "techniques": [],
                "severity": parts[4],
            }
            if extras.get("detection_style"):
                current["detection_style"] = extras["detection_style"]
            if extras.get("uses_primitives"):
                current["uses_primitives"] = extras["uses_primitives"]
            if extras.get("composite_rule"):
                current["composite_rule"] = extras["composite_rule"]
            features.append(current)
            continue

        if kind != "T" or current is None:
            raise ValueError(f"unexpected seed line: {line[:80]}")
        while len(parts) < 12:
            parts.append("")
        extras = json.loads(parts[11]) if parts[11].strip() else {}
        (
            _kind,
            technique_id,
            name,
            roles,
            detectability,
            severity,
            mitre,
            apis_spec,
            rule,
            layer,
            confidence,
            _extras,
        ) = parts
        technique = {
            "technique_id": technique_id,
            "technique_name": name,
            "roles": [r for r in roles.split(",") if r],
            "api_detectability": detectability,
        }
        apis = expand_apis(apis_spec)
        if apis:
            technique["apis"] = apis
            for ids in apis.values():
                referenced.update(ids)
        elif "ina" in extras:
            technique["apis"] = {}
        if extras.get("rd"):
            technique["role_detail"] = extras["rd"]
        technique["severity"] = severity
        technique["mitre_attack_mobile"] = [m for m in mitre.split(",") if m]
        if extras.get("ind"):
            technique["indicators"] = extras["ind"]
        if extras.get("me"):
            technique["manifest_evidence"] = extras["me"]
        if extras.get("ac"):
            technique["arg_constraints"] = extras["ac"]
        technique["evidence_rule"] = json.loads(rule)
        technique["detection_layer"] = layer
        if extras.get("max"):
            technique["max_status"] = extras["max"]
        if extras.get("ags"):
            # Round 6 (D): argument-gated techniques cap at context_required
            # instead of partial_evidence while the arguments are unresolved.
            technique["arg_gate_status"] = extras["ags"]
        if extras.get("todo"):
            technique["todo"] = extras["todo"]
        technique["confidence_weight"] = float(confidence)
        if extras.get("ina"):
            technique["apis_inactive"] = extras["ina"]
        current["techniques"].append(technique)
        technique_count += 1

    dangling = sorted(referenced - api_ids)
    # Keep the original top-level ordering: metadata, features, then the shared
    # sections that live in the meta seed.
    ordered = {k: v for k, v in meta.items() if k not in {
        "shared_primitives", "indicator_sets", "library_attribution_note",
        "severity_scale", "mitre_note", "changelog_3_2",
    }}
    ordered["features"] = features
    for key in ("shared_primitives", "indicator_sets", "library_attribution_note",
                "severity_scale", "mitre_note", "changelog_3_2"):
        ordered[key] = meta[key]
    return ordered, technique_count, dangling


def main() -> int:
    api_registry = build_api_registry()
    api_ids = {entry["api_id"] for entry in api_registry["api_signatures"]}
    feature_registry, technique_count, dangling = build_feature_registry(api_ids)
    features = feature_registry["features"]
    techniques = sum(len(feature["techniques"]) for feature in features)
    problems = []
    if len(api_registry["api_signatures"]) != 472:
        problems.append(f"expected 472 API signatures, got {len(api_registry['api_signatures'])}")
    if len(features) != 55:
        problems.append(f"expected 55 features, got {len(features)}")
    if techniques != 162:
        problems.append(f"expected 162 techniques, got {techniques}")
    if len(feature_registry["indicator_sets"]) != 28:
        problems.append("expected 28 indicator sets")
    if len(feature_registry["shared_primitives"]) != 5:
        problems.append("expected 5 shared primitives")
    if dangling:
        problems.append(f"feature registry references unknown api ids: {dangling}")

    (OUT / "api_registry_v2_4_smali.json").write_text(
        json.dumps(api_registry, indent=1, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (OUT / "feature_registry_F01_F55_v3_2.json").write_text(
        json.dumps(feature_registry, indent=1, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"api signatures: {len(api_registry['api_signatures'])}")
    print(f"features: {len(features)}  techniques: {techniques}")
    if problems:
        for problem in problems:
            print(f"ERROR: {problem}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
