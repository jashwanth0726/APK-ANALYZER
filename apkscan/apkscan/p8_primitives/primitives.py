"""Phase 8: shared primitive evaluation.

A primitive is satisfied when the number of distinct *app-origin* API ids
(private registry override respected) reaches ``min_distinct`` and its
``requires`` manifest condition holds.
"""
from __future__ import annotations

from ..evidence import eligible_api

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..logging_util import get_logger
from ..models import ApiHit
from ..p2_disasm.disasm import iter_hits
from ..p5_manifest.manifest import ManifestInfo
from ..registry.loader import Registries

log = get_logger(__name__)

#: String conditions the primitive evaluator understands without a dict wrapper.
MANIFEST_CONDITIONS = frozenset({"accessibility_service_declared"})
MANIFEST_CONDITION_PREFIXES = ("permission:", "service_permission:")
MANIFEST_CONDITION_KEYS = frozenset({"manifest", "manifest_any_of"})


@dataclass
class PrimitiveResult:
    primitives: dict[str, dict[str, Any]] = field(default_factory=dict)

    def satisfied(self, primitive_id: str) -> bool:
        return self.primitives.get(primitive_id, {}).get("status") == "satisfied"

    def get(self, primitive_id: str) -> dict[str, Any]:
        return self.primitives.get(primitive_id, {})

    def write(self, path: Path) -> None:
        import json

        path.write_text(
            json.dumps(self.primitives, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )


def manifest_condition_problems(condition: Any) -> list[str]:
    """Describe every ``requires`` construct this evaluator does not know.

    Registry changes must fail loudly, so the validator turns these into
    warnings in ``registry_issues.json`` instead of a silent false negative.
    """
    problems: list[str] = []

    def walk(item: Any) -> None:
        if isinstance(item, dict):
            for key, value in item.items():
                if key not in MANIFEST_CONDITION_KEYS:
                    problems.append(f"unknown requires key {key!r}")
                    continue
                if key == "manifest_any_of":
                    if not isinstance(value, list):
                        problems.append("manifest_any_of is not a list")
                    for child in value if isinstance(value, list) else []:
                        walk(child)
                else:
                    walk(value)
        elif isinstance(item, list):
            for child in item:
                walk(child)
        elif isinstance(item, str):
            text = item.strip()
            if text in MANIFEST_CONDITIONS:
                return
            for prefix in MANIFEST_CONDITION_PREFIXES:
                if text.startswith(prefix) and text.split(":", 1)[1].strip():
                    return
            problems.append(f"unknown requires condition {text!r}")
        elif item is None:
            problems.append("null requires condition")
        else:
            problems.append(f"unsupported requires condition {item!r}")

    if condition:
        walk(condition)
    return problems


def _condition_ok(condition: Any, manifest: ManifestInfo) -> tuple[bool, str]:
    if not condition:
        return True, "no requirement"
    if isinstance(condition, str):
        # ``requires`` items are often bare strings, e.g.
        # "permission:android.permission.SYSTEM_ALERT_WINDOW".
        condition = {"manifest": condition}
    if isinstance(condition, list):
        for item in condition:
            ok, detail = _condition_ok(item, manifest)
            if ok:
                return True, detail
        return False, "none of the manifest alternatives hold"
    if not isinstance(condition, dict):
        return False, f"unknown condition {condition!r}"
    if "manifest_any_of" in condition:
        details = []
        for item in condition["manifest_any_of"]:
            ok, detail = _condition_ok(item, manifest)
            if ok:
                return True, detail
            details.append(detail)
        return False, "; ".join(details)
    manifest_condition = str(condition.get("manifest") or "")
    if manifest_condition == "accessibility_service_declared":
        ok = bool(manifest.accessibility_services)
        return ok, "accessibility service declared" if ok else "no accessibility service"
    if manifest_condition.startswith("permission:"):
        permission = manifest_condition.split(":", 1)[1]
        ok = permission in manifest.permissions
        return ok, f"permission {permission} {'held' if ok else 'missing'}"
    if manifest_condition.startswith("service_permission:"):
        permission = manifest_condition.split(":", 1)[1]
        ok = any(
            permission in (component.get("permission") or "")
            for component in manifest.components
        )
        return ok, f"service permission {permission} {'declared' if ok else 'missing'}"
    return False, f"unknown manifest condition {manifest_condition!r}"


def evaluate_primitives(
    hits_path: Path, registries: Registries, manifest: ManifestInfo
) -> PrimitiveResult:
    result = PrimitiveResult()
    api_to_primitives: dict[str, list[str]] = {}
    for primitive_id, definition in registries.primitives.items():
        for api_id in definition.get("apis") or []:
            api_to_primitives.setdefault(api_id, []).append(primitive_id)
    found: dict[str, set[str]] = {primitive_id: set() for primitive_id in registries.primitives}
    seen_hits: dict[str, list[ApiHit]] = {primitive_id: [] for primitive_id in registries.primitives}

    for hit in iter_hits(hits_path):
        for primitive_id in api_to_primitives.get(hit.api_id, []):
            if not eligible_api(hit):
                continue
            found[primitive_id].add(hit.api_id)
            if len(seen_hits[primitive_id]) < 20:
                seen_hits[primitive_id].append(hit)

    for primitive_id, definition in sorted(registries.primitives.items()):
        min_distinct = int(definition.get("min_distinct") or 1)
        distinct = sorted(found[primitive_id])
        requires_ok, requires_detail = _condition_ok(definition.get("requires"), manifest)
        if len(distinct) >= min_distinct and requires_ok:
            status = "satisfied"
        elif distinct:
            status = "partial"
        else:
            status = "not_satisfied"
        result.primitives[primitive_id] = {
            "status": status,
            "distinct_api_ids": distinct,
            "distinct_count": len(distinct),
            "min_distinct": min_distinct,
            "requires_ok": requires_ok,
            "requires_detail": requires_detail,
            "hits": [hit.model_dump() for hit in seen_hits[primitive_id]],
        }
        log.debug(
            "primitive %s: %s (%d/%d, requires=%s)",
            primitive_id,
            status,
            len(distinct),
            min_distinct,
            requires_ok,
        )
    return result
