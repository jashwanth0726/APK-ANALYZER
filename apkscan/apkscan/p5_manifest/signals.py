"""Manifest-only overlay signals (CHANGE 6).

The overlay is deliberately separate from the technique registry: a signal
annotates the report and never changes a technique status or evaluation.json.
"""
from __future__ import annotations

from typing import Any

from ..logging_util import get_logger
from .manifest import ManifestInfo

log = get_logger(__name__)

ALLOWED_MATCH_KEYS = frozenset(
    {
        "any_of",
        "permissions_any_of",
        "component_action",
        "service_attr",
        "meta",
        "application_attr",
        "accessibility_config",
        "launcher_absent",
        "launcher_present",
    }
)
ALLOWED_COMPONENT_MATCH_KEYS = frozenset(
    {
        "component_types",
        "actions_any_of",
        "exported",
        "foreign_action_prefix",
    }
)
_PLATFORM_PREFIXES = ("android.", "com.android.", "com.google.")


def match_key_problems(match: Any) -> list[str]:
    """Return every unknown key in a signal's ``match`` block (for validation)."""
    problems: list[str] = []
    if not isinstance(match, dict):
        return ["match is not an object"]
    for key, value in match.items():
        if key not in ALLOWED_MATCH_KEYS:
            problems.append(f"unknown match key {key!r}")
            continue
        if key == "any_of":
            if not isinstance(value, list):
                problems.append("any_of is not a list")
                continue
            for index, condition in enumerate(value):
                problems.extend(
                    f"any_of[{index}]: {problem}" for problem in match_key_problems(condition)
                )
        elif key == "component_action" and isinstance(value, dict):
            for sub_key in value:
                if sub_key not in ALLOWED_COMPONENT_MATCH_KEYS:
                    problems.append(f"unknown component_action key {sub_key!r}")
    return problems


def _foreign_action(action: str, package: str | None) -> bool:
    if not action or "." not in action:
        return False
    if action.startswith(_PLATFORM_PREFIXES):
        return False
    if package and (action == package or action.startswith(f"{package}.")):
        return False
    return True


def _permissions(condition: dict[str, Any], manifest: ManifestInfo) -> list[str] | None:
    wanted = [str(value) for value in condition.get("permissions_any_of") or []]
    held = [value for value in wanted if value in manifest.permissions]
    return held or None


def _component_action(
    condition: dict[str, Any], manifest: ManifestInfo
) -> list[str] | None:
    types = [str(value) for value in condition.get("component_types") or []]
    actions = {str(value) for value in condition.get("actions_any_of") or []}
    exported = condition.get("exported")
    foreign = bool(condition.get("foreign_action_prefix"))
    matched: list[str] = []
    for component in manifest.components:
        if types and component.get("type") not in types:
            continue
        if exported is not None and component.get("exported_bool") is not exported:
            continue
        component_actions = [str(value) for value in component.get("actions") or []]
        if actions:
            hits = [action for action in component_actions if action in actions]
        elif foreign:
            hits = [
                action
                for action in component_actions
                if _foreign_action(action, manifest.package)
            ]
        else:
            hits = []
        if foreign and actions:
            hits = [
                action
                for action in hits
                if _foreign_action(action, manifest.package)
            ]
        if not actions and not foreign:
            matched.append(f"{component.get('type')} {component.get('name')}")
            continue
        if hits:
            matched.append(
                f"{component.get('type')} {component.get('name')} -> {', '.join(hits)}"
            )
    return matched or None


def _service_attr(condition: dict[str, Any], manifest: ManifestInfo) -> list[str] | None:
    wanted = {
        str(value) for value in condition.get("foreground_service_type_any_of") or []
    }
    matched = []
    for component in manifest.components:
        if component.get("type") != "service":
            continue
        declared = set(component.get("foreground_service_types") or [])
        hits = sorted(wanted & declared)
        if hits:
            matched.append(f"service {component.get('name')} -> {', '.join(hits)}")
    return matched or None


def _meta(condition: dict[str, Any], manifest: ManifestInfo) -> list[str] | None:
    name = str(condition.get("name") or "")
    value = str(condition.get("value") or "")
    matched = []
    for component in manifest.components:
        for item in component.get("meta") or []:
            if name and item.get("name") != name:
                continue
            if value and item.get("value") != value:
                continue
            matched.append(f"meta {item.get('name')} on {component.get('name')}")
    return matched or None


def _application_attr(
    condition: dict[str, Any], manifest: ManifestInfo
) -> list[str] | None:
    for key, wanted in condition.items():
        if key == "usesCleartextTraffic" and manifest.uses_cleartext_traffic == bool(wanted):
            return [f"application {key}={wanted}"]
    return None


def _accessibility(condition: dict[str, Any], manifest: ManifestInfo) -> list[str] | None:
    wanted = [str(value) for value in condition.get("any_of") or []]
    matched = []
    for service in manifest.accessibility_services:
        config = service.get("config") or {}
        hits = [
            flag
            for flag in wanted
            if config.get(flag) is True
        ]
        if hits:
            matched.append(f"service {service.get('name')} -> {', '.join(hits)}")
    return matched or None


def _match(condition: Any, manifest: ManifestInfo) -> list[str] | None:
    if not isinstance(condition, dict):
        return None
    if "any_of" in condition:
        matched: list[str] = []
        for branch in condition.get("any_of") or []:
            found = _match(branch, manifest)
            if found:
                matched.extend(found)
        return matched or None
    matched = []
    if "permissions_any_of" in condition:
        found = _permissions(condition, manifest)
        if not found:
            return None
        matched.extend(f"permission {value}" for value in found)
    if "component_action" in condition:
        found = _component_action(condition["component_action"], manifest)
        if not found:
            return None
        matched.extend(found)
    if "service_attr" in condition:
        found = _service_attr(condition["service_attr"], manifest)
        if not found:
            return None
        matched.extend(found)
    if "meta" in condition:
        found = _meta(condition["meta"], manifest)
        if not found:
            return None
        matched.extend(found)
    if "application_attr" in condition:
        found = _application_attr(condition["application_attr"], manifest)
        if not found:
            return None
        matched.extend(found)
    if "accessibility_config" in condition:
        found = _accessibility(condition["accessibility_config"], manifest)
        if not found:
            return None
        matched.extend(found)
    if condition.get("launcher_absent") is True and manifest.launcher_present:
        return None
    if condition.get("launcher_present") is True and not manifest.launcher_present:
        return None
    return matched or None


def evaluate_signals(
    signals: list[dict[str, Any]], manifest: ManifestInfo
) -> list[dict[str, Any]]:
    """Return the signals that matched, each with the manifest items that fired."""
    if not manifest.available:
        return []
    results: list[dict[str, Any]] = []
    for signal in signals:
        signal_id = str(signal.get("signal_id") or "")
        matched = _match(signal.get("match") or {}, manifest)
        if not matched:
            continue
        results.append(
            {
                "signal_id": signal_id,
                "name": str(signal.get("name") or signal_id),
                "severity": str(signal.get("severity") or "low"),
                "mitre": list(signal.get("mitre") or []),
                "description": str(signal.get("description") or ""),
                "matched": matched,
            }
        )
    log.info("%d manifest signal(s) matched", len(results))
    return results
