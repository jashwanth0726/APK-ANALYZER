"""Manifest-only overlay signals (CHANGE 6).

The overlay is deliberately separate from the technique registry: a signal
annotates the report and never changes a technique status or evaluation.json.
"""
from __future__ import annotations

import re
from typing import Any, Iterable

from ..logging_util import get_logger
from .manifest import ManifestInfo

log = get_logger(__name__)

ALLOWED_MATCH_KEYS = frozenset(
    {
        "any_of",
        "permissions_any_of",
        "permissions_all_of",
        "component_action",
        "service_attr",
        "no_foreground_service_type",
        "meta",
        "application_attr",
        "accessibility_config",
        "launcher_absent",
        "launcher_present",
        "native_elf_in_assets",
        "random_component_names",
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
_PLATFORM_REASON = "platform/Google package"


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


def _dotted_prefix(descriptor_prefix: str) -> str:
    """``Landroidx/`` -> ``androidx.`` so manifest class names can match it."""
    text = descriptor_prefix
    if text.startswith("L"):
        text = text[1:]
    if text.endswith("/"):
        text = text[:-1]
    text = text.replace("/", ".")
    return text if text.endswith(".") else f"{text}."


def _foreign_exclusion(
    action: str, package: str | None, library_prefixes: Iterable[str]
) -> str | None:
    """Why ``action`` is not a foreign package action, or ``None`` if it is."""
    if not action or "." not in action:
        return "not a package-qualified action"
    if action.startswith(_PLATFORM_PREFIXES):
        return _PLATFORM_REASON
    if package and (action == package or action.startswith(f"{package}.")):
        return "the app's own package"
    for prefix in library_prefixes:
        dotted = _dotted_prefix(prefix)
        if action.startswith(dotted):
            return f"library prefix {dotted}"
    return None


def _descriptor(name: str) -> str:
    if name.startswith("L") and name.endswith(";"):
        return name
    return "L" + name.replace(".", "/") + ";"


def _class_present(name: str, class_names: set[str] | None) -> bool | None:
    if class_names is None:
        return None
    return _descriptor(name) in class_names


def _presence_label(name: str, class_names: set[str] | None) -> str:
    present = _class_present(name, class_names)
    if present is None:
        return "class presence unknown"
    return "class present in DEX" if present else "class not in DEX"


def _permissions(condition: dict[str, Any], manifest: ManifestInfo) -> list[str] | None:
    wanted = [str(value) for value in condition.get("permissions_any_of") or []]
    held = [value for value in wanted if value in manifest.permissions]
    return held or None


def _permissions_all(
    condition: dict[str, Any], manifest: ManifestInfo
) -> list[str] | None:
    wanted = [str(value) for value in condition.get("permissions_all_of") or []]
    if not wanted:
        return None
    if all(value in manifest.permissions for value in wanted):
        return [f"permission {value}" for value in wanted]
    return None


def _no_foreground_service_type(
    condition: dict[str, Any], manifest: ManifestInfo
) -> list[str] | None:
    """True only when no service declares one of the named FGS types."""
    forbidden = {
        str(value) for value in condition.get("no_foreground_service_type") or []
    }
    if not forbidden:
        return None
    for component in manifest.components:
        if component.get("type") != "service":
            continue
        declared = set(component.get("foreground_service_types") or [])
        if forbidden & declared:
            return None
    return ["no service declares foregroundServiceType " + ", ".join(sorted(forbidden))]


def _looks_random(token: str) -> bool:
    """Documented random-identifier heuristic for component class names.

    A segment is random-looking when (a) it mixes at least two digits with at
    least two letters, or (b) it is at least six letters long and at least 70%
    of them are consonants.  Ordinary names such as ``AccessibilitySvc`` fail
    both tests, while packer names such as ``Ra420a12AX`` pass the first.
    """
    cleaned = re.sub(r"[^0-9A-Za-z]", "", token)
    if len(cleaned) < 6:
        return False
    digits = sum(1 for char in cleaned if char.isdigit())
    letters = sum(1 for char in cleaned if char.isalpha())
    if digits >= 2 and letters >= 2:
        return True
    if letters < 6:
        return False
    vowels = set("aeiouAEIOU")
    consonants = sum(1 for char in cleaned if char.isalpha() and char not in vowels)
    return consonants / letters >= 0.7


def _random_component_names(manifest: ManifestInfo) -> list[str] | None:
    names = [str(component.get("name") or "") for component in manifest.components]
    names = [name for name in names if name]
    if not names:
        return None
    suspicious = [
        name
        for name in names
        if _looks_random(name.rsplit(".", 1)[-1])
    ]
    if len(suspicious) / len(names) <= 0.5:
        return None
    return [f"{len(suspicious)} of {len(names)} component names look random", *suspicious[:10]]


def _component_action(
    condition: dict[str, Any],
    manifest: ManifestInfo,
    library_prefixes: Iterable[str],
    class_names: set[str] | None,
    exclusions: list[str],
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
        name = str(component.get("name") or "")
        component_actions = [str(value) for value in component.get("actions") or []]
        if foreign:
            # Framework/library components are not evidence of a foreign
            # package intent: androidx.work's own diagnostics receiver, for
            # example, follows its library's internal action.
            library_prefix = next(
                (
                    _dotted_prefix(prefix)
                    for prefix in library_prefixes
                    if name.startswith(_dotted_prefix(prefix))
                ),
                None,
            )
            if library_prefix:
                exclusions.append(f"component {name} (library prefix {library_prefix})")
                continue
            candidates = (
                [action for action in component_actions if action in actions]
                if actions
                else component_actions
            )
            hits: list[str] = []
            for action in candidates:
                reason = _foreign_exclusion(action, manifest.package, library_prefixes)
                if reason:
                    exclusions.append(f"action {action} on {name} ({reason})")
                    continue
                hits.append(action)
        else:
            hits = [action for action in component_actions if action in actions]
        if not actions and not foreign:
            matched.append(f"{component.get('type')} {name}")
            continue
        if hits:
            matched.append(
                f"{component.get('type')} {name} "
                f"({_presence_label(name, class_names)}) -> {', '.join(hits)}"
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


def _match(
    condition: Any,
    manifest: ManifestInfo,
    library_prefixes: Iterable[str],
    class_names: set[str] | None,
    exclusions: list[str],
    native_assets: bool = False,
) -> list[str] | None:
    if not isinstance(condition, dict):
        return None
    if "any_of" in condition:
        matched: list[str] = []
        for branch in condition.get("any_of") or []:
            found = _match(
                branch, manifest, library_prefixes, class_names, exclusions, native_assets
            )
            if found:
                matched.extend(found)
        return matched or None
    matched = []
    if "permissions_any_of" in condition:
        found = _permissions(condition, manifest)
        if not found:
            return None
        matched.extend(f"permission {value}" for value in found)
    if "permissions_all_of" in condition:
        found = _permissions_all(condition, manifest)
        if not found:
            return None
        matched.extend(found)
    if "no_foreground_service_type" in condition:
        found = _no_foreground_service_type(condition, manifest)
        if not found:
            return None
        matched.extend(found)
    if condition.get("native_elf_in_assets") is True:
        if not native_assets:
            return None
        matched.append("ELF shared object under assets/")
    if condition.get("random_component_names") is True:
        found = _random_component_names(manifest)
        if not found:
            return None
        matched.extend(found)
    if "component_action" in condition:
        found = _component_action(
            condition["component_action"],
            manifest,
            library_prefixes,
            class_names,
            exclusions,
        )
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
    signals: list[dict[str, Any]],
    manifest: ManifestInfo,
    class_names: set[str] | None = None,
    library_prefixes: Iterable[str] = (),
    native_assets: bool = False,
) -> list[dict[str, Any]]:
    """Return the signals that matched, each with the manifest items that fired.

    ``class_names`` (descriptors from the analyzed DEX) lets a component match
    say whether the class actually exists in the code.  ``library_prefixes``
    excludes bundled framework/library components and actions from the
    foreign-action signal.
    """
    if not manifest.available:
        return []
    results: list[dict[str, Any]] = []
    for signal in signals:
        signal_id = str(signal.get("signal_id") or "")
        exclusions: list[str] = []
        matched = _match(
            signal.get("match") or {},
            manifest,
            library_prefixes,
            class_names,
            exclusions,
            native_assets=native_assets,
        )
        if not matched:
            continue
        entry: dict[str, Any] = {
            "signal_id": signal_id,
            "name": str(signal.get("name") or signal_id),
            "severity": str(signal.get("severity") or "low"),
            "mitre": list(signal.get("mitre") or []),
            "description": str(signal.get("description") or ""),
            "matched": matched,
        }
        if exclusions:
            entry["exclusions"] = list(dict.fromkeys(exclusions))
        results.append(entry)
    log.info("%d manifest signal(s) matched", len(results))
    return results
