"""Phase 5: turn AndroidManifest.xml (and its config XMLs) into evidence."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from lxml import etree

from ..androguard_compat import resolve_resource_path
from ..config import (
    ACCESSIBILITY_EVENT_BITS,
    ACCESSIBILITY_FLAG_BITS,
    ACCESSIBILITY_TYPE_ALL_MASK,
    FOREGROUND_SERVICE_TYPE_BITS,
    Config,
)
from ..logging_util import get_logger
from ..models import ManifestEvidence
from ..p1_extract.extract import Extracted
from ..registry.loader import Registries

log = get_logger(__name__)

ANDROID_NS = "http://schemas.android.com/apk/res/android"
COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
#: Categories that make a MAIN activity a launcher, strongest role first
#: (FIX 4): a launcher icon wins over a HOME role, which wins over TV, which
#: wins over car.  A sample that declares LAUNCHER *and* LEANBACK_LAUNCHER is
#: a launcher-icon app, not a TV app.
LAUNCHER_CATEGORIES: tuple[tuple[str, str], ...] = (
    ("android.intent.category.LAUNCHER", "launcher_icon"),
    ("android.intent.category.HOME", "home_launcher"),
    ("android.intent.category.LEANBACK_LAUNCHER", "tv"),
    ("android.intent.category.CAR_LAUNCHER", "car"),
)
LAUNCHER_KIND_RANK = {kind: rank for rank, (_category, kind) in enumerate(LAUNCHER_CATEGORIES)}
LAUNCHER_KIND_RANK["none"] = len(LAUNCHER_CATEGORIES)
#: Every manifest evidence ``kind`` the phase 5 evaluator understands.
MANIFEST_EVIDENCE_KINDS = frozenset(
    {
        "permission",
        "component",
        "accessibility_config",
        "launcher_present",
        "launcher_absent",
        "shared_uid_or_privileged_permission",
    }
)


def _local(tag: Any) -> str:
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1]


def _attr(element: Any, name: str, default: str | None = None) -> str | None:
    return element.get(f"{{{ANDROID_NS}}}{name}", element.get(f"android:{name}", default))


def read_package(xml: bytes | None) -> str | None:
    if not xml:
        return None
    try:
        root = etree.fromstring(xml)
    except etree.XMLSyntaxError:
        return None
    return root.get("package")


@dataclass
class ManifestLineIndex:
    """Physical lines of the decoded ``manifest.xml``, for evidence links.

    The report writes the same decoded text the parser reads, so an element's
    ``sourceline`` is the line the viewer numbers.
    """

    permissions: dict[str, int] = field(default_factory=dict)
    components: dict[str, int] = field(default_factory=dict)
    actions: dict[tuple[str, str], int] = field(default_factory=dict)
    categories: dict[tuple[str, str], int] = field(default_factory=dict)
    meta: dict[tuple[str, str], int] = field(default_factory=dict)
    root: int = 0
    launcher: int = 0


def _line_of(element: Any) -> int:
    try:
        return int(getattr(element, "sourceline", 0) or 0)
    except (TypeError, ValueError):
        return 0


@dataclass
class ManifestInfo:
    available: bool = False
    package: str | None = None
    version_name: str = ""
    version_code: str = ""
    min_sdk: str = ""
    target_sdk: str = ""
    permissions: list[str] = field(default_factory=list)
    features: list[str] = field(default_factory=list)
    components: list[dict[str, Any]] = field(default_factory=list)
    accessibility_services: list[dict[str, Any]] = field(default_factory=list)
    device_admins: list[dict[str, Any]] = field(default_factory=list)
    notification_listeners: list[dict[str, Any]] = field(default_factory=list)
    input_methods: list[dict[str, Any]] = field(default_factory=list)
    firebase_services: list[dict[str, Any]] = field(default_factory=list)
    launcher_present: bool = False
    launcher_kind: str = "none"
    launcher_categories: list[str] = field(default_factory=list)
    application_class: str = ""
    app_component_factory: str = ""
    uses_cleartext_traffic: bool | None = None
    shared_user_id: str | None = None
    evidence: dict[str, list[ManifestEvidence]] = field(default_factory=dict)
    #: Line numbers of the decoded manifest, used for evidence links.
    lines: ManifestLineIndex = field(default_factory=ManifestLineIndex)
    error: str = ""

    def to_json(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "package": self.package,
            "version_name": self.version_name,
            "version_code": self.version_code,
            "min_sdk": self.min_sdk,
            "target_sdk": self.target_sdk,
            "permissions": sorted(set(self.permissions)),
            "features": sorted(set(self.features)),
            "launcher_present": self.launcher_present,
            "launcher_kind": self.launcher_kind,
            "launcher_categories": self.launcher_categories,
            "application_class": self.application_class,
            "app_component_factory": self.app_component_factory,
            "uses_cleartext_traffic": self.uses_cleartext_traffic,
            "shared_user_id": self.shared_user_id,
            "components": self.components,
            "accessibility_services": self.accessibility_services,
            "device_admins": self.device_admins,
            "notification_listeners": self.notification_listeners,
            "input_methods": self.input_methods,
            "firebase_services": self.firebase_services,
            "error": self.error,
        }

    def write(self, path: Path) -> None:
        payload = self.to_json()
        payload["technique_evidence"] = {
            technique_id: [item.model_dump() for item in items]
            for technique_id, items in sorted(self.evidence.items())
        }
        path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _qualify(package: str | None, name: str | None) -> str:
    if not name:
        return ""
    if name.startswith("."):
        return f"{package}{name}" if package else name[1:]
    if "." not in name:
        return f"{package}.{name}" if package else name
    return name


def _intent_filters(component: Any) -> list[dict[str, list[str]]]:
    filters = []
    for child in component:
        if _local(child.tag) != "intent-filter":
            continue
        actions, categories = [], []
        for node in child:
            if _local(node.tag) == "action":
                action = _attr(node, "name")
                if action:
                    actions.append(action)
            elif _local(node.tag) == "category":
                category = _attr(node, "name")
                if category:
                    categories.append(category)
        filters.append({"actions": actions, "categories": categories})
    return filters


def component_package_prefixes(xml: bytes | None) -> list[str]:
    """Derive ``Lcom/example/`` prefixes from the manifest's declared classes.

    Used before phase 2: an obfuscated app still usually keeps its components
    in a stable package, which lets ``origin_confidence`` be ``high`` for the
    real entry points without assuming the manifest package owns the code.
    """
    if not xml:
        return []
    try:
        root = etree.fromstring(xml)
    except etree.XMLSyntaxError:
        return []
    package = root.get("package")
    names: list[str] = []
    for application in root.iter():
        if _local(application.tag) != "application":
            continue
        application_name = _qualify(package, _attr(application, "name"))
        if application_name:
            names.append(application_name)
        factory_name = _qualify(package, _attr(application, "appComponentFactory"))
        if factory_name:
            names.append(factory_name)
        for component in application:
            if _local(component.tag) not in COMPONENT_TAGS:
                continue
            name = _qualify(package, _attr(component, "name"))
            if name:
                names.append(name)
    return prefixes_from_names(names)


def declared_class_names(xml: bytes | None) -> list[str]:
    """Every class name the manifest declares (components, application, factory)."""
    if not xml:
        return []
    try:
        root = etree.fromstring(xml)
    except etree.XMLSyntaxError:
        return []
    package = root.get("package")
    names: list[str] = []
    for application in root.iter():
        if _local(application.tag) != "application":
            continue
        for attribute in ("name", "appComponentFactory"):
            name = _qualify(package, _attr(application, attribute))
            if name:
                names.append(name)
        for component in application:
            if _local(component.tag) not in COMPONENT_TAGS:
                continue
            name = _qualify(package, _attr(component, "name"))
            if name:
                names.append(name)
    return list(dict.fromkeys(names))


def prefixes_from_names(names: list[str]) -> list[str]:
    prefixes: set[str] = set()
    for name in names:
        parts = [part for part in name.split(".") if part]
        if len(parts) >= 2:
            prefixes.add("L" + "/".join(parts[:2]) + "/")
        elif parts:
            prefixes.add(f"L{parts[0]}/")
    return sorted(prefixes)


def _resources_by_name(extracted: Extracted) -> dict[str, bytes]:
    mapping: dict[str, bytes] = {}
    for path, data in extracted.xml_resources.items():
        stem = Path(path).stem
        mapping[stem] = data
        mapping[path] = data
    return mapping


_NUMERIC_RESOURCE = re.compile(r"^@?(0x[0-9a-fA-F]+|[0-9a-fA-F]{8})$")


def _int_value(raw: str | None) -> int | None:
    if raw is None:
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        return int(text, 0)
    except ValueError:
        pass
    try:
        return int(text, 16)
    except ValueError:
        return None


def _implicitly_exported(target_sdk: str | None) -> bool:
    """Components with an intent filter are exported by default below API 31.

    ``android:exported`` became mandatory (and defaults to ``false``) with
    targetSdk 31.  An unknown/empty targetSdk predates that rule, so the
    platform default is still ``true``.
    """
    text = str(target_sdk or "").strip()
    if not text:
        return True
    return text.isdigit() and int(text) < 31


def _bool_attr(raw: str | None) -> bool | None:
    if raw is None:
        return None
    text = raw.strip().lower()
    if text in ("true", "1", "0x1"):
        return True
    if text in ("false", "0", "0x0"):
        return False
    return None


def _flag_names(raw: str | None, bits: dict[int, str]) -> tuple[int | None, list[str]]:
    if not raw:
        return None, []
    names = [part.strip() for part in re.split(r"[|,]", raw) if part.strip()]
    value = _int_value(raw)
    if value is None:
        decoded = [name for name in names if name in bits.values()]
        return None, decoded
    return value, [name for bit, name in bits.items() if value & bit]


def _event_type_names(raw: str | None) -> list[str]:
    if not raw:
        return []
    value = _int_value(raw)
    if value is None:
        # Already symbolic (typeViewTextChanged|typeAllMask): keep it verbatim.
        return list(
            dict.fromkeys(part.strip() for part in re.split(r"[|,]", raw) if part.strip())
        )
    names = [name for bit, name in ACCESSIBILITY_EVENT_BITS.items() if value & bit]
    if value == ACCESSIBILITY_TYPE_ALL_MASK:
        names.append("typeAllMask")
    return list(dict.fromkeys(names))


def _resource_for(
    component: Any,
    resources: dict[str, bytes],
    arsc: bytes | None,
    wanted_root: str,
) -> tuple[list[bytes], str, list[str]]:
    """Resolve a component's config XML.

    Handles ``@xml/name`` references, numeric ``@7F...`` IDs (resources.arsc),
    and a root-tag scan over ``res/xml`` when ARSC is unavailable or ambiguous.
    ``@android:...`` references are ignored because their file is not in the APK.
    """
    references: list[str] = []
    for child in component:
        if _local(child.tag) != "meta-data":
            continue
        raw = (_attr(child, "resource") or "").strip()
        if raw:
            references.append(raw)
    for raw in references:
        if raw.startswith("@android:"):
            return [], "unresolved", [raw]
        if raw.startswith("@xml/"):
            key = raw.split("/", 1)[1]
            data = resources.get(key) or resources.get(f"res/xml/{key}.xml")
            if data:
                return [data], "arsc", [f"res/xml/{key}.xml"]
        match = _NUMERIC_RESOURCE.match(raw)
        if match:
            resource_id = _int_value(match.group(1))
            path = resolve_resource_path(arsc, resource_id) if resource_id is not None else None
            if path:
                data = resources.get(path) or resources.get(Path(path).stem)
                if data:
                    return [data], "arsc", [path]
    # Fallback: the file may simply be the only res/xml document with this root.
    candidates: list[tuple[str, bytes]] = []
    for path, data in resources.items():
        if not path.startswith("res/xml/") or not path.lower().endswith(".xml"):
            continue
        try:
            root = etree.fromstring(data)
        except etree.XMLSyntaxError:
            continue
        if _local(root.tag) == wanted_root:
            candidates.append((path, data))
    if len(candidates) == 1:
        return [candidates[0][1]], "root_tag_fallback", [candidates[0][0]]
    if len(candidates) > 1:
        return [data for _, data in candidates], "ambiguous", [path for path, _ in candidates]
    return [], "unresolved", references


def _parse_config(data: bytes | None) -> dict[str, Any]:
    if not data:
        return {}
    try:
        root = etree.fromstring(data)
    except etree.XMLSyntaxError:
        return {}
    event_raw = _attr(root, "accessibilityEventTypes") or ""
    flag_raw = _attr(root, "accessibilityFlags") or ""
    flag_value, flag_names = _flag_names(flag_raw, ACCESSIBILITY_FLAG_BITS)
    packages = [
        value.strip()
        for value in re.split(r"[:|]", _attr(root, "packageNames") or "")
        if value.strip()
    ]
    info: dict[str, Any] = {
        "root": _local(root.tag),
        "event_types": event_raw,
        "event_type_names": _event_type_names(event_raw),
        "feedback_type": _attr(root, "accessibilityFeedbackType") or "",
        "flags": flag_raw,
        "accessibility_flags": flag_value,
        "flag_names": flag_names,
        "can_retrieve_window_content": _bool_attr(_attr(root, "canRetrieveWindowContent")),
        "can_perform_gestures": _bool_attr(_attr(root, "canPerformGestures")),
        "can_take_screenshot": _bool_attr(_attr(root, "canTakeScreenshot")),
        "can_request_filter_key_events": _bool_attr(_attr(root, "canRequestFilterKeyEvents")),
        "settings_activity": _attr(root, "settingsActivity") or "",
        "package_names": packages,
        "notification_timeout": _int_value(_attr(root, "notificationTimeout")),
    }
    if info["root"] == "device-admin":
        policies = []
        for node in root.iter():
            if _local(node.tag) == "uses-policies":
                policies.extend(_local(child.tag) for child in node)
        info["policies"] = policies
    return info


def _merge_configs(configs: list[dict[str, Any]]) -> dict[str, Any]:
    """Merge several resolved config files (ambiguous resolution) into one view."""
    if not configs:
        return {}
    if len(configs) == 1:
        return configs[0]
    merged: dict[str, Any] = dict(configs[0])
    for config in configs[1:]:
        for key, value in config.items():
            if key in ("root", "event_types", "feedback_type", "flags", "settings_activity"):
                if value and value != merged.get(key):
                    merged[key] = "|".join(
                        part for part in (str(merged.get(key) or ""), str(value)) if part
                    )
            elif key in ("event_type_names", "flag_names", "package_names", "policies"):
                merged[key] = sorted(set(merged.get(key) or []) | set(value or []))
            elif key == "accessibility_flags":
                if value is not None:
                    merged[key] = (merged.get(key) or 0) | value
            elif key == "notification_timeout":
                if value is not None and merged.get(key) is None:
                    merged[key] = value
            elif key.startswith("can_"):
                if value is True:
                    merged[key] = True
    return merged


def parse_manifest(
    extracted: Extracted, registries: Registries, config: Config
) -> ManifestInfo:
    info = ManifestInfo()
    if config.no_manifest:
        info.error = "manifest analysis disabled with --no-manifest"
        return info
    if not extracted.manifest_xml:
        info.error = "manifest unavailable or could not be decoded"
        return info
    try:
        root = etree.fromstring(extracted.manifest_xml)
    except etree.XMLSyntaxError as exc:
        info.error = f"manifest XML parse failed: {exc}"
        return info

    info.available = True
    info.package = root.get("package")
    info.lines.root = _line_of(root)
    info.version_name = _attr(root, "versionName") or ""
    info.version_code = _attr(root, "versionCode") or ""
    info.shared_user_id = _attr(root, "sharedUserId")
    resources = _resources_by_name(extracted)

    for element in root.iter():
        tag = _local(element.tag)
        if tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
            name = _attr(element, "name")
            if name:
                info.permissions.append(name)
                info.lines.permissions.setdefault(name, _line_of(element))
        elif tag == "uses-feature":
            name = _attr(element, "name")
            if name:
                info.features.append(name)
        elif tag in ("uses-sdk",):
            info.min_sdk = _attr(element, "minSdkVersion") or info.min_sdk
            info.target_sdk = _attr(element, "targetSdkVersion") or info.target_sdk

    application = next(
        (node for node in root.iter() if _local(node.tag) == "application"), None
    )
    if application is None:
        info.error = "manifest has no <application> element"
    else:
        info.application_class = _qualify(info.package, _attr(application, "name"))
        info.app_component_factory = _qualify(
            info.package, _attr(application, "appComponentFactory")
        )
        info.uses_cleartext_traffic = _bool_attr(_attr(application, "usesCleartextTraffic"))
        for component in application:
            tag = _local(component.tag)
            if tag not in COMPONENT_TAGS:
                continue
            name = _qualify(info.package, _attr(component, "name"))
            if not name:
                continue
            filters = _intent_filters(component)
            actions = [action for item in filters for action in item["actions"]]
            categories = [category for item in filters for category in item["categories"]]
            foreground_raw = _attr(component, "foregroundServiceType") or ""
            _foreground_value, foreground_names = _flag_names(
                foreground_raw, FOREGROUND_SERVICE_TYPE_BITS
            )
            meta = []
            component_line = _line_of(component)
            info.lines.components.setdefault(name, component_line)
            for child in component:
                if _local(child.tag) != "meta-data":
                    continue
                meta_name = _attr(child, "name") or ""
                info.lines.meta.setdefault((name, meta_name), _line_of(child))
                meta.append(
                    {
                        "name": meta_name,
                        "value": _attr(child, "value") or "",
                        "resource": _attr(child, "resource") or "",
                        "line": _line_of(child),
                    }
                )
            for intent_filter in component:
                if _local(intent_filter.tag) != "intent-filter":
                    continue
                for node in intent_filter:
                    tag_name = _local(node.tag)
                    value = _attr(node, "name") or ""
                    if tag_name == "action" and value:
                        info.lines.actions.setdefault((name, value), _line_of(node))
                    elif tag_name == "category" and value:
                        info.lines.categories.setdefault((name, value), _line_of(node))
            exported_attr = _attr(component, "exported")
            exported_bool = _bool_attr(exported_attr)
            #: Effective visibility: the explicit attribute when present,
            #: otherwise the pre-API-31 intent-filter default.  The raw
            #: attribute stays available as ``exported_attr``.
            exported = (
                exported_bool is True
                if exported_attr is not None
                else bool(filters) and _implicitly_exported(info.target_sdk)
            )
            permission_guard = _attr(component, "permission") or ""
            entry = {
                "type": tag,
                "name": name,
                "permission": permission_guard,
                #: Another app must hold this permission to start the component.
                "permission_guard": bool(permission_guard),
                "exported": exported,
                "exported_implicit": exported_attr is None and exported,
                "exported_attr": exported_attr or "",
                "exported_bool": exported_bool,
                "actions": actions,
                "categories": categories,
                "intent_filters": filters,
                "foreground_service_type": foreground_raw,
                "foreground_service_types": foreground_names,
                "meta": meta,
                "manifest_line": component_line,
                "config": "",
            }
            info.components.append(entry)
            # A launcher is any activity/alias with MAIN plus one of the four
            # launcher categories; HOME-only apps are launchers too.
            if tag in ("activity", "activity-alias") and (
                "android.intent.action.MAIN" in actions
            ):
                for category in categories:
                    if category not in info.launcher_categories:
                        info.launcher_categories.append(category)
                for category, kind in LAUNCHER_CATEGORIES:
                    if category not in categories:
                        continue
                    info.launcher_present = True
                    if not info.lines.launcher:
                        info.lines.launcher = info.lines.components.get(name, 0)
                    if LAUNCHER_KIND_RANK[kind] < LAUNCHER_KIND_RANK.get(
                        info.launcher_kind, LAUNCHER_KIND_RANK["none"]
                    ):
                        info.launcher_kind = kind
            permission = entry["permission"]
            if tag in ("service", "receiver"):
                if permission == "android.permission.BIND_ACCESSIBILITY_SERVICE" or (
                    "android.accessibilityservice.AccessibilityService" in actions
                ):
                    configs_data, resolution, paths = _resource_for(
                        component, resources, extracted.arsc_bytes, "accessibility-service"
                    )
                    parsed = _merge_configs(
                        [_parse_config(data) for data in configs_data]
                    )
                    entry["config"] = parsed
                    entry["config_resolution"] = resolution
                    entry["config_paths"] = paths
                    info.accessibility_services.append(entry)
                if "BIND_DEVICE_ADMIN" in permission:
                    configs_data, resolution, paths = _resource_for(
                        component, resources, extracted.arsc_bytes, "device-admin"
                    )
                    parsed = _merge_configs(
                        [_parse_config(data) for data in configs_data]
                    )
                    entry["config"] = parsed
                    entry["config_resolution"] = resolution
                    entry["config_paths"] = paths
                    info.device_admins.append(entry)
                if "BIND_NOTIFICATION_LISTENER_SERVICE" in permission:
                    info.notification_listeners.append(entry)
                if "BIND_INPUT_METHOD" in permission:
                    info.input_methods.append(entry)
                if "com.google.firebase.MESSAGING_EVENT" in actions:
                    info.firebase_services.append(entry)

    info.launcher_categories = sorted(set(info.launcher_categories))
    info.evidence = {
        technique.technique_id: evaluate_manifest_evidence(technique.manifest_evidence, info)
        for technique in registries.techniques.values()
    }
    return info


def _permissions_satisfied(entry: dict[str, Any], info: ManifestInfo) -> tuple[bool, list[str]]:
    values = [str(value) for value in entry.get("any_of") or []]
    if values:
        held = sorted(set(values) & set(info.permissions))
        return bool(held), held
    return False, []


def _component_satisfied(entry: dict[str, Any], info: ManifestInfo) -> tuple[bool, list[str]]:
    component_type = str(entry.get("component_type") or "").replace("_", "-")
    action = entry.get("intent_filter_action")
    permission = entry.get("permission")
    matched = []
    for component in info.components:
        if component_type and component["type"] not in (component_type, component_type.replace("-", "")):
            continue
        if action and action not in component["actions"]:
            continue
        if permission and permission not in component.get("permission", ""):
            continue
        matched.append(component["name"])
    return bool(matched), matched


def _accessibility_satisfied(
    entry: dict[str, Any], info: ManifestInfo
) -> tuple[bool, list[str]]:
    if not info.accessibility_services:
        return False, []
    wanted = [str(value) for value in entry.get("event_types_any_of") or []]
    if not wanted:
        return True, [service["name"] for service in info.accessibility_services]
    matched = []
    for service in info.accessibility_services:
        config = service.get("config") or {}
        declared = str(config.get("event_types") or "")
        names = [str(value) for value in config.get("event_type_names") or []]
        if "typeAllMask" in names:
            matched.append(service["name"])
            continue
        if any(value in declared or value in names for value in wanted):
            matched.append(service["name"])
    return bool(matched), matched


def _evidence_location(
    kind: str, entry: dict[str, Any], values: list[str], info: ManifestInfo
) -> tuple[int, str]:
    """The manifest line that carries one evidence item, and what it shows.

    The line belongs to the item itself, not to a lookalike elsewhere: a
    permission links to its ``<uses-permission>``, an intent-filter action to
    that ``<action>`` and a component (or its binding permission) to its
    opening tag.
    """
    lines = info.lines
    if kind == "permission":
        for value in values:
            line = lines.permissions.get(value, 0)
            if line:
                return line, value
    elif kind == "component":
        action = str(entry.get("intent_filter_action") or "")
        for value in values:
            if action:
                line = lines.actions.get((value, action), 0)
                if line:
                    return line, action
            line = lines.components.get(value, 0)
            if line:
                # The manifest usually writes a relative name (".Guarded");
                # the simple name is what the line really contains.
                return line, value.rsplit(".", 1)[-1] or value
    elif kind == "accessibility_config":
        for service in info.accessibility_services:
            line = lines.components.get(str(service.get("name") or ""), 0)
            if line:
                return line, str(service.get("name") or "")
    elif kind == "launcher_present":
        if lines.launcher:
            return lines.launcher, "launcher activity"
    elif kind == "shared_uid_or_privileged_permission":
        for value in values:
            line = lines.permissions.get(value, 0)
            if line:
                return line, value
        if info.shared_user_id and lines.root:
            return lines.root, f"sharedUserId={info.shared_user_id}"
    return 0, ""


def evaluate_manifest_evidence(
    entries: list[dict[str, Any]], info: ManifestInfo
) -> list[ManifestEvidence]:
    results: list[ManifestEvidence] = []
    if not entries:
        return results
    for entry in entries:
        kind = str(entry.get("kind") or "")
        strength = str(entry.get("strength") or "required")
        satisfied = False
        values: list[str] = []
        detail = ""
        if kind == "permission":
            satisfied, values = _permissions_satisfied(entry, info)
            detail = "permissions " + (", ".join(values) if values else "not held")
        elif kind == "component":
            satisfied, values = _component_satisfied(entry, info)
            detail = f"{entry.get('component_type')} components: " + (
                ", ".join(values) if values else "none matching"
            )
        elif kind == "accessibility_config":
            satisfied, values = _accessibility_satisfied(entry, info)
            detail = "accessibility config: " + (", ".join(values) if values else "missing")
        elif kind == "launcher_present":
            satisfied = info.launcher_present
            detail = (
                f"launcher activity present ({info.launcher_kind})"
                if satisfied
                else "no launcher activity"
            )
        elif kind == "launcher_absent":
            satisfied = not info.launcher_present
            detail = "no launcher activity" if satisfied else "launcher activity present"
        elif kind == "shared_uid_or_privileged_permission":
            wanted = [str(value) for value in entry.get("any_of") or []]
            privileged_uids = [
                value for value in wanted if not value.startswith("android.permission.")
            ]
            privileged_permissions = [
                value for value in wanted if value.startswith("android.permission.")
            ]
            held = sorted(set(privileged_permissions) & set(info.permissions))
            shared_ok = bool(info.shared_user_id) and info.shared_user_id in privileged_uids
            satisfied = shared_ok or bool(held)
            values = list(held)
            if shared_ok:
                values.append(str(info.shared_user_id))
            if info.shared_user_id and not shared_ok:
                detail = (
                    f"sharedUserId={info.shared_user_id} is not privileged; "
                    + ("permissions " + ", ".join(held) if held else "no privileged permission held")
                )
            else:
                detail = "shared uid or privileged permission"
        else:
            detail = f"unknown manifest evidence kind {kind!r}"
            log.warning("unknown manifest evidence kind %r", kind)
        manifest_line, manifest_shows = _evidence_location(kind, entry, values, info)
        results.append(
            ManifestEvidence(
                technique_id="",
                kind=kind,
                strength="corroborating" if strength == "corroborating" else "required",
                satisfied=satisfied,
                detail=detail,
                values=values,
                manifest_line=manifest_line,
                manifest_shows=manifest_shows,
            )
        )
    return results
