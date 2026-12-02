"""Phase 5: turn AndroidManifest.xml (and its config XMLs) into evidence."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from lxml import etree

from ..config import Config
from ..logging_util import get_logger
from ..models import ManifestEvidence
from ..p1_extract.extract import Extracted
from ..registry.loader import Registries

log = get_logger(__name__)

ANDROID_NS = "http://schemas.android.com/apk/res/android"
COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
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
    application_class: str = ""
    shared_user_id: str | None = None
    evidence: dict[str, list[ManifestEvidence]] = field(default_factory=dict)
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
            "application_class": self.application_class,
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
        for component in application:
            if _local(component.tag) not in COMPONENT_TAGS:
                continue
            name = _qualify(package, _attr(component, "name"))
            if name:
                names.append(name)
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


def _resource_for(component: Any, resources: dict[str, bytes]) -> bytes | None:
    for child in component:
        if _local(child.tag) != "meta-data":
            continue
        raw = _attr(child, "resource") or ""
        if raw.startswith("@xml/"):
            key = raw.split("/", 1)[1]
            return resources.get(key) or resources.get(f"res/xml/{key}.xml")
    return None


def _parse_config(data: bytes | None) -> dict[str, Any]:
    if not data:
        return {}
    try:
        root = etree.fromstring(data)
    except etree.XMLSyntaxError:
        return {}
    info: dict[str, Any] = {
        "root": _local(root.tag),
        "event_types": _attr(root, "accessibilityEventTypes") or "",
        "feedback_type": _attr(root, "accessibilityFeedbackType") or "",
        "flags": _attr(root, "accessibilityFlags") or "",
        "can_retrieve_window_content": _attr(root, "canRetrieveWindowContent") or "",
        "package_names": _attr(root, "packageNames") or "",
    }
    if info["root"] == "device-admin":
        policies = []
        for node in root.iter():
            if _local(node.tag) == "uses-policies":
                policies.extend(_local(child.tag) for child in node)
        info["policies"] = policies
    return info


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
            entry = {
                "type": tag,
                "name": name,
                "permission": _attr(component, "permission") or "",
                "exported": _attr(component, "exported"),
                "actions": actions,
                "categories": categories,
                "intent_filters": filters,
                "config": "",
            }
            info.components.append(entry)
            if "android.intent.action.MAIN" in actions and (
                "android.intent.category.LAUNCHER" in categories
            ):
                info.launcher_present = True
            permission = entry["permission"]
            if tag in ("service", "receiver"):
                if permission == "android.permission.BIND_ACCESSIBILITY_SERVICE" or (
                    "android.accessibilityservice.AccessibilityService" in actions
                ):
                    config_data = _resource_for(component, resources)
                    parsed = _parse_config(config_data)
                    entry["config"] = parsed
                    info.accessibility_services.append(entry)
                if "android.permission.BIND_DEVICE_ADMIN" in permission:
                    parsed = _parse_config(_resource_for(component, resources))
                    entry["config"] = parsed
                    info.device_admins.append(entry)
                if "BIND_NOTIFICATION_LISTENER_SERVICE" in permission:
                    info.notification_listeners.append(entry)
                if "BIND_INPUT_METHOD" in permission:
                    info.input_methods.append(entry)
                if "com.google.firebase.MESSAGING_EVENT" in actions:
                    info.firebase_services.append(entry)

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
        if any(value in declared for value in wanted):
            matched.append(service["name"])
    return bool(matched), matched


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
            detail = "launcher activity present" if satisfied else "no launcher activity"
        elif kind == "launcher_absent":
            satisfied = not info.launcher_present
            detail = "no launcher activity" if satisfied else "launcher activity present"
        elif kind == "shared_uid_or_privileged_permission":
            wanted = [str(value) for value in entry.get("any_of") or []]
            held = sorted(set(wanted) & set(info.permissions))
            satisfied = bool(info.shared_user_id) or bool(held)
            values = held + ([f"sharedUserId={info.shared_user_id}"] if info.shared_user_id else [])
            detail = "shared uid or privileged permission"
        else:
            detail = f"unknown manifest evidence kind {kind!r}"
            log.warning("unknown manifest evidence kind %r", kind)
        results.append(
            ManifestEvidence(
                technique_id="",
                kind=kind,
                strength="corroborating" if strength == "corroborating" else "required",
                satisfied=satisfied,
                detail=detail,
                values=values,
            )
        )
    return results
