"""Load the API and feature registries into typed, indexed structures."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from ..config import (
    API_REGISTRY_NAME,
    FEATURE_REGISTRY_NAME,
    LIBRARY_FINGERPRINTS_NAME,
    MANIFEST_SIGNALS_NAME,
    PACKER_FINGERPRINTS_NAME,
)
from ..logging_util import get_logger
from ..models import RegistryIssue

log = get_logger(__name__)

TIERS = ("primary", "supporting", "contextual", "generic")
_GESTURE_CLASS = "Landroid/accessibilityservice/GestureDescription;"
_GESTURE_BUILDER = "Landroid/accessibilityservice/GestureDescription$Builder;"


@dataclass(slots=True)
class ApiEntry:
    api_id: str
    class_descriptor: str
    member_name: str
    member_type: str
    match_type: str
    match_mode: str
    descriptors: tuple[str, ...]
    api_source: str
    normalized: bool = False

    @property
    def is_class_reference(self) -> bool:
        return self.member_type == "class"


@dataclass
class TechniqueDef:
    feature_id: str
    technique_id: str
    name: str
    severity: str
    data: dict[str, Any]

    @property
    def apis(self) -> dict[str, list[str]]:
        value = self.data.get("apis") or {}
        return {tier: list(value.get(tier) or []) for tier in TIERS}

    @property
    def evidence_rule(self) -> dict[str, Any]:
        return self.data.get("evidence_rule") or {}

    @property
    def detection_layer(self) -> str:
        return str(self.data.get("detection_layer") or "api")

    @property
    def max_status(self) -> str | None:
        return self.data.get("max_status")

    @property
    def indicators(self) -> list[dict[str, Any]]:
        return list(self.data.get("indicators") or [])

    @property
    def manifest_evidence(self) -> list[dict[str, Any]]:
        return list(self.data.get("manifest_evidence") or [])

    @property
    def arg_constraints(self) -> dict[str, Any] | None:
        return self.data.get("arg_constraints")

    @property
    def exclusive_with(self) -> list[str]:
        return list(self.data.get("exclusive_with") or [])

    @property
    def requires_arg_tracking(self) -> bool:
        return bool(self.data.get("arg_constraints"))

    def api_ids(self) -> Iterator[tuple[str, str]]:
        for tier in TIERS:
            for api_id in self.apis.get(tier, []):
                yield tier, api_id


@dataclass
class FeatureDef:
    feature_id: str
    name: str
    category: str
    severity: str
    data: dict[str, Any]
    techniques: list[TechniqueDef] = field(default_factory=list)

    @property
    def composite_rule(self) -> dict[str, Any] | None:
        return self.data.get("composite_rule")

    @property
    def uses_primitives(self) -> list[str]:
        return list(self.data.get("uses_primitives") or [])


@dataclass
class Registries:
    api_entries: list[ApiEntry]
    api_by_id: dict[str, ApiEntry]
    features: list[FeatureDef]
    feature_by_id: dict[str, FeatureDef]
    techniques: dict[str, TechniqueDef]
    indicator_sets: dict[str, dict[str, Any]]
    primitives: dict[str, dict[str, Any]]
    defaults: dict[str, Any]
    meta: dict[str, Any]
    api_meta: dict[str, Any]
    issues: list[RegistryIssue] = field(default_factory=list)
    manifest_signals: list[dict[str, Any]] = field(default_factory=list)
    signals_meta: dict[str, Any] = field(default_factory=dict)
    library_fingerprints: dict[str, set[str]] = field(default_factory=dict)
    #: Library ancestor descriptor -> family, from
    #: ``library_fingerprints.json``'s ``structural_ancestors`` section.
    structural_ancestors: dict[str, str] = field(default_factory=dict)
    #: Library family -> distinctive ``name(descriptor)`` method signatures,
    #: from ``library_fingerprints.json``'s ``method_signatures`` section.
    library_method_signatures: dict[str, set[str]] = field(default_factory=dict)
    #: Library family -> characteristic string constants, from
    #: ``library_fingerprints.json``'s ``characteristic_strings`` section.
    library_characteristic_strings: dict[str, set[str]] = field(default_factory=dict)
    packer_fingerprints: list[dict[str, Any]] = field(default_factory=list)
    library_fingerprints_meta: dict[str, Any] = field(default_factory=dict)
    api_registry_name: str = ""
    feature_registry_name: str = ""

    @property
    def library_prefixes(self) -> tuple[str, ...]:
        policy = ((self.defaults.get("evidence_policy") or {}).get("library_policy") or {})
        return tuple(policy.get("denylist_prefixes") or ())

    @property
    def allow_generic_only_detection(self) -> bool:
        policy = self.defaults.get("evidence_policy") or {}
        return bool(policy.get("allow_generic_only_detection", False))

    @property
    def report_scope(self) -> str:
        policy = self.defaults.get("evidence_policy") or {}
        return str(policy.get("report_scope") or "matched_technique_only")

    @property
    def framework_ancestors(self) -> dict[str, str]:
        value = self.defaults.get("framework_ancestors")
        return dict(value) if isinstance(value, dict) else {}

    def technique(self, technique_id: str) -> TechniqueDef | None:
        return self.techniques.get(technique_id)


def _normalize_api_entry(raw: dict[str, Any], issues: list[RegistryIssue]) -> ApiEntry:
    api_id = str(raw.get("api_id") or "")
    descriptor = str(raw.get("class_descriptor") or "")
    member_type = str(raw.get("member_type") or "method")
    member_name = ""
    for key in ("method_name", "field_name", "callback_name", "constructor_name"):
        if raw.get(key):
            member_name = str(raw[key])
            break
    match_type = str(raw.get("match_type") or "")
    normalized = False
    if api_id == "API000344" or (
        descriptor == _GESTURE_CLASS and member_name == "Builder"
    ):
        if member_type == "method" and match_type == "method_invocation":
            issues.append(
                RegistryIssue(
                    code="api000344_normalized",
                    severity="warning",
                    message=(
                        "API000344 declares method Builder on GestureDescription but is "
                        "really the nested-class constructor; normalized to "
                        "Landroid/accessibilityservice/GestureDescription$Builder;-><init>"
                    ),
                    context={"api_id": api_id},
                )
            )
            descriptor = _GESTURE_BUILDER
            member_name = "<init>"
            member_type = "constructor"
            match_type = "constructor_invocation"
            normalized = True
    return ApiEntry(
        api_id=api_id,
        class_descriptor=descriptor,
        member_name=member_name,
        member_type=member_type,
        match_type=match_type,
        match_mode=str(raw.get("match_mode") or "all_overloads"),
        descriptors=tuple(raw.get("descriptors") or ()),
        api_source=str(raw.get("api_source") or "android_sdk"),
        normalized=normalized,
    )


def _seed_framework_ancestors(registries: Registries) -> None:
    """Known framework ancestor seeds, used by the hierarchy resolver.

    They live here rather than in detection code because they are facts about
    the Android framework, not feature logic.
    """
    seeds = {
        "Landroid/accessibilityservice/AccessibilityService;": "Landroid/accessibilityservice/AccessibilityService;",
        "Landroid/service/notification/NotificationListenerService;": "Landroid/service/notification/NotificationListenerService;",
        "Landroid/content/BroadcastReceiver;": "Landroid/content/BroadcastReceiver;",
        "Landroid/app/Service;": "Landroid/app/Service;",
        "Landroid/app/admin/DeviceAdminReceiver;": "Landroid/app/admin/DeviceAdminReceiver;",
        "Landroid/inputmethodservice/InputMethodService;": "Landroid/inputmethodservice/InputMethodService;",
        "Landroid/webkit/WebViewClient;": "Landroid/webkit/WebViewClient;",
        "Landroid/webkit/WebChromeClient;": "Landroid/webkit/WebChromeClient;",
        "Lcom/google/firebase/messaging/FirebaseMessagingService;": "Lcom/google/firebase/messaging/FirebaseMessagingService;",
        "Landroid/telecom/InCallService;": "Landroid/telecom/InCallService;",
        "Landroid/telephony/PhoneStateListener;": "Landroid/telephony/PhoneStateListener;",
        "Landroid/text/TextWatcher;": "Landroid/text/TextWatcher;",
        "Landroid/view/View$OnKeyListener;": "Landroid/view/View$OnKeyListener;",
    }
    registries.defaults.setdefault("framework_ancestors", seeds)
    if not registries.defaults["framework_ancestors"]:
        registries.defaults["framework_ancestors"] = seeds


PACKER_KEYS = frozenset(
    {
        "packer_id",
        "name",
        "string_any_of",
        "symbol_any_of",
        "asset_name_any_of",
        "asset_extension_any_of",
        "jni_prefix_any_of",
    }
)


def _load_library_fingerprints(
    path: Path, issues: list[RegistryIssue]
) -> tuple[
    dict[str, set[str]],
    dict[str, str],
    dict[str, set[str]],
    dict[str, set[str]],
    dict[str, Any],
]:
    if not path.is_file():
        return {}, {}, {}, {}, {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        issues.append(
            RegistryIssue(
                code="library_fingerprints_unreadable",
                severity="error",
                message=f"cannot read {path.name}: {exc}",
            )
        )
        return {}, {}, {}, {}, {}
    families: dict[str, set[str]] = {}
    structural: dict[str, str] = {}
    method_signatures: dict[str, set[str]] = {}
    characteristic_strings: dict[str, set[str]] = {}
    for family, values in (payload.get("structural_ancestors") or {}).items():
        if not isinstance(values, list):
            issues.append(
                RegistryIssue(
                    code="library_fingerprint_invalid",
                    severity="error",
                    message=(
                        f"structural family {family!r} must be a list of class "
                        "descriptors"
                    ),
                    context={"family": str(family)},
                )
            )
            continue
        for descriptor in values:
            if not isinstance(descriptor, str) or not descriptor.endswith(";"):
                issues.append(
                    RegistryIssue(
                        code="library_fingerprint_invalid",
                        severity="error",
                        message=f"structural family {family!r} has a bad descriptor",
                        context={"family": str(family), "descriptor": str(descriptor)},
                    )
                )
                continue
            structural[descriptor] = str(family)
    for family, values in (payload.get("families") or {}).items():
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            issues.append(
                RegistryIssue(
                    code="library_fingerprint_invalid",
                    severity="error",
                    message=f"family {family!r} must be a list of sub-package paths",
                    context={"family": str(family)},
                )
            )
            continue
        families[str(family)] = {value.strip("/") for value in values if value.strip("/")}
    for family, values in (payload.get("method_signatures") or {}).items():
        if not isinstance(values, list) or not all(
            isinstance(value, str) and "(" in value for value in values
        ):
            issues.append(
                RegistryIssue(
                    code="library_fingerprint_invalid",
                    severity="error",
                    message=(
                        f"method_signatures family {family!r} must be a list of "
                        "name(descriptor) signatures"
                    ),
                    context={"family": str(family)},
                )
            )
            continue
        method_signatures[str(family)] = {value for value in values}
    for family, values in (payload.get("characteristic_strings") or {}).items():
        if not isinstance(values, list) or not all(
            isinstance(value, str) and len(value) >= 3 for value in values
        ):
            issues.append(
                RegistryIssue(
                    code="library_fingerprint_invalid",
                    severity="error",
                    message=(
                        f"characteristic_strings family {family!r} must be a "
                        "list of strings"
                    ),
                    context={"family": str(family)},
                )
            )
            continue
        characteristic_strings[str(family)] = {value for value in values}
    return families, structural, method_signatures, characteristic_strings, payload


def _load_packer_fingerprints(
    path: Path, issues: list[RegistryIssue]
) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        issues.append(
            RegistryIssue(
                code="packer_fingerprints_unreadable",
                severity="error",
                message=f"cannot read {path.name}: {exc}",
            )
        )
        return []
    entries: list[dict[str, Any]] = []
    for index, raw in enumerate(payload.get("packers") or []):
        if not isinstance(raw, dict):
            issues.append(
                RegistryIssue(
                    code="packer_fingerprint_invalid",
                    severity="error",
                    message=f"packer entry {index} is not an object",
                )
            )
            continue
        unknown = sorted(set(raw) - PACKER_KEYS)
        for key in unknown:
            # Unknown keys fail loudly: a typo must never silently disable a
            # fingerprint.
            issues.append(
                RegistryIssue(
                    code="unknown_packer_key",
                    severity="error",
                    message=f"packer entry {index} has unknown key {key!r}",
                    context={"index": index, "key": key},
                )
            )
        if not str(raw.get("packer_id") or ""):
            issues.append(
                RegistryIssue(
                    code="packer_missing_id",
                    severity="error",
                    message=f"packer entry {index} has no packer_id",
                    context={"index": index},
                )
            )
            continue
        entries.append(raw)
    return entries


def load_registries(registry_dir: Path | str) -> Registries:
    """Load the API and feature registries from ``registry_dir``."""
    root = Path(registry_dir)
    api_name, feature_name = API_REGISTRY_NAME, FEATURE_REGISTRY_NAME
    api_path = root / api_name
    feature_path = root / feature_name
    for path in (api_path, feature_path):
        if not path.is_file():
            raise FileNotFoundError(
                f"registry files not found: expected {path.name} in {root}"
            )
    api_meta = json.loads(api_path.read_text(encoding="utf-8"))
    feature_meta = json.loads(feature_path.read_text(encoding="utf-8"))
    signals_path = root / MANIFEST_SIGNALS_NAME
    signals_meta: dict[str, Any] = {}
    if signals_path.is_file():
        signals_meta = json.loads(signals_path.read_text(encoding="utf-8"))

    issues: list[RegistryIssue] = []
    (
        library_fingerprints,
        structural_ancestors,
        library_method_signatures,
        library_characteristic_strings,
        library_meta,
    ) = _load_library_fingerprints(root / LIBRARY_FINGERPRINTS_NAME, issues)
    packer_fingerprints = _load_packer_fingerprints(
        root / PACKER_FINGERPRINTS_NAME, issues
    )
    entries = [
        _normalize_api_entry(raw, issues)
        for raw in api_meta.get("api_signatures") or []
    ]
    api_by_id: dict[str, ApiEntry] = {}
    for entry in entries:
        if not entry.api_id:
            issues.append(
                RegistryIssue(
                    code="api_missing_id",
                    severity="error",
                    message="API signature without an api_id",
                    context={"class_descriptor": entry.class_descriptor},
                )
            )
            continue
        if entry.api_id in api_by_id:
            issues.append(
                RegistryIssue(
                    code="duplicate_api_id",
                    severity="warning",
                    message=f"duplicate api_id {entry.api_id}",
                    context={"api_id": entry.api_id},
                )
            )
            continue
        api_by_id[entry.api_id] = entry

    features: list[FeatureDef] = []
    techniques: dict[str, TechniqueDef] = {}
    for raw_feature in feature_meta.get("features") or []:
        feature = FeatureDef(
            feature_id=str(raw_feature.get("feature_id") or ""),
            name=str(raw_feature.get("feature_name") or ""),
            category=str(raw_feature.get("category") or ""),
            severity=str(raw_feature.get("severity") or "low"),
            data=raw_feature,
        )
        for raw_technique in raw_feature.get("techniques") or []:
            technique = TechniqueDef(
                feature_id=feature.feature_id,
                technique_id=str(raw_technique.get("technique_id") or ""),
                name=str(raw_technique.get("technique_name") or ""),
                severity=str(raw_technique.get("severity") or feature.severity),
                data=raw_technique,
            )
            if not technique.technique_id:
                issues.append(
                    RegistryIssue(
                        code="technique_missing_id",
                        severity="error",
                        message=f"feature {feature.feature_id} has a technique without id",
                        context={"feature_id": feature.feature_id},
                    )
                )
                continue
            if technique.technique_id in techniques:
                issues.append(
                    RegistryIssue(
                        code="duplicate_technique_id",
                        severity="error",
                        message=f"duplicate technique id {technique.technique_id}",
                        context={"technique_id": technique.technique_id},
                    )
                )
            techniques[technique.technique_id] = technique
            feature.techniques.append(technique)
        features.append(feature)

    registries = Registries(
        api_entries=entries,
        api_by_id=api_by_id,
        features=features,
        feature_by_id={f.feature_id: f for f in features},
        techniques=techniques,
        indicator_sets=dict(feature_meta.get("indicator_sets") or {}),
        primitives=dict(feature_meta.get("shared_primitives") or {}),
        defaults=dict(feature_meta.get("defaults") or {}),
        meta=feature_meta,
        api_meta=api_meta,
        issues=issues,
        manifest_signals=[
            item for item in signals_meta.get("signals") or [] if isinstance(item, dict)
        ],
        signals_meta=signals_meta,
        library_fingerprints=library_fingerprints,
        structural_ancestors=structural_ancestors,
        library_method_signatures=library_method_signatures,
        library_characteristic_strings=library_characteristic_strings,
        packer_fingerprints=packer_fingerprints,
        library_fingerprints_meta=library_meta,
        api_registry_name=api_name,
        feature_registry_name=feature_name,
    )
    _seed_framework_ancestors(registries)
    log.debug(
        "loaded registries: %d APIs, %d features, %d techniques, %d indicator sets",
        len(entries),
        len(features),
        len(techniques),
        len(registries.indicator_sets),
    )
    return registries
