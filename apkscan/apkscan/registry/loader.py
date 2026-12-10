"""Load the API and feature registries into typed, indexed structures."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from ..config import (
    API_REGISTRY_NAME,
    FEATURE_REGISTRY_NAME,
    INTENT_DESTINATIONS_NAME,
    LIBRARY_FINGERPRINTS_NAME,
    MANIFEST_SIGNALS_NAME,
    PACKER_FINGERPRINTS_NAME,
)
from ..logging_util import get_logger
from ..models import RegistryIssue

log = get_logger(__name__)

TIERS = ("primary", "supporting", "contextual", "generic")
#: Operations a provider sink can perform on the data behind a content Uri.
PROVIDER_OPERATIONS = ("read", "write", "delete", "open", "observe")
#: How the sink's Uri argument is expressed.
URI_ARG_KINDS = ("uri", "authority")
#: URI resolution levels a provider_access clause may accept.
URI_RESOLUTIONS = ("resolved", "partial")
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


@dataclass(slots=True)
class ProviderSinkDef:
    """One content-provider entry point and the argument that carries its Uri."""

    sink_id: str
    class_descriptor: str
    method_name: str
    match_type: str
    match_mode: str
    uri_index: int
    uri_kind: str
    operation: str
    descriptors: tuple[str, ...] = ()

    def as_api_entry(self) -> ApiEntry:
        """Present the sink to the matcher as an ordinary API signature.

        Matching, origin classification, the evidence contract and
        reachability annotation are shared with API hits; the URI phase only
        adds the argument resolution on top of the resulting hit.
        """
        return ApiEntry(
            api_id=self.sink_id,
            class_descriptor=self.class_descriptor,
            member_name=self.method_name,
            member_type="method",
            match_type=self.match_type,
            match_mode=self.match_mode,
            descriptors=self.descriptors,
            api_source="android_sdk",
        )


@dataclass(slots=True)
class IntentSinkDef:
    """One Intent entry point and the argument that carries the Intent."""

    sink_id: str
    class_descriptor: str
    method_name: str
    match_type: str
    match_mode: str
    intent_index: int
    kind: str
    descriptors: tuple[str, ...] = ()

    def as_api_entry(self) -> ApiEntry:
        return ApiEntry(
            api_id=self.sink_id,
            class_descriptor=self.class_descriptor,
            member_name=self.method_name,
            member_type="method",
            match_type=self.match_type,
            match_mode=self.match_mode,
            descriptors=self.descriptors,
            api_source="android_sdk",
        )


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
    #: ``provider_sinks`` from the API registry, plus matcher-facing entries.
    provider_sinks: list[ProviderSinkDef] = field(default_factory=list)
    provider_sink_by_id: dict[str, ProviderSinkDef] = field(default_factory=dict)
    sink_entries: list[ApiEntry] = field(default_factory=list)
    #: ``intent_sinks`` from the API registry, plus matcher-facing entries.
    intent_sinks: list[IntentSinkDef] = field(default_factory=list)
    intent_sink_by_id: dict[str, IntentSinkDef] = field(default_factory=dict)
    intent_sink_entries: list[ApiEntry] = field(default_factory=list)
    #: ``intent_destinations.json``: action/package/data labels and scopes.
    #: The fixed intent-type vocabulary the findings are classified with.
    intent_types: list[str] = field(default_factory=list)
    intent_actions: dict[str, dict[str, str]] = field(default_factory=dict)
    intent_action_prefixes: list[dict[str, str]] = field(default_factory=list)
    intent_data_rules: list[dict[str, str]] = field(default_factory=list)
    intent_packages: dict[str, str] = field(default_factory=dict)
    intent_constants: dict[str, str] = field(default_factory=dict)
    #: Provider authority -> resource id (``other`` for providers the registry
    #: deliberately does not model).
    uri_authorities: dict[str, str] = field(default_factory=dict)
    #: ``(class descriptor, static field name)`` -> provider authority.
    uri_fields: dict[tuple[str, str], str] = field(default_factory=dict)
    #: Resource id -> human description, from ``uri_resources.resources``.
    uri_resource_names: dict[str, str] = field(default_factory=dict)
    #: Authority used for any authority the table does not name.
    uri_default_resource: str = "other"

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

    def resource_for_authority(self, authority: str) -> str:
        """Map a provider authority to a resource id (``other`` when unknown)."""
        return self.uri_authorities.get(
            authority.strip().lower(), self.uri_default_resource
        )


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


def _load_provider_sinks(
    payload: dict[str, Any], issues: list[RegistryIssue]
) -> tuple[list[ProviderSinkDef], dict[str, ProviderSinkDef]]:
    """Parse ``provider_sinks``; a malformed sink is reported, never fatal."""
    sinks: list[ProviderSinkDef] = []
    by_id: dict[str, ProviderSinkDef] = {}
    for index, raw in enumerate(payload.get("provider_sinks") or []):
        if not isinstance(raw, dict):
            issues.append(
                RegistryIssue(
                    code="provider_sink_invalid",
                    severity="error",
                    message=f"provider sink entry {index} is not an object",
                )
            )
            continue
        sink_id = str(raw.get("sink_id") or "")
        descriptor = str(raw.get("class_descriptor") or "")
        method_name = str(raw.get("method_name") or "")
        operation = str(raw.get("operation") or "")
        uri_arg = raw.get("uri_arg") if isinstance(raw.get("uri_arg"), dict) else {}
        kind = str(uri_arg.get("kind") or "uri")
        try:
            uri_index = int(uri_arg.get("index") or 0)
        except (TypeError, ValueError):
            uri_index = -1
        problems: list[str] = []
        if not sink_id:
            problems.append("missing sink_id")
        if not (descriptor.startswith("L") and descriptor.endswith(";")):
            problems.append(f"bad class_descriptor {descriptor!r}")
        if not method_name:
            problems.append("missing method_name")
        if operation not in PROVIDER_OPERATIONS:
            problems.append(f"unknown operation {operation!r}")
        if kind not in URI_ARG_KINDS:
            problems.append(f"unknown uri_arg kind {kind!r}")
        if uri_index < 0:
            problems.append("uri_arg index must be a non-negative integer")
        if problems:
            issues.append(
                RegistryIssue(
                    code="provider_sink_invalid",
                    severity="error",
                    message=f"provider sink {sink_id or index}: " + "; ".join(problems),
                    context={"sink_id": sink_id, "index": index},
                )
            )
            continue
        sink_def = ProviderSinkDef(
            sink_id=sink_id,
            class_descriptor=descriptor,
            method_name=method_name,
            match_type=str(raw.get("match_type") or "method_invocation"),
            match_mode=str(raw.get("match_mode") or "all_overloads"),
            uri_index=uri_index,
            uri_kind=kind,
            operation=operation,
            descriptors=tuple(raw.get("descriptors") or ()),
        )
        if sink_id in by_id:
            issues.append(
                RegistryIssue(
                    code="duplicate_provider_sink_id",
                    severity="error",
                    message=f"duplicate provider sink id {sink_id}",
                    context={"sink_id": sink_id},
                )
            )
            continue
        sinks.append(sink_def)
        by_id[sink_id] = sink_def
    return sinks, by_id


INTENT_SINK_KINDS = ("activity", "service", "broadcast")
#: Intent resolution levels a clause may accept.
INTENT_RESOLUTIONS = ("resolved", "partial")  # noqa: F841 - documented contract


def _load_intent_sinks(
    payload: dict[str, Any], issues: list[RegistryIssue]
) -> tuple[list[IntentSinkDef], dict[str, IntentSinkDef]]:
    """Parse ``intent_sinks``; a malformed sink is reported, never fatal."""
    sinks: list[IntentSinkDef] = []
    by_id: dict[str, IntentSinkDef] = {}
    for index, raw in enumerate(payload.get("intent_sinks") or []):
        if not isinstance(raw, dict):
            issues.append(
                RegistryIssue(
                    code="intent_sink_invalid",
                    severity="error",
                    message=f"intent sink entry {index} is not an object",
                )
            )
            continue
        sink_id = str(raw.get("sink_id") or "")
        descriptor = str(raw.get("class_descriptor") or "")
        method_name = str(raw.get("method_name") or "")
        kind = str(raw.get("kind") or "")
        intent_arg = raw.get("intent_arg") if isinstance(raw.get("intent_arg"), dict) else {}
        try:
            intent_index = int(intent_arg.get("index") or 0)
        except (TypeError, ValueError):
            intent_index = -1
        problems: list[str] = []
        if not sink_id:
            problems.append("missing sink_id")
        if not (descriptor.startswith("L") and descriptor.endswith(";")):
            problems.append(f"bad class_descriptor {descriptor!r}")
        if not method_name:
            problems.append("missing method_name")
        if kind not in INTENT_SINK_KINDS:
            problems.append(f"unknown kind {kind!r}")
        if intent_index < 0:
            problems.append("intent_arg index must be a non-negative integer")
        if problems:
            issues.append(
                RegistryIssue(
                    code="intent_sink_invalid",
                    severity="error",
                    message=f"intent sink {sink_id or index}: " + "; ".join(problems),
                    context={"sink_id": sink_id, "index": index},
                )
            )
            continue
        if sink_id in by_id:
            issues.append(
                RegistryIssue(
                    code="duplicate_intent_sink_id",
                    severity="error",
                    message=f"duplicate intent sink id {sink_id}",
                    context={"sink_id": sink_id},
                )
            )
            continue
        sink_def = IntentSinkDef(
            sink_id=sink_id,
            class_descriptor=descriptor,
            method_name=method_name,
            match_type=str(raw.get("match_type") or "method_invocation"),
            match_mode=str(raw.get("match_mode") or "all_overloads"),
            intent_index=intent_index,
            kind=kind,
            descriptors=tuple(raw.get("descriptors") or ()),
        )
        sinks.append(sink_def)
        by_id[sink_id] = sink_def
    return sinks, by_id


def _load_intent_destinations(
    path: Path, issues: list[RegistryIssue]
) -> tuple[
    list[str],
    dict[str, dict[str, str]],
    list[dict[str, str]],
    list[dict[str, str]],
    dict[str, str],
    dict[str, str],
]:
    """Parse ``intent_destinations.json``; a bad row is reported, never fatal."""
    if not path.is_file():
        return [], {}, [], [], {}, {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        issues.append(
            RegistryIssue(
                code="intent_destinations_unreadable",
                severity="error",
                message=f"cannot read {path.name}: {exc}",
            )
        )
        return [], {}, [], [], {}, {}
    intent_types = [
        str(value) for value in payload.get("intent_types") or [] if str(value or "")
    ]
    actions: dict[str, dict[str, str]] = {}
    for action, row in (payload.get("actions") or {}).items():
        if not isinstance(row, dict) or not row.get("label"):
            issues.append(
                RegistryIssue(
                    code="intent_destination_invalid",
                    severity="error",
                    message=f"action {action!r} needs a label",
                )
            )
            continue
        actions[str(action)] = {
            "label": str(row.get("label")),
            "scope": str(row.get("scope") or "unknown"),
            "type": str(row.get("type") or ""),
        }
    prefixes = [
        {str(key): str(value) for key, value in row.items()}
        for row in payload.get("action_prefixes") or []
        if isinstance(row, dict) and row.get("prefix")
    ]
    data_rules = [
        {str(key): str(value) for key, value in row.items()}
        for row in payload.get("data_rules") or []
        if isinstance(row, dict) and row.get("prefix")
    ]
    packages = {
        str(key): str(value)
        for key, value in (payload.get("packages") or {}).items()
    }
    constants = {
        str(key): str(value)
        for key, value in (payload.get("constants") or {}).items()
    }
    return intent_types, actions, prefixes, data_rules, packages, constants


def _load_uri_resources(
    payload: dict[str, Any], issues: list[RegistryIssue]
) -> tuple[dict[str, str], dict[tuple[str, str], str], dict[str, str], str]:
    """Parse the ``uri_resources`` tables (authorities, fields, resources)."""
    section = payload.get("uri_resources")
    if not isinstance(section, dict):
        return {}, {}, {}, "other"
    authorities: dict[str, str] = {}
    for authority, resource in (section.get("authorities") or {}).items():
        if not isinstance(authority, str) or not isinstance(resource, str) or not resource:
            issues.append(
                RegistryIssue(
                    code="uri_resource_invalid",
                    severity="error",
                    message=f"authority entry {authority!r} must map to a resource string",
                )
            )
            continue
        authorities[authority.strip().lower()] = resource
    fields: dict[tuple[str, str], str] = {}
    for index, raw in enumerate(section.get("fields") or []):
        if not isinstance(raw, dict):
            issues.append(
                RegistryIssue(
                    code="uri_resource_invalid",
                    severity="error",
                    message=f"uri field entry {index} is not an object",
                )
            )
            continue
        descriptor = str(raw.get("class_descriptor") or "")
        name = str(raw.get("field_name") or "")
        authority = str(raw.get("authority") or "").lower()
        if not (descriptor.startswith("L") and descriptor.endswith(";")) or not name or not authority:
            issues.append(
                RegistryIssue(
                    code="uri_resource_invalid",
                    severity="error",
                    message=f"uri field entry {index} needs class_descriptor, field_name and authority",
                    context={"index": index},
                )
            )
            continue
        fields[(descriptor, name)] = authority
    names = {
        str(key): str(value)
        for key, value in (section.get("resources") or {}).items()
        if isinstance(key, str)
    }
    default = str(section.get("default_resource") or "other")
    return authorities, fields, names, default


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

    provider_sinks, provider_sink_by_id = _load_provider_sinks(api_meta, issues)
    intent_sinks, intent_sink_by_id = _load_intent_sinks(api_meta, issues)
    (
        intent_types,
        intent_actions,
        intent_action_prefixes,
        intent_data_rules,
        intent_packages,
        intent_constants,
    ) = _load_intent_destinations(root / INTENT_DESTINATIONS_NAME, issues)
    uri_authorities, uri_fields, uri_resource_names, uri_default_resource = (
        _load_uri_resources(api_meta, issues)
    )
    for sink_def in provider_sinks:
        if sink_def.uri_kind == "authority" and sink_def.uri_index != 0:
            issues.append(
                RegistryIssue(
                    code="provider_sink_invalid",
                    severity="error",
                    message=(
                        f"{sink_def.sink_id} takes an authority string; its uri_arg index "
                        "must be 0 (an authority is a String, not a Uri object)"
                    ),
                    context={"sink_id": sink_def.sink_id},
                )
            )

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
        provider_sinks=provider_sinks,
        provider_sink_by_id=provider_sink_by_id,
        sink_entries=[sink.as_api_entry() for sink in provider_sinks],
        intent_sinks=intent_sinks,
        intent_sink_by_id=intent_sink_by_id,
        intent_sink_entries=[sink.as_api_entry() for sink in intent_sinks],
        intent_types=intent_types,
        intent_actions=intent_actions,
        intent_action_prefixes=intent_action_prefixes,
        intent_data_rules=intent_data_rules,
        intent_packages=intent_packages,
        intent_constants=intent_constants,
        uri_authorities=uri_authorities,
        uri_fields=uri_fields,
        uri_resource_names=uri_resource_names,
        uri_default_resource=uri_default_resource,
    )
    _seed_framework_ancestors(registries)
    log.debug(
        "loaded registries: %d APIs, %d provider sinks, %d features, %d techniques, "
        "%d indicator sets",
        len(entries),
        len(provider_sinks),
        len(features),
        len(techniques),
        len(registries.indicator_sets),
    )
    return registries
