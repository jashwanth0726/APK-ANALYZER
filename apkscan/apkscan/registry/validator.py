"""Registry validation: report problems, never crash on them."""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

from ..logging_util import get_logger
from ..models import RegistryIssue
from ..p5_manifest.manifest import MANIFEST_EVIDENCE_KINDS
from ..p5_manifest.signals import match_key_problems
from ..p8_primitives.primitives import manifest_condition_problems
from .feature_index import FeatureIndex
from .loader import (
    PROVIDER_OPERATIONS,
    TIERS,
    URI_RESOLUTIONS,
    Registries,
)

log = get_logger(__name__)

KNOWN_CORROBORATION = {
    "F15_T01",
    "F20_T02",
    "F20_T03",
    "F21_T01",
    "F33_T02",
    "F34_T03",
}
VALID_SRC = {
    "apis.primary",
    "apis.supporting",
    "apis.contextual",
    "apis.generic",
    "indicators",
    "indicator_set",
    "primitive",
    "manifest.permissions",
    "manifest.components",
    "manifest.accessibility_config",
    "technique",
    "provider_access",
    "intent_destination",
    "api_pair_same_method",
}


def _clauses(rule: dict[str, Any]) -> Iterable[dict[str, Any]]:
    for key in ("all_of", "any_of", "apis_corroboration"):
        for clause in rule.get(key) or []:
            if isinstance(clause, dict):
                yield clause


def technique_dependencies(registries: Registries) -> dict[str, set[str]]:
    """Technique id -> technique ids it depends on."""
    deps: dict[str, set[str]] = defaultdict(set)
    for technique in registries.techniques.values():
        for clause in _clauses(technique.evidence_rule):
            if clause.get("src") == "technique":
                for dep in clause.get("ids") or []:
                    if dep in registries.techniques:
                        deps[technique.technique_id].add(str(dep))
    return deps


def topo_order(registries: Registries) -> tuple[list[str], list[list[str]]]:
    """Kahn topological order; returns (order, cycles)."""
    deps = technique_dependencies(registries)
    nodes = set(registries.techniques)
    indegree = {node: len(deps.get(node, set())) for node in nodes}
    dependents: dict[str, set[str]] = defaultdict(set)
    for node, prerequisites in deps.items():
        for prereq in prerequisites:
            dependents[prereq].add(node)
    ready = sorted(node for node, degree in indegree.items() if degree == 0)
    order: list[str] = []
    while ready:
        node = ready.pop(0)
        order.append(node)
        for dependent in sorted(dependents.get(node, set())):
            indegree[dependent] -= 1
            if indegree[dependent] == 0:
                ready.append(dependent)
        ready.sort()
    cycles: list[list[str]] = []
    remaining = [node for node in nodes if node not in set(order)]
    if remaining:
        cycles.append(sorted(remaining))
    return order, cycles


def expected_counts(registries: Registries) -> dict[str, int]:
    """The count contract for this registry, from the JSON when declared.

    A registry without ``expected_counts`` has no declared contract, so only
    internal consistency is checked.
    """
    declared = registries.meta.get("expected_counts")
    if not isinstance(declared, dict):
        return {}
    counts: dict[str, int] = {}
    for key in ("apis", "features", "techniques", "indicator_sets", "primitives"):
        value = declared.get(key)
        if isinstance(value, int):
            counts[key] = int(value)
    return counts


def validate(registries: Registries, feature_index: FeatureIndex) -> list[RegistryIssue]:
    issues: list[RegistryIssue] = list(registries.issues)
    api_ids = set(registries.api_by_id)

    for feature in registries.features:
        if not feature.techniques:
            issues.append(
                RegistryIssue(
                    code="feature_without_techniques",
                    severity="warning",
                    message=f"{feature.feature_id} has no techniques",
                    context={"feature_id": feature.feature_id},
                )
            )

    for technique in registries.techniques.values():
        tid = technique.technique_id
        own_ids = {api_id for _, api_id in technique.api_ids()}
        for tier, api_id in technique.api_ids():
            if api_id not in api_ids:
                issues.append(
                    RegistryIssue(
                        code="dangling_api_id",
                        severity="error",
                        message=f"{tid} references unknown api id {api_id} in apis.{tier}",
                        context={"technique_id": tid, "api_id": api_id, "tier": tier},
                    )
                )
        for clause in _clauses(technique.evidence_rule):
            src = str(clause.get("src") or "")
            if src and src not in VALID_SRC:
                issues.append(
                    RegistryIssue(
                        code="unknown_rule_src",
                        severity="error",
                        message=f"{tid} rule uses unknown src {src!r}",
                        context={"technique_id": tid, "src": src},
                    )
                )
            if src == "technique":
                # ids here are technique ids, checked below.
                for dep in clause.get("ids") or []:
                    if str(dep) not in registries.techniques:
                        issues.append(
                            RegistryIssue(
                                code="unknown_technique_ref",
                                severity="error",
                                message=f"{tid} references unknown technique {dep}",
                                context={"technique_id": tid, "dependency": str(dep)},
                            )
                        )
                continue
            for api_id in clause.get("ids") or []:
                api_id = str(api_id)
                if api_id not in api_ids:
                    issues.append(
                        RegistryIssue(
                            code="dangling_api_id",
                            severity="error",
                            message=f"{tid} rule references unknown api id {api_id}",
                            context={"technique_id": tid, "api_id": api_id},
                        )
                    )
                elif api_id not in own_ids and src.startswith("apis."):
                    issues.append(
                        RegistryIssue(
                            code="api_id_outside_technique",
                            severity="info",
                            message=(
                                f"{tid} rule names {api_id}, which is not in that "
                                "technique's apis tiers; the clause is resolved "
                                "registry-wide (documented allowance)"
                            ),
                            context={
                                "technique_id": tid,
                                "api_id": api_id,
                                "allowed": True,
                            },
                        )
                    )
            if src == "primitive":
                primitive_id = str(clause.get("id") or "")
                if primitive_id not in registries.primitives:
                    issues.append(
                        RegistryIssue(
                            code="unknown_primitive",
                            severity="error",
                            message=f"{tid} references unknown primitive {primitive_id}",
                            context={"technique_id": tid, "primitive_id": primitive_id},
                        )
                    )
            if src == "indicator_set":
                set_id = str(clause.get("id") or "")
                if set_id not in registries.indicator_sets:
                    issues.append(
                        RegistryIssue(
                            code="unknown_indicator_set",
                            severity="error",
                            message=f"{tid} references unknown indicator set {set_id}",
                            context={"technique_id": tid, "set_id": set_id},
                        )
                    )
            if src == "api_pair_same_method":
                # Paired capability: the technique must declare both sides.
                for side in ("obtain", "read"):
                    tier = str(clause.get(side) or "")
                    if tier not in ("primary", "supporting", "contextual", "generic"):
                        issues.append(
                            RegistryIssue(
                                code="api_pair_unknown_tier",
                                severity="error",
                                message=f"{tid} api_pair column {side} names unknown tier {tier!r}",
                                context={"technique_id": tid, "side": side, "tier": tier},
                            )
                        )
                    elif not technique.apis.get(tier):
                        issues.append(
                            RegistryIssue(
                                code="api_pair_empty_tier",
                                severity="error",
                                message=(
                                    f"{tid} api_pair column {side} needs APIs in tier {tier}"
                                ),
                                context={"technique_id": tid, "side": side, "tier": tier},
                            )
                        )
            if src == "provider_access":
                resource = str(clause.get("resource") or "")
                known = set(registries.uri_resource_names) | {
                    str(value) for value in registries.uri_authorities.values()
                }
                if resource not in known:
                    issues.append(
                        RegistryIssue(
                            code="unknown_uri_resource",
                            severity="error",
                            message=(
                                f"{tid} provider clause names unknown resource {resource!r}"
                            ),
                            context={"technique_id": tid, "resource": resource},
                        )
                    )
                operations = [str(value) for value in clause.get("operations") or []]
                if not operations:
                    issues.append(
                        RegistryIssue(
                            code="provider_clause_without_operation",
                            severity="error",
                            message=f"{tid} provider clause has no operations",
                            context={"technique_id": tid},
                        )
                    )
                for operation in operations:
                    if operation not in PROVIDER_OPERATIONS:
                        issues.append(
                            RegistryIssue(
                                code="unknown_provider_operation",
                                severity="error",
                                message=(
                                    f"{tid} provider clause names unknown operation "
                                    f"{operation!r}"
                                ),
                                context={"technique_id": tid, "operation": operation},
                            )
                        )
                for value in clause.get("resolution") or []:
                    if str(value) not in URI_RESOLUTIONS:
                        issues.append(
                            RegistryIssue(
                                code="unknown_uri_resolution",
                                severity="error",
                                message=(
                                    f"{tid} provider clause accepts unknown resolution "
                                    f"{value!r}"
                                ),
                                context={"technique_id": tid, "resolution": str(value)},
                            )
                        )

        corroboration = technique.evidence_rule.get("apis_corroboration")
        if corroboration and tid not in KNOWN_CORROBORATION:
            issues.append(
                RegistryIssue(
                    code="apis_corroboration_present",
                    severity="info",
                    message=f"{tid} uses apis_corroboration; handled as optional",
                    context={"technique_id": tid},
                )
            )

        inactive = technique.data.get("apis_inactive")
        if inactive:
            issues.append(
                RegistryIssue(
                    code="apis_inactive_ignored",
                    severity="info",
                    message=(
                        f"{tid} declares apis_inactive; these ids are ignored for API "
                        "matching and the technique is evaluated from its other "
                        "evidence (indicators/manifest)"
                    ),
                    context={"technique_id": tid, "apis_inactive": inactive},
                )
            )

        for entry in technique.manifest_evidence:
            kind = str(entry.get("kind") or "")
            if kind and kind not in MANIFEST_EVIDENCE_KINDS:
                issues.append(
                    RegistryIssue(
                        code="unknown_manifest_evidence_kind",
                        severity="warning",
                        message=(
                            f"{tid} declares manifest evidence kind {kind!r}, which "
                            "the evaluator does not understand"
                        ),
                        context={"technique_id": tid, "kind": kind},
                    )
                )

        if technique.detection_layer == "manifest_only":
            rule_srcs = {str(c.get("src")) for c in _clauses(technique.evidence_rule)}
            if not any(src.startswith("manifest.") for src in rule_srcs):
                issues.append(
                    RegistryIssue(
                        code="manifest_only_without_manifest_clause",
                        severity="warning",
                        message=f"{tid} is manifest_only but its rule has no manifest clause",
                        context={"technique_id": tid},
                    )
                )

    # Manifest-signal overlay: the match grammar is validated loudly so a typo
    # in registries/manifest_signals.json never silently disables a signal.
    seen_signals: set[str] = set()
    for signal in registries.manifest_signals:
        signal_id = str(signal.get("signal_id") or "")
        if not signal_id:
            issues.append(
                RegistryIssue(
                    code="manifest_signal_missing_id",
                    severity="error",
                    message="manifest signal without a signal_id",
                    context={"name": signal.get("name")},
                )
            )
            continue
        if signal_id in seen_signals:
            issues.append(
                RegistryIssue(
                    code="duplicate_manifest_signal_id",
                    severity="error",
                    message=f"duplicate manifest signal id {signal_id}",
                    context={"signal_id": signal_id},
                )
            )
        seen_signals.add(signal_id)
        for problem in match_key_problems(signal.get("match")):
            issues.append(
                RegistryIssue(
                    code="unknown_manifest_signal_match_key",
                    severity="error",
                    message=f"{signal_id} has an unusable match expression: {problem}",
                    context={"signal_id": signal_id, "problem": problem},
                )
            )

    for primitive_id, definition in sorted(registries.primitives.items()):
        for problem in manifest_condition_problems(definition.get("requires")):
            issues.append(
                RegistryIssue(
                    code="unknown_primitive_condition",
                    severity="warning",
                    message=(
                        f"primitive {primitive_id} has a requires construct the "
                        f"evaluator cannot satisfy: {problem}"
                    ),
                    context={"primitive_id": primitive_id, "problem": problem},
                )
            )

    # Provider sinks: an operation no rule consumes means the sink can never
    # contribute to a status, which is a registry bug rather than analysis
    # output, so it is reported loudly.
    consumed = {
        str(operation)
        for technique in registries.techniques.values()
        for clause in _clauses(technique.evidence_rule)
        if clause.get("src") == "provider_access"
        for operation in clause.get("operations") or []
    }
    for sink in registries.provider_sinks:
        if sink.operation not in consumed:
            issues.append(
                RegistryIssue(
                    code="provider_sink_unused",
                    severity="warning",
                    message=(
                        f"provider sink {sink.sink_id} performs {sink.operation!r}, which "
                        "no provider_access clause consumes"
                    ),
                    context={"sink_id": sink.sink_id, "operation": sink.operation},
                )
            )

    # Intent sinks: every sink kind must be reachable from an
    # intent_destination clause, and the settings set must be fully described.
    intent_scopes = {
        str(clause.get("scope") or "system_capability")
        for technique in registries.techniques.values()
        for clause in _clauses(technique.evidence_rule)
        if clause.get("src") == "intent_destination"
    }
    if registries.intent_sinks and not intent_scopes:
        issues.append(
            RegistryIssue(
                code="intent_sink_unused",
                severity="warning",
                message="intent sinks are declared but no intent_destination clause consumes them",
            )
        )
    for sink in registries.intent_sinks:
        if sink.kind not in ("activity", "service", "broadcast"):
            issues.append(
                RegistryIssue(
                    code="intent_sink_invalid",
                    severity="error",
                    message=f"intent sink {sink.sink_id} has unknown kind {sink.kind!r}",
                    context={"sink_id": sink.sink_id},
                )
            )
    # The intent-type vocabulary is fixed: a table row or a clause may only use
    # a name the registry declares.
    known_types = set(registries.intent_types)
    if registries.intent_actions and not known_types:
        issues.append(
            RegistryIssue(
                code="intent_types_missing",
                severity="error",
                message="intent_destinations.json declares actions but no intent_types",
            )
        )
    for action, row in registries.intent_actions.items():
        intent_type = str(row.get("type") or "")
        if intent_type and known_types and intent_type not in known_types:
            issues.append(
                RegistryIssue(
                    code="intent_type_unknown",
                    severity="error",
                    message=(
                        f"action {action!r} has unknown intent type {intent_type!r}"
                    ),
                    context={"action": action, "type": intent_type},
                )
            )
    for technique in registries.techniques.values():
        for clause in _clauses(technique.evidence_rule):
            if clause.get("src") != "intent_destination":
                continue
            value = clause.get("intent_type")
            wanted = value if isinstance(value, list) else [value]
            for name in wanted:
                if not name or not known_types or str(name) in known_types:
                    continue
                issues.append(
                    RegistryIssue(
                        code="intent_type_unknown",
                        severity="error",
                        message=(
                            f"{technique.technique_id} intent clause names unknown "
                            f"intent type {name!r}"
                        ),
                        context={"technique_id": technique.technique_id},
                    )
                )
    settings = registries.indicator_sets.get("IND_SENSITIVE_SETTINGS_ACTIONS") or {}
    for action in settings.get("values") or []:
        if str(action) not in registries.intent_actions:
            issues.append(
                RegistryIssue(
                    code="intent_action_without_destination",
                    severity="error",
                    message=(
                        f"sensitive settings action {action!r} has no entry in "
                        "intent_destinations.json, so F10_T01 could not label it"
                    ),
                    context={"action": str(action)},
                )
            )

    # Composite features: a techniques list inside one clause means ALL of them.
    for feature in registries.features:
        composite = feature.composite_rule
        if not composite:
            continue
        for clause in (composite.get("detected_when") or {}).get("all_of") or []:
            if len(clause.get("techniques") or []) > 1:
                issues.append(
                    RegistryIssue(
                        code="composite_techniques_all_of",
                        severity="info",
                        message=(
                            f"{feature.feature_id} lists several techniques in one "
                            "composite clause; implemented as ALL of them"
                        ),
                        context={
                            "feature_id": feature.feature_id,
                            "techniques": list(clause.get("techniques") or []),
                        },
                    )
                )
            for dep in clause.get("techniques") or []:
                if str(dep) not in registries.techniques:
                    issues.append(
                        RegistryIssue(
                            code="unknown_technique_ref",
                            severity="error",
                            message=(
                                f"{feature.feature_id} composite references unknown "
                                f"technique {dep}"
                            ),
                            context={"feature_id": feature.feature_id},
                        )
                    )

    order, cycles = topo_order(registries)
    if cycles:
        issues.append(
            RegistryIssue(
                code="technique_dependency_cycle",
                severity="error",
                message="technique dependency graph contains a cycle",
                context={"nodes": cycles},
            )
        )
    else:
        issues.append(
            RegistryIssue(
                code="dependency_graph_acyclic",
                severity="info",
                message=f"technique dependency graph is acyclic ({len(order)} nodes ordered)",
                context={"nodes": len(order)},
            )
        )

    # Counts are part of the registry contract; a mismatch is worth reporting.
    # A registry may declare its own ``expected_counts`` (the generated core
    # registry does); otherwise the full profile's contract applies.
    expected = expected_counts(registries)
    actual = {
        "apis": len(registries.api_entries),
        "features": len(registries.features),
        "techniques": len(registries.techniques),
        "indicator_sets": len(registries.indicator_sets),
        "primitives": len(registries.primitives),
    }
    for key, value in expected.items():
        if actual.get(key) != value:
            issues.append(
                RegistryIssue(
                    code="registry_count_mismatch",
                    severity="warning",
                    message=f"expected {value} {key}, found {actual.get(key)}",
                    context={"expected": value, "actual": actual.get(key)},
                )
            )
    issues.append(
        RegistryIssue(
            code="registry_counts",
            severity="info",
            message=(
                "registry loaded: {apis} APIs, {features} features, {techniques} "
                "techniques, {indicator_sets} indicator sets, {primitives} primitives"
            ).format(**actual),
            context=actual,
        )
    )
    if len(feature_index.api_to_techniques) == 0:
        issues.append(
            RegistryIssue(
                code="empty_api_index",
                severity="error",
                message="api -> technique index is empty",
            )
        )
    return issues


def dump_issues(path: Path, issues: list[RegistryIssue], meta: dict[str, Any]) -> None:
    payload = {
        "summary": {
            "total": len(issues),
            "errors": sum(1 for issue in issues if issue.severity == "error"),
            "warnings": sum(1 for issue in issues if issue.severity == "warning"),
            "info": sum(1 for issue in issues if issue.severity == "info"),
        },
        **meta,
        "issues": [issue.model_dump() for issue in issues],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    log.debug("wrote %d registry issues to %s", len(issues), path)


def tier_counts(registries: Registries) -> dict[str, int]:
    counts = {tier: 0 for tier in TIERS}
    for technique in registries.techniques.values():
        for tier, _ in technique.api_ids():
            counts[tier] += 1
    return counts
