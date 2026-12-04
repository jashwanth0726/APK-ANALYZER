from __future__ import annotations

from types import SimpleNamespace

from apkscan.registry.feature_index import FeatureIndex
from apkscan.registry.loader import TechniqueDef
from apkscan.registry.validator import topo_order, validate


def test_registry_counts(registries):
    assert len(registries.api_entries) == 472
    assert len(registries.features) == 55
    assert len(registries.techniques) == 162
    assert len(registries.indicator_sets) == 28
    assert len(registries.primitives) == 5


def test_known_registry_problems_are_reported(registries):
    issues = validate(registries, FeatureIndex(registries))
    codes = {issue.code for issue in issues}
    # R10-21: API000344 used to be the non-existent
    # ``GestureDescription;->Builder()``; it is the nested Builder constructor
    # now, so the old normalisation warning must be gone.
    assert "api000344_normalized" not in codes
    entry = next(e for e in registries.api_entries if e.api_id == "API000344")
    assert entry.class_descriptor == (
        "Landroid/accessibilityservice/GestureDescription$Builder;"
    )
    assert entry.member_name == "<init>"
    assert entry.match_type == "constructor_invocation"
    assert tuple(entry.descriptors) == ("()V",)
    outside = [
        issue
        for issue in issues
        if issue.code == "api_id_outside_technique"
        and issue.context.get("api_id") == "API000201"
        and issue.context.get("technique_id") == "F10_T01"
    ]
    assert outside, "F10_T01's dangling API000201 reference must be reported"
    assert "apis_inactive_ignored" in codes
    assert "composite_techniques_all_of" in codes
    assert "dependency_graph_acyclic" in codes
    assert not [issue for issue in issues if issue.severity == "error"]


def test_registry_conditions_and_evidence_kinds_are_understood(registries):
    issues = validate(registries, FeatureIndex(registries))
    unknown = [
        issue
        for issue in issues
        if issue.code in ("unknown_primitive_condition", "unknown_manifest_evidence_kind")
    ]
    assert unknown == []


def test_unknown_primitive_condition_is_a_warning(registries):
    from apkscan.p8_primitives.primitives import manifest_condition_problems

    problems = manifest_condition_problems(
        {"manifest_any_of": ["mystery_condition"]}
    )
    assert problems and "mystery_condition" in problems[0]


def test_api000344_is_normalized(registries):
    entry = registries.api_by_id["API000344"]
    assert entry.class_descriptor == "Landroid/accessibilityservice/GestureDescription$Builder;"
    assert entry.member_name == "<init>"
    assert entry.match_type == "constructor_invocation"


def test_composite_rule_is_all_of(registries):
    feature = registries.feature_by_id["F45"]
    clause = feature.composite_rule["detected_when"]["all_of"][0]
    assert clause["techniques"] == ["F20_T01", "F06_T01"]


def test_topological_order_puts_prerequisites_first(registries):
    order, cycles = topo_order(registries)
    assert not cycles
    position = {technique_id: index for index, technique_id in enumerate(order)}
    assert position["F06_T01"] < position["F45_T01"]
    assert position["F20_T01"] < position["F45_T01"]
    assert position["F45_T02"] < position["F45_T01"]


def _technique(technique_id: str, deps: list[str]) -> TechniqueDef:
    return TechniqueDef(
        feature_id="F00",
        technique_id=technique_id,
        name=technique_id,
        severity="low",
        data={
            "evidence_rule": {
                "all_of": [{"src": "technique", "ids": deps, "min": 1}]
            }
        },
    )


def test_cycle_detection():
    stub = SimpleNamespace(
        techniques={
            "A": _technique("A", ["B"]),
            "B": _technique("B", ["A"]),
            "C": _technique("C", []),
        }
    )
    order, cycles = topo_order(stub)
    assert order == ["C"]
    assert cycles and sorted(cycles[0]) == ["A", "B"]


def test_clause_ids_may_reference_registry_wide_api(registries):
    index = FeatureIndex(registries)
    technique = registries.techniques["F10_T01"]
    clause = technique.evidence_rule["any_of"][1]
    assert index.clause_ids("F10_T01", clause) == ["API000201"]
    assert index.tier_of("F10_T01", "API000201") is None


def test_manifest_signal_overlay_validates_cleanly(registries):
    assert len(registries.manifest_signals) == 14
    issues = validate(registries, FeatureIndex(registries))
    signal_issues = [
        issue
        for issue in issues
        if issue.code.startswith("unknown_manifest_signal")
        or issue.code.startswith("duplicate_manifest_signal")
        or issue.code == "manifest_signal_missing_id"
    ]
    assert signal_issues == []


def test_unknown_manifest_signal_match_key_fails_loudly(registries):
    import copy

    from apkscan.registry.validator import validate

    regs = copy.copy(registries)
    regs.manifest_signals = list(registries.manifest_signals) + [
        {"signal_id": "SIG_BROKEN", "name": "broken", "match": {"bogus_key": True}}
    ]
    issues = validate(regs, FeatureIndex(regs))
    errors = [
        issue
        for issue in issues
        if issue.code == "unknown_manifest_signal_match_key" and issue.severity == "error"
    ]
    assert errors
    assert "bogus_key" in errors[0].message


def test_bundled_registries_validate_without_errors_or_warnings(registries):
    issues = validate(registries, FeatureIndex(registries))
    problems = [issue for issue in issues if issue.severity in ("error", "warning")]
    assert problems == [], [(issue.code, issue.severity) for issue in problems]
    # The informational messages the report documents must all remain.
    codes = {issue.code for issue in issues}
    assert {
        "apis_corroboration_present",
        "apis_inactive_ignored",
        "api_id_outside_technique",
        "composite_techniques_all_of",
        "dependency_graph_acyclic",
        "registry_counts",
    } <= codes


def test_registry_count_mismatch_still_warns(registries):
    from dataclasses import replace

    short = replace(registries, api_entries=registries.api_entries[:-1])
    issues = validate(short, FeatureIndex(registries))
    warnings = [
        issue for issue in issues if issue.code == "registry_count_mismatch"
    ]
    assert warnings and warnings[0].severity == "warning"
    assert "expected 472 apis, found 471" in warnings[0].message


def test_genuinely_invalid_definition_still_errors(registries):
    from dataclasses import replace

    from apkscan.registry.loader import TechniqueDef

    broken = TechniqueDef(
        feature_id="F99",
        technique_id="F99_T01",
        name="broken",
        severity="low",
        data={"evidence_rule": {"all_of": [{"src": "not_a_source", "ids": []}]}},
    )
    techniques = dict(registries.techniques)
    techniques[broken.technique_id] = broken
    patched = replace(registries, techniques=techniques)
    issues = validate(patched, FeatureIndex(registries))
    errors = [issue for issue in issues if issue.severity == "error"]
    assert any(issue.code == "unknown_rule_src" for issue in errors)
