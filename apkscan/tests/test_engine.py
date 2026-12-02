from __future__ import annotations

from apkscan.config import Config
from apkscan.models import ApiHit, Location, ManifestEvidence, TechniqueResult
from apkscan.p4_mapping.mapping import PreliminaryMapping, TechniqueHits
from apkscan.p5_manifest.manifest import ManifestInfo
from apkscan.p6_indicators.indicators import IndicatorResult
from apkscan.p7_args.args import ArgAnalysis
from apkscan.p8_primitives.primitives import PrimitiveResult
from apkscan.p9_engine.engine import Engine
from apkscan.registry.feature_index import FeatureIndex

LOCATION = Location(
    dex="classes.dex",
    class_name="Lcom/example/Main;",
    method="go",
    descriptor="()V",
    offset=2,
    smali_file="com/example/Main.smali",
    line=7,
)


def api_hit(api_id: str, origin: str = "app") -> ApiHit:
    return ApiHit(
        api_id=api_id,
        location=LOCATION,
        origin=origin,
        calling_class="Lcom/example/Main;",
        match_type="method_invocation",
        instruction_text="invoke-virtual {v0, v1}",
    )


def manifest_with(technique_id: str, satisfied: bool, available: bool = True) -> ManifestInfo:
    manifest = ManifestInfo(
        available=available,
        package="com.example",
        permissions=["android.permission.SEND_SMS"] if satisfied else [],
    )
    manifest.evidence = {
        technique_id: [
            ManifestEvidence(
                technique_id=technique_id,
                kind="permission",
                strength="required",
                satisfied=satisfied,
                detail="android.permission.SEND_SMS",
                values=["android.permission.SEND_SMS"] if satisfied else [],
            )
        ]
    }
    return manifest


def engine_for(registries, hits, manifest, args=None) -> Engine:
    mapping = PreliminaryMapping(
        techniques={
            "F20_T01": TechniqueHits(
                feature_id="F20",
                tiers={
                    "primary": [hit for hit in hits if hit.origin == "app"],
                    "supporting": [],
                    "contextual": [],
                    "generic": [hit for hit in hits if hit.origin != "app"],
                },
            )
        }
    )
    return Engine(
        registries,
        FeatureIndex(registries),
        mapping,
        manifest,
        IndicatorResult(),
        PrimitiveResult(),
        args or ArgAnalysis(),
        Config(),
    )


def test_detected_when_rule_and_required_manifest_hold(registries):
    engine = engine_for(registries, [api_hit("API000089")], manifest_with("F20_T01", True))
    features, techniques = engine.run()
    result = next(item for item in techniques if item.technique_id == "F20_T01")
    assert result.status == "detected"
    assert any(reason.startswith("[PASS] apis.primary") for reason in result.reasons)
    feature = next(item for item in features if item.feature_id == "F20")
    assert feature.status == "detected"


def test_partial_when_permission_missing(registries):
    engine = engine_for(registries, [api_hit("API000089")], manifest_with("F20_T01", False))
    _, techniques = engine.run()
    result = next(item for item in techniques if item.technique_id == "F20_T01")
    assert result.status == "partial_evidence"


def test_context_required_for_generic_only(registries):
    engine = engine_for(registries, [api_hit("API000089", "library")], manifest_with("F20_T01", False))
    _, techniques = engine.run()
    result = next(item for item in techniques if item.technique_id == "F20_T01")
    assert result.status == "context_required"


def test_not_detected_without_evidence(registries):
    engine = engine_for(registries, [], manifest_with("F20_T01", False))
    _, techniques = engine.run()
    result = next(item for item in techniques if item.technique_id == "F20_T01")
    assert result.status == "not_detected"


def test_not_evaluated_without_manifest(registries):
    engine = engine_for(registries, [api_hit("API000089")], manifest_with("F20_T01", False, available=False))
    _, techniques = engine.run()
    result = next(item for item in techniques if item.technique_id == "F20_T01")
    assert result.status == "not_evaluated"


def test_arg_gate_downgrades_and_flags(registries):
    args = ArgAnalysis(
        constraint_status={"F20_T01": "unresolved"},
        constraint_details={"F20_T01": [{"site": "x", "status": "unresolved"}]},
    )
    engine = engine_for(registries, [api_hit("API000089")], manifest_with("F20_T01", True), args)
    technique = registries.techniques["F20_T01"]
    technique.data["arg_constraints"] = [{"api": "API000089", "arg_index": 1}]
    try:
        _, techniques = engine.run()
    finally:
        technique.data.pop("arg_constraints", None)
    result = next(item for item in techniques if item.technique_id == "F20_T01")
    assert result.status == "partial_evidence"
    assert result.arg_gate_unresolved is True


def result(technique_id: str, status: str) -> TechniqueResult:
    return TechniqueResult(
        technique_id=technique_id,
        feature_id=technique_id[:3],
        status=status,  # type: ignore[arg-type]
    )


def test_composite_f45_requires_all(registries):
    engine = engine_for(registries, [], manifest_with("F20_T01", True))
    rule = registries.feature_by_id["F45"].composite_rule
    status, _ = engine._composite_status(
        rule, [result("F20_T01", "detected"), result("F06_T01", "partial_evidence")]
    )
    assert status == "partial_evidence"
    status, _ = engine._composite_status(
        rule, [result("F20_T01", "detected"), result("F06_T01", "detected")]
    )
    assert status == "detected"


def test_composite_f28_and_f44(registries):
    engine = engine_for(registries, [], manifest_with("F20_T01", True))
    f28 = registries.feature_by_id["F28"].composite_rule
    assert engine._composite_status(
        f28, [result("F28_T03", "detected"), result("F28_T01", "detected")]
    )[0] == "detected"
    assert engine._composite_status(
        f28, [result("F28_T03", "detected"), result("F28_T01", "not_detected")]
    )[0] != "detected"
    f44 = registries.feature_by_id["F44"].composite_rule
    assert engine._composite_status(
        f44, [result("F44_T01", "detected"), result("F05_T02", "detected")]
    )[0] == "detected"
    assert engine._composite_status(
        f44, [result("F44_T01", "detected"), result("F44_T02", "not_detected")]
    )[0] != "detected"
