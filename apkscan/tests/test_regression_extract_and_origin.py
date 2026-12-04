"""Regression tests for the third review round (real Launcher3-based sample)."""
from __future__ import annotations

import json
from pathlib import Path

from conftest import run_cli, sample_dir

from apkscan.config import Config
from apkscan.models import (
    ApiHit,
    FeatureResult,
    IndicatorHit,
    Location,
    Report,
    TechniqueResult,
)
from apkscan.p10_report.report import technique_hit_groups, write_reports
from apkscan.p2_disasm.disasm import DisasmResult
from apkscan.p3_apimatch.matcher import Hierarchy
from apkscan.p4_mapping.mapping import PreliminaryMapping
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


def indicator(
    value: str, type_: str, strength: str = "strong", origin: str = "app"
) -> IndicatorHit:
    return IndicatorHit(
        value=value,
        type=type_,
        strength=strength,  # type: ignore[arg-type]
        location=LOCATION,
        origin=origin,  # type: ignore[arg-type]
    )


def engine_with_indicators(registries, by_technique):
    return Engine(
        registries,
        FeatureIndex(registries),
        PreliminaryMapping(techniques={}),
        ManifestInfo(available=True),
        IndicatorResult(by_technique=by_technique),
        PrimitiveResult(),
        ArgAnalysis(),
        Config(),
    )


def results_by_id(registries, by_technique):
    _features, techniques = engine_with_indicators(registries, by_technique).run()
    return {item.technique_id: item for item in techniques}


# -- FIX 1: indicator clauses honour ``types`` -------------------------------


def test_f09_t04_needs_a_strong_intent_action(registries):
    by_technique = {
        "F09_T04": [
            indicator("image/*", "mime_type"),
            indicator("android.intent.action.GET_CONTENT", "intent_action", "weak", "library"),
            indicator("android.intent.action.PICK", "intent_action", "weak", "library"),
        ]
    }
    result = results_by_id(registries, by_technique)["F09_T04"]
    assert result.status == "partial_evidence"
    assert any(
        reason.startswith("[FAIL] indicators[intent_action]")
        and "0 strong value(s), min 1 (weak 2)" in reason
        for reason in result.reasons
    )


def test_f09_t04_string_only_requires_context_even_with_strong_intent_action(registries):
    by_technique = {
        "F09_T04": [
            indicator("image/*", "mime_type"),
            indicator("android.intent.action.PICK", "intent_action"),
        ]
    }
    result = results_by_id(registries, by_technique)["F09_T04"]
    assert result.status == "context_required"
    assert result.evidence_basis == "indicator_only"
    assert result.confirming_apis == []


# -- FIX 2: evidence basis, ordering, caps and the report notice ------------


def api_hit(api_id: str, origin: str, class_name: str, confidence: str) -> ApiHit:
    return ApiHit(
        api_id=api_id,
        location=Location(
            dex="classes.dex",
            class_name=class_name,
            method="go",
            descriptor="()V",
            smali_file="x.smali",
            line=1,
        ),
        origin=origin,  # type: ignore[arg-type]
        origin_confidence=confidence,  # type: ignore[arg-type]
        calling_class=class_name,
    )


def render_synthetic_report(tmp_path: Path) -> tuple[str, dict]:
    hits = [
        api_hit("API000244", "app", f"Lcom/example/App{i};", "high") for i in range(4)
    ] + [
        api_hit("API000244", "library", f"Lcom/library/Lib{i:03d};", "low")
        for i in range(100)
    ]
    technique = TechniqueResult(
        technique_id="F20_T02",
        feature_id="F20",
        technique_name="SMS Intent Composition",
        status="detected",
        severity="high",
        evidence_basis="indicator_only",
        confirming_apis=[],
        hits=hits,
    )
    feature = FeatureResult(
        feature_id="F20",
        feature_name="SMS Abuse",
        severity="high",
        status="detected",
        evidence_basis="indicator_only",
        techniques=[technique],
    )
    report = Report(features=[feature], techniques=[technique])
    outdir = tmp_path / "out"
    outdir.mkdir()
    disasm = DisasmResult(
        disasm_dir=tmp_path / "disasm",
        index_path=tmp_path / "index.jsonl",
        hits_path=tmp_path / "hits.jsonl",
        strings_path=tmp_path / "strings.jsonl",
        hierarchy=Hierarchy(),
    )
    write_reports(outdir, report, disasm, Config())
    html = (outdir / "report.html").read_text(encoding="utf-8")
    data = json.loads((outdir / "report.json").read_text(encoding="utf-8"))
    return html, data


def test_indicator_only_technique_shows_notice_and_no_confirming_apis(tmp_path):
    html, data = render_synthetic_report(tmp_path)
    assert "No API call confirms this technique." in html
    confirming = html.split("Confirming APIs", 1)[1].split(
        "Other matched APIs of this technique", 1
    )[0]
    assert "None." in confirming
    # report.json keeps every hit, with no HTML cap applied.
    assert len(data["techniques"][0]["hits"]) == 104


def test_app_hits_come_first_and_per_group_cap_is_explicit(tmp_path):
    hits = [
        api_hit("API000244", "app", f"Lcom/example/App{i};", "high") for i in range(4)
    ] + [
        api_hit("API000244", "library", f"Lcom/library/Lib{i:03d};", "low")
        for i in range(100)
    ]
    technique = TechniqueResult(
        technique_id="F20_T02",
        feature_id="F20",
        status="detected",
        confirming_apis=[],
        hits=hits,
    )
    groups = technique_hit_groups([technique])["F20_T02"]
    assert [hit.origin for hit in groups["other"][:4]] == ["app"] * 4
    assert groups["confirming"] == []

    html, _data = render_synthetic_report(tmp_path)
    section = html.split("Other matched APIs of this technique", 1)[1]
    assert section.index("Lcom/example/App0;") < section.index("Lcom/library/Lib000;")
    assert "showing 25 of 104, full list in report.json" in html


# -- FIX 3: launcher detection ----------------------------------------------


def analyze(tmp_path, apk, *extra):
    result = run_cli("analyze", str(apk), "-o", str(tmp_path), "--json-only", *extra)
    assert result.exit_code == 0, result.output
    sample = sample_dir(tmp_path)
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    return report, sample


def technique(report, technique_id):
    return next(item for item in report["techniques"] if item["technique_id"] == technique_id)


def test_home_only_activity_is_a_launcher(tmp_path, tmp_apks):
    report, _sample = analyze(tmp_path, tmp_apks["home_launcher"])
    assert report["manifest"]["launcher_present"] is True
    assert report["manifest"]["launcher_kind"] == "home_launcher"
    evidence = {
        item["kind"]: item for item in technique(report, "F36_T02")["manifest"]
    }
    assert evidence["launcher_absent"]["satisfied"] is False
    signal_ids = {item["signal_id"] for item in report["manifest_signals"]}
    assert "SIG_NO_LAUNCHER" not in signal_ids


def test_no_main_activity_has_no_launcher_kind(tmp_path, tmp_apks):
    report, _sample = analyze(tmp_path, tmp_apks["shared_uid"])
    assert report["manifest"]["launcher_present"] is False
    assert report["manifest"]["launcher_kind"] == "none"


# -- FIX 4: foreign package action false positives ---------------------------


def test_library_action_receiver_does_not_trigger_and_exclusions_are_reported(
    tmp_path, tmp_apks
):
    report, _sample = analyze(tmp_path, tmp_apks["library_action"])
    signals = {item["signal_id"]: item for item in report["manifest_signals"]}
    signal = signals["SIG_FOREIGN_PACKAGE_ACTION"]
    matched = " ".join(signal["matched"])
    assert "com.evil.R" in matched
    assert "com.other.START" in matched
    assert "class present in DEX" in matched
    assert "androidx" not in matched
    assert any("androidx" in item for item in signal["exclusions"])


# -- FIX 5: shared uid / privileged permission consistency -------------------


def test_privileged_shared_uid_satisfies_evidence_and_engine(tmp_path, tmp_apks):
    report, _sample = analyze(tmp_path, tmp_apks["shared_uid"])
    result = technique(report, "F52_T02")
    evidence = result["manifest"][0]
    assert evidence["kind"] == "shared_uid_or_privileged_permission"
    assert evidence["satisfied"] is True
    assert "android.uid.system" in evidence["values"]
    assert result["status"] == "detected"
    assert any(reason.startswith("[PASS] manifest.permissions") for reason in result["reasons"])
    assert "F52_T02" not in {row["technique_id"] for row in report["declared_unverified"]}


def test_non_privileged_shared_uid_fails_in_both_places(tmp_path, tmp_apks):
    report, _sample = analyze(tmp_path, tmp_apks["shared_uid_unprivileged"])
    result = technique(report, "F52_T02")
    evidence = result["manifest"][0]
    assert evidence["satisfied"] is False
    assert "not privileged" in evidence["detail"]
    assert result["status"] == "not_detected"
    assert any(reason.startswith("[FAIL] manifest.permissions") for reason in result["reasons"])
    assert "F52_T02" not in {row["technique_id"] for row in report["declared_unverified"]}


# -- FIX 6/7: role hints, legend and evidence_basis in the feature list ------


def test_role_hints_legend_and_feature_basis_in_html(tmp_path, tmp_apks):
    result = run_cli("analyze", str(tmp_apks["home_launcher"]), "-o", str(tmp_path))
    assert result.exit_code == 0, result.output
    sample = sample_dir(tmp_path)
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    assert report["app_role_hints"] == ["home_launcher"]
    assert report["status_legend"]["detected"] == "detected (capability present)"

    html = (sample / "report.html").read_text(encoding="utf-8")
    assert "Role hints:" in html
    assert "home_launcher." in html
    assert (
        "Capabilities such as notification listening, key listeners, overlays and "
        "file access are expected for this kind of app." in html
    )
    assert "detected (capability present)" in html
    assert "<th>Evidence basis</th>" in html


# -- indicator-only pipeline fixture ----------------------------------------


def test_indicator_only_f20_t02_fixture(tmp_path, tmp_apks):
    report, _sample = analyze(tmp_path, tmp_apks["indicator_only"])
    result = technique(report, "F20_T02")
    assert result["status"] == "detected"
    assert result["evidence_basis"] == "indicator_only"
    assert result["confirming_apis"] == []
    assert report["status_legend"]["detected"] == "detected (capability present)"


def test_indicator_only_fixture_html_has_notice(tmp_path, tmp_apks):
    result = run_cli("analyze", str(tmp_apks["indicator_only"]), "-o", str(tmp_path))
    assert result.exit_code == 0, result.output
    html = (sample_dir(tmp_path) / "report.html").read_text(encoding="utf-8")
    assert "No API call confirms this technique." in html
