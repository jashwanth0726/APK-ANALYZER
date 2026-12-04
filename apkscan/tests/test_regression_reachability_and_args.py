"""Regression tests for the sixth review round (real-sample false positives).

Samples are modelled on the shape of four observed apps (H): a file manager, a
cleaner, an SMS/contact/call-log grabber and the BTMOB dropper fixture.
"""
from __future__ import annotations

import json

import build
import build_round6
import pytest
from conftest import run_cli, sample_dir

from apkscan.config import Config
from apkscan.models import ApiHit, Location
from apkscan.p4_mapping.mapping import PreliminaryMapping, TechniqueHits
from apkscan.p5_manifest.manifest import ManifestInfo
from apkscan.p6_indicators.indicators import IndicatorResult, _matches
from apkscan.p7_args.args import ArgAnalysis
from apkscan.p8_primitives.primitives import PrimitiveResult
from apkscan.p9_engine.engine import Engine
from apkscan.registry.feature_index import FeatureIndex


def analyze(tmp_path, apk, *extra, json_only=True):
    arguments = ["analyze", str(apk), "-o", str(tmp_path), *extra]
    if json_only:
        arguments.append("--json-only")
    result = run_cli(*arguments)
    assert result.exit_code == 0, result.output
    sample = sample_dir(tmp_path)
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    return report, sample


def technique(report, technique_id):
    return next(item for item in report["techniques"] if item["technique_id"] == technique_id)


def feature(report, feature_id):
    return next(item for item in report["features"] if item["feature_id"] == feature_id)


def detected_features(report):
    return {item["feature_id"] for item in report["features"] if item["status"] == "detected"}


# ---------------------------------------------------------------------------
# 1. File manager: file/UI APIs must not become surveillance features
# ---------------------------------------------------------------------------


def test_file_manager_does_not_detect_surveillance_features(tmp_path):
    apk = build_round6.file_manager_apk(tmp_path)
    report, sample = analyze(tmp_path, apk, json_only=False)
    detected = detected_features(report)
    forbidden = {"F01", "F03", "F10", "F19", "F20", "F25", "F26", "F28", "F29"}
    assert not detected & forbidden, sorted(detected & forbidden)
    assert len(detected) <= 5, sorted(detected)

    # sqrt: keep-alive services + boot receiver is acceptable, F35/F36 are not.
    assert "F37" in detected
    assert technique(report, "F36_T01")["status"] == "not_detected"
    assert technique(report, "F36_T01")["cap_reason"] == "arg_gate_violated"

    # Capture calls are generic now, so the techniques cannot pass detected.
    for technique_id in ("F01_T01", "F19_T03"):
        assert technique(report, technique_id)["status"] in (
            "context_required",
            "not_detected",
        )

    html = (sample / "report.html").read_text(encoding="utf-8")
    # The normal layout has no call-graph sections; it says so explicitly.
    assert "Reachability not analysed" in html
    assert "Why not detected" not in html


def test_why_not_detected_lists_missing_evidence(tmp_path):
    apk = build_round6.file_manager_apk(tmp_path)
    report, _sample = analyze(tmp_path, apk)
    rows = report["why_not_detected"]
    assert rows
    assert all(row["missing"] for row in rows)
    row = next(item for item in rows if item["technique_id"] == "F01_T01")
    assert any("apis." in item or "manifest" in item for item in row["missing"])


# ---------------------------------------------------------------------------
# 2. Cleaner: androidx accessibility is not app capability
# ---------------------------------------------------------------------------


def test_cleaner_has_no_accessibility_findings_but_detects_update_and_scheduler(
    tmp_path,
):
    apk = build_round6.cleaner_apk(tmp_path)
    report, _sample = analyze(tmp_path, apk)
    detected = detected_features(report)
    assert not detected & {"F10", "F11", "F12", "F19", "F26", "F44"}
    assert {"F35", "F37"} <= detected
    assert len(detected) <= 6, sorted(detected)

    install = technique(report, "F35_T01")
    assert install["status"] == "detected"
    evidence = install["evidence"]
    assert evidence
    assert any(
        item["origin"] == "app"
        and item["class_name"] == "Lvizeeva/fast/cleaner/UpdateService;"
        and item["method"] == "fetchConfig"
        and item["line"] > 0
        for item in evidence
    )

    assert technique(report, "F37_T03")["status"] == "detected"


# ---------------------------------------------------------------------------
# 3. SMS/contact/call-log grabber: provider URIs are evidence on their own
# ---------------------------------------------------------------------------


def test_provider_uri_indicators_detect_sms_contacts_and_call_log(tmp_path):
    apk = build_round6.nobra_apk(tmp_path)
    report, _sample = analyze(tmp_path, apk)
    for technique_id in ("F05_T01", "F06_T01", "F07_T01"):
        result = technique(report, technique_id)
        assert result["status"] == "detected", (technique_id, result["reasons"])
        # No runtime permission is declared, but app-origin API+indicator
        # evidence exists, so the status is detected and flagged.
        assert result["permission_missing"] is True, technique_id
        assert any("permission_missing=true" in reason for reason in result["reasons"])

    assert feature(report, "F20")["status"] == "detected"
    # An unresolved component state/target is context, never partial.
    assert technique(report, "F36_T01")["status"] == "context_required"


# ---------------------------------------------------------------------------
# 4. Packed dropper: only dropper-visible features are evaluated
# ---------------------------------------------------------------------------


def test_packed_payload_marks_other_features_not_evaluated(tmp_path):
    apk = build.dropper_apk(tmp_path)
    report, _sample = analyze(tmp_path, apk)
    assert technique(report, "F35_T01")["status"] == "detected"
    for technique_id in ("F08_T01", "F10_T01", "F20_T02", "F44_T02"):
        result = technique(report, technique_id)
        assert result["status"] == "not_evaluated", technique_id
        assert result["cap_reason"] == "payload_unresolved", technique_id


# ---------------------------------------------------------------------------
# B. A demoted generic API alone never yields detected or partial
# ---------------------------------------------------------------------------


def _engine_status(registries, technique_id: str, api_id: str) -> str:
    technique = registries.techniques[technique_id]
    tiers = {tier: [] for tier in ("primary", "supporting", "contextual", "generic")}
    for tier, ids in technique.apis.items():
        if api_id in ids:
            tiers[tier].append(
                ApiHit(
                    api_id=api_id,
                    location=Location(
                        dex="classes.dex",
                        class_name="Lcom/example/app/Main;",
                        method="run",
                        line=5,
                    ),
                    origin="app",
                    calling_class="Lcom/example/app/Main;",
                )
            )
    mapping = PreliminaryMapping(
        techniques={technique_id: TechniqueHits(feature_id=technique.feature_id, tiers=tiers)}
    )
    engine = Engine(
        registries,
        FeatureIndex(registries),
        mapping,
        ManifestInfo(available=True, package="com.example.app"),
        IndicatorResult(),
        PrimitiveResult(),
        ArgAnalysis(),
        Config(),
    )
    _features, techniques = engine.run()
    return next(item for item in techniques if item.technique_id == technique_id).status


@pytest.mark.parametrize(
    ("technique_id", "api_id"),
    [
        ("F01_T01", "API000001"),
        ("F08_T01", "API000115"),
        ("F10_T04", "API000181"),
        ("F15_T04", "API000255"),
        ("F29_T01", "API000357"),
        ("F40_T02", "API000413"),
        ("F54_T01", "API000073"),
        ("F50_T02", "API000089"),
    ],
)
def test_demoted_generic_api_alone_never_detects(registries, technique_id, api_id):
    status = _engine_status(registries, technique_id, api_id)
    assert status in ("context_required", "not_detected"), (technique_id, status)


# ---------------------------------------------------------------------------
# A3 / I. Library evidence is reported separately from capability
# ---------------------------------------------------------------------------


def test_library_evidence_is_reported_separately(tmp_path):
    apk = build.library_only_apk(tmp_path)
    report, _sample = analyze(tmp_path, apk)
    result = technique(report, "F20_T02")
    assert result["status"] == "context_required"
    assert result["library_evidence"]
    assert all(row["origin"] != "app" for row in result["library_evidence"])


# ---------------------------------------------------------------------------
# C / F. Anchored URI and command matching
# ---------------------------------------------------------------------------


def test_content_uri_matching_is_anchored():
    assert _matches("content_uri", "content://sms", "content://sms/inbox")
    assert _matches("content_uri", "content://sms", "content://sms")
    assert _matches("content_uri", "content://sms", "content://sms?limit=1")
    assert not _matches("content_uri", "content://sms", "content://smsfoo")
    assert not _matches("content_uri", "content://sms", "xcontent://sms")


def test_command_matching_uses_whole_tokens():
    assert _matches("command", "su", "su -c id")
    assert not _matches("command", "su", "result")
    assert _matches("command", "am force-stop", "am force-stop com.example")
    assert not _matches("command", "am force-stop", "xam force-stopped")
