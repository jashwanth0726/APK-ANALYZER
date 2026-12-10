"""v3 registry: provider-access evidence, API features, and the engine fixes.

Every test asserts the status of *all* 25 techniques, not just the intended
one: the full expected map is a baseline of ``not_detected`` plus the rows the
fixture must produce, so a regression anywhere in the registry fails here.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import build_v3
import pytest
from conftest import run_cli

from apkscan.registry.feature_index import FeatureIndex
from apkscan.registry.loader import load_registries
from apkscan.registry.validator import validate

ROOT = Path(__file__).resolve().parents[2]
REGISTRY_DIR = ROOT / "registries"
PACKAGE = Path(__file__).resolve().parents[1] / "apkscan" / "registries"

REGISTRIES = load_registries(REGISTRY_DIR)
ALL_TECHNIQUES = sorted(REGISTRIES.techniques)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def analyse(tmp_path: Path, name: str, *extra: str):
    apk = build_v3.build(tmp_path, name)
    outdir = tmp_path / "out"
    result = run_cli(
        "analyze",
        str(apk),
        "-o",
        str(outdir),
        "--registry-dir",
        str(REGISTRY_DIR),
        "--json-only",
        *extra,
    )
    assert result.exit_code == 0, result.output
    reports = list(outdir.glob("*/report.json"))
    assert len(reports) == 1, result.output
    report = json.loads(reports[0].read_text(encoding="utf-8"))
    return report, result.output


def check(tmp_path: Path, name: str, expected: dict[str, str], *extra: str):
    report, output = analyse(tmp_path, name, *extra)
    rows = {row["technique_id"]: row for row in report["techniques"]}
    assert sorted(rows) == ALL_TECHNIQUES, (
        f"{name}: the report must list every technique (got {sorted(rows)})"
    )
    want = {technique_id: "not_detected" for technique_id in ALL_TECHNIQUES}
    want.update(expected)
    mismatched = {
        technique_id: {"expected": want[technique_id], "actual": rows[technique_id]["status"]}
        for technique_id in want
        if rows[technique_id]["status"] != want[technique_id]
    }
    assert not mismatched, f"{name}: {mismatched}\n{output[-2000:]}"
    return rows, report


# ---------------------------------------------------------------------------
# Registry generation and consistency
# ---------------------------------------------------------------------------
def test_generated_registries_are_current():
    result = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "build_registries_v3.py"), "--check"],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_packaged_mirror_is_byte_identical():
    for name in ("api_registry_v3.json", "feature_registry_v3.json"):
        assert (PACKAGE / name).is_file(), name
        assert (PACKAGE / name).read_bytes() == (REGISTRY_DIR / name).read_bytes(), name


def test_registry_loads_and_validates_with_declared_counts():
    issues = validate(REGISTRIES, FeatureIndex(REGISTRIES))
    problems = [issue for issue in issues if issue.severity in ("error", "warning")]
    assert problems == [], [(issue.code, issue.message) for issue in problems]
    assert len(REGISTRIES.api_entries) == 55
    assert len(REGISTRIES.provider_sinks) == 29
    assert len(REGISTRIES.intent_sinks) == 26
    assert len(REGISTRIES.features) == 15
    assert len(REGISTRIES.techniques) == 28
    assert REGISTRIES.intent_actions["android.settings.ACCESSIBILITY_SETTINGS"]["scope"] == (
        "system_settings"
    )
    assert REGISTRIES.intent_packages["com.whatsapp"] == "WhatsApp"
    assert REGISTRIES.uri_fields[("Landroid/provider/CallLog$Calls;", "CONTENT_URI")] == "call_log"
    assert REGISTRIES.resource_for_authority("com.android.contacts") == "contacts"
    assert REGISTRIES.resource_for_authority("com.example.unknown") == "other"


# ---------------------------------------------------------------------------
# Part 1: provider access, one positive shape per test
# ---------------------------------------------------------------------------
PROVIDER_POSITIVES = {
    # name: (expected technique -> status)
    "provider_contacts_const": {"F13_T01": "detected"},
    "provider_contacts_field": {"F13_T01": "detected"},
    "provider_calllog_appended_path": {"F14_T01": "detected"},
    "provider_contacts_appended_id": {"F13_T01": "detected"},
    "provider_sms_builder": {"F15_T01": "detected"},
    "provider_sms_concat": {"F15_T01": "detected"},
    "provider_sms_parameter": {"F15_T01": "detected"},
    "provider_sms_static_field": {"F15_T01": "detected"},
    "provider_sms_branch": {"F15_T01": "detected"},
    "provider_contacts_client": {"F13_T01": "detected"},
    "provider_contacts_loader": {"F13_T01": "detected"},
    "provider_sms_async": {"F15_T01": "detected"},
    "provider_contacts_apply_batch": {"F13_T02": "detected"},
    "provider_contacts_new_insert": {"F13_T02": "detected"},
    "provider_sms_insert": {"F15_T02": "detected"},
    "provider_sms_observe": {"F15_T03": "detected"},
    "provider_control_chars": {"F15_T01": "detected"},
}


@pytest.mark.parametrize("name", sorted(PROVIDER_POSITIVES))
def test_provider_access_positives(tmp_path, name):
    check(tmp_path, name, PROVIDER_POSITIVES[name])


def test_provider_read_does_not_show_the_write_technique(tmp_path):
    """A READ_CONTACTS-only app that reads contacts must not look like a writer."""
    rows, _ = check(
        tmp_path, "provider_contacts_const", {"F13_T01": "detected"}
    )
    assert rows["F13_T02"]["status"] == "not_detected"
    # ... and a contacts read must not be reported as SMS or call-log access.
    assert rows["F15_T01"]["status"] == "not_detected"
    assert rows["F14_T01"]["status"] == "not_detected"
    hit = rows["F13_T01"]["provider_access"][0]
    assert hit["operation"] == "read"
    assert hit["resources"] == ["contacts"]
    assert hit["resolution"] == "resolved"


def test_provider_write_does_not_show_the_read_technique(tmp_path):
    rows, _ = check(tmp_path, "provider_sms_insert", {"F15_T02": "detected"})
    assert rows["F15_T01"]["status"] == "not_detected"
    assert rows["F15_T03"]["status"] == "not_detected"


@pytest.mark.parametrize(
    "name",
    [
        "provider_media_query",
        "provider_settings_query",
        "provider_string_only",
        "api_permissions_only",
    ],
)
def test_provider_negatives_produce_nothing(tmp_path, name):
    check(tmp_path, name, {})


def test_unresolved_uri_is_context_only_with_the_required_reason(tmp_path):
    rows, report = check(
        tmp_path,
        "provider_unresolved_query",
        {
            "F13_T01": "context_required",
            "F14_T01": "context_required",
            "F15_T01": "context_required",
        },
    )
    reasons = " ".join(rows["F13_T01"]["reasons"])
    assert "ContentResolver call with unresolved URI" in reasons
    assert rows["F13_T01"]["cap_reason"] == "provider_uri_unresolved"


def test_library_provider_access_is_generic_evidence_only(tmp_path):
    rows, _ = check(
        tmp_path, "provider_library_query", {"F15_T01": "context_required"}
    )
    hit = rows["F15_T01"]["provider_access"][0]
    assert hit["origin"] == "unknown"  # androidx root: a hint, never app code
    assert hit["resolution"] == "resolved"


def test_unreachable_provider_access_is_never_detected(tmp_path):
    rows, _ = check(
        tmp_path,
        "provider_unreachable_query",
        {"F15_T01": "context_required"},
        "--call-graph",
    )
    hit = rows["F15_T01"]["provider_access"][0]
    assert hit["resolution"] == "resolved"
    assert hit["reachable"] is False
    assert hit["reach_class"] == "unreachable"


# ---------------------------------------------------------------------------
# Part 2: API-based features, positives and near misses
# ---------------------------------------------------------------------------
API_SCENARIOS = {
    "api_incoming_sms": {"F01_T01": "detected"},
    "api_incoming_sms_near": {"F01_T02": "context_required"},
    "api_incoming_sms_content": {"F01_T01": "detected", "F01_T02": "detected"},
    "api_incoming_sms_create_from_pdu": {
        "F01_T01": "detected",
        "F01_T02": "detected",
    },
    "api_incoming_sms_split_methods": {
        "F01_T01": "detected",
        "F01_T02": "context_required",
    },
    "api_send_sms": {"F02_T01": "detected"},
    "api_send_sms_no_permission": {"F02_T01": "partial_evidence"},
    "api_send_sms_intent": {"F02_T02": "detected"},
    "api_sim_state": {"F03_T01": "detected"},
    "api_sim_state_near": {"F08_T01": "detected"},
    "api_network_operator": {"F04_T01": "detected"},
    "api_sim_operator": {"F05_T01": "detected"},
    "api_sim_operator_near": {"F05_T01": "context_required"},
    "api_phone_number": {"F06_T01": "detected"},
    "api_imei": {"F07_T01": "detected"},
    "api_imei_near": {"F07_T01": "context_required"},
    "api_iccid": {"F08_T01": "detected"},
    "api_intent_access": {"F10_T01": "detected"},
    "api_intent_access_near": {},
    # Intent destinations (F10): the resolved destination decides the status.
    "intent_whatsapp_launch": {"F10_T02": "detected"},
    "intent_camera_capture": {"F10_T03": "detected"},
    "intent_gmail_explicit": {"F10_T02": "detected"},
    "intent_component": {"F10_T02": "detected"},
    "intent_own_app": {},
    "intent_view_browser": {"F10_T03": "detected"},
    "intent_helper_return": {"F10_T02": "detected"},
    "intent_parameter": {"F10_T01": "detected"},
    "intent_unresolved": {},
    "intent_settings_no_sink": {},
    # Intent types: a settings screen and a camera in one APK.
    "intent_multi_type": {
        "F10_T01": "detected",
        "F10_T03": "detected",
        "F11_T01": "context_required",
    },
    # A call-forwarding Intent is F11_T03 evidence when CALL_PHONE is declared.
    "intent_ussd_forwarding": {
        "F10_T03": "detected",
        "F11_T01": "context_required",
        "F11_T03": "detected",
    },
    "intent_ussd_no_permission": {
        "F10_T03": "detected",
        "F11_T01": "context_required",
        "F11_T03": "partial_evidence",
    },
    "intent_tel_plain": {"F10_T03": "detected", "F11_T01": "context_required"},
    "api_call_place": {"F11_T01": "detected"},
    "api_call_dial_only": {"F11_T01": "context_required"},
    "api_call_ussd": {"F11_T02": "detected"},
    "api_call_forwarding": {"F11_T03": "detected"},
    "api_call_forwarding_no_permission": {"F11_T03": "partial_evidence"},
    "api_call_answer": {"F11_T04": "detected"},
    "api_notification_listener": {"F09_T01": "detected"},
    "api_notification_extract": {"F09_T01": "detected", "F09_T02": "detected"},
    "api_notification_declared_only": {},
    "api_boot": {"F12_T01": "detected"},
    "api_boot_permission_only": {},
    "api_foreground": {"F12_T02": "detected"},
    "api_foreground_no_service": {"F12_T02": "partial_evidence"},
    "api_persistent_both": {"F12_T01": "detected", "F12_T02": "detected"},
}


@pytest.mark.parametrize("name", sorted(API_SCENARIOS))
def test_api_feature_scenarios(tmp_path, name):
    check(tmp_path, name, API_SCENARIOS[name])


def test_send_sms_without_permission_is_flagged_not_promoted(tmp_path):
    """E1: a missing permission never promotes a status by itself."""
    rows, _ = check(
        tmp_path, "api_send_sms_no_permission", {"F02_T01": "partial_evidence"}
    )
    assert rows["F02_T01"]["permission_missing"] is True
    assert "permission_missing=true, status unchanged" in " ".join(
        rows["F02_T01"]["reasons"]
    )


def test_call_forwarding_indicator_without_call_phone_is_partial(tmp_path):
    rows, _ = check(
        tmp_path,
        "api_call_forwarding_no_permission",
        {"F11_T03": "partial_evidence"},
    )
    assert rows["F11_T03"]["permission_missing"] is True


def test_permission_only_apk_has_no_behavioral_evidence(tmp_path):
    """E2: satisfied manifest clauses are never partial evidence on their own."""
    rows, report = check(tmp_path, "api_permissions_only", {})
    for row in rows.values():
        assert row["status"] != "partial_evidence", row["technique_id"]
    # A declared permission with no code is reported as declared_unverified,
    # but never as partial evidence; the boot technique is not listed at all.
    listed = {row["technique_id"] for row in report["declared_unverified"]}
    assert "F12_T01" not in listed


def test_boot_permission_without_receiver_does_not_abort(tmp_path):
    """E3: a permission with no matching receiver is a no-detection, not a crash."""
    rows, report = check(tmp_path, "api_boot_permission_only", {})
    assert rows["F12_T01"]["status"] == "not_detected"
    assert report["declared_unverified"] == []
    assert report["analysis_completeness"] in ("complete", "partial", "incomplete")


def test_persistent_foreground_service_needs_both_techniques(tmp_path):
    report, _ = analyse(tmp_path, "api_persistent_both")
    features = {row["feature_id"]: row for row in report["features"]}
    assert features["F12"]["status"] == "detected"
    assert features["F12"]["composite"] is True

    only_boot, _ = analyse(tmp_path / "boot", "api_boot")
    boot_features = {row["feature_id"]: row for row in only_boot["features"]}
    assert boot_features["F12"]["status"] == "partial_evidence"
