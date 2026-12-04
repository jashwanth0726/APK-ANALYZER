"""Regression fixture for the packed sample (second review round)."""
from __future__ import annotations

import json

import build
from conftest import run_cli, sample_dir


def analyze(tmp_path, apk, *extra):
    result = run_cli("analyze", str(apk), "-o", str(tmp_path), "--json-only", *extra, "--debug")
    assert result.exit_code == 0, result.output
    sample = sample_dir(tmp_path)
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    return report, sample


def technique(report, technique_id):
    return next(item for item in report["techniques"] if item["technique_id"] == technique_id)


def test_packed_sample_reports_incomplete_and_encrypted_payload(tmp_path, tmp_apks):
    report, sample = analyze(tmp_path, tmp_apks["packed"])
    assert report["analysis_completeness"] == "incomplete"
    assert report["consistency"]["present"] == []
    assert len(report["consistency"]["declared"]) == 34
    assert report["consistency"]["present_ratio"] == 0.0

    findings = {item["code"]: item for item in report["extraction"]["findings"]}
    encrypted = findings["encrypted_payload"]
    assert encrypted["severity"] == "high"
    assert encrypted["detail"]["entropy"] > 7.9
    assert "first_16_bytes" in encrypted["detail"]

    aggregate = findings["encryption_flags_prevalent"]
    assert aggregate["detail"]["total_entries"] == aggregate["detail"]["flagged_entries"]
    assert aggregate["detail"]["flagged_ratio"] == 1.0
    assert aggregate["detail"]["dex_entries"] == ["classes.dex"]
    extraction = json.loads((sample / "extraction_report.json").read_text(encoding="utf-8"))
    flags = extraction["entry_encryption_flags"]
    assert flags and all(flags.values())

    limitation_kinds = {item["kind"] for item in report["limitations"]}
    # Round 6 (G): payload-dependent techniques are not_evaluated instead of
    # partial, so the loader-cap limitation no longer appears here.
    assert {"fake_encryption_flag", "encrypted_payload", "not_evaluated"} <= limitation_kinds


def test_accessibility_numeric_resource_resolves_by_root_tag(tmp_path, tmp_apks):
    report, _sample = analyze(tmp_path, tmp_apks["packed"])
    service = report["manifest"]["accessibility_services"][0]
    assert service["config_resolution"] == "root_tag_fallback"
    assert service["config_paths"] == ["res/xml/serviceconfig.xml"]
    config = service["config"]
    assert config["can_take_screenshot"] is True
    assert config["can_perform_gestures"] is True
    assert config["can_retrieve_window_content"] is True
    assert config["accessibility_flags"] == 0x13

    evidence = {item["kind"]: item for item in technique(report, "F26_T01")["manifest"]}
    assert evidence["component"]["satisfied"] is True
    assert evidence["accessibility_config"]["satisfied"] is True


def test_nested_dex_is_analyzed_with_source(tmp_path, tmp_apks):
    report, _sample = analyze(tmp_path, tmp_apks["packed"])
    sources = report["extraction"]["dex_sources"]
    nested = [value for value in sources.values() if value.startswith("nested:")]
    assert nested == ["nested:assets/payload.zip!classes2.dex"]
    nested_hits = [
        hit
        for hit in report["api_matches"]
        if hit["location"]["source"].startswith("nested:")
    ]
    assert nested_hits
    assert nested_hits[0]["location"]["dex"] == "classes2.dex"


def test_packed_payload_dependent_techniques_are_not_evaluated(tmp_path, tmp_apks):
    """G: F08 needs files the encrypted payload may contain, so it is not
    evaluated rather than partial from loader-class File calls."""
    report, _sample = analyze(tmp_path, tmp_apks["packed"])
    result = technique(report, "F08_T01")
    assert result["status"] == "not_evaluated"
    assert result["cap_reason"] == "payload_unresolved"
    assert any("payload_unresolved" in reason for reason in result["reasons"])


def test_storage_permission_does_not_lift_the_payload_cap(tmp_path, tmp_apks):
    """FIX 4 + G: corroborating storage permissions never lift a cap."""
    report, _sample = analyze(tmp_path, tmp_apks["packed_storage"])
    result = technique(report, "F08_T01")
    assert result["status"] == "not_evaluated"
    assert result["cap_reason"] == "payload_unresolved"
    assert result["loader_context_capped"] is False


def test_packed_declared_sms_contacts_accessibility_are_payload_unresolved(
    tmp_path, tmp_apks
):
    """G supersedes declared_unverified for a packed sample: satisfied manifest
    evidence plus a missing code path now means payload_unresolved."""
    report, _sample = analyze(tmp_path, tmp_apks["packed"])
    statuses = {item["technique_id"]: item for item in report["techniques"]}
    for technique_id in ("F05_T02", "F06_T01", "F26_T01"):
        assert statuses[technique_id]["status"] == "not_evaluated"
        assert statuses[technique_id]["cap_reason"] == "payload_unresolved"
    assert report["declared_unverified"] == []


def test_packed_manifest_triggers_all_overlay_signals(tmp_path, tmp_apks):
    report, _sample = analyze(tmp_path, tmp_apks["packed"])
    signal_ids = {item["signal_id"] for item in report["manifest_signals"]}
    assert signal_ids == {
        "SIG_MEDIA_PROJECTION_FGS",
        "SIG_DEFAULT_SMS_APP",
        "SIG_CALL_STATE_MONITOR",
        "SIG_USAGE_STATS",
        "SIG_KEYGUARD_FULLSCREEN",
        "SIG_BATTERY_EXEMPTION",
        "SIG_FOREIGN_PACKAGE_ACTION",
        "SIG_CLEARTEXT_TRAFFIC",
        "SIG_NO_LAUNCHER",
        "SIG_ACCESSIBILITY_SCREENSHOT",
        # Requests RECORD_AUDIO without declaring a microphone FGS type.
        "SIG_RECORD_AUDIO_NO_VISIBLE_FEATURE",
    }
    for signal in report["manifest_signals"]:
        assert signal["matched"]
        assert signal["description"]


def test_benign_fixture_is_complete_and_triggers_no_overlay_signals(tmp_path, tmp_apks):
    report, _sample = analyze(tmp_path, tmp_apks["benign"])
    assert report["analysis_completeness"] == "complete"
    assert report["consistency"]["present_ratio"] == 1.0
    signal_ids = {item["signal_id"] for item in report["manifest_signals"]}
    assert not signal_ids & {
        "SIG_MEDIA_PROJECTION_FGS",
        "SIG_DEFAULT_SMS_APP",
        "SIG_CALL_STATE_MONITOR",
        "SIG_FOREIGN_PACKAGE_ACTION",
    }


def test_html_banner_precedes_new_sections(tmp_path, tmp_apks):
    result = run_cli("analyze", str(tmp_apks["packed"]), "-o", str(tmp_path), "--debug")
    assert result.exit_code == 0, result.output
    html = (sample_dir(tmp_path) / "report.html").read_text(encoding="utf-8")
    banner = html.index("Analysis completeness: incomplete")
    signals = html.index("Manifest signals")
    features = html.index("Features (")
    assert banner < signals < features
    assert "cannot be treated as absence of capability" in html


def test_extra_dex_can_complete_the_analysis(tmp_path, tmp_apks):
    extra = tmp_path / "payload.dex"
    extra.write_bytes(build.packed_components_dex())
    report, _sample = analyze(tmp_path / "out", tmp_apks["packed"], "--extra-dex", str(extra))
    assert report["analysis_completeness"] == "complete"
    assert report["consistency"]["present_ratio"] == 1.0
    assert report["extraction"]["extra_dex"][0]["source"] == "analyst-supplied:payload.dex"
    assert len(report["extraction"]["extra_dex"][0]["sha256"]) == 64
    analyst_hits = [
        hit
        for hit in report["api_matches"]
        if hit["location"]["source"].startswith("analyst-supplied:")
    ]
    assert analyst_hits
    assert analyst_hits[0]["location"]["source"] == "analyst-supplied:payload.dex"


def test_extra_dex_rejects_non_dex_input(tmp_path, tmp_apks):
    bogus = tmp_path / "bogus.dex"
    bogus.write_bytes(b"not a dex" * 100)
    result = run_cli(
        "analyze", str(tmp_apks["packed"]), "-o", str(tmp_path / "out"), "--extra-dex", str(bogus)
    )
    assert result.exit_code == 2
    assert "not a valid DEX" in result.output
