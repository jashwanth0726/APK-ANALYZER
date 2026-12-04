from __future__ import annotations

import json

from conftest import run_cli, sample_dir


def evaluation(tmp_path, apk):
    result = run_cli("analyze", str(apk), "-o", str(tmp_path), "--json-only", "--debug")
    assert result.exit_code == 0, result.output
    sample = sample_dir(tmp_path)
    data = json.loads((sample / "evaluation.json").read_text(encoding="utf-8"))
    return {item["technique_id"]: item for item in data["techniques"]}, {
        item["feature_id"]: item for item in data["features"]
    }, sample


def test_sms_fixture_detects_sms_send_and_receive(tmp_path, tmp_apks):
    techniques, features, sample = evaluation(tmp_path, tmp_apks["sms"])
    assert techniques["F20_T01"]["status"] == "detected"
    assert techniques["F05_T02"]["status"] == "detected"
    assert features["F20"]["status"] == "detected"
    assert features["F05"]["status"] == "detected"
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    assert report["sample"]["package"] == "com.example.smsfixture"
    assert report["api_matches"]
    assert (sample / "primitives.json").is_file()
    assert (sample / "arg_results.json").is_file()
    assert (sample / "manifest_evidence.json").is_file()
    assert (sample / "indicators.json").is_file()


def test_benign_fixture_has_no_detected_features(tmp_path, tmp_apks):
    techniques, features, sample = evaluation(tmp_path, tmp_apks["benign"])
    extraction = json.loads((sample / "extraction_report.json").read_text(encoding="utf-8"))
    assert extraction["sample"]["package"] == "com.example.benign"
    detected = [key for key, value in features.items() if value["status"] == "detected"]
    assert detected == []
    detected_techniques = [
        key for key, value in techniques.items() if value["status"] == "detected"
    ]
    assert detected_techniques == []


def test_dex_only_mode_marks_manifest_techniques_not_evaluated(tmp_path, tmp_apks):
    dex = sample_dir_path = None
    from conftest import run_cli as invoke
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).parent / "fixtures"))
    import build

    dex_path = tmp_path / "classes.dex"
    dex_path.write_bytes(build.sms_dex())
    result = invoke(
        "analyze-dex", str(dex_path), "-o", str(tmp_path / "out"),
        "--json-only", "--debug",
    )
    assert result.exit_code == 0, result.output
    sample = sample_dir(tmp_path / "out")
    data = json.loads((sample / "evaluation.json").read_text(encoding="utf-8"))
    techniques = {item["technique_id"]: item["status"] for item in data["techniques"]}
    assert techniques["F20_T01"] == "not_evaluated"
    assert len(techniques) == 162
    extraction = json.loads((sample / "extraction_report.json").read_text(encoding="utf-8"))
    assert extraction["sample"]["package"] is None
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    assert report["sample"]["package"] is None
