"""Regression: obfuscated app code must count as app-origin evidence.

Before the origin fix every class outside the manifest package was
``unknown``, so OEM/repackaged apps produced zero app-origin hits and every
``apis.*`` clause failed with "0 app-origin distinct API id(s)".
"""
from __future__ import annotations

import json

from conftest import run_cli, sample_dir


def analyze(tmp_path, apk, *extra):
    result = run_cli("analyze", str(apk), "-o", str(tmp_path), "--json-only", *extra)
    assert result.exit_code == 0, result.output
    return sample_dir(tmp_path)


def test_obfuscated_origin_reaches_detected(tmp_path, tmp_apks):
    sample = analyze(tmp_path, tmp_apks["obfuscated"])
    evaluation = json.loads((sample / "evaluation.json").read_text(encoding="utf-8"))
    techniques = {item["technique_id"]: item for item in evaluation["techniques"]}

    result = techniques["F20_T01"]
    api_reason = next(
        reason for reason in result["reasons"] if reason.startswith("[PASS] apis.primary")
    )
    # Would have read "0 app-origin distinct API id(s)" before the fix.
    assert "1 app-origin distinct API id(s)" in api_reason
    assert result["status"] == "detected"

    hits = [
        json.loads(line)
        for line in (sample / "api_matches.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    app_hits = [hit for hit in hits if hit["origin"] == "app"]
    assert app_hits
    assert all(hit["calling_class"].startswith("Lq/") or hit["calling_class"].startswith("Lbc/")
               for hit in app_hits)
    assert all(hit["origin_confidence"] == "low" for hit in app_hits)

    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    assert report["stats"]["unknown_origin_hits"] == 0
    assert report["stats"]["app_origin_hits"] > 0
    assert report["stats"]["low_confidence_app_hits"] == report["stats"]["app_origin_hits"]
    limitation = next(
        item
        for item in report["limitations"]
        if item["kind"] == "low_confidence_app_share"
    )
    assert limitation["value"] == 1.0
    assert "origin_confidence=low" in limitation["message"]
