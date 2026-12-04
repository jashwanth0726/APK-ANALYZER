"""Regression: short obfuscated roots are never app evidence.

Round 6 (A1) made origin stricter: a class is app only under the manifest
package or a manifest-declared component package.  R8/ProGuard output in
one/two-character roots (``Lq/a;``, ``Lbc/a;``) is unknown, so it can never
produce ``detected`` on its own; the sample's declared launcher in
``com.rockliffe`` is still app code with low confidence.
"""
from __future__ import annotations

import json

from conftest import run_cli, sample_dir


def analyze(tmp_path, apk, *extra):
    result = run_cli("analyze", str(apk), "-o", str(tmp_path), "--json-only", *extra, "--debug")
    assert result.exit_code == 0, result.output
    return sample_dir(tmp_path)


def test_short_obfuscated_roots_are_unknown_and_declared_component_is_app(
    tmp_path, tmp_apks
):
    sample = analyze(tmp_path, tmp_apks["obfuscated"])
    evaluation = json.loads((sample / "evaluation.json").read_text(encoding="utf-8"))
    techniques = {item["technique_id"]: item for item in evaluation["techniques"]}

    result = techniques["F20_T01"]
    api_reason = next(
        reason for reason in result["reasons"] if reason.startswith("[PASS] apis.primary")
    )
    assert "1 app-origin distinct API id(s)" in api_reason
    assert result["status"] == "detected"

    hits = [
        json.loads(line)
        for line in (sample / "api_matches.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    send_hits = {hit["calling_class"]: hit for hit in hits if hit["api_id"] == "API000089"}
    assert send_hits["Lcom/rockliffe/Main;"]["origin"] == "app"
    assert send_hits["Lq/a;"]["origin"] == "unknown"
    assert send_hits["Lq/a;"]["origin_reason"] == "obfuscated_root"
    # No registry API call is made from the other short-root class.
    assert "Lbc/a;" not in send_hits

    app_hits = [hit for hit in hits if hit["origin"] == "app"]
    assert app_hits
    assert all(hit["calling_class"].startswith("Lcom/rockliffe/") for hit in app_hits)

    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    assert report["stats"]["unknown_origin_hits"] > 0
    assert report["stats"]["app_origin_hits"] > 0
