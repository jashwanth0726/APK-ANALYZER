"""Phase 3.5: entry-point reachability, dead code and library evidence."""
from __future__ import annotations

import json

import build_reach
from conftest import run_cli, sample_dir


def analyze(tmp_path, apk, *extra):
    outdir = tmp_path / "out"
    result = run_cli(
        "analyze", str(apk), "-o", str(outdir), "--json-only", "--debug",
        "--call-graph", *extra
    )
    assert result.exit_code == 0, result.output
    sample = sample_dir(outdir)
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    return report, sample


def technique(report, technique_id):
    return next(item for item in report["techniques"] if item["technique_id"] == technique_id)


def test_reachable_app_call_detects_dead_and_library_calls_do_not(tmp_path):
    apk = build_reach.reach_apk(tmp_path)
    report, sample = analyze(tmp_path, apk)

    assert report["reachability"]["enabled"] is True
    assert report["reachability"]["entry_points"] >= 1
    assert report["stats"]["reachable_hits"] == 1
    assert report["stats"]["unreachable_hits"] == 1

    assert report["reachability"]["max_path_hops"] == 8
    assert report["stats"]["library_driven_hits"] == 1

    sms = technique(report, "F20_T01")
    assert sms["status"] == "detected"
    reachable_evidence = [
        item
        for item in sms["evidence"]
        if item["origin"] == "app" and item["api_id"] == "API000089"
    ]
    assert reachable_evidence
    assert any(item["reachable"] is True for item in reachable_evidence)
    assert any(item["reach_class"] == "app_reachable" for item in reachable_evidence)
    assert any(item["reach_path"] for item in reachable_evidence)
    # App entry -> library wrapper -> app worker: the path still counts, and
    # the first app frame that hands control to the library is recorded.
    assert any(
        "Lcom/example/reach/MainActivity;" in item["reach_intent_frame"]
        and "Lcom/lib/LibWrapper;" in item["reach_intent_frame"]
        for item in reachable_evidence
    )

    # The manifest-declared library service is reachable only from library
    # entries: library_driven evidence, never capability.
    library_rows = [
        row for row in sms["library_evidence"] if row["class"] == "Lq/z;"
    ]
    assert library_rows
    assert all(row["reach_class"] == "library_driven" for row in library_rows)
    assert report["reachability"]["reach_classes"]["library_driven"] >= 2
    assert report["reachability"]["intent_frames"] >= 1

    # The unreached Worker.dead hit is dead-code evidence, never capability.
    assert sms["dead_code_evidence"]
    assert any(
        row["class"] == "Lcom/example/reach/Worker;" and row["method"] == "dead"
        for row in sms["dead_code_evidence"]
    )

    # The obfuscated class extends AppCompatActivity: structural library code.
    assert any(
        row["class"] == "La/b;" and row["origin"] == "library"
        for row in sms["library_evidence"]
    )

    hits = [
        json.loads(line)
        for line in (sample / "api_matches.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    sms_hits = [hit for hit in hits if hit["api_id"] == "API000089"]
    by_class = {hit["calling_class"]: hit for hit in sms_hits}
    assert by_class["Lcom/example/reach/Worker;"]["reachable_from_entry"] is True
    assert by_class["Lcom/example/reach/Worker;"]["reach_entry"].endswith("onCreate(Landroid/os/Bundle;)V")
    assert by_class["La/b;"]["reachable_from_entry"] is False


def test_only_dead_app_call_is_not_detected(tmp_path):
    apk = build_reach.dead_only_apk(tmp_path)
    report, _sample = analyze(tmp_path, apk)

    sms = technique(report, "F20_T01")
    assert sms["status"] != "detected"
    assert sms["dead_code_evidence"]
    assert all(row["class"] != "La/b;" for row in sms["dead_code_evidence"])
    assert any(
        row["class"] == "Lcom/example/reach/Worker;" for row in sms["dead_code_evidence"]
    )
    assert any("dead_code_evidence" in item["kind"] for item in report["limitations"])


def test_library_component_hits_are_library_driven_not_detected(tmp_path):
    apk = build_reach.library_only_apk(tmp_path)
    report, sample = analyze(tmp_path, apk)

    entries = report["reachability"]["entries"]
    assert entries
    assert all(entry["origin"] == "library" for entry in entries)
    assert report["stats"]["library_driven_hits"] == 1
    assert report["stats"]["reachable_hits"] == 0

    sms = technique(report, "F20_T01")
    assert sms["status"] != "detected"
    assert any(row["class"] == "Lq/z;" for row in sms["library_evidence"])
    assert all(row["class"] != "Lq/z;" for row in sms["dead_code_evidence"])

    hits = [
        json.loads(line)
        for line in (sample / "api_matches.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    driven = [hit for hit in hits if hit["reach_class"] == "library_driven"]
    assert driven
    assert driven[0]["reachable_from_entry"] is True
    assert driven[0]["reach_entry"].startswith("Lq/z;->onCreate")


def test_normal_mode_has_no_reachability_and_restores_the_static_status(tmp_path):
    apk = build_reach.dead_only_apk(tmp_path)
    outdir = tmp_path / "normal"
    result = run_cli("analyze", str(apk), "-o", str(outdir), "--json-only", "--debug")
    assert result.exit_code == 0, result.output
    sample = sample_dir(outdir)
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))

    assert report["mode"] == "normal"
    assert "reachability" not in report
    assert report["stats"].get("unreachable_hits") is None
    sms = technique(report, "F20_T01")
    assert sms["status"] == "detected"
    assert "dead_code_evidence" not in sms
