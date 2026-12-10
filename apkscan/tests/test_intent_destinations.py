"""Round 20: intent destinations (F10) and exact manifest evidence lines.

The intent resolver is checked against the written smali, not against itself:
every finding must point at the instruction that really names the destination,
the construction call and the sink call, and every HTML link must resolve to an
existing viewer anchor.  The manifest tests do the same for permission,
intent-filter action and binding-permission evidence.
"""
from __future__ import annotations

import html
import json
import re
from pathlib import Path

import build_v3
import pytest
from conftest import run_cli, sample_dir

from apkscan.common.lines import split_lines
from apkscan.p10_report.report import ReportLinks

ROOT = Path(__file__).resolve().parents[2]
REGISTRY_DIR = ROOT / "registries"


def _run(tmp_path: Path, apk: Path, label: str, *extra: str):
    outdir = tmp_path / f"out-{label}"
    result = run_cli(
        "analyze",
        str(apk),
        "-o",
        str(outdir),
        "--registry-dir",
        str(REGISTRY_DIR),
        *extra,
    )
    assert result.exit_code == 0, result.output
    sample = sample_dir(outdir)
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    return sample, report


def analyse(tmp_path: Path, name: str, *extra: str):
    return _run(tmp_path, build_v3.build(tmp_path, name), name, *extra)


def _rows(report: dict) -> dict[str, dict]:
    return {row["technique_id"]: row for row in report["techniques"]}


def _findings(sample: Path) -> list[dict]:
    data = json.loads((sample / "intent_findings.json").read_text(encoding="utf-8"))
    return data["intent_findings"]


def _line(sample: Path, location: dict) -> str:
    lines = split_lines(
        (sample / "disasm" / location["smali_file"]).read_text(encoding="utf-8")
    )
    number = int(location["line"])
    assert 1 <= number <= len(lines), (location["smali_file"], number, len(lines))
    return lines[number - 1]


def _anchor_exists(sample: Path, location: dict) -> None:
    viewer = sample / "viewer" / (location["smali_file"] + ".html")
    assert viewer.is_file(), location["smali_file"]
    text = viewer.read_text(encoding="utf-8")
    number = int(location["line"])
    assert f'<span id="L{number}">' in text, (location["smali_file"], number)
    # The page focuses the target and names it in the heading.
    assert "scrollIntoView" in text
    assert "<h1 id='title'" in text


def _check_three_locations(sample: Path, row: dict, needles: dict[str, str]) -> None:
    for key, needle in needles.items():
        location = row[key]
        assert location, (key, row["sink_api"])
        line = _line(sample, location)
        assert needle in line, (key, location["line"], line)


def _single_finding(sample: Path) -> dict:
    findings = [row for row in _findings(sample) if row["sink_id"]]
    assert len(findings) == 1, findings
    return findings[0]


# ---------------------------------------------------------------------------
# A. Intent destinations
# ---------------------------------------------------------------------------
def test_launch_intent_for_package_resolves_to_whatsapp(tmp_path):
    """The exact sample: getLaunchIntentForPackage -> addFlags -> startActivity."""
    sample, report = analyse(tmp_path, "intent_whatsapp_launch")
    finding = _single_finding(sample)
    assert finding["resolution"] == "resolved"
    assert finding["explicitness"] == "explicit"
    assert finding["target_package"] == "com.whatsapp"
    assert finding["destination_scope"] == "external_app"
    assert finding["destination_label"] == "WhatsApp (com.whatsapp)"
    assert finding["kind"] == "activity"
    assert finding["is_finding"] is True
    _check_three_locations(
        sample,
        finding,
        {
            "destination_location": "com.whatsapp",
            "construction_location": "getLaunchIntentForPackage",
            "sink_location": "startActivity",
        },
    )
    _anchor_exists(sample, finding["destination_location"])
    _anchor_exists(sample, finding["construction_location"])
    _anchor_exists(sample, finding["sink_location"])

    rows = _rows(report)
    assert rows["F10_T02"]["status"] == "detected"
    assert rows["F10_T01"]["status"] == "not_detected"
    assert rows["F10_T03"]["status"] == "not_detected"
    # The finding is stored on the technique that consumed it.
    assert rows["F10_T02"]["intent_findings"][0]["target_package"] == "com.whatsapp"


def test_camera_capture_constant_is_a_system_capability(tmp_path):
    """MediaStore.ACTION_IMAGE_CAPTURE read with sget-object -> camera."""
    sample, report = analyse(tmp_path, "intent_camera_capture")
    finding = _single_finding(sample)
    assert finding["action"] == "android.media.action.IMAGE_CAPTURE"
    assert finding["destination_scope"] == "system_capability"
    assert finding["destination_label"] == "Camera app (image capture)"
    assert finding["explicitness"] == "implicit"
    _check_three_locations(
        sample,
        finding,
        {
            "destination_location": "ACTION_IMAGE_CAPTURE",
            "construction_location": "new-instance",
            "sink_location": "startActivityForResult",
        },
    )
    assert _rows(report)["F10_T03"]["status"] == "detected"
    assert _rows(report)["F10_T02"]["status"] == "not_detected"


def test_set_class_name_names_the_gmail_package(tmp_path):
    sample, report = analyse(tmp_path, "intent_gmail_explicit")
    finding = _single_finding(sample)
    assert finding["target_package"] == "com.google.android.gm"
    assert finding["target_component"] == "com.google.android.gm.ComposeActivity"
    assert finding["destination_label"] == "Gmail (com.google.android.gm)"
    assert finding["destination_scope"] == "external_app"
    _check_three_locations(
        sample,
        finding,
        {
            "destination_location": "com.google.android.gm",
            "construction_location": "new-instance",
            "sink_location": "startActivity",
        },
    )
    assert _rows(report)["F10_T02"]["status"] == "detected"


def test_component_name_and_set_component(tmp_path):
    sample, report = analyse(tmp_path, "intent_component")
    finding = _single_finding(sample)
    assert finding["target_package"] == "org.telegram.messenger"
    assert finding["target_component"] == "org.telegram.messenger.LaunchActivity"
    assert finding["destination_label"] == "Telegram (org.telegram.messenger)"
    assert finding["destination_scope"] == "external_app"
    _check_three_locations(
        sample,
        finding,
        {
            "destination_location": "org.telegram.messenger",
            "construction_location": "new-instance",
            "sink_location": "startActivity",
        },
    )
    assert _rows(report)["F10_T02"]["status"] == "detected"


def test_own_component_is_not_a_finding(tmp_path):
    sample, report = analyse(tmp_path, "intent_own_app")
    finding = _single_finding(sample)
    assert finding["destination_scope"] == "own_app"
    assert finding["is_finding"] is False
    rows = _rows(report)
    for technique_id in ("F10_T01", "F10_T02", "F10_T03"):
        assert rows[technique_id]["status"] == "not_detected"
        assert rows[technique_id]["intent_findings"] == []


def test_view_with_http_data_is_a_browser(tmp_path):
    sample, report = analyse(tmp_path, "intent_view_browser")
    finding = _single_finding(sample)
    assert finding["action"] == "android.intent.action.VIEW"
    assert finding["data"]["uri"] == "https://example.com"
    assert finding["data"]["scheme"] == "https:"
    assert finding["destination_label"] == "Browser"
    assert finding["destination_scope"] == "system_capability"
    _check_three_locations(
        sample,
        finding,
        {
            "destination_location": "https://example.com",
            "sink_location": "startActivity",
        },
    )
    assert _rows(report)["F10_T03"]["status"] == "detected"


def test_intent_returned_by_a_helper_is_followed(tmp_path):
    sample, report = analyse(tmp_path, "intent_helper_return")
    finding = _single_finding(sample)
    assert finding["target_package"] == "com.whatsapp"
    assert finding["destination_label"] == "WhatsApp (com.whatsapp)"
    # The construction is inside buildIntent(), the call inside onCreate().
    assert finding["construction_location"]["method"] == "buildIntent"
    assert finding["sink_location"]["method"] == "onCreate"
    _check_three_locations(
        sample,
        finding,
        {
            "destination_location": "com.whatsapp",
            "construction_location": "getLaunchIntentForPackage",
            "sink_location": "startActivity",
        },
    )
    _anchor_exists(sample, finding["construction_location"])
    assert _rows(report)["F10_T02"]["status"] == "detected"


def test_intent_passed_as_a_parameter_is_followed(tmp_path):
    sample, report = analyse(tmp_path, "intent_parameter")
    finding = _single_finding(sample)
    assert finding["action"] == "android.settings.ACCESSIBILITY_SETTINGS"
    assert finding["destination_scope"] == "system_settings"
    assert finding["destination_label"] == "System settings: accessibility"
    assert finding["destination_location"]["method"] == "onCreate"
    assert finding["sink_location"]["method"] == "launch"
    _check_three_locations(
        sample,
        finding,
        {
            "destination_location": "ACCESSIBILITY_SETTINGS",
            "construction_location": "new-instance",
            "sink_location": "startActivity",
        },
    )
    _anchor_exists(sample, finding["destination_location"])
    assert _rows(report)["F10_T01"]["status"] == "detected"


def test_unresolved_intent_never_detects_and_is_counted(tmp_path):
    sample, report = analyse(tmp_path, "intent_unresolved")
    findings = _findings(sample)
    assert len(findings) == 1
    assert findings[0]["resolution"] == "unresolved"
    assert findings[0]["is_finding"] is False
    rows = _rows(report)
    for technique_id in ("F10_T01", "F10_T02", "F10_T03"):
        assert rows[technique_id]["status"] == "not_detected"
        assert rows[technique_id]["intent_findings"] == []
    assert rows["F10_T01"]["intent_unresolved"] == 1
    assert rows["F10_T01"]["intent_summary"] == {}
    text = (sample / "report.html").read_text(encoding="utf-8")
    assert "1 intents could not be resolved" in text


def test_settings_string_without_a_sink_is_not_detected(tmp_path):
    sample, report = analyse(tmp_path, "intent_settings_no_sink")
    data = json.loads((sample / "intent_findings.json").read_text(encoding="utf-8"))
    assert data["sink_calls"] == 0
    assert data["intent_findings"] == []
    for technique_id in ("F10_T01", "F10_T02", "F10_T03"):
        assert _rows(report)[technique_id]["status"] == "not_detected"


def test_f10_table_lists_destination_built_and_call_links(tmp_path):
    sample, _report = analyse(tmp_path, "intent_whatsapp_launch")
    finding = _single_finding(sample)
    text = (sample / "report.html").read_text(encoding="utf-8")
    assert "<h2>Intent destinations (F10)</h2>" in text
    assert "WhatsApp (com.whatsapp)" in text
    for key, label in (
        ("destination_location", "destination"),
        ("construction_location", "built"),
        ("sink_location", "call"),
    ):
        line = finding[key]["line"]
        assert f"{label}: line {line}" in text, (label, line)
        href = (
            "viewer/"
            + html.escape(finding[key]["smali_file"], quote=True)
            + f".html#L{line}"
        )
        assert href in text, (label, href)
        _anchor_exists(sample, finding[key])
    # The generic startActivity API rows are not F10 evidence any more.
    assert "api.supporting" not in text.split("Intent destinations (F10)")[1].split(
        "<h2>"
    )[0]


def test_f10_table_for_the_camera_fixture(tmp_path):
    sample, _report = analyse(tmp_path, "intent_camera_capture")
    text = (sample / "report.html").read_text(encoding="utf-8")
    section = text.split("Intent destinations (F10)")[1].split("<h2>")[0]
    assert "Camera app (image capture)" in section
    assert "android.media.action.IMAGE_CAPTURE" in section
    assert "system_capability" in section
    assert "destination: line" in section
    assert "built: line" in section
    assert "call: line" in section


# ---------------------------------------------------------------------------
# B. Manifest evidence links jump to the exact line
# ---------------------------------------------------------------------------
_MANIFEST_SPEC = {
    "permissions": [
        "android.permission.READ_PHONE_STATE",
        "android.permission.RECEIVE_BOOT_COMPLETED",
        "android.permission.FOREGROUND_SERVICE",
    ],
    "components": [
        {
            "kind": "receiver",
            "name": ".BootReceiver",
            "action": "android.intent.action.BOOT_COMPLETED",
        },
        {
            "kind": "service",
            "name": ".Guarded",
            "permission": "android.permission.BIND_JOB_SERVICE",
        },
    ],
}


def _manifest_sample(tmp_path: Path):
    apk = build_v3.write_apk(tmp_path / "manifest-lines.apk", dict(_MANIFEST_SPEC))
    return _run(tmp_path, apk, "manifest-lines")


def _manifest_lines(sample: Path) -> list[str]:
    return split_lines((sample / "manifest.xml").read_text(encoding="utf-8"))


def test_manifest_evidence_rows_carry_the_exact_line(tmp_path):
    sample, report = _manifest_sample(tmp_path)
    lines = _manifest_lines(sample)
    checked = 0
    for technique in report["techniques"]:
        for item in technique["manifest"]:
            if not item["satisfied"]:
                continue
            line = item["manifest_line"]
            assert line > 0, (technique["technique_id"], item)
            assert 1 <= line <= len(lines), (line, len(lines))
            physical = lines[line - 1]
            assert item["manifest_shows"] in physical, (
                technique["technique_id"],
                line,
                physical,
                item,
            )
            checked += 1
    assert checked >= 3

    # The boot receiver's action and the binding permission are distinct lines.
    rows = _rows(report)
    boot = rows["F12_T01"]["manifest"]
    action = next(item for item in boot if item["kind"] == "component")
    assert action["manifest_shows"] == "android.intent.action.BOOT_COMPLETED"
    assert "<receiver" not in lines[action["manifest_line"] - 1]
    assert "android.intent.action.BOOT_COMPLETED" in lines[action["manifest_line"] - 1]

    permission = next(item for item in boot if item["kind"] == "permission")
    assert permission["manifest_shows"] == "android.permission.RECEIVE_BOOT_COMPLETED"
    assert "uses-permission" in lines[permission["manifest_line"] - 1]

    guarded = next(
        item for item in rows["F12_T02"]["manifest"] if item["kind"] == "component"
    )
    assert guarded["manifest_line"] > 0
    assert "<service" in lines[guarded["manifest_line"] - 1]
    assert "BIND_JOB_SERVICE" in lines[guarded["manifest_line"] - 1]


def test_manifest_evidence_hrefs_use_the_line_anchor(tmp_path):
    sample, report = _manifest_sample(tmp_path)
    text = (sample / "report.html").read_text(encoding="utf-8")
    viewer = (sample / "viewer" / "manifest.xml.html").read_text(encoding="utf-8")
    # The viewer focuses the target line and names it in the heading.
    assert "scrollIntoView" in viewer
    assert "<h1 id='title'" in viewer
    assert " - line " in viewer
    lines = _manifest_lines(sample)
    hrefs = set(re.findall(r"viewer/manifest\.xml\.html#L(\d+)", text))
    assert hrefs, "no manifest line links in the report"
    for number in sorted(int(value) for value in hrefs):
        assert 1 <= number <= len(lines)
        assert f'<span id="L{number}">' in viewer
        # Every link resolves to a real declaration, never a blank line.
        assert lines[number - 1].strip()


def test_declared_unverified_section_links_to_manifest_lines(tmp_path):
    sample, report = _manifest_sample(tmp_path)
    rows = [
        row
        for row in report["declared_unverified"]
        if row["technique_id"] == "F12_T02"
    ]
    assert rows, [row["technique_id"] for row in report["declared_unverified"]]
    evidence = rows[0]["manifest_evidence"]
    assert evidence and all(item["line"] > 0 for item in evidence)
    text = (sample / "report.html").read_text(encoding="utf-8")
    section = text.split("Declared in manifest, not confirmed")[1].split("<h2>")[0]
    for item in evidence:
        assert f"manifest.xml.html#L{item['line']}" in section, item


def test_binary_manifest_is_plain_text_not_a_dead_link(tmp_path):
    outdir = tmp_path / "out"
    outdir.mkdir()
    # AXML magic: not text, so no viewer page can exist.
    (outdir / "manifest.xml").write_bytes(b"\x03\x00\x08\x00\x00\x01\x02\x03")
    links = ReportLinks(outdir, tmp_path / "disasm")
    links.prepare([])
    rendered = str(links.manifest_link("manifest.xml"))
    assert "<a" not in rendered
    assert "manifest.xml" in rendered
    assert not (outdir / "viewer" / "manifest.xml.html").exists()


@pytest.mark.parametrize("name", ["intent_whatsapp_launch", "intent_camera_capture"])
def test_every_intent_link_resolves(tmp_path, name):
    sample, report = analyse(tmp_path, name)
    for technique in report["techniques"]:
        for row in technique.get("intent_findings") or []:
            for key in ("destination_location", "construction_location", "sink_location"):
                _anchor_exists(sample, row[key])
