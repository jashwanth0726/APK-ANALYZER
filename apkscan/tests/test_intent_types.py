"""Round 21: intent types and the call-forwarding USSD code.

Every finding gets one type from the fixed vocabulary in
``registries/intent_destinations.json``.  The F10 report starts with an
``Intent type | count | destinations`` table, then the detail rows grouped by
type.  An intent to the app itself sits in a collapsed block and is never a
finding.  A ``tel:`` Uri that starts with an ``IND_USSD_FORWARDING`` code is a
call-forwarding call and counts as F11_T03 evidence.
"""
from __future__ import annotations

import json
from pathlib import Path

import build_v3
import pytest
from conftest import run_cli, sample_dir

ROOT = Path(__file__).resolve().parents[2]
REGISTRY_DIR = ROOT / "registries"

INTENT_TYPES = [
    "launch_other_app",
    "camera",
    "dialer_call",
    "messaging",
    "browser_url",
    "maps_geo",
    "contacts_picker",
    "media_picker",
    "share",
    "market_install",
    "system_settings",
    "device_admin",
    "overlay_permission",
    "accessibility_settings",
    "notification_listener_settings",
    "battery_optimization",
    "other_implicit",
    "internal",
    "unresolved",
]


def analyse(tmp_path: Path, name: str, *extra: str):
    apk = build_v3.build(tmp_path, name)
    outdir = tmp_path / f"out-{name}"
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


def _rows(report: dict) -> dict[str, dict]:
    return {row["technique_id"]: row for row in report["techniques"]}


def _payload(sample: Path) -> dict:
    return json.loads((sample / "intent_findings.json").read_text(encoding="utf-8"))


def _findings(sample: Path) -> list[dict]:
    return _payload(sample)["intent_findings"]


def _single(sample: Path) -> dict:
    findings = _findings(sample)
    assert len(findings) == 1, findings
    return findings[0]


def _f10_section(sample: Path) -> str:
    text = (sample / "report.html").read_text(encoding="utf-8")
    return text.split("Intent destinations (F10)")[1].split("<h2>Features")[0]


# ---------------------------------------------------------------------------
# 1. Types in the registry
# ---------------------------------------------------------------------------
def test_registry_declares_the_fixed_intent_types():
    payload = json.loads(
        (REGISTRY_DIR / "intent_destinations.json").read_text(encoding="utf-8")
    )
    assert payload["intent_types"] == INTENT_TYPES
    assert payload["expected_counts"]["intent_types"] == len(INTENT_TYPES)
    for action, row in payload["actions"].items():
        assert row["type"] in INTENT_TYPES, (action, row)
    for rule in [*payload["action_prefixes"], *payload["data_rules"]]:
        assert rule["type"] in INTENT_TYPES, rule
    assert payload["data_rules"][0]["type"] in INTENT_TYPES


def test_every_finding_uses_a_declared_type(tmp_path):
    sample, _report = analyse(tmp_path, "intent_multi_type")
    for finding in _findings(sample):
        assert finding["intent_type"] in INTENT_TYPES, finding
        assert finding["intent_type"] != "unresolved"
        assert finding["intent_type"] != "internal"


# ---------------------------------------------------------------------------
# 2. Five or more types in one APK
# ---------------------------------------------------------------------------
def test_six_intent_types_in_one_apk(tmp_path):
    sample, report = analyse(tmp_path, "intent_multi_type")
    data = _payload(sample)
    findings = data["intent_findings"]
    assert len(findings) == 6
    types = {finding["intent_type"] for finding in findings}
    assert {
        "camera",
        "browser_url",
        "dialer_call",
        "share",
        "accessibility_settings",
        "market_install",
    } <= types

    # The JSON summary counts each type and lists its destinations.
    summary = data["intent_summary"]
    for name in types:
        assert summary[name]["count"] >= 1, name
        assert summary[name]["destinations"], name
    assert summary["camera"]["count"] == 1
    assert summary["camera"]["destinations"] == ["Camera app (image capture)"]
    assert summary["browser_url"]["destinations"] == ["Browser"]
    assert summary["market_install"]["destinations"] == ["Play Store"]
    assert summary["accessibility_settings"]["destinations"] == [
        "System settings: accessibility"
    ]

    # report.json carries the same summary on the F10 techniques that saw them.
    rows = _rows(report)
    combined: dict[str, int] = {}
    for technique_id in ("F10_T01", "F10_T02", "F10_T03"):
        for name, item in rows[technique_id]["intent_summary"].items():
            combined[name] = combined.get(name, 0) + item["count"]
    assert types <= set(combined)


def test_report_starts_with_the_intent_type_table(tmp_path):
    sample, _report = analyse(tmp_path, "intent_multi_type")
    section = _f10_section(sample)
    table_head = "<th>Intent type</th><th>Count</th><th>Destinations</th>"
    assert table_head in section
    # The type table comes before the first detail group.
    assert section.index(table_head) < section.index("Intent type: ")
    for name in (
        "camera",
        "browser_url",
        "dialer_call",
        "share",
        "accessibility_settings",
        "market_install",
    ):
        assert f'<td class="mono">{name}</td>' in section, name
    # Detail rows are grouped by type, and every finding keeps its links.
    for name in (
        "camera",
        "browser_url",
        "dialer_call",
        "share",
        "accessibility_settings",
        "market_install",
    ):
        assert f"Intent type: {name}" in section, name
    assert section.count("destination: line") == section.count("built: line")
    assert section.count("built: line") == section.count("call: line")


# ---------------------------------------------------------------------------
# 3. Internal intents are collapsed and never findings
# ---------------------------------------------------------------------------
def test_internal_intents_are_collapsed_and_not_findings(tmp_path):
    sample, report = analyse(tmp_path, "intent_own_app")
    finding = _single(sample)
    assert finding["intent_type"] == "internal"
    assert finding["is_finding"] is False

    data = _payload(sample)
    assert data["intent_summary"]["internal"]["count"] == 1

    rows = _rows(report)
    for technique_id in ("F10_T01", "F10_T02", "F10_T03"):
        assert rows[technique_id]["intent_findings"] == []
        assert rows[technique_id]["intent_summary"] == {}
    assert len(rows["F10_T01"]["intent_internal"]) == 1

    section = _f10_section(sample)
    assert "<details><summary><strong>Internal intents (1)</strong></summary>" in section
    details = section.split("<details>")[1].split("</details>")[0]
    assert "Own app (com.example.v3fixture)" in details
    # Internal intents are not in the type table.
    assert '<td class="mono">internal</td>' not in section


def test_unresolved_type_is_counted_not_listed(tmp_path):
    sample, report = analyse(tmp_path, "intent_unresolved")
    finding = _single(sample)
    assert finding["intent_type"] == "unresolved"
    assert finding["is_finding"] is False
    data = _payload(sample)
    assert data["intent_summary"]["unresolved"]["count"] == 1
    rows = _rows(report)
    assert rows["F10_T01"]["intent_unresolved"] == 1
    assert rows["F10_T01"]["intent_summary"] == {}
    section = _f10_section(sample)
    assert "1 intents could not be resolved" in section
    assert '<td class="mono">unresolved</td>' not in section


# ---------------------------------------------------------------------------
# 4. tel: call-forwarding codes
# ---------------------------------------------------------------------------
def test_ussd_forwarding_intent_is_dialer_call_and_f11_evidence(tmp_path):
    sample, report = analyse(tmp_path, "intent_ussd_forwarding")
    finding = _single(sample)
    assert finding["action"] == "android.intent.action.DIAL"
    assert finding["data"]["uri"] == "tel:*61*1234567890#"
    assert finding["destination_label"] == "Dialer: call forwarding code"
    assert finding["destination_scope"] == "system_capability"
    assert finding["intent_type"] == "dialer_call"
    assert finding["ussd_forwarding"] is True
    assert finding["is_finding"] is True
    assert "*61*" in _line(sample, finding["destination_location"])

    row = _rows(report)["F11_T03"]
    assert row["status"] == "detected"
    evidence = [
        clause
        for clause in row["clause_results"]
        if clause["src"] == "intent_destination" and clause["satisfied"]
    ]
    assert evidence, row["clause_results"]
    assert evidence[0]["role"] == "any_of"
    assert any("Dialer: call forwarding code" in value for value in evidence[0]["evidence"])
    assert row["intent_findings"][0]["ussd_forwarding"] is True
    assert row["evidence_basis"] == "mixed"

    section = _f10_section(sample)
    assert "Dialer: call forwarding code" in section
    assert '<td class="mono">dialer_call</td>' in section


def test_ussd_forwarding_intent_without_permission_is_partial(tmp_path):
    sample, report = analyse(tmp_path, "intent_ussd_no_permission")
    finding = _single(sample)
    assert finding["intent_type"] == "dialer_call"
    assert finding["ussd_forwarding"] is True
    row = _rows(report)["F11_T03"]
    assert row["status"] == "partial_evidence"
    assert row["permission_missing"] is True
    assert any(
        clause["src"] == "intent_destination" and clause["satisfied"]
        for clause in row["clause_results"]
    )


def test_plain_tel_number_is_not_a_call_forwarding_code(tmp_path):
    sample, report = analyse(tmp_path, "intent_tel_plain")
    finding = _single(sample)
    assert finding["data"]["uri"] == "tel:12345"
    assert finding["intent_type"] == "dialer_call"
    assert finding["destination_label"] == "Dialer"
    assert finding["ussd_forwarding"] is False
    assert _rows(report)["F11_T03"]["status"] == "not_detected"


def _line(sample: Path, location: dict) -> str:
    lines = (sample / "disasm" / location["smali_file"]).read_text(
        encoding="utf-8"
    ).splitlines()
    number = int(location["line"])
    assert 1 <= number <= len(lines), (location["smali_file"], number, len(lines))
    return lines[number - 1]


@pytest.mark.parametrize(
    "name",
    [
        "intent_multi_type",
        "intent_ussd_forwarding",
        "intent_tel_plain",
        "intent_own_app",
    ],
)
def test_type_of_every_reported_finding_is_in_the_list(tmp_path, name):
    sample, report = analyse(tmp_path, name)
    for technique in report["techniques"]:
        for row in technique.get("intent_findings") or []:
            assert row["intent_type"] in INTENT_TYPES, row["intent_type"]
    for finding in _findings(sample):
        assert finding["intent_type"] in INTENT_TYPES
        assert "ussd_forwarding" in finding
