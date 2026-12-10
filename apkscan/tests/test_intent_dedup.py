"""Round 22: one count and one row per Intent sink call.

The F10 section is built from the single deduplicated list that
``intent_findings.json`` holds, keyed by ``(sink_id, line, dex_source)``.  An
Intent that is evidence for two techniques (a call-forwarding dial is both
F10_T03 and F11_T03) is therefore counted and listed once.  ``report.json``
carries the same ``intent_summary`` at its top level.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import build_v3
from conftest import run_cli, sample_dir

ROOT = Path(__file__).resolve().parents[2]
REGISTRY_DIR = ROOT / "registries"


def analyse(tmp_path: Path, name: str):
    apk = build_v3.build(tmp_path, name)
    outdir = tmp_path / f"out-{name}"
    result = run_cli(
        "analyze",
        str(apk),
        "-o",
        str(outdir),
        "--registry-dir",
        str(REGISTRY_DIR),
    )
    assert result.exit_code == 0, result.output
    sample = sample_dir(outdir)
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    payload = json.loads(
        (sample / "intent_findings.json").read_text(encoding="utf-8")
    )
    section = (sample / "report.html").read_text(encoding="utf-8").split(
        "Intent destinations (F10)"
    )[1].split("<h2>Features")[0]
    return report, payload, section


def html_type_counts(section: str) -> dict[str, int]:
    """The ``Intent type | count | destinations`` rows as name -> count."""
    return {
        name: int(count)
        for name, count in re.findall(
            r'<td class="mono">([a-z_]+)</td>\s*<td>(\d+)</td>', section
        )
    }


def test_dialer_call_is_counted_once_in_html_and_json(tmp_path):
    report, payload, section = analyse(tmp_path, "intent_dial_two")
    findings = payload["intent_findings"]
    assert len(findings) == 2
    assert {finding["intent_type"] for finding in findings} == {"dialer_call"}
    assert {finding["ussd_forwarding"] for finding in findings} == {False, True}

    # The forwarding dial is evidence for F10_T03 and F11_T03, but the summary
    # counts the sink call once.
    assert payload["intent_summary"]["dialer_call"]["count"] == 2
    assert report["intent_summary"] == payload["intent_summary"]
    rows = {row["technique_id"]: row for row in report["techniques"]}
    # Both dials reach a system capability; only the forwarding one is F11_T03.
    assert len(rows["F10_T03"]["intent_findings"]) == 2
    assert len(rows["F11_T03"]["intent_findings"]) == 1
    assert rows["F11_T03"]["status"] == "detected"

    # HTML: one type row with count 2, and each sink call listed once.
    assert html_type_counts(section) == {"dialer_call": 2}
    # One table row lists both destinations, and each detail row appears once.
    assert section.count("<td>Dialer; Dialer: call forwarding code</td>") == 1
    assert section.count("<strong>Dialer: call forwarding code</strong>") == 1
    assert section.count("<strong>Dialer</strong>") == 1
    assert section.count("built: line") == 2
    assert section.count("call: line") == 2
    assert section.count("destination: line") == 2
    # Two detail rows under the single dialer_call group.
    group = section.split("Intent type: dialer_call")[1]
    assert group.count("<tr>") - 1 == 2  # minus the header row
    assert "Intent type: " in section and section.count("Intent type: ") == 1


def test_report_json_summary_agrees_with_the_json_and_html(tmp_path):
    report, payload, section = analyse(tmp_path, "intent_multi_type")
    summary = payload["intent_summary"]
    assert len(payload["intent_findings"]) == 6
    assert len(summary) >= 5

    # report.json carries exactly the intent_findings.json summary at the top.
    assert report["intent_summary"] == summary

    # The HTML type table shows the same count for every type that is a
    # finding.  Internal and unresolved intents never become table rows.
    table = html_type_counts(section)
    finding_types = {
        finding["intent_type"]
        for finding in payload["intent_findings"]
        if finding["is_finding"]
    }
    assert set(table) == finding_types
    for name in finding_types:
        assert table[name] == summary[name]["count"], name
    assert sum(table.values()) == len(payload["intent_findings"])
