"""Report format: evidence line links, exported components, slim signals.

The viewer numbers the smali files the disassembly writer produced, so a line
break inside a string constant used to shift every evidence link after it.
These tests read the written file back and check the exact line the report
points at, then check the presentation changes (exported-only components, no
reachability banner in normal mode, short signal summaries).
"""
from __future__ import annotations

import html
import json
from functools import lru_cache
from pathlib import Path

import build_v3
import pytest
from conftest import run_cli, sample_dir

from apkscan.common.lines import (
    escape_control_characters,
    escape_smali_string,
    split_lines,
)

ROOT = Path(__file__).resolve().parents[2]
REGISTRY_DIR = ROOT / "registries"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _member(row: dict) -> str:
    return (
        row.get("method_name")
        or row.get("field_name")
        or row.get("callback_name")
        or ""
    )


@lru_cache(maxsize=1)
def _sinks() -> tuple[dict[str, tuple[str, str]], dict[str, tuple[str, str]]]:
    data = json.loads(
        (REGISTRY_DIR / "api_registry_v3.json").read_text(encoding="utf-8")
    )
    apis = {
        row["api_id"]: (row["class_descriptor"], _member(row))
        for row in data["api_signatures"]
    }
    sinks = {
        row["sink_id"]: (row["class_descriptor"], _member(row))
        for row in data["provider_sinks"]
    }
    return apis, sinks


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


def _section(text: str, heading: str) -> str:
    """The HTML between ``heading`` and the next ``<h2>``."""
    start = text.index(heading)
    end = text.find("<h2>", start + len(heading))
    return text[start : end if end != -1 else len(text)]


def _method_name(header: str) -> str:
    """``.method public onReceive(Landroid/content/Context; ...)V`` -> name.

    A descriptor may contain spaces after a semicolon, so the name is the last
    word before the first ``(``, not simply the last token.
    """
    text = header.strip()
    if text.startswith(".method "):
        text = text[len(".method ") :]
    before_arguments = text.split("(", 1)[0].strip()
    return before_arguments.split()[-1] if before_arguments else ""


def _nearest_method(lines: list[str], number: int) -> str:
    return next(
        line for line in reversed(lines[: number - 1]) if line.startswith(".method ")
    )


def _normalized(text: str) -> str:
    """Compare a line with a field reference or literal ignoring ``;``/quotes."""
    return text.replace(";", "").replace('"', "")


def check_feature_link(sample: Path, item: dict, needle: str) -> None:
    """Provider evidence: the feature line holds the authority literal.

    ``item['line']`` keeps pointing at the sink call (report.json
    compatibility); ``feature_location`` is the instruction that supplies the
    authority/path literal, possibly in another method or class.
    """
    feature = item["feature_location"]
    sink = item["sink_location"]
    assert feature and sink, item
    rel = feature["smali_file"]
    lines = split_lines((sample / "disasm" / rel).read_text(encoding="utf-8"))
    assert 1 <= feature["line"] <= len(lines), (rel, feature["line"])
    physical = lines[feature["line"] - 1]
    assert _normalized(needle) in _normalized(physical), (
        rel,
        feature["line"],
        physical,
    )
    assert _method_name(_nearest_method(lines, feature["line"])) == feature["method"]
    # The sink line still contains the provider call the hit was matched on.
    sink_lines = split_lines(
        (sample / "disasm" / sink["smali_file"]).read_text(encoding="utf-8")
    )
    sink_physical = sink_lines[sink["line"] - 1]
    sink_id = item["detail"].split()[0]
    sink_ref = _sinks()[1].get(sink_id)
    assert sink_ref is not None, sink_id
    assert f"{sink_ref[0]}->{sink_ref[1]}" in sink_physical, (
        sink_id,
        sink["line"],
        sink_physical,
    )
    # ``line`` is unchanged for compatibility: it is still the sink line.
    assert item["line"] == sink["line"]
    # Both anchors exist in the viewer.
    viewer = (sample / "viewer" / (rel + ".html")).read_text(encoding="utf-8")
    for number in {feature["line"], sink["line"]}:
        assert f'<span id="L{number}">' in viewer, (rel, number)


def check_evidence_links(sample: Path, report: dict) -> int:
    """Verify every evidence line against the smali file and its viewer page."""
    apis, sinks = _sinks()
    checked = 0
    for technique in report["techniques"]:
        for item in technique["evidence"]:
            number = int(item.get("line") or 0)
            location = item.get("location") or {}
            rel = location.get("smali_file") or ""
            if not number or not rel:
                continue
            path = sample / "disasm" / rel
            assert path.is_file(), (technique["technique_id"], rel)
            lines = split_lines(path.read_text(encoding="utf-8"))
            assert 1 <= number <= len(lines), (technique["technique_id"], rel, number)
            physical = lines[number - 1]
            if physical.startswith(".method "):
                # A callback/override match points at the declaration itself.
                header = physical
            else:
                # Everything else must point at the matched instruction.
                assert physical.strip().startswith("0x"), (
                    technique["technique_id"],
                    rel,
                    number,
                    physical,
                )
                header = next(
                    line
                    for line in reversed(lines[: number - 1])
                    if line.startswith(".method ")
                )
            sink = None
            if item["kind"].startswith("api."):
                sink = apis.get(item["api_id"])
            elif item["kind"] == "provider_access":
                hit = next(
                    (
                        row
                        for row in technique.get("provider_access") or []
                        if row.get("smali_file") == rel and row.get("line") == number
                    ),
                    None,
                )
                assert hit is not None, (technique["technique_id"], rel, number)
                sink = sinks.get(hit["sink_id"])
            if sink is not None and header is physical:
                # Callback/override match: the declaration names the member.
                assert _method_name(physical) == sink[1], (
                    technique["technique_id"],
                    sink,
                    physical,
                )
            elif sink is not None:
                assert f"{sink[0]}->{sink[1]}" in physical, (
                    technique["technique_id"],
                    sink,
                    physical,
                )
            # The nearest preceding .method header is the evidence's caller.
            assert _method_name(header) == (
                item["method"] or item["caller_method"]
            ), (
                technique["technique_id"],
                rel,
                number,
                _method_name(header),
                item["method"],
            )
            # The viewer anchors the same physical line, character for character.
            viewer = sample / "viewer" / (rel + ".html")
            assert viewer.is_file(), (technique["technique_id"], rel)
            expected = (
                f'<span id="L{number}"><span class="ln">{number}</span>'
                f"{html.escape(physical, quote=True)}</span>"
            )
            assert expected in viewer.read_text(encoding="utf-8"), (
                technique["technique_id"],
                rel,
                number,
            )
            if item["kind"] == "provider_access" and item.get("feature_location"):
                check_feature_link(
                    sample, item, item.get("feature_shows", "").strip('"')
                )
            checked += 1
    return checked


# ---------------------------------------------------------------------------
# 1a/1b: one physical line per line, split on "\n" only.
# ---------------------------------------------------------------------------
def test_split_lines_ignores_every_unicode_line_separator():
    breakers = [char for char in build_v3.LINE_BREAKERS if char != "\n"]
    text = "".join(f"x{char}y\n" for char in breakers) + "last\n"
    lines = split_lines(text)
    assert len(lines) == len(breakers) + 1
    assert lines[-1] == "last"
    assert split_lines("a\nb") == ["a", "b"]
    assert split_lines("") == []
    assert split_lines("a\r\nb") == ["a\r", "b"]


def test_control_characters_are_escaped_named_or_numeric():
    assert escape_control_characters("a\nb") == "a\\nb"
    assert escape_control_characters("a\rb") == "a\\rb"
    assert escape_control_characters("a\tb") == "a\\tb"
    assert escape_control_characters("a\x0bb") == "a\\u000bb"
    assert escape_control_characters("a\x85b") == "a\\u0085b"
    assert escape_control_characters("a\u2028b") == "a\\u2028b"
    assert escape_control_characters("a\u2029b") == "a\\u2029b"
    for char in build_v3.LINE_BREAKERS:
        escaped = escape_control_characters(f"a{char}b")
        assert char not in escaped
        assert split_lines(escaped) == [escaped]


def test_smali_escape_also_escapes_quote_and_backslash():
    assert escape_smali_string('a"b\\c') == 'a\\"b\\\\c'
    assert escape_smali_string("a\nb") == "a\\nb"


# ---------------------------------------------------------------------------
# 1c/1d: evidence lines and their chain back into the written code.
# ---------------------------------------------------------------------------
def test_line_break_characters_before_the_sink_do_not_shift_line_numbers(
    tmp_path,
):
    sample, report = analyse(tmp_path, "provider_control_chars")
    smali_files = list((sample / "disasm").rglob("*.smali"))
    assert smali_files
    smali = smali_files[0].read_text(encoding="utf-8")
    # No raw line breaker other than the separator survives into the file: the
    # viewer cannot mis-split it.
    for char in build_v3.LINE_BREAKERS.replace("\n", ""):
        assert char not in smali, repr(char)
    lines = split_lines(smali)
    literal = next(line for line in lines if "before" in line)
    assert '\\n' in literal and '\\t' in literal
    assert '\\u000b' in literal and '\\u0085' in literal and '\\u2028' in literal
    # Quote and backslash inside a const-string are escaped, not left raw.
    quoted = next(line for line in lines if "are literal" in line)
    assert '\\"' in quoted and "\\\\" in quoted

    row = {row["technique_id"]: row for row in report["techniques"]}["F15_T01"]
    assert row["status"] == "detected"
    assert check_evidence_links(sample, report) >= 1


@pytest.mark.parametrize("name", sorted(build_v3.SCENARIOS))
def test_every_evidence_link_points_at_the_written_instruction(tmp_path, name):
    sample, report = analyse(tmp_path, name)
    check_evidence_links(sample, report)


def test_evidence_tables_show_class_method_and_line(tmp_path):
    sample, _report = analyse(tmp_path, "provider_contacts_const")
    text = (sample / "report.html").read_text(encoding="utf-8")
    # Class AND method are always next to the link, and the line is labelled.
    assert "Class &rarr; method" in text
    assert ">line " in text
    assert ">com.example.v3fixture.Main<" in text
    assert ">onCreate<" in text


# ---------------------------------------------------------------------------
# 2: only exported manifest components are listed.
# ---------------------------------------------------------------------------
_EXPORTED_SPEC = {
    "target_sdk": 30,
    "permissions": [
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_MMS",
    ],
    "components": [
        {"kind": "activity", "name": ".Exported", "exported": True},
        {"kind": "service", "name": ".Hidden", "exported": False},
        {
            "kind": "receiver",
            "name": ".Implicit",
            "exported": None,
            "action": "android.intent.action.BOOT_COMPLETED",
        },
        {"kind": "service", "name": ".NoFilter", "exported": None},
        {
            "kind": "service",
            "name": ".Guarded",
            "exported": True,
            "permission": "android.permission.BIND_JOB_SERVICE",
        },
    ],
}


def _component(report: dict, simple_name: str) -> dict:
    return next(
        row
        for row in report["manifest"]["components"]
        if row["name"].rsplit(".", 1)[-1] == simple_name
    )


def test_html_lists_only_exported_components_with_a_permission_guard(tmp_path):
    apk = build_v3.write_apk(tmp_path / "exported30.apk", dict(_EXPORTED_SPEC))
    sample, report = _run(tmp_path, apk, "exported30")
    text = (sample / "report.html").read_text(encoding="utf-8")

    # Exported (targetSdk 30): Main, Exported, Implicit and Guarded (4 of 6);
    # only Guarded declares android:permission, so only it is listed.
    assert (
        "Exported components with a permission guard "
        "(1 of 4 exported, 6 total)" in text
    )
    components_section = _section(text, "Exported components")
    assert ".Guarded" in components_section
    assert "android.permission.BIND_JOB_SERVICE" in components_section
    for absent in (".Hidden", ".NoFilter", ".Exported", ".Implicit", ".Main"):
        assert absent not in components_section

    # report.json keeps every component, now with an effective bool.
    assert len(report["manifest"]["components"]) == 6
    assert _component(report, "Hidden")["exported"] is False
    assert _component(report, "Hidden")["exported_attr"] == "false"
    assert _component(report, "Exported")["exported"] is True
    assert _component(report, "Exported")["permission_guard"] is False
    assert _component(report, "NoFilter")["exported"] is False
    implicit = _component(report, "Implicit")
    assert implicit["exported"] is True
    assert implicit["exported_implicit"] is True
    assert implicit["exported_attr"] == ""


def test_intent_filter_is_not_exported_on_target_sdk_31_plus(tmp_path):
    spec = dict(_EXPORTED_SPEC, target_sdk=33)
    apk = build_v3.write_apk(tmp_path / "exported33.apk", spec)
    sample, report = _run(tmp_path, apk, "exported33")
    text = (sample / "report.html").read_text(encoding="utf-8")

    assert (
        "Exported components with a permission guard "
        "(1 of 3 exported, 6 total)" in text
    )
    components_section = _section(text, "Exported components")
    assert ".Implicit" not in components_section
    assert _component(report, "Implicit")["exported"] is False
    assert _component(report, "Implicit")["exported_implicit"] is False


_GUARD_SPEC = {
    "target_sdk": 30,
    "components": [
        {
            "kind": "service",
            "name": ".Guarded",
            "exported": True,
            "permission": "android.permission.BIND_JOB_SERVICE",
        },
        {"kind": "activity", "name": ".Open", "exported": True},
        {
            "kind": "receiver",
            "name": ".Closed",
            "exported": False,
            "permission": "android.permission.BIND_JOB_SERVICE",
        },
        {
            "kind": "receiver",
            "name": ".ImplicitGuarded",
            "exported": None,
            "permission": "com.example.GUARD",
            "action": "android.intent.action.BOOT_COMPLETED",
        },
    ],
}


def test_guarded_table_counts_exported_and_total(tmp_path):
    """Exported+guard is listed; exported, closed and implicit+guard are counted."""
    apk = build_v3.write_apk(tmp_path / "guard.apk", dict(_GUARD_SPEC))
    sample, report = _run(tmp_path, apk, "guard")
    text = (sample / "report.html").read_text(encoding="utf-8")

    # Main + Guarded + Open + ImplicitGuarded are exported (4 of 5 total);
    # Guarded and ImplicitGuarded declare a permission.
    assert (
        "Exported components with a permission guard "
        "(2 of 4 exported, 5 total)" in text
    )
    components_section = _section(text, "Exported components")
    assert ".Guarded" in components_section
    assert ".ImplicitGuarded" in components_section
    assert ".Open" not in components_section
    assert ".Closed" not in components_section
    # The TYPE column is just the type; the reason is a small muted line.
    assert (
        'receiver<br><span class="muted">implicit export</span>'
        in components_section
    )
    assert "implicit (intent filter" not in components_section
    assert "android:permission" in text

    # report.json: the full list, with exported and permission_guard.
    assert len(report["manifest"]["components"]) == 5
    assert all("permission_guard" in row for row in report["manifest"]["components"])
    assert _component(report, "Closed")["exported"] is False
    assert _component(report, "Closed")["permission_guard"] is True
    assert _component(report, "Open")["permission_guard"] is False
    implicit = _component(report, "ImplicitGuarded")
    assert implicit["exported"] is True
    assert implicit["exported_implicit"] is True
    assert implicit["permission_guard"] is True


# ---------------------------------------------------------------------------
# 3: no "reachability not analysed" noise, stay informative in graph mode.
# ---------------------------------------------------------------------------
def test_normal_report_has_no_reachability_banner_or_row(tmp_path):
    sample, report = analyse(tmp_path, "provider_contacts_const")
    text = (sample / "report.html").read_text(encoding="utf-8")
    assert report["mode"] == "normal"
    assert "Reachability not analysed" not in text
    assert "run with --call-graph" not in text
    assert "Modelled reachability" not in text


def test_call_graph_report_still_shows_reachability(tmp_path):
    sample, report = analyse(tmp_path, "provider_contacts_const", "--call-graph")
    text = (sample / "report.html").read_text(encoding="utf-8")
    assert report["mode"] == "call_graph"
    assert "Modelled reachability" in text
    assert "<h2>Reachability</h2>" in text


# ---------------------------------------------------------------------------
# 4: short signal summaries, and only feature-relevant signals.
# ---------------------------------------------------------------------------
def test_manifest_signals_are_short_and_feature_relevant(tmp_path):
    apk = build_v3.write_apk(tmp_path / "signals.apk", dict(_EXPORTED_SPEC))
    sample, report = _run(tmp_path, apk, "signals")
    text = (sample / "report.html").read_text(encoding="utf-8")

    signal = next(
        row
        for row in report["manifest_signals"]
        if row["signal_id"] == "SIG_SMS_PERMISSIONS"
    )
    assert signal["matched"] == [
        "permission android.permission.RECEIVE_SMS",
        "permission android.permission.READ_SMS",
        "permission android.permission.SEND_SMS",
        "permission android.permission.RECEIVE_MMS",
    ]
    # Name and status are shown, at most three items, the rest summarised.
    assert "SMS receive / read / send permission" in text
    assert ">medium<" in text
    assert "android.permission.SEND_SMS" in text
    assert "android.permission.RECEIVE_MMS" not in text
    assert "+1 more" in text
    # Excluded platform/google items are no longer rendered at all.
    assert "excluded:" not in text
    assert "exclusions" not in text
    # Low-value signals were removed from the registry and the report.
    removed = (
        "SIG_DEFAULT_SMS_APP",
        "SIG_KEYGUARD_FULLSCREEN",
        "SIG_BATTERY_EXEMPTION",
    )
    for signal_id in removed:
        assert signal_id not in text
        assert signal_id not in json.dumps(report)


# ---------------------------------------------------------------------------
# 5: provider evidence points at the feature line, not only the sink call.
# ---------------------------------------------------------------------------
_ORIGIN_CASES = [
    # (scenario, origin state, text the feature line must contain)
    ("provider_contacts_const", "literal", "content://com.android.contacts"),
    ("provider_contacts_field", "field", "ContactsContract$Contacts;->CONTENT_URI"),
    ("provider_sms_concat", "literal", "content://"),
    ("provider_calllog_appended_path", "field", "CallLog$Calls;->CONTENT_URI"),
    ("provider_sms_parameter", "literal", "content://sms/inbox"),
    ("provider_sms_static_field", "literal", "content://sms"),
]


def _provider_item(report: dict) -> dict:
    for technique in report["techniques"]:
        for item in technique["evidence"]:
            if item["kind"] == "provider_access" and item.get("feature_location"):
                return item
    raise AssertionError("no provider_access evidence with a feature location")


@pytest.mark.parametrize("name,state,needle", _ORIGIN_CASES)
def test_provider_evidence_links_the_feature_line(tmp_path, name, state, needle):
    sample, report = analyse(tmp_path, name)
    item = _provider_item(report)
    assert item["feature_origin"] == state
    check_feature_link(sample, item, needle)


def test_feature_line_can_be_in_the_caller_method(tmp_path):
    sample, report = analyse(tmp_path, "provider_sms_parameter")
    item = _provider_item(report)
    assert item["feature_location"]["method"] == "onCreate"
    assert item["sink_location"]["method"] == "read"
    # The smaller second link names the sink method when it differs.
    text = (sample / "report.html").read_text(encoding="utf-8")
    assert "sink in com.example.v3fixture.Main &rarr; read" in text
    assert "call: " in text


def test_feature_line_can_be_in_a_static_initializer(tmp_path):
    sample, report = analyse(tmp_path, "provider_sms_static_field")
    item = _provider_item(report)
    assert item["feature_location"]["method"] == "<clinit>"
    assert item["sink_location"]["method"] != "<clinit>"
    check_feature_link(sample, item, "content://sms")


def test_composed_uri_lists_the_other_parts(tmp_path):
    sample, report = analyse(tmp_path, "provider_calllog_appended_path")
    item = _provider_item(report)
    parts = item["feature_parts"]
    assert parts, item
    lines = split_lines(
        (sample / "disasm" / item["feature_location"]["smali_file"]).read_text(
            encoding="utf-8"
        )
    )
    texts = [lines[part["line"] - 1] for part in parts]
    assert any('"calls"' in text for text in texts), texts
    assert item["feature_location"]["line"] not in [part["line"] for part in parts]


def test_html_evidence_row_links_feature_line_then_call_line(tmp_path):
    sample, report = analyse(tmp_path, "provider_contacts_const")
    item = _provider_item(report)
    feature, sink = item["feature_location"], item["sink_location"]
    text = (sample / "report.html").read_text(encoding="utf-8")
    assert (
        f'line {feature["line"]} · &quot;content://com.android.contacts/contacts&quot;</a>'
        in text
    )
    assert "call: " in text
    assert f'#L{sink["line"]}">line {sink["line"]}</a>' in text


def test_unresolved_origin_falls_back_to_the_sink_line(tmp_path):
    sample, _report = analyse(tmp_path, "provider_unresolved_query", "--debug")
    data = json.loads((sample / "provider_access.json").read_text(encoding="utf-8"))
    row = next(hit for hit in data["hits"] if hit["resolution"] == "unresolved")
    assert row["origin_state"] == "unresolved"
    assert row["feature_location"]["line"] == row["sink_location"]["line"]
    assert row["feature_location"]["line"] == row["line"]


def test_provider_access_json_keeps_the_sink_line_and_adds_locations(tmp_path):
    sample, _report = analyse(tmp_path, "provider_contacts_field", "--debug")
    data = json.loads((sample / "provider_access.json").read_text(encoding="utf-8"))
    row = next(
        hit
        for hit in data["hits"]
        if hit["resolution"] == "resolved" and hit["feature_location"]
    )
    assert row["line"] == row["sink_location"]["line"]
    assert row["feature_location"]["line"] < row["line"]
    assert row["origin_state"] == "field"
    assert "CONTENT_URI" in row["feature_shows"]


# ---------------------------------------------------------------------------
# SMS content read: F01_T02 evidence, in call order, line by line
# ---------------------------------------------------------------------------
def _sms_content_row(tmp_path):
    sample, report = analyse(tmp_path, "api_incoming_sms_content")
    rows = {row["technique_id"]: row for row in report["techniques"]}
    return sample, rows["F01_T02"]


def test_sms_content_read_is_detected_with_fields_in_call_order(tmp_path):
    sample, row = _sms_content_row(tmp_path)
    assert row["status"] == "detected"
    assert row["fields_read"] == ["sender", "timestamp", "body"]

    apis, _sinks_by_id = _sinks()
    evidence = [item for item in row["evidence"] if item["kind"].startswith("api.")]
    members: list[str] = []
    for item in evidence:
        assert item["origin"] == "app"
        class_descriptor, member = apis[item["api_id"]]
        rel = item["location"]["smali_file"]
        lines = split_lines((sample / "disasm" / rel).read_text(encoding="utf-8"))
        physical = lines[item["line"] - 1]
        assert member in physical, (member, item["line"], physical)
        assert _nearest_method(lines, item["line"]).strip().startswith(".method ")
        assert item["method"] in _nearest_method(lines, item["line"])
        members.append(member)

    assert members == [
        "getMessagesFromIntent",
        "getDisplayOriginatingAddress",
        "getTimestampMillis",
        "getMessageBody",
    ]
    # The evidence lines are strictly increasing: the table is in call order.
    lines_seen = [item["line"] for item in evidence]
    assert lines_seen == sorted(lines_seen)


def test_sms_content_report_links_every_getter_line(tmp_path):
    sample, row = _sms_content_row(tmp_path)
    text = (sample / "report.html").read_text(encoding="utf-8")
    assert "Fields read: <strong>sender, timestamp, body</strong>" in text
    for item in row["evidence"]:
        if not item["kind"].startswith("api."):
            continue
        anchor = f'{item["location"]["smali_file"]}.html#L{item["line"]}"'
        assert anchor in text, (item["api_id"], anchor)
        viewer = (
            sample / "viewer" / (item["location"]["smali_file"] + ".html")
        ).read_text(encoding="utf-8")
        assert f'<span id="L{item["line"]}">' in viewer
