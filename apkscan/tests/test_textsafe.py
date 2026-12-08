"""Regression: lone surrogates in DEX strings must not drop a class."""
from __future__ import annotations

import json

from apkscan.p2_disasm.disasm import LineBuffer
from apkscan.textutil import safe_text
from conftest import run_cli, sample_dir


def test_safe_text_escapes_lone_surrogate():
    assert safe_text("\ud800") == "\\ud800"
    assert safe_text("a\ud800b") == "a\\ud800b"
    assert safe_text("plain text") == "plain text"
    assert safe_text(None) == ""


def test_line_buffer_keeps_line_count_after_sanitising():
    buffer = LineBuffer()
    buffer.emit(".class public Lz/a;")
    line = buffer.emit('    const-string v0, "\ud800payload"')
    buffer.emit("    return-void")
    assert line == 2
    assert buffer.count == 3
    text = buffer.text()
    assert "\\ud800payload" in text
    assert len(text.splitlines()) == 3


def test_surrogate_string_does_not_lose_the_class(tmp_path, tmp_apks):
    result = run_cli(
        "analyze", str(tmp_apks["surrogate"]), "-o", str(tmp_path), "--json-only",
        "--debug",
    )
    assert result.exit_code == 0, result.output
    sample = sample_dir(tmp_path)

    # B4: disasm_errors.json is only written when there is an error; the
    # summary in report.json carries the count either way.
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    assert report["disasm_error_summary"]["count"] == 0
    assert not (sample / "disasm_errors.json").exists()

    smali_files = list((sample / "disasm").rglob("*.smali"))
    assert smali_files
    smali = smali_files[0].read_text(encoding="utf-8")
    assert "\\ud800payload" in smali
    assert "0x" in smali

    strings = [
        json.loads(line)
        for line in (sample / "strings.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    values = [record["value"] for record in strings]
    assert any(value.startswith("\\ud800") for value in values)

    hits = [
        json.loads(line)
        for line in (sample / "api_matches.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert any(hit["calling_class"] == "Lz/a;" for hit in hits)

    # Line numbers still point at the emitted instruction.
    records = [
        json.loads(line)
        for line in (sample / "disassembly_index.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    lines = smali.splitlines()
    for record in records:
        assert record["line"] <= len(lines)
        if record["opcode"] != ".method":
            assert lines[record["line"] - 1].strip().startswith(
                f"0x{record['offset']:04x}:"
            )
