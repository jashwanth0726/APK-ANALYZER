from __future__ import annotations

import json

from conftest import run_cli, sample_dir


def analyze(tmp_path, apk, *extra):
    result = run_cli("analyze", str(apk), "-o", str(tmp_path), "--json-only", *extra, "--debug")
    assert result.exit_code == 0, result.output
    return sample_dir(tmp_path)


def test_smali_and_jsonl_are_consistent(tmp_path, tmp_apks):
    sample = analyze(tmp_path, tmp_apks["sms"])
    hits = [
        json.loads(line)
        for line in (sample / "api_matches.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert hits
    instructions = [
        hit for hit in hits if hit["location"]["method"] not in ("<class>",)
        and not hit["instruction_text"].startswith((".method", ".super", ".implements"))
    ]
    assert instructions
    for hit in instructions:
        smali = sample / "disasm" / hit["location"]["smali_file"]
        lines = smali.read_text(encoding="utf-8").splitlines()
        line = lines[hit["location"]["line"] - 1]
        assert hit["instruction_text"].split()[0] in line, (hit["api_id"], line)
        assert f"0x{hit['location']['offset']:04x}" in line


def test_disassembly_index_matches_smali(tmp_path, tmp_apks):
    sample = analyze(tmp_path, tmp_apks["sms"])
    records = [
        json.loads(line)
        for line in (sample / "disassembly_index.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert records
    for record in records:
        lines = (sample / "disasm" / record["smali_file"]).read_text(encoding="utf-8").splitlines()
        assert record["line"] <= len(lines)
        line = lines[record["line"] - 1].strip()
        if record["opcode"] == ".method":
            assert line.startswith(".method ")
        else:
            assert line.startswith(f"0x{record['offset']:04x}:")


def test_multidex_order_and_extraction(tmp_path, tmp_apks):
    sample = analyze(tmp_path, tmp_apks["multidex"])
    report = json.loads((sample / "extraction_report.json").read_text(encoding="utf-8"))
    assert report["dex_files"][0]["name"] == "classes.dex"
    assert report["dex_files"][1]["name"] == "classes2.dex"
    assert (sample / "disasm" / "com/example/smsfixture/Helper.smali").is_file()
    evaluation = json.loads((sample / "evaluation.json").read_text(encoding="utf-8"))
    assert len(evaluation["techniques"]) == 162


def test_fake_encryption_flag_is_bypassed(tmp_path, tmp_apks):
    result = run_cli("analyze", str(tmp_apks["encrypted"]), "-o", str(tmp_path), "--json-only", "--debug")
    assert result.exit_code == 0, result.output
    sample = sample_dir(tmp_path)
    report = json.loads((sample / "extraction_report.json").read_text(encoding="utf-8"))
    codes = {finding["code"] for finding in report["findings"]}
    assert "fake_encryption_flag_bypassed" in codes
    evaluation = json.loads((sample / "evaluation.json").read_text(encoding="utf-8"))
    assert evaluation["techniques"]


def test_index_mode_hits_only_and_full(tmp_path, tmp_apks):
    hits_sample = analyze(tmp_path / "hits", tmp_apks["sms"])
    full_sample = analyze(tmp_path / "full", tmp_apks["sms"], "--index-mode", "full")

    def records(sample):
        return [
            json.loads(line)
            for line in (sample / "disassembly_index.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
            if line.strip()
        ]

    hits_records = records(hits_sample)
    full_records = records(full_sample)
    stats = json.loads((full_sample / "report.json").read_text(encoding="utf-8"))["stats"]
    full_instructions = [r for r in full_records if r["opcode"] != ".method"]
    assert len(full_instructions) == stats["instructions"]
    assert len(hits_records) < len(full_records)
    # Hits-only still carries every method header plus the hit instructions.
    assert {r["opcode"] for r in hits_records} >= {".method"}
    assert len(hits_records) <= 20
    for record in hits_records:
        assert record["opcode"] == ".method" or record["opcode"] in {
            "invoke-virtual/range",
            "invoke-static",
            "const-string",
        }


def test_extraction_report_has_manifest_metadata(tmp_path, tmp_apks):
    sample = analyze(tmp_path, tmp_apks["sms"])
    extraction = json.loads((sample / "extraction_report.json").read_text(encoding="utf-8"))
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    for name in ("package", "min_sdk", "target_sdk", "version_code", "version_name"):
        assert extraction["sample"][name]
        assert extraction["sample"][name] == report["sample"][name]
    assert extraction["sample"]["package"] == "com.example.smsfixture"
    assert extraction["sample"]["version_code"] == "1"
    assert extraction["sample"]["version_name"] == "1.0"
    assert extraction["sample"]["min_sdk"] == "21"
    assert extraction["sample"]["target_sdk"] == "33"


def test_html_report_is_self_contained(tmp_path, tmp_apks):
    result = run_cli("analyze", str(tmp_apks["sms"]), "-o", str(tmp_path), "--debug")
    assert result.exit_code == 0, result.output
    sample = sample_dir(tmp_path)
    html = (sample / "report.html").read_text(encoding="utf-8")
    assert "apkscan static capability report" in html
    assert "http://" not in html.split("</style>")[1].split("<body")[0]
    assert (sample / "viewer").is_dir()
