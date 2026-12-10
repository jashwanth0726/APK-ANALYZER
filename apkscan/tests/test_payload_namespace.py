"""Round 19: a payload class may reuse a base class descriptor."""
from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import build_v3
from conftest import run_cli, sample_dir

from apkscan.common.lines import split_lines

ROOT = Path(__file__).resolve().parents[2]
REGISTRY_DIR = ROOT / "registries"
PAYLOAD_SOURCE = "assets/a.zip!classes.dex"


def _duplicate_class_apk(tmp_path: Path) -> Path:
    """A base ``Main`` with no code and a payload ``Main`` that reads SMS."""
    base = build_v3.dex({"main_code": []})
    payload = build_v3.dex(
        {"main_code": [*build_v3.parse(1, "content://sms/inbox"), *build_v3.query(1)]}
    )
    nested = io.BytesIO()
    with zipfile.ZipFile(nested, "w") as archive:
        archive.writestr("classes.dex", payload)
    apk = tmp_path / "duplicate-class.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("classes.dex", base)
        archive.writestr("AndroidManifest.xml", build_v3.manifest())
        archive.writestr("assets/a.zip", nested.getvalue())
    return apk


def _analyse(tmp_path: Path, apk: Path) -> tuple[Path, dict]:
    outdir = tmp_path / "out"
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
    return sample, json.loads((sample / "report.json").read_text(encoding="utf-8"))


def test_payload_class_with_same_descriptor_is_analysed_in_its_namespace(tmp_path):
    sample, report = _analyse(tmp_path, _duplicate_class_apk(tmp_path))

    row = {item["technique_id"]: item for item in report["techniques"]}["F15_T01"]
    assert row["status"] == "detected"
    evidence = next(
        item for item in row["evidence"] if item["kind"] == "provider_access"
    )
    assert evidence["dex_source"] == PAYLOAD_SOURCE
    feature = evidence["feature_location"]
    assert feature["source"] == PAYLOAD_SOURCE
    assert feature["line"] > 0

    # The feature link must open the payload smali, not the base class.
    lines = split_lines(
        (sample / "disasm" / feature["smali_file"]).read_text(encoding="utf-8")
    )
    assert "content://sms/inbox" in lines[feature["line"] - 1]
    assert f"# source: {PAYLOAD_SOURCE}" in (
        sample / "disasm" / feature["smali_file"]
    ).read_text(encoding="utf-8")
    base_smali = next(
        path
        for path in (sample / "disasm").rglob("*.smali")
        if path != sample / "disasm" / feature["smali_file"]
    )
    # The base copy of the same descriptor exists, but is not the payload.
    assert "# source: base" in base_smali.read_text(encoding="utf-8")
    assert "content://sms/inbox" not in base_smali.read_text(encoding="utf-8")

    html = (sample / "report.html").read_text(encoding="utf-8")
    assert f'{feature["smali_file"]}.html#L{feature["line"]}"' in html
    viewer = sample / "viewer" / (feature["smali_file"] + ".html")
    assert viewer.is_file()
    assert f'<span id="L{feature["line"]}">' in viewer.read_text(encoding="utf-8")


def test_extraction_dex_sources_keeps_base_and_payload_with_the_same_name(tmp_path):
    sample, report = _analyse(tmp_path, _duplicate_class_apk(tmp_path))
    sources = report["extraction"]["dex_sources"]
    assert sorted(sources.values()) == ["assets/a.zip!classes.dex", "base"]
    # Each key is the unique file actually written under dex/.
    for file_name, source in sources.items():
        assert (sample / "dex" / file_name).is_file(), source
    assert len({name for name in sources}) == 2


def test_duplicate_class_finding_is_informational(tmp_path):
    sample, report = _analyse(tmp_path, _duplicate_class_apk(tmp_path))
    finding = next(
        item
        for item in report["extraction"]["findings"]
        if item["code"] == "duplicate_class_across_dex"
    )
    assert finding["severity"] == "info"
    assert finding["detail"]["first_source"] == "base"
    assert finding["detail"]["duplicate_source"] == PAYLOAD_SOURCE
