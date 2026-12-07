from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from apkscan.registry.loader import load_registries
from apkscan.registry.validator import validate
from apkscan.registry.feature_index import FeatureIndex as FI


MINIMAL = Path(__file__).resolve().parent / "fixtures" / "minimal_registry"


def test_minimal_registry_loads_and_validates():
    regs = load_registries(MINIMAL)
    assert len(regs.api_entries) == 1
    assert len(regs.features) == 1
    assert len(regs.techniques) == 1
    issues = validate(regs, FI(regs))
    problems = [i for i in issues if i.severity in ("error", "warning")]
    assert problems == [], [(i.code, i.severity) for i in problems]


def test_validator_rejects_dangling_api_id():
    regs = load_registries(MINIMAL)
    # Add a technique referencing an unknown API id.
    from dataclasses import replace
    from apkscan.registry.loader import TechniqueDef

    broken = TechniqueDef(
        feature_id="F01",
        technique_id="F01_T99",
        name="broken",
        severity="low",
        data={
            "apis": {"primary": ["API999999"], "supporting": [], "contextual": [], "generic": []},
            "evidence_rule": {"all_of": [{"src": "apis.primary", "min": 1, "ids": ["API999999"]}]},
        },
    )
    techniques = dict(regs.techniques)
    techniques[broken.technique_id] = broken
    patched = replace(regs, techniques=techniques)
    # also append to a feature so feature_index sees it
    issues = validate(patched, FI(patched))
    codes = {i.code for i in issues}
    assert "dangling_api_id" in codes


def test_missing_registry_gives_one_line_error(tmp_path, monkeypatch):
    import build
    from click.testing import CliRunner
    from apkscan.cli import main

    apk = build.benign_apk(tmp_path)
    empty = tmp_path / "empty_registry"
    empty.mkdir()
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["analyze", str(apk), "-o", str(tmp_path / "out"), "--registry-dir", str(empty), "--json-only"],
    )
    assert result.exit_code != 0
    assert "registry files not found" in result.output
    assert "Traceback" not in result.output


def test_minimal_registry_produces_report(tmp_path):
    import build
    import json
    from click.testing import CliRunner
    from apkscan.cli import main

    apk = build.sms_apk(tmp_path)
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "analyze",
            str(apk),
            "-o",
            str(tmp_path / "out"),
            "--registry-dir",
            str(MINIMAL),
            "--json-only",
        ],
    )
    assert result.exit_code == 0, result.output
    reports = list((tmp_path / "out").glob("*/report.json"))
    assert len(reports) == 1
    report = json.loads(reports[0].read_text(encoding="utf-8"))
    statuses = {f["feature_id"]: f["status"] for f in report["features"]}
    assert statuses.get("F01") == "detected"