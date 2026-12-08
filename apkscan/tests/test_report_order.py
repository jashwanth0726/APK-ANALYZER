"""Report section order: dynamic code loading follows the behaviour findings."""
from __future__ import annotations

import json
from pathlib import Path

import build
import pytest
from conftest import run_cli, sample_dir

ROOT = Path(__file__).resolve().parents[2]
REGISTRY_DIR = ROOT / "registries"


@pytest.fixture()
def dropper_report(tmp_path: Path):
    apk = build.dropper_apk(tmp_path)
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
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    text = (sample / "report.html").read_text(encoding="utf-8")
    return report, text


def test_dynamic_section_follows_behaviour_findings_and_precedes_features(
    dropper_report,
):
    report, text = dropper_report
    assert report["dynamic_code_loading"].get("present") is True
    behaviours = report["behavior_findings"]
    assert any(
        behaviours.get(kind)
        for kind in ("payload_decryption", "installer_session", "component_toggle")
    ), behaviours

    behaviour_at = text.index("<h2>Behaviour findings (dropper locator)</h2>")
    dynamic_at = text.index("<h2>Dynamic code loading</h2>")
    features_at = text.index("<h2>Features (")
    assert behaviour_at < dynamic_at < features_at

    # The banner moved with the section: exactly one, right before its table.
    banner = "Dynamic code loading is present in this app"
    assert text.count(banner) == 1
    banner_at = text.index(banner)
    assert behaviour_at < banner_at < dynamic_at
    # It is no longer near the top of the report (before the components table).
    assert banner_at > text.index("<h2>Exported components")


def test_dynamic_block_renders_nothing_when_absent(tmp_path):
    apk = build_v3_free_apk(tmp_path)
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
    text = (sample_dir(outdir) / "report.html").read_text(encoding="utf-8")
    assert "<h2>Dynamic code loading</h2>" not in text
    assert "Dynamic code loading is present in this app" not in text


def build_v3_free_apk(tmp_path: Path) -> Path:
    """A minimal fixture with no dynamic loading, decryption or install chains."""
    import build_v3

    return build_v3.build(tmp_path, "api_sim_state")
