"""Regression tests for the fourth review round (BTMOB-style packed sample)."""
from __future__ import annotations

import json
import os

import build
from conftest import run_cli, sample_dir

from apkscan.p1_extract.native import find_packers, scan_elf
from apkscan.p3_apimatch.renamed_libs import detect_renamed_libraries


def analyze(tmp_path, apk, *extra):
    result = run_cli("analyze", str(apk), "-o", str(tmp_path), "--json-only", *extra)
    assert result.exit_code == 0, result.output
    sample = sample_dir(tmp_path)
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    return report, sample


def descriptor(root: str, path: str, count: int) -> list[str]:
    return [f"L{root}/{path}/K{index};" for index in range(count)]


FINGERPRINTS = {
    "androidx": {
        "media3",
        "fragment",
        "room",
        "glance",
        "datastore",
    },
    "kotlin": {"kotlin", "kotlinx"},
}


# ---------------------------------------------------------------------------
# FIX 1: renamed (re-rooted) libraries
# ---------------------------------------------------------------------------


def test_renamed_root_with_library_layout_is_reclassified():
    classes = descriptor("xyz", "media3/exoplayer", 40) + descriptor("xyz", "fragment/app", 25)
    findings = detect_renamed_libraries(classes, FINGERPRINTS)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.root == "xyz"
    assert finding.family == "androidx"
    assert finding.classes == 65
    assert finding.match_ratio == 1.0
    assert finding.origin_reason == "renamed_library:androidx:xyz"


def test_root_holding_a_declared_component_is_never_reclassified():
    classes = descriptor("xyz", "media3/exoplayer", 60) + ["Lxyz/MainActivity;"]
    findings = detect_renamed_libraries(
        classes, FINGERPRINTS, protected_names=["xyz.MainActivity"]
    )
    assert findings == []


def test_small_root_is_untouched():
    classes = descriptor("xyz", "media3/exoplayer", 10)
    assert detect_renamed_libraries(classes, FINGERPRINTS) == []


def test_random_subpackages_are_untouched():
    classes = descriptor("xyz", "qwerty/uiop", 80) + descriptor("xyz", "zzzz/yyyy", 20)
    assert detect_renamed_libraries(classes, FINGERPRINTS) == []


def test_renamed_library_report_and_low_confidence_share(tmp_path, renamed_packed_apk):
    report, _sample = analyze(tmp_path, renamed_packed_apk)
    renamed = report["renamed_libraries"]
    assert renamed and renamed[0]["root"] == "tlydtdl"
    assert renamed[0]["family"] == "androidx"
    assert renamed[0]["match_ratio"] > 0.9

    # Every API hit from the renamed root is library-origin, so it cannot
    # contribute to the low-confidence app share.
    renamed_hits = [
        hit for hit in report["api_matches"] if hit["calling_class"].startswith("Ltlydtdl/")
    ]
    assert all(hit["origin"] == "library" for hit in renamed_hits)
    assert all(
        hit["origin_reason"] == "renamed_library:androidx:tlydtdl" for hit in renamed_hits
    )


# ---------------------------------------------------------------------------
# FIX 2: native scan and packer fingerprints
# ---------------------------------------------------------------------------


def test_native_scanner_reads_jni_exports_and_imports():
    data = build.minimal_elf(
        exports=build.SHELL_EXPORTS, imports=build.SHELL_IMPORTS
    )
    from apkscan.config import Config

    library = scan_elf("lib/x86/libshell.so", "lib", data, Config())
    assert library.error == ""
    assert library.architecture == "x86_64"
    assert "JNI_OnLoad" in library.jni_exports
    assert "Java_np_protect_assets_Shell2Application_i" in library.jni_exports
    assert "dlopen" in library.imported_functions
    assert "dlopen" in library.flagged_imports


def test_synthetic_elf_plus_vex_is_a_high_confidence_packer_finding():
    from apkscan.config import Config

    library = scan_elf(
        "assets/x86/b.so", "asset", build.minimal_elf(exports=build.SHELL_EXPORTS, imports=build.SHELL_IMPORTS), Config()
    )
    findings = find_packers(
        [library],
        ["assets/rpaaTzm.vex"],
        [
            {
                "packer_id": "NP_PROTECT",
                "name": "NP Manager / np-protect",
                "symbol_any_of": ["Shell2Application"],
                "jni_prefix_any_of": ["Java_np_protect_"],
                "asset_extension_any_of": [".vex"],
            }
        ],
    )
    assert len(findings) == 1
    assert findings[0]["confidence"] == "high"
    kinds = {item["kind"] for item in findings[0]["evidence"]}
    assert {"jni_prefix", "asset_extension"} <= kinds


def test_packed_sample_packer_findings_and_native_libraries(tmp_path, renamed_packed_apk):
    report, _sample = analyze(tmp_path, renamed_packed_apk)
    findings = {item["packer_id"]: item for item in report["packer_findings"]}
    assert findings, report["packer_findings"]
    assert findings["NP_PROTECT"]["confidence"] == "high"
    assert any(
        item["kind"] == "asset_extension" and item["value"] == ".vex"
        for item in findings["NP_PROTECT"]["evidence"]
    )
    natives = report["native_libraries"]
    assert len(natives) == 2
    assert all(library["source"] == "asset" for library in natives)
    assert all(library["jni_exports"] for library in natives)


def test_corrupt_elf_is_logged_and_does_not_abort(tmp_path):
    apk = build._write_apk(
        tmp_path / "broken-elf.apk",
        build.BENIGN_MANIFEST,
        {"classes.dex": build.benign_dex()},
        extra_files={"assets/broken.so": b"\x7fELF\x02\x01\x01" + os.urandom(200)},
    )
    report, _sample = analyze(tmp_path / "out", apk)
    codes = {item["code"] for item in report["extraction"]["findings"]}
    assert "native_parse_failed" in codes


# ---------------------------------------------------------------------------
# FIX 3: generic encrypted payload and payload inventory
# ---------------------------------------------------------------------------


def test_random_vex_asset_is_an_encrypted_payload(tmp_path):
    apk = build._write_apk(
        tmp_path / "vex.apk",
        build.BENIGN_MANIFEST,
        {"classes.dex": build.benign_dex()},
        extra_files={"assets/x.vex": os.urandom(1024 * 1024)},
    )
    report, _sample = analyze(tmp_path / "out", apk)
    encrypted = [
        item for item in report["extraction"]["findings"] if item["code"] == "encrypted_payload"
    ]
    assert encrypted, report["extraction"]["findings"]
    detail = encrypted[0]["detail"]
    assert detail["size"] >= 256 * 1024
    assert detail["entropy"] >= 7.9
    assert len(detail["first_16_bytes"]) == 32
    assert "encrypted_payload" in {item["kind"] for item in report["limitations"]}


def test_high_entropy_media_is_not_an_encrypted_payload(tmp_path):
    apk = build._write_apk(
        tmp_path / "media.apk",
        build.BENIGN_MANIFEST,
        {"classes.dex": build.benign_dex()},
        extra_files={
            "assets/pic.png": b"\x89PNG\r\n\x1a\n" + os.urandom(600 * 1024),
            "assets/audio.mp3": b"ID3" + os.urandom(600 * 1024),
        },
    )
    report, _sample = analyze(tmp_path / "out", apk)
    codes = {item["code"] for item in report["extraction"]["findings"]}
    assert "encrypted_payload" not in codes


def test_payload_inventory_lists_zlib_unpack_and_encrypted_blob(tmp_path, renamed_packed_apk):
    report, _sample = analyze(tmp_path, renamed_packed_apk)
    inventory = report["payload_inventory"]
    outcomes = {row["path"]: row["outcome"] for row in inventory}
    assert outcomes["assets/rpaaTzm.vex"] == "encrypted_or_unknown"
    assert outcomes["assets/pt"] == "encrypted_or_unknown"
    inflated = [
        row for row in inventory if row["path"].endswith("#inflated")
    ]
    assert inflated and inflated[0]["outcome"] == "unpacked_valid_dex"
    natives = [row for row in inventory if row["outcome"] == "native_elf"]
    assert len(natives) == 2
    assert any(row["outcome"] == "unpacked_other" for row in inventory)

    packed = next(
        item for item in report["limitations"] if item["kind"] == "packed_payload"
    )
    assert "encrypted" in packed["message"] and "native" in packed["message"]


# ---------------------------------------------------------------------------
# FIX 4 + 5 and the whole-sample regression
# ---------------------------------------------------------------------------


def test_regression_sample(tmp_path, renamed_packed_apk):
    report, _sample = analyze(tmp_path, renamed_packed_apk)
    assert report["analysis_completeness"] == "incomplete"
    assert report["manifest"]["launcher_kind"] == "launcher_icon"
    assert report["manifest"]["launcher_categories"] == [
        "android.intent.category.LAUNCHER",
        "android.intent.category.LEANBACK_LAUNCHER",
    ]
    assert report["renamed_libraries"]
    assert report["packer_findings"]
    signal_ids = {item["signal_id"] for item in report["manifest_signals"]}
    assert "SIG_INSTALL_AND_DELETE_PACKAGES" in signal_ids
    assert "SIG_NATIVE_SHELL_IN_ASSETS" in signal_ids
    reasons = " ".join(report["analysis_completeness_reasons"])
    assert "native shell with JNI exports detected" in reasons
    assert "encrypted payload and a native loader" in reasons


def test_leanback_only_launcher_is_tv(tmp_path):
    manifest = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.tv" android:versionCode="1" android:versionName="1.0">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
  <application android:label="TV">
    <activity android:name=".Main">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LEANBACK_LAUNCHER"/>
      </intent-filter>
    </activity>
  </application>
</manifest>
"""
    apk = build._write_apk(
        tmp_path / "tv.apk",
        manifest,
        {"classes.dex": build.simple_class_dex("Lcom/example/tv/Main;")},
    )
    report, _sample = analyze(tmp_path / "out", apk)
    assert report["manifest"]["launcher_kind"] == "tv"
    assert report["manifest"]["launcher_present"] is True


def test_new_signals_do_not_fire_on_a_normal_manifest(tmp_path, tmp_apks):
    report, _sample = analyze(tmp_path, tmp_apks["benign"])
    signal_ids = {item["signal_id"] for item in report["manifest_signals"]}
    assert not signal_ids & {
        "SIG_INSTALL_AND_DELETE_PACKAGES",
        "SIG_RECORD_AUDIO_NO_VISIBLE_FEATURE",
        "SIG_NATIVE_SHELL_IN_ASSETS",
        "SIG_RANDOM_COMPONENT_NAMES",
    }


def test_random_component_heuristic_is_documented():
    from apkscan.p5_manifest.signals import _looks_random

    assert _looks_random("Ra420a12AX")
    assert _looks_random("qwrtypsdfg")
    assert not _looks_random("AccessibilitySvc")
    assert not _looks_random("Cmp0")
