"""Non-standard ZIP compression methods (anti-analysis manifest/DEX trick).

Python's ``zipfile`` only understands stored/deflate/bzip2/lzma and raises
``NotImplementedError`` for anything else, while Android's loader ignores the
method field.  A sample that sets an odd method value on AndroidManifest.xml
would otherwise lose *all* manifest evidence.  These tests patch the method in
both the local file header and the central directory (so the archive is
internally consistent) and check the lenient recovery end to end.
"""
from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import build
import build_v3
import pytest
from conftest import run_cli, sample_dir

ROOT = Path(__file__).resolve().parents[2]
REGISTRY_DIR = ROOT / "registries"
MANIFEST = build_v3.manifest(
    components=[
        {
            "kind": "service",
            "name": ".SyncService",
            "permission": "android.permission.BIND_JOB_SERVICE",
            "exported": True,
        }
    ]
)


def _patch_method(data: bytes, name: str, method: int) -> bytes:
    """Set the compression method of ``name`` in both ZIP headers."""
    target = name.encode()
    patched = bytearray(data)

    def walk(
        signature: bytes, length_offset: int, name_offset: int, method_offset: int
    ) -> None:
        index = patched.find(signature)
        while index != -1:
            name_len = int.from_bytes(
                patched[index + length_offset : index + length_offset + 2], "little"
            )
            start = index + name_offset
            if bytes(patched[start : start + name_len]) == target:
                patched[index + method_offset : index + method_offset + 2] = (
                    method.to_bytes(2, "little")
                )
            index = patched.find(signature, index + 4)

    # Local file header: method at 8, filename length at 26, name at 30.
    walk(b"PK\x03\x04", 26, 30, 8)
    # Central directory header: method at 10, filename length at 28, name at 46.
    walk(b"PK\x01\x02", 28, 46, 10)
    return bytes(patched)


def _apk_bytes(
    *,
    manifest_method: int = 0,
    dex_method: int = 0,
    compress: int = zipfile.ZIP_DEFLATED,
    corrupt_manifest: bool = False,
) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compress) as archive:
        archive.writestr("AndroidManifest.xml", MANIFEST)
        archive.writestr("classes.dex", build.sms_dex())
    data = buffer.getvalue()
    if corrupt_manifest:
        # Destroy the first bytes of the manifest's compressed payload; no
        # fallback can turn it back into XML.
        target = b"AndroidManifest.xml"
        index = data.find(b"PK\x03\x04")
        name_len = int.from_bytes(data[index + 26 : index + 28], "little")
        extra_len = int.from_bytes(data[index + 28 : index + 30], "little")
        start = index + 30 + name_len + extra_len
        data = data[:start] + b"\x00" * 8 + data[start + 8 :]
    if dex_method:
        data = _patch_method(data, "classes.dex", dex_method)
    if manifest_method:
        data = _patch_method(data, "AndroidManifest.xml", manifest_method)
    return data


def _analyse(tmp_path: Path, data: bytes):
    apk = tmp_path / "patched.apk"
    apk.write_bytes(data)
    outdir = tmp_path / "out"
    result = run_cli(
        "analyze",
        str(apk),
        "-o",
        str(outdir),
        "--registry-dir",
        str(REGISTRY_DIR),
        "--debug",
    )
    assert result.exit_code == 0, result.output
    sample = sample_dir(outdir)
    extraction = json.loads(
        (sample / "extraction_report.json").read_text(encoding="utf-8")
    )
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    text = (sample / "report.html").read_text(encoding="utf-8")
    return sample, extraction, report, text


@pytest.mark.parametrize("method", [99, 14, 0x1234])
def test_nonstandard_method_is_recovered(tmp_path, method):
    sample, extraction, report, text = _analyse(
        tmp_path, _apk_bytes(manifest_method=method, dex_method=method)
    )
    codes = [finding["code"] for finding in extraction["findings"]]
    assert "nonstandard_compression_method" in codes
    assert "extraction_failed" not in codes, extraction["findings"]
    recovered = [
        finding
        for finding in extraction["findings"]
        if finding["code"] == "nonstandard_compression_method"
    ]
    for finding in recovered:
        assert "recovered by deflate fallback" in finding["message"], finding
        assert finding["severity"] == "high", finding
    # Manifest decoded and written; components are available to the report.
    assert extraction["manifest_available"] is True
    assert (sample / "manifest.xml").is_file()
    assert report["manifest"]["available"] is True
    assert any(
        component["name"].endswith("SyncService")
        for component in report["manifest"]["components"]
    )
    assert "Exported components with a permission guard" in text
    assert "SyncService" in text


def test_inflated_but_flagged_stored_entry_is_recovered_as_stored(tmp_path):
    sample, extraction, report, _ = _analyse(
        tmp_path, _apk_bytes(manifest_method=99, compress=zipfile.ZIP_STORED)
    )
    finding = next(
        item
        for item in extraction["findings"]
        if item["code"] == "nonstandard_compression_method"
        and item["path"] == "AndroidManifest.xml"
    )
    assert "recovered by stored fallback" in finding["message"]
    assert extraction["manifest_available"] is True
    assert report["manifest"]["package"] == build_v3.PACKAGE


def test_unrecoverable_entry_reports_failure_and_still_renders(tmp_path):
    sample, extraction, report, text = _analyse(
        tmp_path,
        _apk_bytes(manifest_method=99, corrupt_manifest=True),
    )
    findings = {finding["code"]: finding for finding in extraction["findings"]}
    assert "extraction_failed" in findings
    assert findings["manifest_decode_failed"]["severity"] == "high"
    assert findings["nonstandard_compression_method"]["severity"] == "high"
    assert "could not be recovered" in findings["nonstandard_compression_method"]["message"]
    assert extraction["manifest_available"] is False
    assert not (sample / "manifest.xml").exists()
    assert report["manifest"]["available"] is False
    assert "apkscan static capability report" in text
