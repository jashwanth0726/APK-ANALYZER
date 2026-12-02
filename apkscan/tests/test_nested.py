"""CHANGE 3: bounded nested payload inspection."""
from __future__ import annotations

import os

import build
from apkscan.config import Config
from apkscan.p1_extract.nested import inspect_payload


def test_nested_zip_with_valid_dex_is_analyzed():
    payload = build.zip_bytes({"classes.dex": build.packed_nested_dex()})
    report = inspect_payload("assets/payload.zip", payload, Config())
    assert len(report.dexes) == 1
    assert report.dexes[0].source == "nested:assets/payload.zip!classes.dex"
    assert report.dexes[0].data[:4] == b"dex\n"


def test_random_bytes_named_dex_yield_encrypted_payload():
    payload = build.zip_bytes({"classes.dex": os.urandom(4096)})
    report = inspect_payload("assets/payload.zip", payload, Config())
    codes = [finding.code for finding in report.findings]
    assert "encrypted_payload" in codes
    finding = next(item for item in report.findings if item.code == "encrypted_payload")
    assert finding.severity == "high"
    assert finding.detail["entropy"] > 7.9
    assert len(finding.detail["first_16_bytes"]) == 32


def test_zlib_stream_with_stored_blocks_is_unpacked():
    stream = build.zlib_stored(build.packed_nested_dex())
    assert stream[:2] in (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda")
    report = inspect_payload("assets/blob.bin", stream, Config())
    assert len(report.dexes) == 1
    assert report.dexes[0].source.startswith("nested:assets/blob.bin")


def test_truncated_zlib_stream_does_not_raise():
    stream = build.zlib_stored(build.packed_nested_dex())[:-4]
    report = inspect_payload("assets/blob.bin", stream, Config())
    assert any(finding.code in {"nested_truncated_stream", "nested_decompress_failed"} for finding in report.findings)


def test_zip_bomb_is_rejected_cleanly():
    payload = build.zip_bytes({"blob.bin": b"\x00" * (2 * 1024 * 1024)})
    report = inspect_payload("assets/bomb.zip", payload, Config())
    assert any(
        finding.code == "nested_compression_ratio_exceeded" for finding in report.findings
    )
    assert report.dexes == []


def test_depth_limit_is_enforced():
    payload = build.zip_bytes({"classes.dex": build.packed_nested_dex()})
    for _ in range(5):
        payload = build.zip_bytes({"level.bin": payload})
    report = inspect_payload("assets/deep.zip", payload, Config())
    assert any(finding.code == "nested_depth_exceeded" for finding in report.findings)


def test_nested_limits_are_configurable():
    config = Config(nested_max_entries=1)
    payload = build.zip_bytes(
        {"one.bin": b"a", "two.bin": b"b", "three.bin": b"c"}
    )
    report = inspect_payload("assets/many.zip", payload, config)
    assert any(finding.code == "nested_entry_limit" for finding in report.findings)
