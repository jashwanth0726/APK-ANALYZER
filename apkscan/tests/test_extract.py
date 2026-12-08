"""Tests for the compressed-media entropy exemption (BUG 4)."""
from __future__ import annotations

import os

import build
from apkscan.config import Config
from apkscan.p1_extract.extract import _payload_hint


def test_mp3_with_id3_header_is_not_flagged():
    data = b"ID3\x04\x00\x00\x00\x00\x00\x00" + os.urandom(4096)
    suspicious, reason, _ = _payload_hint("res/raw/incoming_ringing_sound.mp3", data, Config())
    assert suspicious is False, reason


def test_mp3_with_frame_sync_header_is_not_flagged():
    data = b"\xff\xfb\x90\x64" + os.urandom(4096)
    suspicious, reason, _ = _payload_hint("assets/audio.mp3", data, Config())
    assert suspicious is False, reason


def test_compressed_media_headers_are_exempt():
    cases = {
        "assets/art.png": b"\x89PNG\r\n\x1a\n" + os.urandom(2048),
        "assets/photo.jpg": b"\xff\xd8\xff\xe0" + os.urandom(2048),
        "assets/anim.gif": b"GIF89a" + os.urandom(2048),
        "assets/song.ogg": b"OggS" + os.urandom(2048),
        "assets/clip.mp4": b"\x00\x00\x00\x18ftypmp42" + os.urandom(2048),
        "assets/pic.webp": b"RIFF" + b"\x00\x00\x00\x00" + b"WEBP" + os.urandom(2048),
    }
    for name, data in cases.items():
        suspicious, reason, _ = _payload_hint(name, data, Config())
        assert suspicious is False, (name, reason)


def test_random_bytes_named_mp3_are_still_flagged():
    data = os.urandom(4096)
    suspicious, reason, severity = _payload_hint("res/raw/payload.mp3", data, Config())
    assert suspicious is True
    assert "high entropy" in reason
    assert severity == "medium"


def test_high_entropy_unknown_extension_is_flagged():
    suspicious, reason, _ = _payload_hint("assets/blob.dat", os.urandom(4096), Config())
    assert suspicious is True
    assert "high entropy" in reason


def test_dex_disguised_as_png_is_a_high_severity_mismatch():
    suspicious, reason, severity = _payload_hint("res/raw/a.png", build.sms_dex(), Config())
    assert suspicious is True
    assert "unexpected extension" in reason
    assert severity == "high"


def test_low_entropy_plain_file_is_not_flagged():
    suspicious, _, _ = _payload_hint("assets/notes.txt", b"hello world " * 100, Config())
    assert suspicious is False


def test_art_baseline_profile_is_never_a_packed_payload():
    """baseline.prof[f] is high entropy by design: exempt by name and magic."""
    body = os.urandom(8192)
    for name, magic in (
        ("assets/dexopt/baseline.prof", b"pro\x00"),
        ("assets/dexopt/baseline.profm", b"prm\x00"),
        ("assets/dexopt/baseline.prof", b""),
    ):
        suspicious, reason, _ = _payload_hint(name, magic + body, Config())
        assert suspicious is False, (name, reason)


def test_art_profile_magic_is_exempt_even_with_a_renamed_path():
    suspicious, reason, _ = _payload_hint(
        "assets/bp.dat", b"pro\x00" + os.urandom(8192), Config()
    )
    assert suspicious is False, reason
