"""Phase 1: read an APK without trusting a single byte of it.

Nothing is executed.  Zip entries are read with size and ratio limits, a
"fake" encryption flag is cleared in memory and its payload validated, and
every failure is recorded instead of raised.  Nested ZIP/zlib payloads under
``assets/``, ``res/raw/`` and ``lib/`` are inspected to a bounded depth so a
packed DEX can still be analyzed (never decrypted).
"""
from __future__ import annotations

import hashlib
import math
import re
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..androguard_compat import decode_axml, dex_magic_ok
from ..config import (
    ENCRYPTED_PAYLOAD_ENTROPY,
    ENCRYPTED_PAYLOAD_MIN_BYTES,
    ENCRYPTED_PAYLOAD_SAMPLE_BYTES,
    EXEMPT_MEDIA_FORMATS,
    FAKE_ENCRYPTION_RATIO,
    Config,
)
from ..logging_util import get_logger
from ..models import ExtractionFinding, SampleInfo
from .native import NativeLibrary, scan_native

log = get_logger(__name__)

_DEX_NAME = re.compile(r"^classes(\d*)\.dex$")
_DEX_HEADER_SIZE = 0x70
_AXML_MAGIC = b"\x03\x00\x08\x00"
_ARSC_MAGIC = b"\x02\x00\x0c\x00"
#: ART profile files (``assets/dexopt/baseline.prof[f]``) are high-entropy by
#: design and carry a known magic; they are never a packed payload.
_ART_PROFILE_NAMES = ("assets/dexopt/baseline.prof", "assets/dexopt/baseline.profm")
_ART_PROFILE_MAGICS = (b"pro\x00", b"prm\x00")
#: ZIP compression methods Android's loader supports: stored and deflate.
_ANDROID_METHODS = (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
_ELF = b"\x7fELF"
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06")
_PAYLOAD_DIRS = ("assets/", "res/raw/", "lib/")
_PAYLOAD_EXT = {".so", ".dex", ".jar", ".apk", ".zip", ".bin", ".dat", ".img"}

#: Container magics that make a large high-entropy file legitimate.  A media
#: file must additionally pass its own header check (see ``_media_header_matches``).
_RECOGNISED_MAGIC = (
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"dex\n",
    _ELF,
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"OggS",
    b"RIFF",
    b"ID3",
    b"\x1f\x8b",
    b"BZh",
    b"\xfd7zXZ\x00",
    b"\x28\xb5\x2f\xfd",
    b"SQLite format 3\x00",
    b"\x03\x00\x08\x00",
    b"<?xml",
    b"<manifest",
    b"<!DOCTYPE",
    b"<html",
    b"{",
)


#: Image, audio, video, font and document headers.  An entry with one of these
#: magics is media or unpacked content, never an encrypted blob, whatever its
#: name, extension or entropy: an extension-less launcher icon is still a PNG.
_MEDIA_SIGNATURES: tuple[tuple[str, bytes], ...] = (
    ("png", b"\x89PNG\r\n\x1a\n"),
    ("jpeg", b"\xff\xd8\xff"),
    ("gif", b"GIF87a"),
    ("gif", b"GIF89a"),
    ("ico", b"\x00\x00\x01\x00"),
    ("ogg", b"OggS"),
    ("mp3", b"ID3"),
    ("mp3", b"\xff\xfb"),
    ("ttf", b"\x00\x01\x00\x00"),
    ("otf", b"OTTO"),
    ("woff", b"wOFF"),
    ("pdf", b"%PDF-"),
)


class ScanError(RuntimeError):
    """The input cannot be analyzed at all (not a ZIP, unreadable, ...)."""


@dataclass
class DexInput:
    """One DEX handed to phase 2, with provenance for the report."""

    name: str
    data: bytes
    source: str = "dex"
    file_name: str = ""

    def __post_init__(self) -> None:
        if not self.file_name:
            self.file_name = _safe_dex_filename(self.name, self.source)


def _safe_dex_filename(name: str, source: str) -> str:
    if source in ("dex", "base") and _DEX_NAME.match(name):
        return name
    stem = Path(name.replace("!", "_")).name
    stem = re.sub(r"[^A-Za-z0-9_.-]", "_", stem) or "payload.dex"
    if not stem.lower().endswith(".dex"):
        stem += ".dex"
    digest = hashlib.sha1(f"{name}|{source}".encode("utf-8", "surrogatepass")).hexdigest()[:8]
    return f"{stem[:-4]}_{digest}.dex"


@dataclass
class Extracted:
    sample: SampleInfo
    dex_files: list[DexInput] = field(default_factory=list)
    manifest_bytes: bytes | None = None
    manifest_xml: bytes | None = None
    arsc_bytes: bytes | None = None
    xml_resources: dict[str, bytes] = field(default_factory=dict)
    assets: list[dict[str, Any]] = field(default_factory=list)
    text_assets: dict[str, bytes] = field(default_factory=dict)
    libraries: list[dict[str, Any]] = field(default_factory=list)
    findings: list[ExtractionFinding] = field(default_factory=list)
    entry_encryption_flags: dict[str, bool] = field(default_factory=dict)
    extra_dex: list[dict[str, Any]] = field(default_factory=list)
    nested_entries: list[dict[str, Any]] = field(default_factory=list)
    native_libraries: list[NativeLibrary] = field(default_factory=list)
    payload_inventory: list[dict[str, Any]] = field(default_factory=list)
    #: Encrypted or suspicious payloads the viewer pages are built from.
    payload_blobs: list[dict[str, Any]] = field(default_factory=list)
    payload_saved_bytes: int = 0
    entry_count: int = 0
    flagged_entries: int = 0
    report: dict[str, Any] = field(default_factory=dict)

    @property
    def manifest_available(self) -> bool:
        return self.manifest_xml is not None

    def finding(self, code: str, message: str, path: str = "", severity: str = "info", **detail: Any) -> None:
        self.findings.append(
            ExtractionFinding(code=code, message=message, path=path, severity=severity, detail=detail)
        )


def hashes(data: bytes) -> tuple[str, str, str]:
    return (
        hashlib.sha256(data).hexdigest(),
        hashlib.sha1(data).hexdigest(),
        hashlib.md5(data).hexdigest(),
    )


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    return -sum(
        (count / total) * math.log2(count / total) for count in counts if count
    )


def _dex_sort_key(name: str) -> tuple[int, str]:
    match = _DEX_NAME.match(name)
    if not match:
        return (10_000, name)
    return (int(match.group(1) or 1), name)


def validate_dex(data: bytes) -> tuple[bool, str]:
    if not dex_magic_ok(data):
        return False, "bad dex magic"
    if len(data) < _DEX_HEADER_SIZE:
        return False, "truncated dex header"
    declared_size = int.from_bytes(data[0x20:0x24], "little")
    if declared_size != len(data):
        return False, f"dex file_size {declared_size} != actual {len(data)}"
    declared_checksum = int.from_bytes(data[8:12], "little")
    actual_checksum = zlib.adler32(data[12:]) & 0xFFFFFFFF
    if declared_checksum != actual_checksum:
        return False, "dex header checksum mismatch"
    return True, "ok"


def _read_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo, config: Config) -> bytes:
    """Read an entry, clearing a fake encryption flag in memory if present.

    ``zipfile`` raises ``NotImplementedError`` for a compression method it does
    not know (only stored/deflate/bzip2/lzma are supported).  Android's loader
    is lenient, so malware can set an odd method value on AndroidManifest.xml
    as an anti-analysis trick; the caller recovers such entries with
    :func:`_read_entry_lenient`.
    """
    if info.flag_bits & 0x1:
        info.flag_bits &= ~0x1
        log.debug("cleared encryption flag on %s", info.filename)
    if info.file_size > config.max_uncompressed_bytes:
        raise ScanError(f"entry too large: {info.filename} ({info.file_size} bytes)")
    with zf.open(info) as handle:
        data = handle.read(config.max_uncompressed_bytes + 1)
    if len(data) > config.max_uncompressed_bytes:
        raise ScanError(f"entry exceeds size limit: {info.filename}")
    return data


def _is_art_profile(name: str, data: bytes) -> bool:
    """True for ART baseline profiles (``assets/dexopt/baseline.prof[f]``)."""
    if name.lower() in _ART_PROFILE_NAMES:
        return True
    return data.startswith(_ART_PROFILE_MAGICS)


def _lenient_ok(name: str, data: bytes, info: zipfile.ZipInfo) -> bool:
    """Sanity check for bytes recovered without the declared method."""
    if not data:
        return False
    if name == "AndroidManifest.xml":
        return data.startswith(_AXML_MAGIC) or data.lstrip()[:1] == b"<"
    if _DEX_NAME.match(name):
        return dex_magic_ok(data)
    if name == "resources.arsc":
        return data.startswith(_ARSC_MAGIC) or len(data) == info.file_size
    return len(data) == info.file_size


def _raw_entry_bytes(
    source: Path | Any, info: zipfile.ZipInfo, config: Config
) -> bytes | None:
    """The entry's raw bytes, starting at the local file header's data offset."""
    limit = min(
        max(info.compress_size, 0), config.max_uncompressed_bytes + 1024 * 1024
    )
    try:
        if hasattr(source, "seek") and hasattr(source, "read"):
            handle = source
            close = False
        else:
            handle = open(source, "rb")  # noqa: SIM115 - closed below
            close = True
        try:
            handle.seek(info.header_offset)
            header = handle.read(30)
            if len(header) < 30 or header[:4] != b"PK\x03\x04":
                return None
            name_len = int.from_bytes(header[26:28], "little")
            extra_len = int.from_bytes(header[28:30], "little")
            handle.seek(info.header_offset + 30 + name_len + extra_len)
            return handle.read(limit)
        finally:
            if close:
                handle.close()
    except OSError as exc:
        log.debug("raw entry read failed for %s: %s", info.filename, exc)
        return None


def _read_entry_lenient(
    source: Path | Any, info: zipfile.ZipInfo, config: Config
) -> tuple[bytes | None, str]:
    """Recover an entry whose compression method ``zipfile`` does not support.

    Tries, in order: the bytes as stored (when the sizes agree), a raw deflate
    stream, then the bytes as stored anyway.  A candidate is only accepted when
    it passes :func:`_lenient_ok` for the entry type, so a bogus method value
    never turns compressed noise into a manifest or a DEX.  Returns
    ``(data, method)`` or ``(None, "")``.
    """
    name = info.filename.replace("\\", "/")
    if info.file_size > config.max_uncompressed_bytes:
        return None, ""
    raw = _raw_entry_bytes(source, info, config)
    if raw is None:
        return None, ""
    if info.compress_size == info.file_size and _lenient_ok(name, raw, info):
        return raw, "stored"
    try:
        decompressor = zlib.decompressobj(-15)
        data = decompressor.decompress(raw, config.max_uncompressed_bytes + 1)
        if len(data) <= config.max_uncompressed_bytes:
            data += decompressor.flush()
        if len(data) <= config.max_uncompressed_bytes and _lenient_ok(name, data, info):
            return data, "deflate"
    except zlib.error as exc:
        log.debug("raw deflate fallback failed for %s: %s", name, exc)
    if _lenient_ok(name, raw, info):
        return raw, "stored"
    return None, ""


def _media_header_matches(data: bytes, suffix: str) -> bool:
    """True when the magic bytes match a compressed format for ``suffix``."""
    formats = EXEMPT_MEDIA_FORMATS.get(suffix)
    if not formats:
        return False
    for tag in formats:
        if tag == "id3" and data.startswith(b"ID3"):
            return True
        if (
            tag == "mpeg_frame"
            and len(data) >= 2
            and data[0] == 0xFF
            and (data[1] & 0xE0) == 0xE0
        ):
            return True
        if tag == "ogg" and data.startswith(b"OggS"):
            return True
        if tag == "png" and data.startswith(b"\x89PNG\r\n\x1a\n"):
            return True
        if tag == "jpeg" and data.startswith(b"\xff\xd8\xff"):
            return True
        if tag == "gif" and data[:6] in (b"GIF87a", b"GIF89a"):
            return True
        if (
            tag == "webp"
            and data[:4] == b"RIFF"
            and data[8:12] == b"WEBP"
        ):
            return True
        if tag == "ftyp" and len(data) >= 12 and data[4:8] == b"ftyp":
            return True
        if tag == "zip" and data.startswith(_ZIP_MAGICS):
            return True
    return False


def _recognised_magic(data: bytes) -> bool:
    return any(data.startswith(magic) for magic in _RECOGNISED_MAGIC)


def media_kind(data: bytes) -> str:
    """The media format named by the data's magic bytes, or ``""``.

    Classification is by magic only: a name or extension never decides, so an
    extension-less PNG and a random blob named ``logo.png`` stay distinct.
    """
    for name, magic in _MEDIA_SIGNATURES:
        if data.startswith(magic):
            return name
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if len(data) >= 12 and data[4:8] == b"ftyp":
        return "mp4"
    return ""


def markup_kind(data: bytes) -> str:
    """``axml`` or ``xml`` for a resource document header, else ``""``."""
    if data.startswith(_AXML_MAGIC):
        return "axml"
    if data.lstrip()[:1] == b"<":
        return "xml"
    return ""


def encrypted_blob(name: str, data: bytes, config: Config) -> dict[str, Any] | None:
    """Describe a large, high-entropy, unrecognised asset, or return ``None``.

    This is deliberately independent of the file name: a payload hidden as
    ``assets/pt`` is just as suspicious as ``classes.dex`` (FIX 3).
    """
    if not (name.startswith("assets/") or name.startswith("res/raw/")):
        return None
    if _is_art_profile(name, data):
        return None
    if media_kind(data):
        return None
    if len(data) < ENCRYPTED_PAYLOAD_MIN_BYTES:
        return None
    if _recognised_magic(data):
        return None
    suffix = Path(name.lower()).suffix
    if _media_header_matches(data, suffix):
        return None
    score = entropy(data[:ENCRYPTED_PAYLOAD_SAMPLE_BYTES])
    if score < ENCRYPTED_PAYLOAD_ENTROPY:
        return None
    return {
        "size": len(data),
        "entropy": round(score, 2),
        "first_16_bytes": data[:16].hex(),
    }


def _payload_hint(name: str, data: bytes, config: Config) -> tuple[bool, str, str]:
    """Return ``(suspicious, reason, severity)`` for one payload entry."""
    lowered = name.lower()
    suffix = Path(lowered).suffix
    if _is_art_profile(name, data):
        # ART baseline profiles are high-entropy by design and carry a known
        # magic; they are not a packed payload.
        return False, "", "info"
    if media_kind(data):
        # A valid image/audio/video/font header decides without the extension:
        # an extension-less launcher icon is not a packed payload.
        return False, "", "info"
    magic = ""
    if data.startswith(b"dex\n"):
        magic = "dex"
    elif data.startswith(_ELF):
        magic = "elf"
    elif data.startswith(b"PK\x03\x04"):
        magic = "zip/apk"
    if magic:
        expected = {
            "dex": {".dex"},
            "elf": {".so"},
            "zip/apk": {".apk", ".zip", ".jar"},
        }[magic]
        if suffix not in expected:
            return (
                True,
                f"{magic} magic with unexpected extension {suffix or '(none)'}",
                "high",
            )
        if suffix in _PAYLOAD_EXT and lowered.startswith(_PAYLOAD_DIRS):
            return True, f"{magic} payload under {lowered.split('/', 1)[0]}/", "medium"
        return False, "", "info"
    # Compressed media carries high entropy by design: only flag it when the
    # magic bytes do not back up the extension.
    if _media_header_matches(data, suffix):
        return False, "", "info"
    if len(data) >= 512:
        score = entropy(data[:65536])
        if score > config.entropy_threshold:
            return True, f"high entropy {score:.2f} bits/byte", "medium"
    return False, "", "info"


def _record_payload_blob(
    extracted: Extracted,
    path: str,
    data: bytes,
    score: float,
    outcome: str,
    config: Config,
    layers: str = "",
    reason: str = "",
) -> None:
    """Keep what the payload viewer needs, within the configured budget.

    The page always gets the first 512 bytes; the whole blob is kept only when
    it is at most ``payload_save_max_bytes`` and the running total stays under
    ``payload_save_total_bytes``.  Nothing is decrypted or executed.
    """
    for row in extracted.payload_blobs:
        if row["path"] != path:
            continue
        if outcome == "encrypted_or_unknown":
            row["outcome"] = outcome
            row["reason"] = reason or row["reason"]
        return
    keep = len(data) <= config.payload_save_max_bytes and (
        extracted.payload_saved_bytes + len(data)
        <= config.payload_save_total_bytes
    )
    if keep:
        extracted.payload_saved_bytes += len(data)
    extracted.payload_blobs.append(
        {
            "path": path,
            "layers": layers or path,
            "size": len(data),
            "entropy": round(score, 2),
            "first_16_bytes": data[:16].hex(),
            "sha256": hashlib.sha256(data).hexdigest(),
            "outcome": outcome,
            "reason": reason,
            "head": data[:512],
            "data": data if keep else None,
        }
    )


def extract_apk(apk_path: Path, outdir: Path, config: Config) -> Extracted:
    if not apk_path.is_file():
        raise ScanError(f"no such file: {apk_path}")
    size = apk_path.stat().st_size
    if size > config.max_apk_bytes:
        raise ScanError("APK exceeds configured input size limit")
    digests = (hashlib.sha256(), hashlib.sha1(), hashlib.md5())
    with apk_path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            for digest in digests:
                digest.update(block)
    sha256, sha1, md5 = (digest.hexdigest() for digest in digests)
    extracted = Extracted(
        sample=SampleInfo(
            path=str(apk_path),
            file_name=apk_path.name,
            size=size,
            sha256=sha256,
            sha1=sha1,
            md5=md5,
            mode="apk",
        )
    )
    if not zipfile.is_zipfile(apk_path):
        raise ScanError("input is not a ZIP/APK archive")

    dex_dir = outdir / "dex"
    dex_dir.mkdir(parents=True, exist_ok=True)

    try:
        zf = zipfile.ZipFile(apk_path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise ScanError(f"cannot open archive: {exc}") from exc

    # Imported lazily: nested.py needs validate_dex/entropy from this module.
    from .nested import inspect_payload, looks_packed

    archive_dex_names: list[str] = []
    nested: list[tuple[str, bytes, str]] = []
    native_blobs: list[tuple[str, str, bytes]] = []
    inventory: list[dict[str, Any]] = []
    with zf:
        infos = zf.infolist()
        extracted.entry_count = len(infos)
        if len(infos) > config.max_archive_entries:
            extracted.finding(
                "archive_entry_limit",
                f"archive has {len(infos)} entries, limit is {config.max_archive_entries}",
                severity="medium",
            )
        seen: set[str] = set()
        flagged_names: list[str] = []
        extracted_bytes = 0
        for info in infos[:config.max_archive_entries]:
            name = info.filename.replace("\\", "/")
            if name in seen:
                extracted.finding(
                    "duplicate_entry_name",
                    f"duplicate zip entry name: {name}",
                    path=name,
                    severity="medium",
                )
            seen.add(name)
            if info.is_dir():
                continue
            extracted.entry_encryption_flags[name] = bool(info.flag_bits & 0x1)
            if info.flag_bits & 0x1:
                flagged_names.append(name)
            if info.compress_size and info.file_size / max(info.compress_size, 1) > config.max_compression_ratio:
                extracted.finding(
                    "compression_ratio_exceeded",
                    f"{name}: {info.file_size / max(info.compress_size, 1):.0f}x ratio",
                    path=name,
                    severity="medium",
                )
                continue
            if extracted_bytes + info.file_size > config.max_archive_uncompressed_bytes:
                extracted.finding("archive_budget_exceeded", "global archive extraction budget reached", path=name, severity="high")
                break
            if _DEX_NAME.match(name) and len(extracted.dex_files) >= config.max_dex_files:
                extracted.finding("dex_limit_exceeded", "DEX count limit reached", path=name, severity="medium")
                continue
            encrypted = bool(info.flag_bits & 0x1)
            data: bytes | None
            try:
                data = _read_entry(zf, info, config)
            except NotImplementedError:
                # Android's loader ignores the method field; recover the bytes
                # instead of losing every manifest/DEX entry behind it.
                data = None
            except (RuntimeError, zlib.error, zipfile.BadZipFile, ScanError, OSError) as exc:
                if info.compress_type in _ANDROID_METHODS:
                    extracted.finding(
                        "extraction_failed", f"{name}: {exc}", path=name, severity="medium"
                    )
                    continue
                # ``zipfile`` knows bzip2/lzma too, so a method like 14 fails
                # with a decompressor error rather than NotImplementedError.
                # Android supports neither; treat it as a non-standard method
                # and recover the payload leniently.
                data = None
            if data is None:
                recovered, recovery = _read_entry_lenient(apk_path, info, config)
                severity = (
                    "high"
                    if name == "AndroidManifest.xml" or _DEX_NAME.match(name)
                    else "medium"
                )
                if recovered is None:
                    extracted.finding(
                        "nonstandard_compression_method",
                        (
                            f"{name}: compression method {info.compress_type} is not "
                            "standard; could not be recovered"
                        ),
                        path=name,
                        severity=severity,
                        method=info.compress_type,
                    )
                    extracted.finding(
                        "extraction_failed",
                        (
                            f"{name}: unsupported compression method "
                            f"{info.compress_type} and no fallback recovered the entry"
                        ),
                        path=name,
                        severity=severity,
                        method=info.compress_type,
                    )
                    if name == "AndroidManifest.xml":
                        extracted.finding(
                            "manifest_decode_failed",
                            "AndroidManifest.xml could not be decoded; manifest evidence unavailable",
                            path=name,
                            severity="high",
                        )
                    continue
                extracted.finding(
                    "nonstandard_compression_method",
                    (
                        f"{name}: compression method {info.compress_type} is not "
                        f"standard; recovered by {recovery} fallback"
                    ),
                    path=name,
                    severity=severity,
                    method=info.compress_type,
                    recovered_by=recovery,
                )
                data = recovered

            extracted_bytes += len(data)
            if _DEX_NAME.match(name):
                valid, reason = validate_dex(data)
                if not valid:
                    extracted.finding(
                        "extraction_failed",
                        f"{name}: invalid DEX after read ({reason})",
                        path=name,
                        severity="high",
                        reason=reason,
                    )
                    continue
                if encrypted:
                    extracted.finding(
                        "fake_encryption_flag_bypassed",
                        f"{name}: encryption flag set but Android ignores it; DEX magic and header checksum validate",
                        path=name,
                        severity="low",
                    )
                extracted.dex_files.append(DexInput(name=name, data=data, source="base"))
                archive_dex_names.append(name)
                (dex_dir / name).write_bytes(data)
            elif name == "AndroidManifest.xml":
                extracted.manifest_bytes = data
                if data.lstrip()[:1] == b"<":
                    # Plain-text XML (test fixtures / re-signed debug builds).
                    decoded = data
                else:
                    decoded = decode_axml(data)
                if decoded:
                    extracted.manifest_xml = decoded
                    (outdir / "manifest.xml").write_bytes(decoded)
                else:
                    extracted.finding(
                        "manifest_decode_failed",
                        "AndroidManifest.xml could not be decoded; manifest evidence unavailable",
                        path=name,
                        severity="high",
                    )
            elif name == "resources.arsc":
                extracted.arsc_bytes = data
            elif name.startswith("res/xml/") and name.lower().endswith(".xml"):
                if len(data) <= config.max_asset_string_bytes:
                    decoded = decode_axml(data)
                    extracted.xml_resources[name] = decoded or data
            else:
                # Skip signature files.
                if name.startswith("META-INF/") and (
                    name.endswith((".SF", ".RSA", ".DSA", ".EC", ".MF"))
                    or name == "META-INF/MANIFEST.MF"
                ):
                    continue
                # Skip plain res/ images/media with valid headers.
                if name.startswith("res/") and _media_header_matches(
                    data, Path(name).suffix
                ):
                    continue
                if name.startswith("lib/"):
                    extracted.libraries.append(
                        {"path": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                    )
                    self_inspect = True
                    if data.startswith(_ELF):
                        native_blobs.append((name, "lib", data))
                        inventory.append(
                            {
                                "path": name,
                                "kind": "elf",
                                "size": len(data),
                                "entropy": round(entropy(data[:65536]), 2),
                                "outcome": "native_elf",
                                "layers": name,
                            }
                        )
                else:
                    self_inspect = False
                    hint, reason, severity = _payload_hint(name, data, config)
                    entry = {
                        "path": name,
                        "size": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(),
                        "suspicious": hint,
                        "reason": reason,
                    }
                    extracted.assets.append(entry)
                    if (
                        config.scan_asset_strings
                        and name.startswith("assets/")
                        and len(data) <= config.max_asset_string_bytes
                        and b"\x00" not in data[:2048]
                    ):
                        extracted.text_assets[name] = data
                    if hint:
                        extracted.finding(
                            "possible_packed_payload",
                            f"{name}: {reason}",
                            path=name,
                            severity=severity,
                            size=len(data),
                        )
                        _record_payload_blob(
                            extracted,
                            name,
                            data,
                            entropy(data[:65536]),
                            "possible_packed_payload",
                            config,
                            reason=reason,
                        )
                    # FIX 2: an ELF under assets/ is a native shell, not a
                    # media file, and is marked as such.
                    if data.startswith(_ELF):
                        native_blobs.append((name, "asset", data))
                        extracted.finding(
                            "native_elf_in_assets",
                            f"{name}: ELF shared object stored under assets/",
                            path=name,
                            severity="medium",
                            size=len(data),
                        )
                        inventory.append(
                            {
                                "path": name,
                                "kind": "elf",
                                "size": len(data),
                                "entropy": round(entropy(data[:65536]), 2),
                                "outcome": "native_elf",
                                "layers": name,
                            }
                        )
                    elif not looks_packed(data):
                        # FIX 3: any large, high-entropy, unrecognised asset is
                        # an encrypted or unknown payload, whatever its name.
                        blob = encrypted_blob(name, data, config)
                        if blob:
                            extracted.finding(
                                "encrypted_payload",
                                (
                                    f"{name}: {blob['size']} bytes, entropy "
                                    f"{blob['entropy']:.2f} bits/byte, no recognised magic; "
                                    "the payload is encrypted or packed (not decrypted by this tool)"
                                ),
                                path=name,
                                severity="high",
                                **blob,
                            )
                            inventory.append(
                                {
                                    "path": name,
                                    "kind": "blob",
                                    "size": len(data),
                                    "entropy": blob["entropy"],
                                    "outcome": "encrypted_or_unknown",
                                    "layers": name,
                                }
                            )
                            _record_payload_blob(
                                extracted,
                                name,
                                data,
                                blob["entropy"],
                                "encrypted_or_unknown",
                                config,
                                reason="no recognised magic, high entropy",
                            )
                # CHANGE 3: peel nested ZIP/zlib payloads within limits.
                if self_inspect or looks_packed(data):
                    nested_report = inspect_payload(name, data, config)
                    extracted.nested_entries.extend(nested_report.entries)
                    inventory.extend(nested_report.payloads)
                    for nested_blob in nested_report.blobs:
                        _record_payload_blob(
                            extracted,
                            nested_blob["path"],
                            nested_blob["data"],
                            nested_blob["entropy"],
                            nested_blob["outcome"],
                            config,
                            layers=nested_blob.get("layers", ""),
                            reason=nested_blob.get("reason", ""),
                        )
                    for finding in nested_report.findings:
                        extracted.findings.append(finding)
                    for nested_dex in nested_report.dexes:
                        nested.append((nested_dex.name, nested_dex.data, nested_dex.source))
                    for native in nested_report.natives:
                        native_blobs.append((native.path, "nested", native.data))

    extracted.payload_inventory = inventory
    native_libraries, native_errors = scan_native(native_blobs, config)
    extracted.native_libraries = native_libraries
    for error in native_errors:
        extracted.finding(
            "native_parse_failed",
            f"{error['path']}: {error['error']}",
            path=error["path"],
            severity="low",
        )

    for name, data, source in nested:
        dex = DexInput(name=name, data=data, source=source)
        extracted.dex_files.append(dex)
        (dex_dir / dex.file_name).write_bytes(data)

    if flagged_names and extracted.entry_count:
        ratio = len(flagged_names) / extracted.entry_count
        if ratio > FAKE_ENCRYPTION_RATIO:
            extracted.flagged_entries = len(flagged_names)
            extracted.finding(
                "encryption_flags_prevalent",
                (
                    f"{len(flagged_names)} of {extracted.entry_count} ZIP entries "
                    f"({ratio:.1%}) set the encryption flag; this does not establish that all entries are recoverable or fake-encrypted"
                ),
                severity="medium",
                total_entries=extracted.entry_count,
                flagged_entries=len(flagged_names),
                flagged_ratio=round(ratio, 4),
                dex_entries=archive_dex_names,
            )

    extracted.dex_files.sort(key=lambda item: _dex_sort_key(item.name))
    if not extracted.dex_files:
        raise ScanError("archive contains no valid classes*.dex (nested inspection found none either)")
    if len(extracted.dex_files) > config.max_dex_files:
        extracted.finding(
            "dex_limit_exceeded",
            f"{len(extracted.dex_files)} dex files, analyzing the first {config.max_dex_files}",
            severity="medium",
        )
        extracted.dex_files[:] = extracted.dex_files[: config.max_dex_files]
    if len(extracted.dex_files) > 1:
        extracted.finding(
            "multidex",
            "multiple DEX files: " + ", ".join(dex.name for dex in extracted.dex_files),
        )
    write_extraction_report(extracted, outdir)
    return extracted


def load_extra_dex(paths: list[Path], extracted: Extracted, outdir: Path, config: Config) -> None:
    """Add analyst-supplied unpacked DEX files (CHANGE 8)."""
    if not paths:
        return
    dex_dir = outdir / "dex"
    dex_dir.mkdir(parents=True, exist_ok=True)
    for path in paths:
        if not path.is_file():
            raise ScanError(f"--extra-dex: no such file: {path}")
        data = path.read_bytes()
        valid, reason = validate_dex(data)
        if not valid:
            raise ScanError(f"--extra-dex {path.name}: not a valid DEX ({reason})")
        source = f"analyst-supplied:{path.name}"
        dex = DexInput(name=path.name, data=data, source=source)
        extracted.dex_files.append(dex)
        (dex_dir / dex.file_name).write_bytes(data)
        extracted.extra_dex.append(
            {
                "name": path.name,
                "source": source,
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data),
            }
        )
        extracted.finding(
            "analyst_supplied_dex",
            f"{path.name}: analyst-supplied unpacked DEX added to the analysis set",
            severity="info",
            sha256=hashlib.sha256(data).hexdigest(),
        )
    extracted.dex_files.sort(key=lambda item: _dex_sort_key(item.name))
    write_extraction_report(extracted, outdir)


def _report(extracted: Extracted) -> dict[str, Any]:
    return {
        "sample": extracted.sample.model_dump(),
        "entry_count": extracted.entry_count,
        "flagged_entries": extracted.flagged_entries,
        "entry_encryption_flags": extracted.entry_encryption_flags,
        "dex_files": [
            {
                "name": dex.name,
                "file": dex.file_name,
                "source": dex.source,
                "size": len(dex.data),
                "sha256": hashlib.sha256(dex.data).hexdigest(),
            }
            for dex in extracted.dex_files
        ],
        # Keyed by the unique DEX file actually written, so a base and a
        # payload both named ``classes.dex`` remain distinct.
        "dex_sources": {dex.file_name: dex.source for dex in extracted.dex_files},
        "extra_dex": extracted.extra_dex,
        "manifest_available": extracted.manifest_available,
        "xml_resources": sorted(extracted.xml_resources),
        "assets_count": len(extracted.assets),
        "nested_entries": extracted.nested_entries,
        "libraries": extracted.libraries,
        "native_libraries": [lib.to_json() for lib in extracted.native_libraries],
        "payload_inventory": extracted.payload_inventory,
        "findings": [finding.model_dump() for finding in extracted.findings],
    }


def _dump(payload: dict[str, Any]) -> str:
    import json

    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def write_extraction_report(extracted: Extracted, outdir: Path) -> None:
    """(Re)write ``extraction_report.json`` from the current sample metadata.

    Phase 1 writes it with the manifest fields null; phase 5 calls this again
    once the manifest has been parsed, so both reports agree.
    """
    extracted.report = _report(extracted)
    (outdir / "extraction_report.json").write_text(
        _dump(extracted.report), encoding="utf-8"
    )


def load_dex_only(dex_path: Path, outdir: Path, config: Config) -> Extracted:
    """DEX-only mode: one classes.dex, no manifest."""
    if not dex_path.is_file():
        raise ScanError(f"no such file: {dex_path}")
    data = dex_path.read_bytes()
    valid, reason = validate_dex(data)
    if not valid:
        raise ScanError(f"not a valid DEX file: {reason}")
    sha256, sha1, md5 = hashes(data)
    extracted = Extracted(
        sample=SampleInfo(
            path=str(dex_path),
            file_name=dex_path.name,
            size=len(data),
            sha256=sha256,
            sha1=sha1,
            md5=md5,
            mode="dex",
        )
    )
    dex_dir = outdir / "dex"
    dex_dir.mkdir(parents=True, exist_ok=True)
    name = "classes.dex"
    extracted.dex_files.append(DexInput(name=name, data=data, source="base"))
    (dex_dir / name).write_bytes(data)
    extracted.finding(
        "dex_only_mode",
        "DEX-only input: manifest-dependent techniques are not evaluated",
    )
    write_extraction_report(extracted, outdir)
    return extracted
