"""Phase 1: read an APK without trusting a single byte of it.

Nothing is executed.  Zip entries are read with size and ratio limits, a
"fake" encryption flag is cleared in memory and its payload validated, and
every failure is recorded instead of raised.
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
from ..config import EXEMPT_MEDIA_FORMATS, Config
from ..logging_util import get_logger
from ..models import ExtractionFinding, SampleInfo

log = get_logger(__name__)

_DEX_NAME = re.compile(r"^classes(\d*)\.dex$")
_DEX_HEADER_SIZE = 0x70
_ELF = b"\x7fELF"
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06")
_PAYLOAD_DIRS = ("assets/", "res/raw/")
_PAYLOAD_EXT = {".so", ".dex", ".jar", ".apk", ".zip", ".bin", ".dat", ".img"}


class ScanError(RuntimeError):
    """The input cannot be analyzed at all (not a ZIP, unreadable, ...)."""


@dataclass
class Extracted:
    sample: SampleInfo
    dex_files: list[tuple[str, bytes]] = field(default_factory=list)
    manifest_bytes: bytes | None = None
    manifest_xml: bytes | None = None
    xml_resources: dict[str, bytes] = field(default_factory=dict)
    assets: list[dict[str, Any]] = field(default_factory=list)
    text_assets: dict[str, bytes] = field(default_factory=dict)
    libraries: list[dict[str, Any]] = field(default_factory=list)
    findings: list[ExtractionFinding] = field(default_factory=list)
    entry_count: int = 0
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
    """Read an entry, clearing a fake encryption flag in memory if present."""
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


def _payload_hint(name: str, data: bytes, config: Config) -> tuple[bool, str, str]:
    """Return ``(suspicious, reason, severity)`` for one payload entry."""
    lowered = name.lower()
    suffix = Path(lowered).suffix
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


def extract_apk(apk_path: Path, outdir: Path, config: Config) -> Extracted:
    if not apk_path.is_file():
        raise ScanError(f"no such file: {apk_path}")
    raw = apk_path.read_bytes()
    sha256, sha1, md5 = hashes(raw)
    extracted = Extracted(
        sample=SampleInfo(
            path=str(apk_path),
            file_name=apk_path.name,
            size=len(raw),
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
        for info in infos:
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
            if info.compress_size and info.file_size / max(info.compress_size, 1) > config.max_compression_ratio:
                extracted.finding(
                    "compression_ratio_exceeded",
                    f"{name}: {info.file_size / max(info.compress_size, 1):.0f}x ratio",
                    path=name,
                    severity="medium",
                )
                continue
            encrypted = bool(info.flag_bits & 0x1)
            try:
                data = _read_entry(zf, info, config)
            except (RuntimeError, zlib.error, zipfile.BadZipFile, ScanError, OSError) as exc:
                extracted.finding(
                    "extraction_failed", f"{name}: {exc}", path=name, severity="medium"
                )
                continue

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
                extracted.dex_files.append((name, data))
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
            elif name.startswith("res/xml/") and name.lower().endswith(".xml"):
                if len(data) <= config.max_asset_string_bytes:
                    decoded = decode_axml(data)
                    extracted.xml_resources[name] = decoded or data
            elif name.startswith("lib/"):
                extracted.libraries.append(
                    {"path": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                )
            elif name.startswith(_PAYLOAD_DIRS) or name.startswith("assets/"):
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

    extracted.dex_files.sort(key=lambda item: _dex_sort_key(item[0]))
    if not extracted.dex_files:
        raise ScanError("archive contains no valid classes*.dex")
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
            "multiple DEX files: " + ", ".join(name for name, _ in extracted.dex_files),
        )
    write_extraction_report(extracted, outdir)
    return extracted


def _report(extracted: Extracted) -> dict[str, Any]:
    return {
        "sample": extracted.sample.model_dump(),
        "entry_count": extracted.entry_count,
        "dex_files": [
            {"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            for name, data in extracted.dex_files
        ],
        "manifest_available": extracted.manifest_available,
        "xml_resources": sorted(extracted.xml_resources),
        "assets_count": len(extracted.assets),
        "libraries": extracted.libraries,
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
    extracted.dex_files.append((name, data))
    (dex_dir / name).write_bytes(data)
    extracted.finding(
        "dex_only_mode",
        "DEX-only input: manifest-dependent techniques are not evaluated",
    )
    write_extraction_report(extracted, outdir)
    return extracted
