"""Bounded inspection of packed payloads found inside an APK.

The analyzer never executes or decrypts anything.  This module peels nested
ZIP/APK containers and zlib streams (including stored-block and truncated
streams) only far enough to recognise a DEX payload, an ELF file or an opaque
high-entropy blob.  All limits come from :class:`~apkscan.config.Config`.
"""
from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import lzma
import re
import tarfile
import zipfile
import zlib
from dataclasses import dataclass, field
from typing import Any

from ..config import Config
from ..logging_util import get_logger
from ..models import ExtractionFinding
from .extract import entropy, markup_kind, media_kind, validate_dex

log = get_logger(__name__)

_DEX_NAME = re.compile(r"^classes(\d*)\.dex$", re.IGNORECASE)
_ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06")
_ZLIB_HEADERS = (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda")
_GZIP_MAGIC = b"\x1f\x8b"
_BZIP2_MAGIC = b"BZh"
_XZ_MAGIC = b"\xfd7zXZ\x00"
_SEVEN_ZIP_MAGIC = b"\x37\x7a\xbc\xaf\x27\x1c"
_ODEX_MAGIC = b"dey\n"
_VDEX_MAGIC = b"vdex"
_ENCRYPTED_ENTROPY = 7.9


@dataclass
class NestedDex:
    """A valid DEX found inside a nested container."""

    name: str
    data: bytes
    source: str


@dataclass
class NestedNative:
    """An ELF found inside a nested container."""

    name: str
    path: str
    data: bytes


@dataclass
class NestedBudget:
    remaining_bytes: int
    remaining_entries: int


@dataclass
class NestedReport:
    dexes: list[NestedDex] = field(default_factory=list)
    natives: list[NestedNative] = field(default_factory=list)
    findings: list[ExtractionFinding] = field(default_factory=list)
    entries: list[dict[str, Any]] = field(default_factory=list)
    #: One row per payload candidate for the report's payload inventory.
    payloads: list[dict[str, Any]] = field(default_factory=list)
    #: Encrypted or unknown blobs the payload viewer needs the bytes for.
    blobs: list[dict[str, Any]] = field(default_factory=list)

    def blob(
        self,
        path: str,
        data: bytes,
        score: float,
        outcome: str,
        layers: str = "",
        reason: str = "",
    ) -> None:
        if any(row["path"] == path for row in self.blobs):
            return
        self.blobs.append(
            {
                "path": path,
                "layers": layers or path,
                "size": len(data),
                "entropy": round(score, 2),
                "outcome": outcome,
                "reason": reason,
                "data": data,
            }
        )

    def payload(
        self, path: str, kind: str, size: int, score: float, outcome: str
    ) -> None:
        self.payloads.append(
            {
                "path": path,
                "kind": kind,
                "size": size,
                "entropy": round(score, 2),
                "outcome": outcome,
                "layers": path,
            }
        )

    def finding(
        self, code: str, message: str, path: str = "", severity: str = "info", **detail: Any
    ) -> None:
        self.findings.append(
            ExtractionFinding(
                code=code, message=message, path=path, severity=severity, detail=detail
            )
        )


def is_zip(data: bytes) -> bool:
    return data.startswith(_ZIP_MAGIC)


def is_zlib(data: bytes) -> bool:
    return len(data) >= 2 and data[:2] in _ZLIB_HEADERS


def is_gzip(data: bytes) -> bool:
    return data.startswith(_GZIP_MAGIC)

def is_bzip2(data: bytes) -> bool:
    return data.startswith(_BZIP2_MAGIC)

def is_xz(data: bytes) -> bool:
    return data.startswith(_XZ_MAGIC)

def is_seven_zip(data: bytes) -> bool:
    return data.startswith(_SEVEN_ZIP_MAGIC)

def is_tar(data: bytes) -> bool:
    if len(data) < 512:
        return False
    if data[257:262] == b"ustar":
        return True
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:")
        tf.close()
        return True
    except (tarfile.TarError, OSError, EOFError):
        return False

def is_odex(data: bytes) -> bool:
    return data.startswith(_ODEX_MAGIC)

def is_vdex(data: bytes) -> bool:
    return data.startswith(_VDEX_MAGIC)

def looks_packed(data: bytes) -> bool:
    """True when a payload is worth inspecting recursively."""
    return (
        is_zip(data)
        or is_zlib(data)
        or is_gzip(data)
        or is_bzip2(data)
        or is_xz(data)
        or is_tar(data)
        or is_seven_zip(data)
        or data[:4] == b"dex\n"
        or data.startswith(b"\x7fELF")
        or is_odex(data)
        or is_vdex(data)
    )


def _kind(data: bytes) -> str:
    if is_zip(data):
        return "zip"
    if is_gzip(data):
        return "gzip"
    if is_bzip2(data):
        return "bzip2"
    if is_xz(data):
        return "xz"
    if is_tar(data):
        return "tar"
    if is_zlib(data):
        return "zlib"
    if data[:4] == b"dex\n":
        return "dex"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if is_seven_zip(data):
        return "7z"
    if is_odex(data):
        return "odex"
    if is_vdex(data):
        return "vdex"
    return "unknown"


def _read_zip_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    if info.flag_bits & 0x1:
        info.flag_bits &= ~0x1
    with zf.open(info) as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise RuntimeError("nested entry exceeds output budget")
    return data


def _decompress_zlib(data: bytes, limit: int) -> tuple[bytes, bool]:
    """Decompress a zlib stream; tolerate stored blocks and truncation."""
    try:
        decompressor = zlib.decompressobj()
        if limit <= 0:
            return b"", False
        out = decompressor.decompress(data, limit)
        # max_length is a hard output limit; flush() is not. Do not flush an
        # incomplete stream past the budget.
        return out, decompressor.eof and not decompressor.unconsumed_tail
    except zlib.error as exc:
        log.debug("zlib payload failed: %s", exc)
        return b"", False


def inspect_payload(
    path: str,
    data: bytes,
    config: Config,
    depth: int = 0,
    budget: NestedBudget | None = None,
    report: NestedReport | None = None,
) -> NestedReport:
    """Inspect one payload recursively, appending to ``report``."""
    report = report if report is not None else NestedReport()
    budget = budget if budget is not None else NestedBudget(
        remaining_bytes=config.nested_max_unpacked_bytes,
        remaining_entries=config.nested_max_entries,
    )
    if depth > config.nested_max_depth:
        report.finding(
            "nested_depth_exceeded",
            f"{path}: nesting deeper than {config.nested_max_depth} levels was not inspected",
            path=path,
            severity="medium",
            depth=depth,
        )
        return report

    kind = _kind(data)
    if kind == "zip":
        _inspect_zip(path, data, config, depth, budget, report)
    elif kind in ("gzip", "bzip2", "xz"):
        _inspect_single_stream(path, data, config, depth, budget, report, kind)
    elif kind == "zlib":
        _inspect_zlib(path, data, config, depth, budget, report)
    elif kind == "tar":
        _inspect_tar(path, data, config, depth, budget, report)
    elif kind == "dex":
        _inspect_dex_candidate(path, path, data, report)
    elif kind == "7z":
        score = entropy(data[:65536])
        report.finding(
            "container_not_unpacked",
            f"{path}: 7z container not unpacked",
            path=path,
            severity="medium",
        )
        report.payload(path, "7z", len(data), score, "not_unpacked")
    elif kind in ("odex", "vdex"):
        score = entropy(data[:65536])
        report.entries.append({"path": path, "kind": kind, "size": len(data), "entropy": round(score, 2)})
        report.payload(path, kind, len(data), score, "recorded")
    elif kind == "elf":
        # A top-level ELF gets its inventory row from the extractor, which also
        # hands the bytes to the native scanner; avoid a duplicate row.
        report.entries.append(
            {
                "path": path,
                "kind": kind,
                "size": len(data),
                "entropy": round(entropy(data[:65536]), 2),
            }
        )
    else:
        score = entropy(data[:65536])
        # A valid image/audio/video/font header makes the entry media, not an
        # encrypted blob, whatever its name or entropy.
        media = media_kind(data)
        markup = markup_kind(data)
        if media:
            kind = "media"
        elif markup:
            kind = markup
        outcome = "unpacked_other"
        if not media and not markup and score >= _ENCRYPTED_ENTROPY:
            outcome = "encrypted_or_unknown"
        report.entries.append(
            {
                "path": path,
                "kind": kind,
                "size": len(data),
                "entropy": round(score, 2),
            }
        )
        report.payload(path, kind, len(data), score, outcome)
        if outcome == "encrypted_or_unknown":
            report.blob(path, data, score, outcome, path)
    return report


def _inspect_zip(
    path: str,
    data: bytes,
    config: Config,
    depth: int,
    budget: NestedBudget,
    report: NestedReport,
) -> None:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError) as exc:
        report.finding(
            "nested_extraction_failed",
            f"{path}: nested ZIP could not be opened: {exc}",
            path=path,
            severity="medium",
        )
        report.payload(path, "zip", len(data), entropy(data[:65536]), "failed")
        return
    report.payload(path, "zip", len(data), entropy(data[:65536]), "unpacked_other")
    with archive:
        try:
            infos = archive.infolist()
        except (zipfile.BadZipFile, OSError) as exc:
            report.finding(
                "nested_extraction_failed",
                f"{path}: nested ZIP directory failed: {exc}",
                path=path,
                severity="medium",
            )
            return
        for info in infos:
            name = info.filename.replace("\\", "/")
            if info.is_dir() or not name:
                continue
            if budget.remaining_entries <= 0:
                report.finding(
                    "nested_entry_limit",
                    f"{path}: nested entry limit ({config.nested_max_entries}) reached",
                    path=path,
                    severity="medium",
                )
                return
            budget.remaining_entries -= 1
            inner_path = f"{path}!{name}"
            ratio = info.file_size / max(info.compress_size, 1)
            if ratio > config.nested_max_compression_ratio:
                report.finding(
                    "nested_compression_ratio_exceeded",
                    f"{inner_path}: {ratio:.0f}x compression ratio, skipped",
                    path=inner_path,
                    severity="medium",
                    ratio=round(ratio, 2),
                )
                continue
            if info.file_size > budget.remaining_bytes:
                report.finding(
                    "nested_size_limit",
                    f"{inner_path}: nested payload exceeds the remaining unpacked-byte budget",
                    path=inner_path,
                    severity="medium",
                )
                continue
            try:
                inner = _read_zip_entry(archive, info, min(budget.remaining_bytes, config.max_uncompressed_bytes))
            except (RuntimeError, zlib.error, zipfile.BadZipFile, OSError) as exc:
                report.finding(
                    "nested_extraction_failed",
                    f"{inner_path}: could not read nested entry: {exc}",
                    path=inner_path,
                    severity="medium",
                )
                continue
            budget.remaining_bytes -= len(inner)
            _inspect_inner(inner_path, name, inner, config, depth, budget, report)


def _inspect_single_stream(
    path: str,
    data: bytes,
    config: Config,
    depth: int,
    budget: NestedBudget,
    report: NestedReport,
    kind: str,
) -> None:
    try:
        if kind == "gzip":
            payload = gzip.decompress(data)
        elif kind == "bzip2":
            payload = bz2.decompress(data)
        elif kind == "xz":
            payload = lzma.decompress(data)
        else:
            payload = b""
    except (OSError, EOFError, lzma.LZMAError) as exc:
        report.finding(
            "nested_decompress_failed",
            f"{path}: {kind} stream could not be decompressed: {exc}",
            path=path,
            severity="low",
        )
        score = entropy(data[:65536])
        report.payload(path, kind, len(data), score, "failed")
        return
    if not payload:
        score = entropy(data[:65536])
        report.payload(path, kind, len(data), score, "failed")
        return
    score = entropy(data[:65536])
    report.payload(path, kind, len(data), score, "unpacked_other")
    if len(payload) > budget.remaining_bytes:
        report.finding(
            "nested_size_limit",
            f"{path}: nested payload exceeds the remaining unpacked-byte budget",
            path=path,
            severity="medium",
        )
        return
    budget.remaining_bytes -= len(payload)
    _inspect_inner(f"{path}#inflated", path.rsplit("!", 1)[-1], payload, config, depth, budget, report)


def _inspect_tar(
    path: str,
    data: bytes,
    config: Config,
    depth: int,
    budget: NestedBudget,
    report: NestedReport,
) -> None:
    try:
        archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:")
    except (tarfile.TarError, OSError, EOFError) as exc:
        report.finding(
            "nested_extraction_failed",
            f"{path}: tar could not be opened: {exc}",
            path=path,
            severity="medium",
        )
        score = entropy(data[:65536])
        report.payload(path, "tar", len(data), score, "failed")
        return
    score = entropy(data[:65536])
    report.payload(path, "tar", len(data), score, "unpacked_other")
    with archive:
        try:
            members = archive.getmembers()
        except (tarfile.TarError, OSError) as exc:
            report.finding(
                "nested_extraction_failed",
                f"{path}: tar directory failed: {exc}",
                path=path,
                severity="medium",
            )
            return
        for member in members:
            if not member.isfile():
                continue
            if budget.remaining_entries <= 0:
                report.finding(
                    "nested_entry_limit",
                    f"{path}: nested entry limit ({config.nested_max_entries}) reached",
                    path=path,
                    severity="medium",
                )
                return
            budget.remaining_entries -= 1
            inner_path = f"{path}!{member.name}"
            if member.size > budget.remaining_bytes:
                report.finding(
                    "nested_size_limit",
                    f"{inner_path}: nested payload exceeds the remaining unpacked-byte budget",
                    path=inner_path,
                    severity="medium",
                )
                continue
            try:
                extracted_file = archive.extractfile(member)
                inner = extracted_file.read(min(budget.remaining_bytes, config.max_uncompressed_bytes)) if extracted_file else b""
            except (OSError, tarfile.TarError) as exc:
                report.finding(
                    "nested_extraction_failed",
                    f"{inner_path}: could not read nested entry: {exc}",
                    path=inner_path,
                    severity="medium",
                )
                continue
            budget.remaining_bytes -= len(inner)
            _inspect_inner(inner_path, member.name, inner, config, depth, budget, report)


def _inspect_zlib(
    path: str,
    data: bytes,
    config: Config,
    depth: int,
    budget: NestedBudget,
    report: NestedReport,
) -> None:
    limit = min(config.max_uncompressed_bytes, budget.remaining_bytes)
    payload, complete = _decompress_zlib(data, limit)
    if not payload:
        report.finding(
            "nested_decompress_failed",
            f"{path}: zlib stream could not be decompressed",
            path=path,
            severity="low",
        )
        report.payload(path, "zlib", len(data), entropy(data[:65536]), "failed")
        return
    report.payload(path, "zlib", len(data), entropy(data[:65536]), "unpacked_other")
    if not complete:
        report.finding(
            "nested_truncated_stream",
            f"{path}: zlib stream ended before its check value; inspected the partial output",
            path=path,
            severity="low",
            decompressed=len(payload),
        )
    budget.remaining_bytes -= len(payload)
    _inspect_inner(f"{path}#inflated", path.rsplit("!", 1)[-1], payload, config, depth, budget, report)


def _inspect_inner(
    inner_path: str,
    name: str,
    data: bytes,
    config: Config,
    depth: int,
    budget: NestedBudget,
    report: NestedReport,
) -> None:
    kind = _kind(data)
    score = entropy(data[:65536])
    # Magic decides, never the name or extension: an extension-less launcher
    # icon with a PNG header is media, and a resource document is not a blob.
    media = media_kind(data)
    markup = markup_kind(data)
    if media:
        kind = "media"
    elif markup:
        kind = markup
    report.entries.append(
        {
            "path": inner_path,
            "kind": kind,
            "size": len(data),
            "entropy": round(score, 2),
        }
    )
    if media or markup:
        report.payload(inner_path, kind, len(data), score, "unpacked_other")
        return
    is_dex_name = bool(name and _DEX_NAME.match(name))
    if kind == "dex":
        if validate_dex(data)[0]:
            _inspect_dex_candidate(name or inner_path, inner_path, data, report)
            return
        if is_dex_name:
            _encrypted_payload(inner_path, data, report)
        else:
            report.payload(inner_path, kind, len(data), score, "failed")
        return
    if is_dex_name and score >= _ENCRYPTED_ENTROPY:
        _encrypted_payload(inner_path, data, report, score)
        return
    if kind == "elf":
        report.natives.append(NestedNative(name=name, path=inner_path, data=data))
        report.payload(inner_path, kind, len(data), score, "native_elf")
        return
    if kind in ("zip", "gzip", "bzip2", "xz", "zlib", "tar"):
        if depth < config.nested_max_depth:
            inspect_payload(inner_path, data, config, depth + 1, budget, report)
            return
        else:
            report.finding(
                "nested_depth_exceeded",
                f"{inner_path}: nesting deeper than {config.nested_max_depth} levels was not inspected",
                path=inner_path,
                severity="medium",
                depth=depth + 1,
            )
            report.payload(inner_path, kind, len(data), score, "failed")
            return
    outcome = "encrypted_or_unknown" if score >= _ENCRYPTED_ENTROPY else "unpacked_other"
    report.payload(inner_path, kind, len(data), score, outcome)
    if outcome == "encrypted_or_unknown":
        report.blob(inner_path, data, score, outcome, inner_path)


def _encrypted_payload(
    path: str, data: bytes, report: NestedReport, score: float | None = None
) -> None:
    entropy_value = entropy(data[:65536]) if score is None else score
    report.finding(
        "encrypted_payload",
        (
            f"{path}: named like a DEX but invalid, entropy {entropy_value:.2f} "
            "bits/byte; the payload is encrypted or packed (not decrypted by this tool)"
        ),
        path=path,
        severity="high",
        size=len(data),
        entropy=round(entropy_value, 2),
        first_16_bytes=data[:16].hex(),
        reason="invalid dex name with high entropy",
    )
    report.payload(path, "blob", len(data), entropy_value, "encrypted_or_unknown")
    report.blob(
        path,
        data,
        entropy_value,
        "encrypted_or_unknown",
        path,
        "named like a DEX but invalid, high entropy",
    )


def _inspect_dex_candidate(name: str, path: str, data: bytes, report: NestedReport) -> None:
    valid, reason = validate_dex(data)
    if not valid:
        report.finding(
            "nested_invalid_dex",
            f"{path}: DEX-like payload is not a valid DEX ({reason})",
            path=path,
            severity="medium",
            reason=reason,
        )
        report.payload(path, "dex", len(data), entropy(data[:65536]), "failed")
        return
    report.payload(
        path, "dex", len(data), entropy(data[:65536]), "unpacked_valid_dex"
    )
    report.dexes.append(
        NestedDex(
            name=name,
            data=data,
            source=path,
        )
    )


def nested_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
