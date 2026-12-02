"""Native (ELF) scanning and packer fingerprint matching.

APK assets routinely hide a native loader next to the visible DEX.  This
module parses every ELF under ``lib/`` and ``assets/`` (including ELFs found
inside nested archives), extracts the dynamic symbol table and printable
strings, and matches them against ``registries/packer_fingerprints.json``.

``pyelftools`` is used when it is installed; the pure-Python fallback reads
the section headers and the symbol table directly.  Neither path executes a
single byte of the sample.  A parse failure is recorded, never raised.
"""
from __future__ import annotations

import io
import struct
from dataclasses import dataclass, field
from typing import Any, Iterable

from ..config import Config
from ..logging_util import get_logger

log = get_logger(__name__)

ELF_MAGIC = b"\x7fELF"

#: libc functions that are meaningful for a loader/stager even without a
#: full relocation analysis.
FLAGGED_IMPORTS = ("dlopen", "ptrace", "mmap", "mprotect", "fork")

_SHT_SYMTAB = 2
_SHT_DYNSYM = 11
_SYMBOL_TYPES = {1: "object", 2: "function", 10: "ifunc"}

_MACHINES = {
    3: "x86",
    8: "mips",
    20: "ppc",
    40: "arm",
    62: "x86_64",
    183: "aarch64",
    243: "riscv",
}


@dataclass
class NativeLibrary:
    path: str
    source: str = "lib"
    architecture: str = ""
    exported_symbols: list[str] = field(default_factory=list)
    imported_functions: list[str] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)
    jni_exports: list[str] = field(default_factory=list)
    error: str = ""

    @property
    def is_jni(self) -> bool:
        return bool(self.jni_exports)

    @property
    def flagged_imports(self) -> list[str]:
        lowered = {name.lower() for name in self.imported_functions}
        return [name for name in FLAGGED_IMPORTS if name in lowered]

    def to_json(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "source": self.source,
            "architecture": self.architecture,
            "exported_symbols": self.exported_symbols,
            "jni_exports": self.jni_exports,
            "imported_functions": self.imported_functions,
            "flagged_imports": self.flagged_imports,
            "flags": {
                "jni_exports": self.is_jni,
                "dlopen": "dlopen" in self.imported_functions,
                "ptrace": "ptrace" in self.imported_functions,
            },
            "error": self.error,
        }


@dataclass
class ElfSymbols:
    architecture: str
    exported: list[str] = field(default_factory=list)
    imported: list[str] = field(default_factory=list)


def _c_string(blob: bytes, offset: int, limit: int = 4096) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset, min(len(blob), offset + limit))
    if end < 0:
        end = min(len(blob), offset + limit)
    return blob[offset:end].decode("utf-8", "replace")


def _parse_with_pyelftools(data: bytes) -> ElfSymbols | None:
    try:  # pragma: no cover - optional dependency
        from elftools.elf.elffile import ELFFile
    except Exception:  # pragma: no cover
        return None
    try:  # pragma: no cover
        with ELFFile(io.BytesIO(data)) as elf:
            machine = elf.get_machine_arch()
            exported: list[str] = []
            imported: list[str] = []
            for section_name in (".dynsym", ".symtab"):
                section = elf.get_section_by_name(section_name)
                if section is None:
                    continue
                for symbol in section.iter_symbols():
                    name = symbol.name
                    if not name:
                        continue
                    if symbol["st_info"]["type"] not in ("STT_FUNC", "STT_OBJECT", "STT_GNU_IFUNC"):
                        continue
                    if symbol["st_shndx"] == "SHN_UNDEF":
                        if name not in imported:
                            imported.append(name)
                    elif name not in exported:
                        exported.append(name)
            return ElfSymbols(machine, exported, imported)
    except Exception as exc:  # pragma: no cover
        log.debug("pyelftools could not parse ELF: %s", exc)
        return None


def parse_elf(data: bytes) -> ElfSymbols:
    """Parse an ELF symbol table without external dependencies."""
    if not data.startswith(ELF_MAGIC) or len(data) < 0x34:
        raise ValueError("not an ELF file")
    elf_class = data[4]
    endian = "<" if data[5] == 1 else ">"
    if elf_class not in (1, 2):
        raise ValueError(f"unknown ELF class {elf_class}")
    machine = struct.unpack_from(endian + "H", data, 18)[0]
    architecture = _MACHINES.get(machine, f"machine_{machine}")

    if elf_class == 2:
        e_shoff = struct.unpack_from(endian + "Q", data, 0x28)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHH", data, 0x3A)
        sh_format = endian + "IIQQQQIIQQ"
    else:
        e_shoff = struct.unpack_from(endian + "I", data, 0x20)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHH", data, 0x2E)
        sh_format = endian + "IIIIIIIIII"
    sh_size = struct.calcsize(sh_format)
    if e_shentsize < sh_size or e_shoff + e_shnum * e_shentsize > len(data):
        raise ValueError("truncated or inconsistent section table")

    sections: list[dict[str, Any]] = []
    for index in range(e_shnum):
        offset = e_shoff + index * e_shentsize
        fields = struct.unpack_from(sh_format, data, offset)
        sections.append(
            {
                "name_off": fields[0],
                "type": fields[1],
                "offset": fields[4],
                "size": fields[5],
                "link": fields[6],
                "entsize": fields[9],
            }
        )

    exported: list[str] = []
    imported: list[str] = []
    for section in sections:
        if section["type"] not in (_SHT_DYNSYM, _SHT_SYMTAB):
            continue
        link = section["link"]
        if not (0 <= link < len(sections)):
            continue
        strtab = sections[link]
        names = data[strtab["offset"] : strtab["offset"] + strtab["size"]]
        entries = section["entsize"] or (24 if elf_class == 2 else 16)
        if not entries:
            continue
        count = section["size"] // entries
        for index in range(count):
            offset = section["offset"] + index * entries
            if offset + entries > len(data):
                break
            if elf_class == 2:
                st_name, st_info, _other, st_shndx = struct.unpack_from(
                    endian + "IBBH", data, offset
                )
            else:
                st_name = struct.unpack_from(endian + "I", data, offset)[0]
                st_info, _other, st_shndx = struct.unpack_from(
                    endian + "BBH", data, offset + 12
                )
            if (st_info & 0xF) not in _SYMBOL_TYPES:
                continue
            name = _c_string(names, st_name)
            if not name:
                continue
            if st_shndx == 0:
                if name not in imported:
                    imported.append(name)
            elif name not in exported:
                exported.append(name)
    return ElfSymbols(architecture, exported, imported)


def _printable_strings(data: bytes, config: Config) -> list[str]:
    """Deduplicated runs of printable ASCII of at least six characters."""
    sample = data[: config.max_native_string_bytes]
    strings: list[str] = []
    seen: set[str] = set()
    current = bytearray()
    for byte in sample:
        if 0x20 <= byte < 0x7F:
            current.append(byte)
            continue
        if len(current) >= 6:
            value = current.decode("ascii", "replace")[: config.max_native_string_length]
            if value not in seen:
                seen.add(value)
                strings.append(value)
                if len(strings) >= config.max_native_strings:
                    return strings
        current.clear()
    if len(current) >= 6:
        value = current.decode("ascii", "replace")[: config.max_native_string_length]
        if value not in seen:
            strings.append(value)
    return strings[: config.max_native_strings]


def scan_elf(path: str, source: str, data: bytes, config: Config) -> NativeLibrary:
    """Parse one ELF; on failure return a library entry carrying the error."""
    symbols: ElfSymbols | None = None
    parsed_with = "fallback"
    if not data.startswith(ELF_MAGIC):
        return NativeLibrary(path=path, source=source, error="not an ELF file")
    symbols = _parse_with_pyelftools(data)
    if symbols is not None:
        parsed_with = "pyelftools"
    else:
        try:
            symbols = parse_elf(data)
        except (ValueError, struct.error) as exc:
            log.warning("native parse failed for %s: %s", path, exc)
            return NativeLibrary(path=path, source=source, error=str(exc))
    exports = list(dict.fromkeys(symbols.exported))
    jni = [name for name in exports if name.startswith("Java_") or name == "JNI_OnLoad"]
    log.debug("parsed %s with %s (%s)", path, parsed_with, symbols.architecture)
    return NativeLibrary(
        path=path,
        source=source,
        architecture=symbols.architecture,
        exported_symbols=exports,
        imported_functions=list(dict.fromkeys(symbols.imported)),
        strings=_printable_strings(data, config),
        jni_exports=jni,
    )


def scan_native(
    blobs: Iterable[tuple[str, str, bytes]], config: Config
) -> tuple[list[NativeLibrary], list[dict[str, str]]]:
    """Parse every ELF in ``blobs``; return libraries and parse errors."""
    libraries: list[NativeLibrary] = []
    errors: list[dict[str, str]] = []
    for path, source, data in blobs:
        if len(libraries) >= config.max_native_files:
            errors.append({"path": path, "error": "native file limit reached"})
            break
        if not data.startswith(ELF_MAGIC):
            continue
        library = scan_elf(path, source, data, config)
        if library.error:
            errors.append({"path": path, "error": library.error})
            continue
        libraries.append(library)
    log.info("native scan: %d ELF file(s), %d parse error(s)", len(libraries), len(errors))
    return libraries, errors


# ---------------------------------------------------------------------------
# Packer fingerprints
# ---------------------------------------------------------------------------

_EVIDENCE_KEYS = (
    "string_any_of",
    "symbol_any_of",
    "asset_name_any_of",
    "asset_extension_any_of",
    "jni_prefix_any_of",
)
_EVIDENCE_KIND = {
    "string_any_of": "string",
    "symbol_any_of": "symbol",
    "asset_name_any_of": "asset_name",
    "asset_extension_any_of": "asset_extension",
    "jni_prefix_any_of": "jni_prefix",
}


def find_packers(
    libraries: Iterable[NativeLibrary],
    asset_paths: Iterable[str],
    fingerprints: Iterable[dict[str, Any]],
    max_evidence: int = 25,
) -> list[dict[str, Any]]:
    """Match native symbols, strings and asset names against the registry."""
    libraries = list(libraries)
    asset_paths = [path.replace("\\", "/") for path in asset_paths]
    findings: list[dict[str, Any]] = []
    for fingerprint in fingerprints:
        packer_id = str(fingerprint.get("packer_id") or "")
        if not packer_id:
            continue
        evidence: list[dict[str, str]] = []
        kinds: set[str] = set()

        def add(kind: str, value: str, path: str) -> None:
            if len(evidence) >= max_evidence:
                return
            item = {"kind": kind, "value": value, "path": path}
            if item in evidence:
                return
            evidence.append(item)
            kinds.add(kind)

        for key in _EVIDENCE_KEYS:
            needles = [str(value) for value in fingerprint.get(key) or [] if value]
            if not needles:
                continue
            kind = _EVIDENCE_KIND[key]
            for needle in needles:
                lowered = needle.lower()
                if key in ("string_any_of", "symbol_any_of", "jni_prefix_any_of"):
                    for library in libraries:
                        if key == "string_any_of":
                            haystacks = library.strings
                            match = any(lowered in value.lower() for value in haystacks)
                        else:
                            haystacks = (
                                library.jni_exports
                                if key == "jni_prefix_any_of"
                                else [*library.exported_symbols, *library.imported_functions]
                            )
                            match = (
                                any(value.lower().startswith(lowered) for value in haystacks)
                                if key == "jni_prefix_any_of"
                                else any(lowered in value.lower() for value in haystacks)
                            )
                        if match:
                            add(kind, needle, library.path)
                            break
                else:
                    for path in asset_paths:
                        name = path.rsplit("/", 1)[-1].lower()
                        if key == "asset_extension_any_of":
                            match = path.lower().endswith(lowered)
                        else:
                            match = lowered in name
                        if match:
                            add(kind, needle, path)
                            break
        if not evidence:
            continue
        findings.append(
            {
                "packer_id": packer_id,
                "name": str(fingerprint.get("name") or packer_id),
                "evidence": evidence,
                "confidence": "high" if len(kinds) >= 2 else "low",
            }
        )
    return findings
