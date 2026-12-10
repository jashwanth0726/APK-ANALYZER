"""Instruction trace for the dropper locator (FIX 6).

Kept in ``p2_disasm`` (not in ``p7_args.droppers``) so the disassembler can
import it without pulling in the phase-4/7 packages and creating a cycle.  The
trace is a bounded, ordered list of the instructions relevant to a dropper:
asset/file access, cipher or XOR use, writes, installer-session steps and
self-component changes, plus the string and integer constants seen in the
current method (needed to resolve the asset name and the key *length*).

Nothing is serialised from here directly and no sample code is executed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..models import Location

_MAX_STRING_LENGTH = 512

_ASSET_OPEN_MEMBERS = {
    "open",
    "openFd",
    "openNonAsset",
    "openNonAssetFd",
    "openXmlAsset",
    "openRawResource",
    "openRawResourceFd",
    "getResourceAsStream",
}

_FILE_READ_CLASSES = {
    "Ljava/io/FileInputStream;",
    "Ljava/io/FileReader;",
    "Ljava/io/RandomAccessFile;",
    "Ljava/io/BufferedInputStream;",
}

_FILE_WRITE_CLASSES = {
    "Ljava/io/FileOutputStream;",
    "Ljava/io/FileWriter;",
    "Ljava/io/OutputStreamWriter;",
    "Ljava/io/BufferedOutputStream;",
    "Ljava/io/DataOutputStream;",
}

_INSTALLER_STEPS = ("createSession", "openSession", "openWrite", "commit", "abandon")

_CIPHER_TEXT = ("aes", "des", "rsa", "chacha", "blowfish", "rc4", "rc2")


@dataclass
class TraceEvent:
    kind: str
    class_name: str
    method: str
    smali_file: str
    line: int
    source: str = "base"
    detail: dict[str, Any] = field(default_factory=dict)


class BehaviorTracer:
    """Collects behaviour-relevant instructions during disassembly."""

    def __init__(self) -> None:
        self.events: list[TraceEvent] = []
        self._method: tuple[str, str, str, str] | None = None
        self._strings: list[str] = []
        self._literals: list[int] = []

    def observe(
        self, insn: Any, location: Location, owner: str, method_name: str
    ) -> None:
        key = (
            location.source or "base",
            owner,
            method_name,
            location.descriptor,
        )
        if key != self._method:
            self._method = key
            self._strings = []
            self._literals = []
        literal = getattr(insn, "literal", None)
        if isinstance(literal, (list, tuple)):
            # Androguard's ``get_literals()`` may return a list.
            literal = next(
                (value for value in literal if isinstance(value, int)), None
            )
        line = location.line
        smali_file = location.smali_file
        source = location.source if location.source not in ("", "dex") else "base"

        def record(kind: str, **detail: Any) -> None:
            self.events.append(
                TraceEvent(
                    kind=kind,
                    class_name=owner,
                    method=method_name,
                    smali_file=smali_file,
                    line=line,
                    source=source,
                    detail=detail,
                )
            )

        if getattr(insn, "kind", None) == "string" and isinstance(literal, str):
            if 0 < len(literal) <= _MAX_STRING_LENGTH:
                self._strings.append(literal)
                record("string", value=literal)
            return
        if isinstance(literal, int) and not isinstance(literal, bool):
            self._literals.append(literal)
        name = str(getattr(insn, "name", "") or "")
        descriptor = str(getattr(insn, "class_descriptor", "") or "")
        member = str(getattr(insn, "member_name", "") or "")

        if name.startswith("xor-int"):
            record("xor")
            return
        if (
            descriptor.startswith("Landroid/content/res/AssetManager;")
            and member in _ASSET_OPEN_MEMBERS
        ):
            record("asset_open", target=self._last_string())
            return
        if member in ("openRawResource", "openRawResourceFd", "getResourceAsStream"):
            record("asset_open", target=self._last_string())
            return
        if descriptor in _FILE_READ_CLASSES or (
            descriptor == "Ljava/nio/file/Files;"
            and member in ("readAllBytes", "newInputStream", "lines", "readString")
        ):
            record("file_read", target=self._last_string())
            return
        if descriptor in _FILE_WRITE_CLASSES or (
            descriptor == "Ljava/nio/file/Files;"
            and member in ("write", "writeString", "newOutputStream")
        ):
            record("file_write", target=self._last_string())
            return
        if descriptor == "Ljava/io/File;" and member == "createTempFile":
            record("file_write", target=self._last_string(), temporary=True)
            return
        if descriptor == "Ljava/io/OutputStream;" and member in ("write", "writeBytes"):
            record("file_write", target=self._last_string())
            return
        if descriptor == "Ljavax/crypto/Cipher;" and member == "getInstance":
            record("cipher", algorithm=self._cipher_algorithm())
            return
        if descriptor in (
            "Ljavax/crypto/spec/SecretKeySpec;",
            "Ljavax/crypto/spec/IvParameterSpec;",
            "Ljavax/crypto/spec/PBEKeySpec;",
        ):
            record("key_material", source="key_spec")
            return
        if descriptor == "Ljava/security/MessageDigest;" and member == "digest":
            record("key_material", source="digest")
            return
        if descriptor == "Ljava/lang/String;" and member == "getBytes":
            record("key_material", source="bytes")
            return
        if (
            descriptor.startswith("Landroid/content/pm/PackageInstaller")
            and member in _INSTALLER_STEPS
        ):
            record("installer", step=member)
            return
        if (
            descriptor == "Landroid/content/pm/PackageManager;"
            and member == "setComponentEnabledSetting"
        ):
            record(
                "component_enable",
                state=self._last_literal(),
                target=self._last_string(),
            )

    def _last_string(self) -> str:
        return self._strings[-1] if self._strings else ""

    def _last_literal(self) -> int | None:
        return self._literals[-1] if self._literals else None

    def _cipher_algorithm(self) -> str:
        for value in reversed(self._strings):
            lowered = value.lower()
            if "/" in value or any(token in lowered for token in _CIPHER_TEXT):
                return value
        return ""
