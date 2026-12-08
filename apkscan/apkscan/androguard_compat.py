"""The only module that imports Androguard.

Everything here is written against introspected attributes: if a newer
Androguard renames a field we degrade to parsing ``get_output()`` instead of
crashing the whole run.  Keeping this in one module means a version bump has a
single place to touch.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator

from .logging_util import get_logger

log = get_logger(__name__)

_REF_RE = re.compile(
    r"(?P<cls>L[^;\s]+;)?->(?P<member>[^\s(]+)(?P<proto>\([^)]*\)\S+)?"
)
_FIELD_RE = re.compile(r"(?P<cls>L[^;\s]+;)?->(?P<member>[^\s:]+):(?P<type>\S+)")


class CompatError(RuntimeError):
    """Androguard is missing or a required API disappeared."""


@dataclass(slots=True)
class ResolvedInstruction:
    """A Dalvik instruction with typed operands where available."""

    opcode: int
    name: str
    offset: int
    absolute_offset: int | None
    text: str
    kind: str | None = None
    class_descriptor: str | None = None
    member_name: str | None = None
    descriptor: str | None = None
    prototype: str | None = None
    registers: list[int] = field(default_factory=list)
    literal: Any = None
    raw: Any = None


def _androguard() -> tuple[Any, Any]:
    try:
        from androguard.core.dex import DEX  # type: ignore
    except Exception as exc:  # pragma: no cover - depends on environment
        raise CompatError(
            "androguard is required for DEX analysis; install apkscan with its "
            "dependencies (pip install -e .)"
        ) from exc
    try:
        from androguard.core.axml import AXMLPrinter  # type: ignore
    except Exception:  # pragma: no cover
        AXMLPrinter = None
    return DEX, AXMLPrinter


def _kind_name(insn: Any) -> str:
    # A malformed or unusual encoding can make Androguard's own format lookup
    # raise (``IndexError`` on ``DALVIK_OPCODES_FORMAT``).  Treat it as an
    # unknown kind so the caller's literal fallback still runs.
    try:
        kind = getattr(insn, "get_kind", lambda: None)()
    except Exception as exc:  # pragma: no cover - depends on the opcode
        log.debug("instruction kind resolution failed: %s", exc)
        return ""
    name = getattr(kind, "name", None) or str(kind)
    return name.lower()


def _int_attr(insn: Any, *names: str) -> int | None:
    for name in names:
        value = getattr(insn, name, None)
        if isinstance(value, int):
            return value
    return None


def _resolve_registers(insn: Any) -> list[int]:
    count = _int_attr(insn, "A", "AA")
    regs = [
        value
        for value in (_int_attr(insn, n) for n in ("C", "D", "E", "F", "G"))
        if value is not None
    ]
    if getattr(insn, "CCCC", None) is not None:  # /range formats
        start = int(insn.CCCC)
        size = int(getattr(insn, "AA", len(regs)) or 0)
        return list(range(start, start + size))
    if count is not None and regs:
        return regs[:count]
    single = _int_attr(insn, "AA", "A")
    return [single] if regs == [] and single is not None else regs


def _resolve_reference(insn: Any, resolved: ResolvedInstruction) -> None:
    kind = _kind_name(insn)
    index = _int_attr(insn, "BBBB", "CCCC")
    cm = getattr(insn, "cm", None)
    output = resolved.text
    if kind == "meth":
        resolved.kind = "method"
        if index is not None and cm is not None:
            try:
                ref = cm.get_method_ref(index)
            except Exception:  # pragma: no cover - malformed index
                ref = None
            if ref is not None:
                resolved.class_descriptor = getattr(ref, "get_class_name", lambda: None)()
                resolved.member_name = getattr(ref, "get_name", lambda: None)()
                resolved.descriptor = getattr(ref, "get_descriptor", lambda: None)()
                resolved.prototype = resolved.descriptor
                return
        match = _REF_RE.search(output)
        if match:
            resolved.class_descriptor = match.group("cls")
            resolved.member_name = match.group("member")
            resolved.descriptor = match.group("proto")
            resolved.prototype = match.group("proto")
    elif kind == "field":
        resolved.kind = "field"
        if index is not None and cm is not None:
            try:
                ref = cm.get_field_ref(index)
            except Exception:  # pragma: no cover
                ref = None
            if ref is not None:
                resolved.class_descriptor = getattr(ref, "get_class_name", lambda: None)()
                resolved.member_name = getattr(ref, "get_name", lambda: None)()
                resolved.descriptor = getattr(ref, "get_descriptor", lambda: None)()
                return
        match = _FIELD_RE.search(output)
        if match:
            resolved.class_descriptor = match.group("cls")
            resolved.member_name = match.group("member")
            resolved.descriptor = match.group("type")
    elif kind == "type":
        resolved.kind = "type"
        if index is not None and cm is not None:
            try:
                resolved.class_descriptor = cm.get_type(index)
            except Exception:  # pragma: no cover
                resolved.class_descriptor = None
        if not resolved.class_descriptor:
            match = re.search(r"(L[^;\s]+;|\[+L?[^;\s]+;)", output)
            if match:
                resolved.class_descriptor = match.group(1)
    elif kind == "string":
        resolved.kind = "string"
        if index is not None and cm is not None:
            try:
                resolved.literal = cm.get_string(index)
            except Exception:  # pragma: no cover
                resolved.literal = None
        if resolved.literal is None:
            match = re.search(r'"((?:[^"\\]|\\.)*)"', output)
            if match:
                resolved.literal = match.group(1)
    elif kind in {"int", "float", "double", "long"}:
        resolved.kind = "literal"
        resolved.literal = getattr(insn, "get_literals", lambda: None)()
    if resolved.kind is None and resolved.name.startswith("const"):
        resolved.kind = "literal"
        tail = resolved.text.rsplit(",", 1)[-1].strip().rstrip("Lst")
        try:
            resolved.literal = int(tail.split()[0], 0)
        except (ValueError, IndexError):
            resolved.literal = None


def resolve_instruction(insn: Any, offset: int, absolute_offset: int | None = None) -> ResolvedInstruction:
    """Translate one Androguard instruction into a stable dataclass."""
    name = ""
    text = ""
    try:
        name = insn.get_name()
        text = insn.get_output()
    except Exception as exc:  # pragma: no cover - malformed smali
        log.debug("instruction formatting failed: %s", exc)
    resolved = ResolvedInstruction(
        opcode=int(getattr(insn, "get_op_value", lambda: -1)()),
        name=name,
        offset=offset,
        absolute_offset=absolute_offset,
        text=f"{name} {text}".strip(),
        raw=insn,
    )
    try:
        resolved.registers = _resolve_registers(insn)
        _resolve_reference(insn, resolved)
    except Exception as exc:  # pragma: no cover - defensive
        log.debug("operand resolution failed for %s: %s", name, exc)
    return resolved


class DexFile:
    """A parsed DEX file plus its on-disk name."""

    def __init__(self, data: bytes, name: str) -> None:
        DEX, _ = _androguard()
        self.name = name
        self._dex = DEX(data)
        self._dex.set_decompiler(None) if hasattr(self._dex, "set_decompiler") else None

    def classes(self) -> Iterator["ClassInfo"]:
        for klass in self._dex.get_classes():
            yield ClassInfo(klass, self.name)

    def strings(self) -> Iterator[str]:
        try:
            for value in self._dex.get_strings():
                yield value
        except Exception:  # pragma: no cover
            return

    def find_class(self, descriptor: str) -> "ClassInfo | None":
        try:
            klass = self._dex.get_class(descriptor)
        except Exception:  # pragma: no cover
            return None
        return ClassInfo(klass, self.name) if klass is not None else None

    def class_count(self) -> int:
        try:
            return int(self._dex.get_len_classes())
        except Exception:  # pragma: no cover
            return 0


class ClassInfo:
    def __init__(self, klass: Any, dex_name: str) -> None:
        self._klass = klass
        self.dex_name = dex_name

    @property
    def name(self) -> str:
        try:
            return self._klass.get_name()
        except Exception:  # pragma: no cover
            return ""

    @property
    def superclass(self) -> str | None:
        try:
            return self._klass.get_superclassname()
        except Exception:  # pragma: no cover
            return None

    @property
    def interfaces(self) -> list[str]:
        try:
            return list(self._klass.get_interfaces())
        except Exception:  # pragma: no cover
            return []

    @property
    def access_flags(self) -> str:
        try:
            return self._klass.get_access_flags_string() or ""
        except Exception:  # pragma: no cover
            return ""

    def methods(self) -> Iterator["MethodInfo"]:
        try:
            methods = self._klass.get_methods()
        except Exception:  # pragma: no cover
            return
        for method in methods:
            yield MethodInfo(method, self)

    def fields(self) -> Iterator[Any]:
        try:
            for field_item in self._klass.get_fields():
                yield field_item
        except Exception:  # pragma: no cover
            return


class MethodInfo:
    def __init__(self, method: Any, owner: ClassInfo) -> None:
        self._method = method
        self.owner = owner

    @property
    def name(self) -> str:
        try:
            return self._method.get_name()
        except Exception:  # pragma: no cover
            return ""

    @property
    def descriptor(self) -> str:
        try:
            return self._method.get_descriptor()
        except Exception:  # pragma: no cover
            return ""

    @property
    def access_flags(self) -> str:
        try:
            return self._method.get_access_flags_string() or ""
        except Exception:  # pragma: no cover
            return ""

    @property
    def is_static(self) -> bool:
        return "static" in self.access_flags.split()

    @property
    def registers_size(self) -> int | None:
        """Total register count of the method's code (parameters included)."""
        try:
            code = self._method.get_code()
            if code is None:
                return None
            return int(code.get_registers_size())
        except Exception:  # pragma: no cover - depends on the DEX
            return None

    def instructions(self) -> Iterator[ResolvedInstruction]:
        try:
            pairs = self._method.get_instructions_idx()
        except Exception as exc:  # pragma: no cover
            log.debug("instruction iteration failed: %s", exc)
            return
        if pairs is None:
            return
        for byte_offset, insn in pairs:
            # get_instructions_idx yields byte offsets; smali offsets are code units.
            absolute = None
            try:
                code = self._method.get_code()
                base = getattr(code, "offset", None) if code is not None else None
                if isinstance(base, int):
                    absolute = base + int(byte_offset)
            except Exception:  # pragma: no cover
                absolute = None
            yield resolve_instruction(insn, int(byte_offset) // 2, absolute)


def decode_axml(data: bytes) -> bytes | None:
    """Decode binary Android XML to text XML, or return None."""
    _, AXMLPrinter = _androguard()
    if AXMLPrinter is None:  # pragma: no cover
        return None
    try:
        printer = AXMLPrinter(data)
        xml = printer.get_xml()
        if xml:
            return xml if isinstance(xml, bytes) else xml.encode("utf-8")
    except Exception as exc:
        log.debug("AXML decode failed: %s", exc)
    return None


def resolve_resource_path(arsc_data: bytes | None, resource_id: int) -> str | None:
    """Map a numeric ``@7F...`` resource ID to its file path via resources.arsc.

    Returns a path such as ``res/xml/serviceconfig.xml`` when the resource table
    resolves the ID to a string value; otherwise ``None`` so the caller can fall
    back to scanning ``res/xml``.  Never raises: a malformed table is only a
    failed resolution.
    """
    if not arsc_data:
        return None
    try:
        from androguard.core.apk import ARSCParser  # type: ignore
    except Exception:  # pragma: no cover - depends on environment
        return None
    try:
        parser = ARSCParser(arsc_data)
    except Exception as exc:  # pragma: no cover - malformed table
        log.debug("resources.arsc parse failed: %s", exc)
        return None
    candidates: list[str] = []
    try:
        for _config, value in parser.get_resolved_res_configs(resource_id):
            if isinstance(value, str):
                candidates.append(value)
    except Exception as exc:  # pragma: no cover - defensive
        log.debug("resource %#x resolution failed: %s", resource_id, exc)
    if not candidates:
        try:
            name = parser.get_resource_xml_name(resource_id)
            if isinstance(name, str):
                candidates.append(name)
        except Exception:  # pragma: no cover
            pass
    for value in candidates:
        cleaned = value.strip()
        if cleaned.startswith("@"):
            # ``@xml/serviceconfig`` style names are not paths; let the caller
            # resolve them against the decoded res/xml entries.
            continue
        if ".xml" in cleaned.lower() or cleaned.startswith("res/"):
            return cleaned.lstrip("/")
    return None


def parse_dex(data: bytes, name: str) -> DexFile:
    return DexFile(data, name)


def dex_magic_ok(data: bytes) -> bool:
    return (
        len(data) >= 0x70
        and data[:4] == b"dex\n"
        and data[7:8] == b"\x00"
        and data[4:7].isdigit()
    )
