"""Phase 7b: content-provider URI resolution (the ``provider_access`` evidence).

A ``ContentResolver.query`` call proves nothing on its own: almost every app
has one.  What the app *does* is decided by the Uri argument (which data) and
the called method (which operation).  This phase takes every provider sink hit
that phase 2 matched (a sink is registered as an API signature so it inherits
origin classification, the evidence contract and reachability annotation) and
resolves the Uri argument backwards over the method's register state.

Resolution is deliberately conservative: it returns the *set* of candidate
values, a ``resolved`` / ``partial`` / ``unresolved`` level, and never guesses.
Anything it cannot follow is reported as unknown instead of being invented.

Documented limits are in ``docs/REGISTRY_CONTRACT.md``.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator

from ..androguard_compat import ResolvedInstruction, parse_dex
from ..common.lines import escape_control_characters, split_lines
from ..config import Config
from ..logging_util import get_logger
from ..models import ApiHit, Location, ProviderAccessHit
from ..p2_disasm.disasm import class_rel_path, iter_hits
from ..registry.loader import ProviderSinkDef, Registries
from ..textutil import safe_text

log = get_logger(__name__)

#: Backward scan window (instructions) for one register's reaching values.
_WINDOW = 400
#: Inter-procedural depth: sink -> method -> caller -> caller.
MAX_DEPTH = 3
#: Fields/methods indexed in one pass; a hostile DEX cannot stall the index.
_INDEX_CAP = 200_000
#: Per-sink-call wall clock budget.
_TIME_BUDGET = 1.5
#: Cap on call sites followed for one parameter.
_MAX_CALL_SITES = 8
#: Cap on assignments followed for one app field.
_MAX_FIELD_WRITES = 20

_URI_CLASSES = frozenset(
    {"Landroid/net/Uri;", "Landroid/net/Uri$Builder;"}
)
_STRING_BUILDER = "Ljava/lang/StringBuilder;"
_DESCRIPTOR_TAIL = re.compile(r"^(?P<name>\S+)\s+(?P<body>.*)$")
_REG_TOKEN = re.compile(r"v(\d+)")
_CONTENT_URI = re.compile(r"^content://([^/?#;]+)", re.IGNORECASE)
#: One instruction line in a written smali file: ``    0x0012: invoke-...``.
_INSN_LINE = re.compile(r"^0x([0-9a-fA-F]+):")
#: Longest literal/field rendering shown next to an evidence line link.
_SHOWS_LIMIT = 60


# ---------------------------------------------------------------------------
# Values, origins and levels
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class _Origin:
    """Where one Uri component was defined, as a reportable location.

    ``kind`` is ``literal`` for a const-string or ``field`` for an sget of a
    Uri field.  The location can be in a different method or class than the
    sink call that consumes the value.
    """

    dex: str
    smali_file: str
    line: int
    offset: int
    class_name: str
    method: str
    descriptor: str
    instruction: str
    shows: str
    kind: str
    source: str = "base"

    def location(self) -> Location:
        return Location(
            dex=self.dex,
            class_name=self.class_name,
            method=self.method,
            descriptor=self.descriptor,
            offset=self.offset,
            smali_file=self.smali_file,
            line=self.line,
            source=self.source,
        )


@dataclass
class _Value:
    """A candidate Uri value and the instruction that supplies it."""

    kind: str
    value: str
    origin: _Origin | None = None
    parts: list[_Origin] = field(default_factory=list)


@dataclass
class Candidates:
    """Candidate values for a register: full content URIs, raw strings or
    bare provider authorities, each with the instruction that defines it."""

    values: list[_Value] = field(default_factory=list)
    unknown: bool = False
    non_content: bool = False

    def add(self, item: _Value) -> None:
        for existing in self.values:
            if existing.kind == item.kind and existing.value == item.value:
                for part in [item.origin, *item.parts]:
                    if part is not None and part not in existing.parts:
                        existing.parts.append(part)
                if existing.origin is None:
                    existing.origin = item.origin
                return
        self.values.append(
            _Value(item.kind, item.value, item.origin, list(item.parts))
        )

    def merge(self, other: "Candidates") -> None:
        for item in other.values:
            self.add(item)
        self.unknown = self.unknown or other.unknown
        self.non_content = self.non_content or other.non_content

    def level(self) -> str:
        if self.values:
            return "partial" if self.unknown else "resolved"
        if self.non_content and not self.unknown:
            # Provably not a content Uri (a file Uri, Uri.EMPTY): resolved to
            # "no provider", which must not look like an unresolved argument.
            return "resolved"
        return "unresolved"


def authority_of(value: str) -> str | None:
    match = _CONTENT_URI.match(value.strip())
    return match.group(1).lower() if match else None


def _short(text: str, limit: int = _SHOWS_LIMIT) -> str:
    text = safe_text(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _quote_literal(value: str) -> str:
    return '"' + _short(value) + '"'


# ---------------------------------------------------------------------------
# Instruction helpers
# ---------------------------------------------------------------------------
def _body(insn: ResolvedInstruction) -> str:
    match = _DESCRIPTOR_TAIL.match(insn.text or "")
    return match.group("body") if match else ""


def _before_reference(body: str) -> str:
    """The operand text before a trailing ``Lcls;->member`` reference."""
    if body.startswith("{"):
        end = body.find("}")
        return body[: end + 1] if end >= 0 else body
    cut = body.find(", L")
    if cut < 0:
        cut = len(body)
    return body[:cut]


def all_registers(insn: ResolvedInstruction) -> list[int]:
    """Every register operand, receiver first."""
    body = _before_reference(_body(insn))
    if body.startswith("{"):
        inner = body.strip("{} ")
    else:
        inner = body
    if "..." in inner:
        bounds = _REG_TOKEN.findall(inner)
        if len(bounds) >= 2:
            start, end = int(bounds[0]), int(bounds[-1])
            return list(range(start, end + 1)) if end >= start else []
    return [int(value) for value in _REG_TOKEN.findall(inner)]


def first_register(insn: ResolvedInstruction) -> int | None:
    registers = all_registers(insn)
    return registers[0] if registers else None


def _param_types(descriptor: str) -> list[str]:
    compact = (descriptor or "").replace(" ", "")
    if not compact.startswith("(") or ")" not in compact:
        return []
    params = compact[1 : compact.index(")")]
    types: list[str] = []
    index = 0
    while index < len(params):
        start = index
        while index < len(params) and params[index] == "[":
            index += 1
        if index >= len(params):
            break
        if params[index] == "L":
            end = params.find(";", index)
            if end < 0:
                break
            index = end + 1
        else:
            index += 1
        types.append(params[start:index])
    return types


def explicit_arguments(insn: ResolvedInstruction) -> list[int]:
    """Registers holding the explicit arguments (receiver dropped, wide pairs
    collapsed), aligned with the prototype's parameter list."""
    registers = all_registers(insn)
    if not registers:
        return []
    if not insn.name.startswith("invoke-static"):
        registers = registers[1:]
    params = _param_types(insn.descriptor or "")
    if not params:
        return registers
    result: list[int] = []
    position = 0
    for kind in params:
        if position >= len(registers):
            break
        result.append(registers[position])
        position += 2 if kind in ("J", "D") else 1
    return result


def _field_reference(insn: ResolvedInstruction) -> tuple[str, str] | None:
    owner = insn.class_descriptor or ""
    name = insn.member_name or ""
    if owner.startswith("L") and owner.endswith(";") and name:
        return owner, name
    body = _body(insn)
    cut = body.find(", L")
    if cut < 0:
        return None
    tail = body[cut + 2 :]
    match = re.match(r"(L[^;]+;)->([^\s:]+)", tail)
    if not match:
        return None
    return match.group(1), match.group(2)


def _is_uri_related(insn: ResolvedInstruction) -> bool:
    return (insn.class_descriptor or "") in _URI_CLASSES


def _carries_authority(value: str) -> bool:
    """A literal that starts the authority, even when it is only a prefix."""
    text = value.strip().lower()
    return authority_of(text) is not None or text.startswith("content://")


# ---------------------------------------------------------------------------
# The resolver
# ---------------------------------------------------------------------------
@dataclass
class _Flow:
    """Basic-block reaching definitions for one method."""

    start: list[int]
    end: list[int]
    block_of: list[int]
    in_defs: list[dict[int, set[int]]]


def _branch_target(insn: ResolvedInstruction) -> int | None:
    """The relative branch offset printed by Androguard (``+004h``), if any."""
    if not insn.name.startswith(("if-", "goto")):
        return None
    match = re.search(r"([+-][0-9a-fA-F]+)h", insn.text or "")
    if not match:
        return None
    text = match.group(1)
    sign = -1 if text.startswith("-") else 1
    try:
        return sign * int(text[1:], 16)
    except ValueError:
        return None


@dataclass
class _Method:
    key: tuple[str, str, str, str]
    insns: list[ResolvedInstruction]
    is_static: bool
    params: list[str]
    register_count: int | None
    flow: _Flow | None = None

    def offset_index(self) -> dict[int, int]:
        return {insn.offset: index for index, insn in enumerate(self.insns)}


class UriResolver:
    """Resolve provider sink Uri arguments backwards over app registers."""

    def __init__(
        self,
        extracted: Any,
        registries: Registries,
        config: Config,
        disasm_dir: Path | None = None,
    ) -> None:
        self.extracted = extracted
        self.registries = registries
        self.config = config
        self.disasm_dir = Path(disasm_dir) if disasm_dir is not None else None
        #: ``smali_file`` -> ``(method name, descriptor, offset) -> line``.
        self._line_indexes: dict[str, dict[tuple[str, str, int], int]] = {}
        #: DEX source -> parsed DEX.  A base and a payload can both be named
        #: ``classes.dex``, so the source, never the file name, is the key.
        self._dex_cache: dict[str, Any] = {}
        self._dex_names: dict[str, str] = {}
        self._methods: dict[tuple[str, str, str, str], Any] = {}
        self._insns: dict[tuple[str, str, str, str], _Method] = {}
        self._field_writes: dict[tuple[str, str, str], list[tuple[tuple[str, str, str, str], int]]] = {}
        self._call_sites: dict[tuple[str, str, str, str], list[tuple[tuple[str, str, str, str], int]]] = {}
        self.limitations: list[str] = []
        self.index_truncated = False
        self._indexed = False
        self._deadline = 0.0
        self._expired = False

    # -- indexing ----------------------------------------------------------
    def _dex(self, source: str, name: str, data: bytes) -> Any:
        if source not in self._dex_cache:
            self._dex_cache[source] = parse_dex(data, name)
        return self._dex_cache[source]

    def _build_index(self) -> None:
        if self._indexed:
            return
        self._indexed = True
        entries = 0
        for dex_input in self.extracted.dex_files:
            source = dex_input.source or "base"
            self._dex_names.setdefault(source, dex_input.name)
            try:
                dex = self._dex(source, dex_input.name, dex_input.data)
                classes = list(dex.classes())
            except Exception as exc:  # pragma: no cover - defensive
                self._note(f"provider URI index skipped {dex_input.name}: {exc}")
                continue
            for klass in classes:
                owner = klass.name
                try:
                    methods = list(klass.methods())
                except Exception:
                    continue
                for method in methods:
                    key = (source, owner, method.name, method.descriptor)
                    self._methods.setdefault(key, method)
                    try:
                        for position, insn in enumerate(method.instructions()):
                            name = insn.name
                            if name in ("sput-object", "iput-object"):
                                ref = _field_reference(insn)
                                if ref:
                                    self._field_writes.setdefault(
                                        (source, ref[0], ref[1]), []
                                    ).append((key, position))
                                entries += 1
                            elif name.startswith("invoke-"):
                                owner_class = insn.class_descriptor or ""
                                member = insn.member_name or ""
                                if owner_class and member:
                                    ref = (
                                        source,
                                        owner_class,
                                        member,
                                        (insn.descriptor or "").replace(" ", ""),
                                    )
                                    self._call_sites.setdefault(ref, []).append(
                                        (key, position)
                                    )
                                entries += 1
                            if entries > _INDEX_CAP:
                                self.index_truncated = True
                                self._note(
                                    "provider URI index truncated at "
                                    f"{_INDEX_CAP} call/field sites"
                                )
                                return
                    except Exception:
                        continue

    def _method(self, key: tuple[str, str, str, str]) -> _Method | None:
        if key in self._insns:
            return self._insns[key]
        method = self._methods.get(key)
        if method is None:
            for dex_input in self.extracted.dex_files:
                if (dex_input.source or "base") != key[0]:
                    continue
                try:
                    klass = self._dex(
                        key[0], dex_input.name, dex_input.data
                    ).find_class(key[1])
                except Exception:
                    klass = None
                if klass is None:
                    break
                for candidate in klass.methods():
                    if (
                        candidate.name == key[2]
                        and (candidate.descriptor or "").replace(" ", "")
                        == (key[3] or "").replace(" ", "")
                    ):
                        method = candidate
                        self._methods[key] = candidate
                        break
                break
        if method is None:
            return None
        try:
            insns = list(method.instructions())
        except Exception as exc:  # pragma: no cover - defensive
            self._note(f"provider URI site unreadable {key[1]}->{key[2]}: {exc}")
            return None
        record = _Method(
            key=key,
            insns=insns,
            is_static=bool(getattr(method, "is_static", False)),
            params=_param_types(key[3]),
            register_count=getattr(method, "registers_size", None),
        )
        self._insns[key] = record
        return record

    def _note(self, message: str) -> None:
        if message not in self.limitations and len(self.limitations) < 20:
            self.limitations.append(message)

    # -- locations ---------------------------------------------------------
    def _line_index(self, rel: str) -> dict[tuple[str, str, int], int]:
        """``(method, descriptor, offset) -> physical line`` for one smali file.

        The line must be the one the writer emitted (the viewer counts the same
        physical lines), so it is read back from the written file with the
        shared ``split_lines`` helper instead of being recomputed.
        """
        cached = self._line_indexes.get(rel)
        if cached is not None:
            return cached
        index: dict[tuple[str, str, int], int] = {}
        self._line_indexes[rel] = index
        if self.disasm_dir is None:
            return index
        try:
            text = (self.disasm_dir / rel).read_text(
                encoding="utf-8", errors="replace"
            )
        except OSError:
            return index
        name = ""
        descriptor = ""
        for number, line in enumerate(split_lines(text), start=1):
            stripped = line.strip()
            if stripped.startswith(".method "):
                header = stripped[len(".method ") :]
                cut = header.find("(")
                if cut >= 0:
                    words = header[:cut].split()
                    name = words[-1] if words else ""
                    descriptor = header[cut:].replace(" ", "")
                else:
                    words = header.split()
                    name = words[-1] if words else ""
                    descriptor = ""
                continue
            match = _INSN_LINE.match(stripped)
            if match and name:
                index[(name, descriptor, int(match.group(1), 16))] = number
        return index

    def _origin(
        self,
        key: tuple[str, str, str, str],
        insn: ResolvedInstruction,
        shows: str,
        kind: str,
    ) -> _Origin:
        """Where an instruction that supplies a Uri component was written."""
        rel = class_rel_path(key[1], key[0])
        line = self._line_index(rel).get(
            (key[2], (key[3] or "").replace(" ", ""), insn.offset), 0
        )
        return _Origin(
            dex=self._dex_names.get(key[0], key[0]),
            smali_file=rel,
            line=line,
            offset=insn.offset,
            class_name=key[1],
            method=key[2],
            descriptor=key[3],
            instruction=escape_control_characters(safe_text(insn.text or "")),
            shows=_short(shows),
            kind=kind,
            source=key[0],
        )

    # -- resolution --------------------------------------------------------
    def _expired_budget(self) -> bool:
        if self._expired:
            return True
        if time.monotonic() > self._deadline:
            self._expired = True
            self._note("provider URI resolution time budget exhausted for one sink call")
            return True
        return False

    def _build_flow(self, method: _Method) -> _Flow:
        """Split the method into blocks and compute reaching definitions.

        A linear backward scan cannot tell a branch merge (two candidate Uris)
        from harmless register reuse (a string builder reusing its scratch
        register), so this is a real, bounded dataflow over basic blocks.
        Switch instructions are treated as fall-through only: that can lose a
        candidate, never invent one.
        """
        insns = method.insns
        count = len(insns)
        offset_index = method.offset_index()
        leaders = {0}
        for index, insn in enumerate(insns):
            target = _branch_target(insn)
            if target is not None:
                leaders.add(max(0, min(count, offset_index.get(insn.offset + target, count))))
                leaders.add(index + 1)
            elif insn.name.startswith(("return", "throw")):
                leaders.add(index + 1)
        leaders = {value for value in leaders if 0 <= value < count}
        starts = sorted(leaders) or [0]
        ends = [starts[i + 1] if i + 1 < len(starts) else count for i in range(len(starts))]
        block_of = [0] * count
        for block, (start, end) in enumerate(zip(starts, ends)):
            for index in range(start, end):
                block_of[index] = block
        successors: list[list[int]] = [[] for _ in starts]
        predecessors: list[list[int]] = [[] for _ in starts]
        for block, (start, end) in enumerate(zip(starts, ends)):
            if end <= start:
                continue
            last = end - 1
            insn = insns[last]
            target = _branch_target(insn)
            if insn.name.startswith("goto"):
                if target is not None:
                    successors[block].append(block_of[offset_index.get(insn.offset + target, last)])
            elif insn.name.startswith("if-"):
                if end < count:
                    successors[block].append(block_of[end])
                if target is not None:
                    successors[block].append(block_of[offset_index.get(insn.offset + target, last)])
            elif insn.name.startswith(("return", "throw")):
                pass
            elif end < count:
                successors[block].append(block_of[end])
        for block, targets in enumerate(successors):
            for target in dict.fromkeys(targets):
                predecessors[target].append(block)

        in_defs: list[dict[int, set[int]]] = [{} for _ in starts]
        out_defs: list[dict[int, set[int]]] = [{} for _ in starts]
        for _iteration in range(50):
            changed = False
            for block, (start, end) in enumerate(zip(starts, ends)):
                merged: dict[int, set[int]] = {}
                for previous in predecessors[block]:
                    for register, defs in out_defs[previous].items():
                        merged.setdefault(register, set()).update(defs)
                if merged != in_defs[block]:
                    in_defs[block] = merged
                    changed = True
                current = {register: set(defs) for register, defs in merged.items()}
                for index in range(start, end):
                    written = self._written_register(insns[index])
                    if written is not None:
                        current[written] = {index}
                if current != out_defs[block]:
                    out_defs[block] = current
                    changed = True
            if not changed:
                break
        return _Flow(start=starts, end=ends, block_of=block_of, in_defs=in_defs)

    def _reaching_defs(self, method: _Method, position: int, register: int) -> set[int]:
        if method.flow is None:
            method.flow = self._build_flow(method)
        flow = method.flow
        if not flow.start:
            return set()
        block = flow.block_of[position] if position < len(flow.block_of) else 0
        current = {
            reg: set(defs) for reg, defs in flow.in_defs[block].items()
        }
        for index in range(flow.start[block], position):
            written = self._written_register(method.insns[index])
            if written is not None:
                current[written] = {index}
        return current.get(register, set())

    def _resolve(
        self,
        key: tuple[str, str, str, str],
        method: _Method,
        position: int,
        register: int,
        depth: int,
        seen: frozenset[tuple[str, str]],
    ) -> Candidates:
        if self._expired_budget():
            return Candidates(unknown=True)
        defs = self._reaching_defs(method, position, register)
        if not defs:
            param = self._parameter_value(key, method, register, depth, seen)
            if param is not None:
                return param
            return Candidates()
        result = Candidates()
        for index in sorted(defs)[:8]:
            result.merge(self._value_of(key, method, index, depth, seen))
        return result

    @staticmethod
    def _written_register(insn: ResolvedInstruction) -> int | None:
        name = insn.name
        if not name.startswith(
            (
                "const",
                "move",
                "sget",
                "iget",
                "new-instance",
                "check-cast",
                "array-length",
                "instance-of",
                "aget",
            )
        ):
            return None
        return first_register(insn)

    def _value_of(
        self,
        key: tuple[str, str, str, str],
        method: _Method,
        index: int,
        depth: int,
        seen: frozenset[tuple[str, str]],
    ) -> Candidates:
        insn = method.insns[index]
        name = insn.name
        if name.startswith("const-string"):
            value = insn.literal
            if not isinstance(value, str):
                return Candidates(unknown=True)
            origin = self._origin(key, insn, _quote_literal(value), "literal")
            return Candidates(values=[_Value("string", value, origin, [origin])])
        if name.startswith("const"):
            # A number is not a Uri.
            return Candidates(unknown=False)
        if name.startswith(("sget-object", "iget-object")):
            reference = _field_reference(insn)
            if reference is None:
                return Candidates(unknown=True)
            owner = reference[0]
            simple = owner[1:-1].rsplit("/", 1)[-1] if owner.startswith("L") else owner
            shows = f"{simple}->{reference[1]}"
            origin = self._origin(key, insn, shows, "field")
            return self._field_value(reference, key[0], depth, seen, origin)
        if name.startswith("new-instance"):
            if (insn.class_descriptor or "") in _URI_CLASSES:
                # A builder becomes meaningful only when build() is called; the
                # move-result of build() is handled by _invoke_result.
                return Candidates(unknown=True)
            return Candidates(unknown=True)
        if name.startswith("move-result"):
            return self._invoke_result(key, method, index - 1, depth, seen)
        if name.startswith(("move-object", "move")):
            registers = all_registers(insn)
            if len(registers) < 2:
                return Candidates(unknown=True)
            return self._resolve(key, method, index, registers[1], depth, seen)
        if name.startswith("check-cast"):
            # A cast does not change the value: keep looking before it.
            return self._resolve(key, method, index, first_register(insn) or 0, depth, seen)
        return Candidates(unknown=True)

    def _invoke_result(
        self,
        key: tuple[str, str, str, str],
        method: _Method,
        position: int,
        depth: int,
        seen: frozenset[tuple[str, str]],
    ) -> Candidates:
        if position < 0:
            return Candidates(unknown=True)
        insn = method.insns[position]
        if not insn.name.startswith("invoke-"):
            return Candidates(unknown=True)
        owner = insn.class_descriptor or ""
        member = insn.member_name or ""
        args = explicit_arguments(insn)
        if member == "parse" and owner in _URI_CLASSES and args:
            return self._resolve(key, method, position, args[0], depth, seen)
        if member == "withAppendedPath" and owner == "Landroid/net/Uri;" and len(args) >= 2:
            base = self._resolve(key, method, position, args[0], depth, seen)
            segment = self._resolve(key, method, position, args[1], depth, seen)
            return _join(base, segment)
        if member == "withAppendedId" and owner == "Landroid/content/ContentUris;" and args:
            return self._resolve(key, method, position, args[0], depth, seen)
        if member == "fromFile" and owner in _URI_CLASSES:
            # A file:// Uri is never a content provider.
            return Candidates(non_content=True)
        if member == "build" and owner == "Landroid/net/Uri$Builder;":
            return self._builder_result(key, method, position, depth, seen)
        if member == "toString" and owner == _STRING_BUILDER:
            return self._string_builder_result(key, method, position, depth, seen)
        if member == "concat" and owner == "Ljava/lang/String;" and args:
            receiver = all_registers(insn)
            if len(receiver) >= 2:
                base = self._resolve(key, method, position, receiver[0], depth, seen)
                tail = self._resolve(key, method, position, args[0], depth, seen)
                return _join(base, tail)
        return Candidates(unknown=True)

    def _builder_result(
        self,
        key: tuple[str, str, str, str],
        method: _Method,
        position: int,
        depth: int,
        seen: frozenset[tuple[str, str]],
    ) -> Candidates:
        registers = all_registers(method.insns[position])
        if not registers:
            return Candidates(unknown=True)
        builder = registers[0]
        for index in range(position - 1, max(-1, position - _WINDOW), -1):
            insn = method.insns[index]
            if not insn.name.startswith("invoke-"):
                continue
            candidates = all_registers(insn)
            if not candidates or candidates[0] != builder:
                continue
            member = insn.member_name or ""
            if member in ("authority", "encodedAuthority"):
                args = explicit_arguments(insn)
                if not args:
                    continue
                resolved = self._resolve(key, method, index, args[0], depth, seen)
                authorities = [
                    _Value("authority", value.value, value.origin, list(value.parts))
                    for value in resolved.values
                    if value.kind in ("string", "authority")
                ]
                if authorities:
                    return Candidates(values=authorities, unknown=resolved.unknown)
            elif member == "buildUpon":
                return self._resolve(key, method, index, builder, depth, seen)
        return Candidates(unknown=True)

    def _string_builder_result(
        self,
        key: tuple[str, str, str, str],
        method: _Method,
        position: int,
        depth: int,
        seen: frozenset[tuple[str, str]],
    ) -> Candidates:
        registers = all_registers(method.insns[position])
        if not registers:
            return Candidates(unknown=True)
        builder = registers[0]
        parts: list[Candidates] = []
        for index in range(position - 1, max(-1, position - _WINDOW), -1):
            insn = method.insns[index]
            if not insn.name.startswith("invoke-"):
                continue
            candidates = all_registers(insn)
            if not candidates or candidates[0] != builder:
                continue
            if (insn.class_descriptor or "") != _STRING_BUILDER:
                continue
            if insn.member_name not in ("append", "<init>"):
                continue
            args = explicit_arguments(insn)
            if args:
                parts.append(self._resolve(key, method, index, args[0], depth, seen))
        if not parts:
            return Candidates(unknown=True)
        parts.reverse()
        pieces: list[_Value] = []
        unknown = False
        for part in parts:
            if len(part.values) == 1 and part.values[0].kind in ("string", "uri"):
                pieces.append(part.values[0])
            else:
                unknown = True
        if pieces:
            joined = "".join(piece.value for piece in pieces)
            # The literal that carries the authority is the feature line; the
            # others are listed as parts.
            primary = next(
                (piece for piece in pieces if _carries_authority(piece.value)),
                pieces[0],
            )
            origins: list[_Origin] = []
            for piece in pieces:
                for part in [piece.origin, *piece.parts]:
                    if part is not None and part not in origins:
                        origins.append(part)
            return Candidates(
                values=[_Value("string", joined, primary.origin, origins)],
                unknown=unknown,
            )
        return Candidates(unknown=True)

    def _field_value(
        self,
        reference: tuple[str, str],
        source: str,
        depth: int,
        seen: frozenset[tuple[str, str]],
        origin: _Origin | None = None,
    ) -> Candidates:
        known = self.registries.uri_fields.get(reference)
        if known is not None:
            return Candidates(
                values=[_Value("authority", known, origin, [origin] if origin else [])]
            )
        seen_key = (source, f"{reference[0]}->{reference[1]}")
        if seen_key in seen or depth >= MAX_DEPTH:
            return Candidates(unknown=True)
        self._build_index()
        writes = self._field_writes.get((source, *reference), [])
        if not writes:
            return Candidates(unknown=True)
        result = Candidates(unknown=False)
        for key, position in writes[:_MAX_FIELD_WRITES]:
            method = self._method(key)
            if method is None or position >= len(method.insns):
                continue
            register = first_register(method.insns[position])
            if register is None:
                continue
            result.merge(
                self._resolve(key, method, position, register, depth + 1, seen | {seen_key})
            )
        if not result.values and not result.unknown:
            result.unknown = True
        # A write whose value cannot be followed still points at the field read:
        # the sget instruction is the only location that names the field.
        if origin is not None:
            for value in result.values:
                if value.origin is None:
                    value.origin = origin
                    if origin not in value.parts:
                        value.parts.append(origin)
        return result

    def _parameter_value(
        self,
        key: tuple[str, str, str, str],
        method: _Method,
        register: int,
        depth: int,
        seen: frozenset[tuple[str, str]],
    ) -> Candidates | None:
        """Follow a method parameter to its in-app call sites (bounded)."""
        count = method.register_count
        if not count or depth >= MAX_DEPTH:
            return None
        incoming = len(method.params) + (0 if method.is_static else 1)
        first = count - incoming
        if register < first:
            return None
        slot = register - first
        if not method.is_static:
            if slot == 0:
                return None  # ``this`` is not a Uri
            slot -= 1
        if not (0 <= slot < len(method.params)):
            return None
        self._build_index()
        reference = (key[0], key[1], key[2], (key[3] or "").replace(" ", ""))
        sites = self._call_sites.get(reference, [])
        if not sites:
            return None
        result = Candidates(unknown=False)
        followed = 0
        for caller_key, position in sites:
            if followed >= _MAX_CALL_SITES:
                break
            caller = self._method(caller_key)
            if caller is None or position >= len(caller.insns):
                continue
            arguments = explicit_arguments(caller.insns[position])
            if slot >= len(arguments):
                continue
            followed += 1
            result.merge(
                self._resolve(
                    caller_key,
                    caller,
                    position,
                    arguments[slot],
                    depth + 1,
                    seen,
                )
            )
        if followed == 0:
            return None
        return result

    @staticmethod
    def _record_locations(
        base: ProviderAccessHit,
        hit: ApiHit,
        resolved: Candidates,
        authorities: list[str],
    ) -> None:
        """Attach the feature line (the authority literal) and the sink line.

        The feature line can be in another method or class than the sink: a Uri
        passed as a parameter, read from a field or returned by a caller is
        defined where its authority literal actually is.  When no origin can be
        followed, the feature line is the sink line and the origin is marked
        ``unresolved`` rather than guessed.
        """
        sink = Location(
            dex=hit.location.dex,
            class_name=hit.location.class_name,
            method=hit.location.method,
            descriptor=hit.location.descriptor,
            offset=hit.location.offset,
            absolute_offset=hit.location.absolute_offset,
            smali_file=hit.location.smali_file,
            line=hit.location.line,
            source=hit.location.source,
        )
        base.sink_location = sink
        wanted = set(authorities)
        primary: _Value | None = None
        for candidate in resolved.values:
            if candidate.origin is None:
                continue
            authority = (
                candidate.value.strip().lower()
                if candidate.kind == "authority"
                else (authority_of(candidate.value) or "")
            )
            if authority and authority in wanted:
                primary = candidate
                break
        if primary is None:
            primary = next(
                (candidate for candidate in resolved.values if candidate.origin is not None),
                None,
            )
        if primary is None or primary.origin is None or primary.origin.line <= 0:
            base.feature_location = sink.model_copy()
            base.origin_state = "unresolved"
            base.feature_shows = ""
            return
        origin = primary.origin
        base.feature_location = origin.location()
        base.origin_state = origin.kind
        base.feature_shows = origin.shows
        parts: list[Location] = []
        for part in primary.parts:
            if part != origin and part.line > 0:
                location = part.location()
                if location not in parts:
                    parts.append(location)
        base.origin_parts = parts[:8]

    # -- one sink call -----------------------------------------------------
    def resolve_hit(
        self, hit: ApiHit, sink: ProviderSinkDef
    ) -> ProviderAccessHit:
        key = (
            hit.location.source or "base",
            hit.location.class_name,
            hit.location.method,
            hit.location.descriptor,
        )
        base = ProviderAccessHit(
            sink_id=sink.sink_id,
            operation=sink.operation,
            caller_class=hit.calling_class or hit.location.class_name,
            caller_method=hit.location.method,
            descriptor=hit.location.descriptor,
            smali_file=hit.location.smali_file,
            line=hit.location.line,
            offset=hit.location.offset,
            origin=hit.origin,
            origin_reason=hit.origin_reason,
            reachable=hit.reachable_from_entry,
            reach_class=hit.reach_class,
            reach_entry=hit.reach_entry,
            dex_source=hit.location.source or "base",
        )
        self._deadline = time.monotonic() + _TIME_BUDGET
        self._expired = False
        try:
            method = self._method(key)
            if method is None:
                base.detail = "sink call site could not be re-read"
                return base
            index = method.offset_index().get(hit.location.offset)
            if index is None:
                base.detail = "sink call offset not found in the method"
                return base
            insn = method.insns[index]
            arguments = explicit_arguments(insn)
            if sink.uri_index >= len(arguments):
                base.detail = f"Uri argument {sink.uri_index} is out of range"
                return base
            resolved = self._resolve(
                key, method, index, arguments[sink.uri_index], 0, frozenset()
            )
            authorities: list[str] = []
            candidates: list[str] = []
            for candidate in resolved.values:
                candidates.append(candidate.value)
                if candidate.kind == "authority":
                    authorities.append(candidate.value.strip().lower())
                elif candidate.kind in ("uri", "string"):
                    extracted = authority_of(candidate.value)
                    if extracted:
                        authorities.append(extracted)
                    elif (
                        sink.uri_kind == "authority"
                        and "://" not in candidate.value
                        and candidate.value.strip()
                    ):
                        authorities.append(candidate.value.strip().lower())
            authorities = sorted(dict.fromkeys(authorities))
            resources = sorted(
                {self.registries.resource_for_authority(name) for name in authorities}
            )
            base.authorities = authorities
            base.resources = resources
            base.candidates = candidates[:12]
            base.resolution = resolved.level()  # type: ignore[assignment]
            self._record_locations(base, hit, resolved, authorities)
            if sink.uri_kind == "authority" and base.resolution == "resolved" and not authorities:
                base.detail = "authority argument did not resolve to a provider authority"
            elif not authorities:
                base.detail = "no content authority among the candidates"
            return base
        except Exception as exc:  # pragma: no cover - defensive
            self._note(
                f"provider URI resolution failed at {hit.location.smali_file}:{hit.location.line}: "
                f"{type(exc).__name__}: {exc}"
            )
            base.detail = f"resolution error: {type(exc).__name__}"
            return base


def _join(base: Candidates, tail: Candidates) -> Candidates:
    """``base`` + ``/`` + ``tail`` (``withAppendedPath`` / ``String.concat``).

    Appending a path cannot move a Uri to another provider, so a base that is
    already a known authority stays that authority even when the segment is
    unknown.
    """
    tail_parts: list[_Origin] = []
    for tail_item in tail.values:
        for part in [tail_item.origin, *tail_item.parts]:
            if part is not None and part not in tail_parts:
                tail_parts.append(part)
    values: list[_Value] = []
    unknown = base.unknown or tail.unknown
    for base_item in base.values:
        if base_item.kind == "authority":
            values.append(
                _Value(
                    "authority",
                    base_item.value,
                    base_item.origin,
                    list(dict.fromkeys([*base_item.parts, *tail_parts])),
                )
            )
            continue
        if base_item.kind not in ("uri", "string"):
            continue
        appended = [
            tail_item
            for tail_item in tail.values
            if tail_item.kind in ("uri", "string")
        ]
        if not appended:
            values.append(
                _Value(
                    base_item.kind,
                    base_item.value,
                    base_item.origin,
                    list(base_item.parts),
                )
            )
            continue
        for tail_item in appended:
            joined = base_item.value.rstrip("/") + "/" + tail_item.value.strip("/")
            # Appending a path never moves a Uri to another provider: the part
            # that carries the authority defines the feature line.
            holder = next(
                (
                    item
                    for item in (base_item, tail_item)
                    if _carries_authority(item.value)
                ),
                base_item,
            )
            origin = holder.origin or base_item.origin or tail_item.origin
            parts = list(
                dict.fromkeys([*base_item.parts, *tail_item.parts])
            )
            values.append(_Value("uri", joined, origin, parts))
    if not values and not base.values:
        return Candidates(unknown=True)
    return Candidates(values=values, unknown=unknown, non_content=base.non_content)


# ---------------------------------------------------------------------------
# Phase result
# ---------------------------------------------------------------------------
@dataclass
class ProviderAccessResult:
    hits: list[ProviderAccessHit] = field(default_factory=list)
    sink_calls: int = 0
    limitations: list[str] = field(default_factory=list)
    index_truncated: bool = False

    def to_json(self) -> dict[str, Any]:
        by_resource: dict[str, int] = {}
        by_resolution: dict[str, int] = {}
        for hit in self.hits:
            for resource in hit.resources or ["none"]:
                by_resource[resource] = by_resource.get(resource, 0) + 1
            by_resolution[hit.resolution] = by_resolution.get(hit.resolution, 0) + 1
        return {
            "sink_calls": self.sink_calls,
            "by_resource": dict(sorted(by_resource.items())),
            "by_resolution": dict(sorted(by_resolution.items())),
            "limitations": list(self.limitations),
            "index_truncated": self.index_truncated,
            "hits": [hit.model_dump() for hit in self.hits],
        }

    def write(self, path: Path) -> None:
        path.write_text(
            json.dumps(self.to_json(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    def for_resource(self, resource: str, operations: Iterable[str]) -> list[ProviderAccessHit]:
        wanted = set(operations)
        return [
            hit
            for hit in self.hits
            if hit.operation in wanted and resource in hit.resources
        ]

    def unresolved_for(self, operations: Iterable[str]) -> list[ProviderAccessHit]:
        wanted = set(operations)
        return [
            hit
            for hit in self.hits
            if hit.operation in wanted and hit.resolution == "unresolved"
        ]

    def summary(self) -> str:
        resolved = sum(1 for hit in self.hits if hit.resolution == "resolved")
        partial = sum(1 for hit in self.hits if hit.resolution == "partial")
        unresolved = sum(1 for hit in self.hits if hit.resolution == "unresolved")
        return (
            f"{self.sink_calls} provider sink call(s): {resolved} resolved, "
            f"{partial} partial, {unresolved} unresolved"
        )


def analyze_provider_access(
    hits_path: Path,
    extracted: Any,
    registries: Registries,
    config: Config,
) -> ProviderAccessResult:
    """Resolve the Uri argument of every provider sink call found in phase 2."""
    result = ProviderAccessResult()
    if not registries.provider_sink_by_id:
        return result
    resolver = UriResolver(
        extracted, registries, config, disasm_dir=hits_path.parent / "disasm"
    )
    for hit in iter_hits(hits_path):
        sink = registries.provider_sink_by_id.get(hit.api_id)
        if sink is None:
            continue
        result.sink_calls += 1
        result.hits.append(resolver.resolve_hit(hit, sink))
    result.limitations = list(resolver.limitations)
    result.index_truncated = resolver.index_truncated
    log.debug("provider access: %s", result.summary())
    return result
