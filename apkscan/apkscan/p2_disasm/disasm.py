"""Phase 2: disassemble each class, emitting smali and matching APIs in-loop.

Line numbers come from the writer's own counter: a hit is recorded with the
line the instruction was just emitted on, so ``api_matches.jsonl`` can never
drift from the smali files on disk.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from ..androguard_compat import ClassInfo, DexFile, MethodInfo, parse_dex
from ..config import Config
from ..logging_util import get_logger
from ..models import ApiHit, Location, method_node
from ..p1_extract.extract import DexInput
from ..p3_apimatch.matcher import Hierarchy, Matcher, OriginClassifier
from ..p3_apimatch.renamed_libs import RenamedLibrary, detect_renamed_libraries
from .trace import BehaviorTracer
from ..registry.api_index import ApiIndex
from ..registry.loader import Registries
from ..textutil import safe_text

log = get_logger(__name__)

_UNSAFE = re.compile(r"[^A-Za-z0-9_$/.-]")


class LineBuffer:
    """The only way text reaches a smali file; tracks 1-based line numbers."""

    __slots__ = ("lines", "count")

    def __init__(self) -> None:
        self.lines: list[str] = []
        self.count = 0

    def emit(self, text: str) -> int:
        # DEX strings can contain unpaired surrogates; sanitising here keeps
        # the line count identical (only the content changes).
        self.lines.append(safe_text(text))
        self.count += 1
        return self.count

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


def class_rel_path(descriptor: str) -> str:
    inner = descriptor
    if inner.startswith("L") and inner.endswith(";"):
        inner = inner[1:-1]
    inner = inner.replace(".", "/")
    inner = _UNSAFE.sub("_", inner)
    return f"{inner}.smali"


def _smali_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


@dataclass
class DisasmResult:
    disasm_dir: Path
    index_path: Path
    hits_path: Path
    strings_path: Path
    hierarchy: Hierarchy
    stats: dict[str, Any] = field(default_factory=dict)
    errors: list[dict[str, Any]] = field(default_factory=list)
    classes: int = 0
    methods: int = 0
    instructions: int = 0
    hits: int = 0
    strings: int = 0
    error_limit_reached: bool = False
    all_hits: list[ApiHit] = field(default_factory=list)
    class_names: set[str] = field(default_factory=set)
    renamed_libraries: list[RenamedLibrary] = field(default_factory=list)
    #: Descriptor prefix -> reason, shared with phase 6 so indicator strings in
    #: renamed-library classes get the same origin as API hits (FIX 1).
    renamed_prefixes: dict[str, str] = field(default_factory=dict)
    #: Ordered dropper-relevant instruction trace (FIX 6, report only).
    behavior_tracer: BehaviorTracer = field(default_factory=BehaviorTracer)
    #: Call graph: node key -> ``{"class", "method", "descriptor"}`` for every
    #: analysed method, filled in the same disassembly pass as the hits.
    method_nodes: dict[str, dict[str, str]] = field(default_factory=dict)
    #: Node key -> set of referenced targets ``Lcls;->member(desc)``.  Targets
    #: are resolved against the class hierarchy later, in ``p11_reach``.
    edges: dict[str, set[str]] = field(default_factory=dict)
    #: Node key -> string constants that may name reflection targets.
    reflection_strings: dict[str, set[str]] = field(default_factory=dict)
    #: Class descriptor -> the ``name(descriptor)`` signatures it declares,
    #: used as library-method evidence by ``OriginClassifier``.
    class_signatures: dict[str, set[str]] = field(default_factory=dict)
    #: Class descriptor -> a bounded sample of its string constants, used as
    #: characteristic-string library evidence by ``OriginClassifier``.
    class_strings: dict[str, set[str]] = field(default_factory=dict)


class Disassembly:
    def __init__(
        self,
        outdir: Path,
        registries: Registries,
        api_index: ApiIndex,
        config: Config,
    ) -> None:
        self.outdir = outdir
        self.registries = registries
        self.api_index = api_index
        self.config = config
        self.disasm_dir = outdir / "disasm"
        self.disasm_dir.mkdir(parents=True, exist_ok=True)
        self._tracer: BehaviorTracer | None = None

    def run(
        self,
        dex_files: list[DexInput],
        package: str | None,
        component_prefixes: list[str] | None = None,
        protected_classes: list[str] | None = None,
    ) -> DisasmResult:
        result = DisasmResult(
            disasm_dir=self.disasm_dir,
            index_path=self.outdir / "disassembly_index.jsonl",
            hits_path=self.outdir / "api_matches.jsonl",
            strings_path=self.outdir / "strings.jsonl",
            hierarchy=Hierarchy(),
        )
        self._tracer = result.behavior_tracer
        parsed: list[tuple[DexInput, DexFile]] = []
        for dex_input in dex_files:
            try:
                parsed.append((dex_input, parse_dex(dex_input.data, dex_input.name)))
            except Exception as exc:
                result.errors.append(
                    {
                        "stage": "dex_parse",
                        "dex": dex_input.name,
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
                log.warning("cannot parse %s: %s", dex_input.name, exc)

        # Global hierarchy before matching: a subclass may live in a later DEX.
        for _dex_input, dex in parsed:
            try:
                for klass in dex.classes():
                    result.hierarchy.add(klass.name, klass.superclass, klass.interfaces)
                    result.class_names.add(klass.name)
            except Exception as exc:
                result.errors.append(
                    {
                        "stage": "hierarchy",
                        "dex": dex.name,
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )

        # FIX 1: detect re-rooted known libraries now that every DEX has been
        # parsed, before any hit is classified, so the engine sees the
        # corrected origins without a second pass.
        result.renamed_libraries = detect_renamed_libraries(
            result.class_names,
            self.registries.library_fingerprints,
            protected_names=[*(protected_classes or ()), *((package,) if package else ())],
        )
        renamed_prefixes = {
            finding.prefix: finding.origin_reason
            for finding in result.renamed_libraries
            if finding.prefix
        }
        result.renamed_prefixes = dict(renamed_prefixes)

        matcher = Matcher(
            self.registries,
            self.api_index,
            result.hierarchy,
            OriginClassifier(
                self.registries,
                package,
                component_prefixes,
                renamed_prefixes,
                structural_ancestors=self.registries.structural_ancestors,
                hierarchy=result.hierarchy,
                class_signatures=result.class_signatures,
                library_method_signatures=self.registries.library_method_signatures,
                declared_classes={
                    "L" + name.replace(".", "/") + ";"
                    for name in (protected_classes or ())
                },
                class_strings=result.class_strings,
                library_characteristic_strings=(
                    self.registries.library_characteristic_strings
                ),
            ),
        )

        with (
            result.index_path.open("w", encoding="utf-8", newline="\n") as index_fh,
            result.hits_path.open("w", encoding="utf-8", newline="\n") as hits_fh,
            result.strings_path.open("w", encoding="utf-8", newline="\n") as strings_fh,
        ):
            for dex_input, dex in parsed:
                log.info("disassembling %s (%s)", dex_input.name, dex_input.source)
                try:
                    self._process_dex(
                        dex_input, dex, matcher, result, index_fh, strings_fh
                    )
                except Exception as exc:
                    result.errors.append(
                        {
                            "stage": "dex",
                            "dex": dex_input.name,
                            "error": f"{type(exc).__name__}: {exc}",
                        }
                    )
                    log.error("dex %s failed: %s", dex_input.name, exc)
                log.info(
                    "%s: %d classes, %d methods, %d instructions, %d hits",
                    dex_input.name,
                    result.classes,
                    result.methods,
                    result.instructions,
                    result.hits,
                )

            # Loader context is package-wide and may span DEX files, so hits are
            # buffered until every class has been seen (CHANGE 7).
            loader_packages = matcher.loader_context_packages()
            for hit in result.all_hits:
                hit.loader_context = any(
                    hit.calling_class.startswith(prefix) for prefix in loader_packages
                )
                self._write_hit(hit, result, hits_fh)

        result.stats = {
            "classes": result.classes,
            "methods": result.methods,
            "instructions": result.instructions,
            "api_hits": result.hits,
            "strings": result.strings,
            "parse_errors": len(result.errors),
            "error_limit_reached": result.error_limit_reached,
            "app_classes": len(result.hierarchy.parents),
        }
        return result

    def _process_dex(
        self,
        dex_input: DexInput,
        dex: DexFile,
        matcher: Matcher,
        result: DisasmResult,
        index_fh: Any,
        strings_fh: Any,
    ) -> None:
        dex_name = dex_input.name
        source = dex_input.source
        for klass in dex.classes():
            if result.errors and len(result.errors) > self.config.max_class_errors:
                result.error_limit_reached = True
                return
            try:
                self._process_class(
                    dex_name, source, klass, matcher, result, index_fh, strings_fh
                )
            except Exception as exc:
                result.errors.append(
                    {
                        "stage": "class",
                        "dex": dex_name,
                        "class": getattr(klass, "name", ""),
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
                log.debug("class %s failed: %s", getattr(klass, "name", ""), exc)

    def _process_class(
        self,
        dex_name: str,
        source: str,
        klass: ClassInfo,
        matcher: Matcher,
        result: DisasmResult,
        index_fh: Any,
        strings_fh: Any,
    ) -> None:
        owner = klass.name
        rel = class_rel_path(owner)
        buffer = LineBuffer()
        class_hits: list[ApiHit] = []
        try:
            buffer.emit(f"# dex: {dex_name}")
            buffer.emit(f"# source: {source}")
            access = klass.access_flags
            buffer.emit(f".class {access} {owner}".replace("  ", " ").rstrip())
            super_line = 0
            if klass.superclass:
                super_line = buffer.emit(f".super {klass.superclass}")
            interface_lines: list[tuple[str, int]] = []
            for interface in klass.interfaces:
                interface_lines.append((interface, buffer.emit(f".implements {interface}")))

            # Method signatures must be known before any hit in this class is
            # classified: a library method signature is origin evidence.
            try:
                result.class_signatures[owner] = {
                    f"{item.name}{item.descriptor}" for item in klass.methods()
                }
            except Exception:
                pass

            for field_item in klass.fields():
                try:
                    field_access = field_item.get_access_flags_string() or ""
                    field_name = field_item.get_name()
                    field_type = field_item.get_descriptor()
                    buffer.emit(
                        f".field {field_access} {field_name}:{field_type}".replace("  ", " ")
                    )
                except Exception:
                    continue

            for method in klass.methods():
                self._process_method(
                    dex_name, source, owner, rel, method, buffer, matcher, result,
                    index_fh, class_hits, strings_fh,
                )

            # Class-reference evidence from the .super / .implements headers.
            if klass.superclass and super_line:
                class_hits.extend(
                    matcher.match_class_header(
                        owner, klass.superclass, [], super_line, rel, dex_name
                    )
                )
            for interface, line in interface_lines:
                class_hits.extend(
                    matcher.match_class_header(owner, None, [interface], line, rel, dex_name)
                )
        finally:
            # A failure in a later method must not drop the file or the hits
            # that were already matched earlier in the class.
            path = self.disasm_dir / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(buffer.text(), encoding="utf-8", newline="\n")
            result.all_hits.extend(class_hits)
        result.classes += 1

    def _process_method(
        self,
        dex_name: str,
        source: str,
        owner: str,
        rel: str,
        method: MethodInfo,
        buffer: LineBuffer,
        matcher: Matcher,
        result: DisasmResult,
        index_fh: Any,
        class_hits: list[ApiHit],
        strings_fh: Any,
    ) -> None:
        try:
            name = method.name
            descriptor = method.descriptor
            access = method.access_flags
        except Exception:
            return
        header = buffer.emit(
            f".method {access} {name}{descriptor}".replace("  ", " ").rstrip()
        )
        result.methods += 1
        self._write_index(
            index_fh,
            {
                "dex": dex_name,
                "class": owner,
                "method": name,
                "descriptor": descriptor,
                "offset": 0,
                "smali_file": rel,
                "line": header,
                "opcode": ".method",
                "source": source,
            },
        )
        node = method_node(owner, name, descriptor)
        result.method_nodes[node] = {
            "class": owner,
            "method": name,
            "descriptor": descriptor,
        }
        result.class_signatures.setdefault(owner, set()).add(f"{name}{descriptor}")
        method_location = Location(
            dex=safe_text(dex_name),
            class_name=safe_text(owner),
            method=safe_text(name),
            descriptor=safe_text(descriptor),
            offset=0,
            smali_file=rel,
            line=header,
            source=source,
        )
        class_hits.extend(
            matcher.match_callback(owner, name, method_location, f".method {name}")
        )

        strings_in_method = 0
        try:
            for insn in method.instructions():
                if result.error_limit_reached:
                    break
                line = buffer.emit(f"    0x{insn.offset:04x}: {insn.text}")
                result.instructions += 1
                location = Location(
                    dex=safe_text(dex_name),
                    class_name=safe_text(owner),
                    method=safe_text(name),
                    descriptor=safe_text(descriptor),
                    offset=insn.offset,
                    absolute_offset=insn.absolute_offset,
                    smali_file=rel,
                    line=line,
                    source=source,
                )
                hits = matcher.match_instruction(insn, owner, location)
                if (
                    insn.name.startswith("invoke-")
                    and insn.member_name
                    and insn.class_descriptor
                ):
                    # Record the raw call edge; p11_reach resolves it against
                    # the hierarchy and ignores framework-only targets.
                    result.edges.setdefault(node, set()).add(
                        f"{insn.class_descriptor}->{insn.member_name}"
                        f"{insn.descriptor or ''}"
                    )
                if self._tracer is not None:
                    self._tracer.observe(insn, location, owner, name)
                string_hit = False
                if insn.kind == "string" and isinstance(insn.literal, str):
                    value = safe_text(insn.literal)
                    if strings_in_method < self.config.max_string_bytes and len(value) <= 8192:
                        string_hit = True
                        strings_in_method += 1
                        if len(result.reflection_strings.get(node, ())) < 200:
                            result.reflection_strings.setdefault(node, set()).add(value)
                        if len(result.class_strings.get(owner, ())) < 400:
                            result.class_strings.setdefault(owner, set()).add(value)
                        result.strings += 1
                        strings_fh.write(
                            json.dumps(
                                {
                                    "dex": safe_text(dex_name),
                                    "class": safe_text(owner),
                                    "method": safe_text(name),
                                    "descriptor": safe_text(descriptor),
                                    "offset": insn.offset,
                                    "smali_file": rel,
                                    "line": line,
                                    "value": value,
                                    "source": source,
                                },
                                sort_keys=True,
                                ensure_ascii=True,
                            )
                            + "\n"
                        )
                if self.config.index_mode == "full" or hits or string_hit:
                    self._write_index(
                        index_fh,
                        {
                            "dex": dex_name,
                            "class": owner,
                            "method": name,
                            "descriptor": descriptor,
                            "offset": insn.offset,
                            "smali_file": rel,
                            "line": line,
                            "opcode": insn.name,
                            "source": source,
                        },
                    )
                class_hits.extend(hits)
        except Exception as exc:
            result.errors.append(
                {
                    "stage": "method",
                    "dex": dex_name,
                    "class": owner,
                    "method": f"{name}{descriptor}",
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
            log.debug("method %s->%s failed: %s", owner, name, exc)
        buffer.emit(".end method")

    @staticmethod
    def _write_index(index_fh: Any, record: dict[str, Any]) -> None:
        index_fh.write(
            json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n"
        )

    @staticmethod
    def _write_hit(hit: ApiHit, result: DisasmResult, hits_fh: Any) -> None:
        result.hits += 1
        hits_fh.write(
            json.dumps(hit.model_dump(), sort_keys=True, ensure_ascii=True) + "\n"
        )


def iter_hits(path: Path) -> Iterator[ApiHit]:
    """Stream hits back from JSONL (used by phases 4..8)."""
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            yield ApiHit.model_validate(json.loads(line))
