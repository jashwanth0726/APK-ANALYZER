"""Phase 2: disassemble each class, emitting smali and matching APIs in-loop.

Line numbers come from the writer's own counter: a hit is recorded with the
line the instruction was just emitted on, so ``api_matches.jsonl`` can never
drift from the smali files on disk.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from ..androguard_compat import ClassInfo, DexFile, MethodInfo, parse_dex
from ..common.lines import escape_control_characters, escape_smali_string
from ..config import Config
from ..logging_util import get_logger
from ..models import ApiHit, Location, method_node
from ..p1_extract.extract import DexInput
from ..p3_apimatch.matcher import Hierarchy, Matcher, OriginClassifier
from ..p3_apimatch.renamed_libs import RenamedLibrary, detect_renamed_libraries
from ..p12_dynamic.dynamic import dynamic_kind
from .trace import BehaviorTracer
from ..registry.api_index import ApiIndex
from ..registry.loader import Registries
from ..textutil import safe_text

log = get_logger(__name__)

_UNSAFE = re.compile(r"[^A-Za-z0-9_$/.+-]")

#: Listener/executor registration methods and the callback they invoke on the
#: registered object.  Only used with ``--call-graph``: a ``new-instance``
#: whose object is registered this way gets an edge to that callback.
# (owner, method, descriptor) -> (explicit argument index, callback name, callback descriptor)
CALLBACK_REGISTRATIONS = {
    ("Landroid/view/View;", "setOnClickListener", "(Landroid/view/View$OnClickListener;)V"): (0, "onClick", "(Landroid/view/View;)V"),
    ("Landroid/view/View;", "setOnLongClickListener", "(Landroid/view/View$OnLongClickListener;)V"): (0, "onLongClick", "(Landroid/view/View;)Z"),
    ("Landroid/view/View;", "setOnTouchListener", "(Landroid/view/View$OnTouchListener;)V"): (0, "onTouch", "(Landroid/view/View;Landroid/view/MotionEvent;)Z"),
    ("Landroid/os/Handler;", "post", "(Ljava/lang/Runnable;)Z"): (0, "run", "()V"),
    ("Landroid/os/Handler;", "postDelayed", "(Ljava/lang/Runnable;J)Z"): (0, "run", "()V"),
    ("Ljava/util/concurrent/Executor;", "execute", "(Ljava/lang/Runnable;)V"): (0, "run", "()V"),
    ("Ljava/lang/Thread;", "start", "()V"): (-1, "run", "()V"),
}



class LineBuffer:
    """The only way text reaches a smali file; tracks 1-based line numbers."""

    __slots__ = ("lines", "count")

    def __init__(self) -> None:
        self.lines: list[str] = []
        self.count = 0

    def emit(self, text: str) -> int:
        # DEX strings can contain unpaired surrogates and raw control
        # characters; sanitising here keeps the line count identical (only the
        # content changes) and guarantees one physical line per emit.
        self.lines.append(escape_control_characters(safe_text(text)))
        self.count += 1
        return self.count

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


def class_key(source: str, descriptor: str) -> tuple[str, str]:
    """The namespace of one class: its DEX source plus its descriptor."""
    return (source or "base", descriptor)


def class_rel_path(descriptor: str, source: str = "base") -> str:
    """Short, collision-free smali path for a class descriptor and DEX.

    ``<first 2 hex of hash>/<sanitized last component truncated to 40>.<hash10>.smali``,
    where ``hash = sha1(full descriptor and source)``.  Two DEX files can define
    the same descriptor in separate class loaders, so the source is part of the
    hash and neither file is overwritten.  The full descriptor is kept in the
    file header and in ``disasm/index.json``.
    """
    digest = hashlib.sha1(
        f"{source or 'base'}\x00{descriptor}".encode("utf-8", "surrogatepass")
    ).hexdigest()
    inner = descriptor
    if inner.startswith("L") and inner.endswith(";"):
        inner = inner[1:-1]
    inner = inner.replace(".", "/")
    last = inner.rsplit("/", 1)[-1]
    last = _UNSAFE.sub("_", last) or "cls"
    last = last[:40]
    return f"{digest[:2]}/{last}.{digest[:10]}.smali"


def _smali_escape(value: str) -> str:
    """Escape a DEX string for a smali literal, never a line break.

    Backslash and quote are escaped as smali requires; every control character
    (``\n``, ``\r``, ``\t``, 0x00-0x1f, 0x7f-0x9f) and the Unicode line
    separators U+2028/U+2029 become visible ``\\uXXXX`` escapes, so the value
    can never split an instruction over two physical lines.
    """
    return escape_smali_string(value)


def _instruction_text(insn: Any) -> str:
    """One instruction, guaranteed to occupy exactly one physical line.

    Androguard's ``get_output()`` embeds the raw constant for ``const-string``,
    so it is re-rendered from the (escaped) literal instead of trusting that
    text.  Anything else is sanitised in case a hostile name carries a control
    character.
    """
    if insn.kind == "string" and isinstance(insn.literal, str):
        register = f"v{insn.registers[0]}, " if insn.registers else ""
        return f'{insn.name} {register}"{_smali_escape(insn.literal)}"'
    return escape_control_characters(insn.text)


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
    #: ``(dex source, class descriptor)`` -> the short smali path it was written to.
    class_rel_paths: dict[tuple[str, str], str] = field(default_factory=dict)
    #: ``(dex source, class descriptor)`` -> the source layer of that DEX.
    class_sources: dict[tuple[str, str], str] = field(default_factory=dict)
    #: ``(dex source, class descriptor)`` -> the DEX file name that defined it.
    class_dex_names: dict[tuple[str, str], str] = field(default_factory=dict)
    #: Class descriptors seen across DEX files, for duplicate detection.
    duplicate_classes: list[dict[str, Any]] = field(default_factory=list)
    #: Raw dynamic-code-loading call sites recorded while disassembling.  The
    #: detector in ``p12_dynamic`` classifies their origin afterwards, so they
    #: are always collected, with or without ``--call-graph``.
    dynamic_calls: list[dict[str, Any]] = field(default_factory=list)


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
        #: ``(class descriptor, member)`` -> api_id for dynamic-loading APIs, so
        #: a recorded call site carries the same id the registry matched.
        self._loader_api_ids = {
            (entry.class_descriptor, entry.member_name): entry.api_id
            for entry in registries.api_entries
            if dynamic_kind(entry.class_descriptor, entry.member_name)
        }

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

        # Write an index mapping each class descriptor to its short smali path.
        try:
            import json as _json
            index_path = self.disasm_dir / "index.json"
            payload = {
                f"{source}\x1f{descriptor}": rel
                for (source, descriptor), rel in result.class_rel_paths.items()
            }
            index_path.write_text(
                _json.dumps(payload, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
        except OSError:
            pass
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
        key = class_key(source, owner)
        rel = class_rel_path(owner, source)
        # Base-APK multidex keeps Android's first-wins rule.  Payload DEXes are
        # separate class loaders, so each source keeps its own namespace and
        # both copies are written and analysed.
        first_key = next(
            (item for item in result.class_rel_paths if item[1] == owner), None
        )
        if first_key is not None:
            result.duplicate_classes.append(
                {
                    "class": owner,
                    "first_source": result.class_sources.get(first_key, ""),
                    "first_smali_file": result.class_rel_paths.get(first_key, ""),
                    "duplicate_source": source,
                    "duplicate_dex": dex_name,
                    "duplicate_smali_file": rel,
                }
            )
            if source == "base" and first_key[0] == "base":
                return
        if key in result.class_rel_paths:
            return
        result.class_rel_paths[key] = rel
        result.class_sources[key] = source
        result.class_dex_names[key] = dex_name
        buffer = LineBuffer()
        class_hits: list[ApiHit] = []
        try:
            buffer.emit(f"# dex: {dex_name}")
            buffer.emit(f"# source: {source}")
            buffer.emit(f"# class_descriptor: {owner}")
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
                result.class_signatures.setdefault(owner, set()).update(
                    f"{item.name}{item.descriptor}" for item in klass.methods()
                )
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
                        owner, klass.superclass, [], super_line, rel, dex_name, source
                    )
                )
            for interface, line in interface_lines:
                class_hits.extend(
                    matcher.match_class_header(
                        owner, None, [interface], line, rel, dex_name, source
                    )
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
        node = method_node(owner, name, descriptor, source)
        if self.config.call_graph:
            result.method_nodes[node] = {
                "class": owner,
                "method": name,
                "descriptor": descriptor,
                "source": source,
                "smali_file": rel,
                "line": header,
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
        graph = self.config.call_graph
        #: Register -> the const-string value it holds (per method), used to
        #: tell a constant loaded class/path from a computed one.
        string_regs: dict[int, str] = {}
        #: Register -> the class a ``new-instance`` put in it (graph mode).
        instance_regs: dict[int, str] = {}
        try:
            for insn in method.instructions():
                if result.error_limit_reached:
                    break
                line = buffer.emit(f"    0x{insn.offset:04x}: {_instruction_text(insn)}")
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
                loader_kind = dynamic_kind(insn.class_descriptor, insn.member_name)
                if loader_kind:
                    # Always recorded (dynamic loading detection is not opt-in).
                    # These known loader/lookup APIs take the target as their
                    # first explicit argument. A random string register is not proof.
                    arg_pos = 0 if insn.name.startswith("invoke-static") else 1
                    target_arg_members = {"forName", "loadClass", "getMethod", "getDeclaredMethod", "load", "loadLibrary", "<init>", "createPackageContext"}
                    constant = (string_regs.get(insn.registers[arg_pos])
                        if insn.member_name in target_arg_members and len(insn.registers) > arg_pos else None)
                    if graph and insn.member_name in ("forName", "loadClass", "invoke", "newInstance"):
                        # Unresolved reflection is a graph limitation, not an invented edge.
                        result.reflection_strings.setdefault(node, set()).add(constant or "<unresolved>")
                    result.dynamic_calls.append(
                        {
                            "node": node,
                            "class": owner,
                            "method": name,
                            "descriptor": descriptor,
                            "line": line,
                            "smali_file": rel,
                            "api_id": self._loader_api_ids.get(
                                (insn.class_descriptor, insn.member_name), ""
                            ),
                            "api": f"{insn.class_descriptor}->{insn.member_name}",
                            "kind": loader_kind,
                            "dex_source": source,
                            "constant": safe_text(constant) if constant else None,
                        }
                    )
                if graph and insn.name.startswith("invoke-"):
                    if insn.member_name and insn.class_descriptor:
                        # Preserve the invoke opcode for dispatch resolution.
                        result.edges.setdefault(node, set()).add(
                            f"{insn.name.split('/')[0]}|{insn.class_descriptor}->{insn.member_name}"
                            f"{(insn.descriptor or '').replace(' ', '')}"
                        )
                    if insn.class_descriptor and insn.member_name:
                        for ancestor in result.hierarchy.ancestors(insn.class_descriptor):
                            callback = CALLBACK_REGISTRATIONS.get((ancestor, insn.member_name, (insn.descriptor or "").replace(" ", "")))
                            if callback is None:
                                continue
                            argument, name_cb, descriptor_cb = callback
                            index_cb = argument + 1
                            if index_cb < len(insn.registers):
                                target = instance_regs.get(insn.registers[index_cb])
                                if target:
                                    result.edges.setdefault(node, set()).add(f"invoke-virtual|{target}->{name_cb}{descriptor_cb}")
                            break
                # new-instance alone is not a constructor invocation.
                if self._tracer is not None:
                    self._tracer.observe(insn, location, owner, name)
                string_hit = False
                if insn.kind == "string" and isinstance(insn.literal, str):
                    value = safe_text(insn.literal)
                    if strings_in_method < self.config.max_string_bytes and len(value) <= 8192:
                        string_hit = True
                        strings_in_method += 1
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
                # Track what each register holds so a loader call can report a
                # constant path/class name instead of calling everything
                # unresolved.  Approximate but cheap: one dict per method.
                registers = insn.registers
                if insn.kind == "string" and registers and isinstance(
                    insn.literal, str
                ):
                    string_regs[registers[0]] = insn.literal
                    instance_regs.pop(registers[0], None)
                elif insn.name.startswith("move") and len(registers) >= 2:
                    moved = string_regs.get(registers[1])
                    if moved is not None:
                        string_regs[registers[0]] = moved
                    else:
                        string_regs.pop(registers[0], None)
                    object_type = instance_regs.get(registers[1]) if insn.name.startswith("move-object") else None
                    if object_type:
                        instance_regs[registers[0]] = object_type
                    else:
                        instance_regs.pop(registers[0], None)
                elif insn.name == "new-instance" and registers:
                    if insn.class_descriptor:
                        instance_regs[registers[0]] = insn.class_descriptor
                    string_regs.pop(registers[0], None)
                elif registers and not insn.name.startswith("invoke-"):
                    string_regs.pop(registers[0], None)
                    instance_regs.pop(registers[0], None)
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
