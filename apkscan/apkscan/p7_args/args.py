"""Phase 7: intra-procedural backward register tracking at matched call sites.

Only constants, ``move`` chains and static field reads are resolved.  Anything
else is reported ``partial`` or ``unresolved`` and the engine downgrades the
technique to ``partial_evidence`` with a manual-review flag, as the registry
requires.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..androguard_compat import ResolvedInstruction, parse_dex
from ..config import Config
from ..evidence import eligible_api
from ..logging_util import get_logger
from ..models import ArgResolution, ApiHit, Location
from ..p4_mapping.mapping import PreliminaryMapping
from ..registry.loader import Registries

log = get_logger(__name__)

_MOVE_PREFIXES = ("move",)
_CONST_PREFIXES = (
    "const",
    "const/4",
    "const/16",
    "const/high16",
    "const-wide",
    "const-string",
)
_ARITH_PREFIXES = (
    "add-int",
    "sub-int",
    "mul-int",
    "div-int",
    "rem-int",
    "and-int",
    "or-int",
    "xor-int",
    "shl-int",
    "shr-int",
    "ushr-int",
    "neg-int",
    "not-int",
    "rsub-int",
    "int-to-",
    "long-to-",
    "float-to-",
    "double-to-",
    "aget",
    "array-length",
    "new-array",
    "new-instance",
    "sget",
    "iget",
    "check-cast",
    "instance-of",
)


@dataclass
class ArgAnalysis:
    results: list[dict[str, Any]] = field(default_factory=list)
    unresolved: int = 0
    resolved: int = 0
    partial: int = 0
    constraint_status: dict[str, str] = field(default_factory=dict)
    constraint_details: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    technique_arg_hits: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        return {
            "resolved": self.resolved,
            "partial": self.partial,
            "unresolved": self.unresolved,
            "constraint_status": self.constraint_status,
            "constraint_details": self.constraint_details,
            "sites": self.results,
        }

    def write(self, path: Path) -> None:
        path.write_text(json.dumps(self.to_json(), indent=1, sort_keys=True) + "\n", encoding="utf-8")


def _writes_register(insn: ResolvedInstruction, register: int) -> bool:
    if not insn.registers or insn.registers[0] != register:
        return False
    name = insn.name
    if name.startswith("invoke-"):
        return False
    return name.startswith(_MOVE_PREFIXES + _CONST_PREFIXES + _ARITH_PREFIXES) or name in {
        "move-exception",
    }


def _int_literal(insn: ResolvedInstruction) -> int | None:
    if isinstance(insn.literal, int) and not isinstance(insn.literal, bool):
        return insn.literal
    if isinstance(insn.literal, str):
        return None
    tail = insn.text.rsplit(",", 1)[-1].strip()
    tail = tail.rstrip("Lst")
    try:
        return int(tail.split()[0], 0)
    except (ValueError, IndexError):
        return None


def _value_of(
    insn: ResolvedInstruction, insns: list[ResolvedInstruction], position: int, depth: int
) -> ArgResolution:
    name = insn.name
    if name.startswith("const-string"):
        if isinstance(insn.literal, str):
            return ArgResolution(index=0, state="resolved", value=insn.literal, detail="const-string")
        return ArgResolution(index=0, state="partial", detail="const-string without literal")
    if name.startswith("const"):
        value = _int_literal(insn)
        if value is not None:
            return ArgResolution(index=0, state="resolved", value=value, detail=name)
        return ArgResolution(index=0, state="partial", detail=f"unparsed {name}")
    if name.startswith("move-result"):
        return ArgResolution(index=0, state="partial", detail="move-result of a call")
    if name.startswith("move-exception"):
        return ArgResolution(index=0, state="partial", detail="move-exception")
    if name.startswith("move") and len(insn.registers) >= 2:
        if depth >= 6:
            return ArgResolution(index=0, state="partial", detail="move chain too deep")
        return _resolve_register(insns, position, insn.registers[1], depth + 1)
    if name.startswith(("sget", "iget")):
        return ArgResolution(index=0, state="partial", detail=f"{name} field read")
    if name.startswith("new-instance"):
        return ArgResolution(
            index=0, state="partial", value=insn.class_descriptor, detail="new-instance"
        )
    return ArgResolution(index=0, state="partial", detail=f"{name} expression")


def _resolve_register(
    insns: list[ResolvedInstruction], position: int, register: int, depth: int = 0
) -> ArgResolution:
    for index in range(position - 1, max(-1, position - 96), -1):
        insn = insns[index]
        if insn.name.startswith(("if-", "goto", "packed-switch", "sparse-switch", "throw", "return")):
            return ArgResolution(index=register, state="unresolved", detail="control-flow boundary; reaching definitions not established")
        if not _writes_register(insn, register):
            continue
        resolved = _value_of(insn, insns, index, depth)
        resolved.index = register
        return resolved
    return ArgResolution(index=register, state="unresolved", detail="no constant write found")


def _constraint_entries(technique: Any, api_id: str) -> list[dict[str, Any]]:
    constraints = technique.arg_constraints or []
    if isinstance(constraints, dict):
        constraints = [constraints]
    return [entry for entry in constraints if str(entry.get("api") or "") == api_id]


def _check_target(
    target: str,
    value: Any,
    package: str | None,
    launchers: list[str],
    registries: Registries,
) -> tuple[str, str]:
    if not isinstance(value, str):
        return "unresolved", f"target {target}: argument not a constant string"
    lowered = value.replace(".", "/")
    if target == "own_launcher_component":
        if any(launcher.replace(".", "/").endswith(lowered) for launcher in launchers):
            return "satisfied", "targets own launcher component"
        return "unresolved", "target launcher component not resolvable"
    if target == "other_package_or_nonlauncher_component":
        own = f"L{package.replace('.', '/')}/" if package else ""
        if own and lowered.startswith(own.lstrip("L")):
            return "violated", "targets own package"
        return "satisfied", "targets another package/component"
    if target == "package_in_IND_SECURITY_APP_PACKAGES":
        values = {
            str(item).lower()
            for item in (registries.indicator_sets.get("IND_SECURITY_APP_PACKAGES") or {}).get("values", [])
        }
        if value.lower() in values or any(item in value.lower() for item in values):
            return "satisfied", "package is a known security app"
        return "violated", "package is not a known security app"
    return "unresolved", f"unknown target {target}"


def _evaluate_constraints(
    technique: Any,
    api_id: str,
    args: list[ArgResolution],
    package: str | None,
    launchers: list[str],
    registries: Registries,
) -> list[dict[str, Any]]:
    results = []
    for entry in _constraint_entries(technique, api_id):
        arg_index = int(entry.get("arg_index") or 1) - 1
        status = "unresolved"
        detail = "argument index out of range"
        if 0 <= arg_index < len(args):
            argument = args[arg_index]
            if argument.state != "resolved":
                status, detail = "unresolved", f"arg {arg_index + 1} {argument.state}"
            elif "allow_values" in entry:
                allowed = entry["allow_values"]
                if isinstance(allowed, dict):
                    allowed_values = [value for value in allowed.values() if isinstance(value, int)]
                else:
                    allowed_values = [value for value in allowed if isinstance(value, int)]
                if not isinstance(argument.value, int):
                    # A string/receiver where an integer constant is required is
                    # unresolved, not a violation: the caller may compute it.
                    status, detail = (
                        "unresolved",
                        f"arg {arg_index + 1} is not an integer constant",
                    )
                elif argument.value in allowed_values:
                    status, detail = "satisfied", f"arg {arg_index + 1}={argument.value} allowed"
                else:
                    status, detail = "violated", f"arg {arg_index + 1}={argument.value!r} not allowed"
            elif entry.get("target"):
                status, detail = _check_target(
                    str(entry["target"]), argument.value, package, launchers, registries
                )
        results.append(
            {
                "arg_index": arg_index + 1,
                "status": status,
                "detail": detail,
                "constraint": entry,
            }
        )
    return results


def analyze_arguments(
    mapping: PreliminaryMapping,
    extracted: Any,
    registries: Registries,
    package: str | None,
    launchers: list[str],
    config: Config,
) -> ArgAnalysis:
    analysis = ArgAnalysis()
    sites: dict[tuple[str, str, str, str, str], list[tuple[str, ApiHit]]] = {}
    for technique_id, technique_hits in mapping.techniques.items():
        for tier_hits in technique_hits.tiers.values():
            for hit in tier_hits:
                if not eligible_api(hit):
                    continue
                key = (
                    hit.location.source or "base",
                    hit.location.dex,
                    hit.location.class_name,
                    hit.location.method,
                    hit.location.descriptor,
                )
                sites.setdefault(key, []).append((technique_id, hit))

    dex_cache: dict[str, Any] = {}
    for (source, dex_name, class_name, method_name, descriptor), hits in sorted(sites.items()):
        try:
            if source not in dex_cache:
                data = next(
                    (
                        dex.data
                        for dex in extracted.dex_files
                        if (dex.source or "base") == source
                    ),
                    None,
                )
                if data is None:
                    continue
                dex_cache[source] = parse_dex(data, dex_name)
            klass = dex_cache[source].find_class(class_name)
            if klass is None:
                continue
            method = next(
                (
                    candidate
                    for candidate in klass.methods()
                    if candidate.name == method_name and candidate.descriptor.replace(" ", "") == descriptor.replace(" ", "")
                ),
                None,
            )
            if method is None:
                continue
            insns = list(method.instructions())
        except Exception as exc:  # pragma: no cover - defensive
            log.debug("arg analysis skipped for %s->%s: %s", class_name, method_name, exc)
            continue
        by_offset = {insn.offset: index for index, insn in enumerate(insns)}
        for technique_id, hit in hits:
            index = by_offset.get(hit.location.offset)
            if index is None:
                continue
            insn = insns[index]
            registers = insn.registers
            explicit = invocation_arguments(insn)
            args = [
                _resolve_register(insns, index, register) for register in explicit[:8]
            ]
            technique = registries.techniques.get(technique_id)
            constraints: list[dict[str, Any]] = []
            if technique is not None:
                constraints = _evaluate_constraints(
                    technique, hit.api_id, args, package, launchers, registries
                )
            for argument in args:
                if argument.state == "resolved":
                    analysis.resolved += 1
                elif argument.state == "partial":
                    analysis.partial += 1
                else:
                    analysis.unresolved += 1
            site_id = f"{hit.location.smali_file}:{hit.location.line}:{hit.api_id}"
            analysis.results.append(
                {
                    "site": site_id,
                    "technique_id": technique_id,
                    "api_id": hit.api_id,
                    "smali_file": hit.location.smali_file,
                    "line": hit.location.line,
                    "offset": hit.location.offset,
                    "args": [argument.model_dump() for argument in args],
                    "constraints": constraints,
                }
            )
            if technique is not None and constraints:
                worst = "satisfied"
                for item in constraints:
                    if item["status"] == "violated":
                        worst = "violated"
                        break
                    if item["status"] == "unresolved":
                        worst = "unresolved"
                current = analysis.constraint_status.get(technique.technique_id)
                rank = {"satisfied": 0, "unresolved": 1, "violated": 2}
                if current is None or rank[worst] > rank.get(current, 0):
                    analysis.constraint_status[technique.technique_id] = worst
                analysis.constraint_details.setdefault(technique.technique_id, []).extend(
                    {"site": site_id, **item} for item in constraints
                )
                analysis.technique_arg_hits.setdefault(technique.technique_id, []).append(
                    {"site": site_id, "args": [argument.model_dump() for argument in args]}
                )
    return analysis


def invocation_arguments(insn: ResolvedInstruction) -> list[int]:
    """DEX register words to explicit argument registers (skip receiver/wide words)."""
    registers = list(insn.registers)
    if not insn.name.startswith("invoke-static"):
        registers = registers[1:]
    desc = (insn.descriptor or "").replace(" ", "")
    if not desc.startswith("(") or ")" not in desc:
        return registers
    params = desc[1:desc.index(")")]
    types = re.findall(r"\[*(?:L[^;]+;|[ZBCSIJFD])", params)
    if "".join(types) != params:
        return []
    result = []
    pos = 0
    for kind in types:
        if pos >= len(registers):
            break
        result.append(registers[pos])
        pos += 2 if kind in ("J", "D") else 1
    return result
