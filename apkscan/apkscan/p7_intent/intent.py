"""Phase 7c: intent destination resolution (the ``intent_destination`` evidence).

A ``startActivity`` call proves nothing on its own: almost every app has one,
and a settings action string can sit in a class that never launches anything.
What the app does is decided by the *Intent* argument: which package, class,
action and data reach the call.  This phase takes every intent sink hit that
phase 2 matched and resolves the Intent argument backwards over the method's
register state, then forwards over the setter calls that configured it.

The resolver is deliberately conservative and shares the URI resolver's
machinery (reaching definitions, inter-procedural parameter/field/return
following, the same depth and time limits, the same source/descriptor
namespace rules).  It never invents a destination: an Intent it cannot follow
is reported as ``unresolved`` and never detects a technique.

Documented limits are in ``docs/REGISTRY_CONTRACT.md`` and
``docs/ASSUMPTIONS.md``.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from ..androguard_compat import ResolvedInstruction
from ..common.lines import escape_control_characters
from ..config import Config
from ..logging_util import get_logger
from ..models import ApiHit, IntentData, IntentFinding, Location
from ..p2_disasm.disasm import iter_hits
from ..p7_uri.uri import (
    MAX_DEPTH,
    Candidates,
    UriResolver,
    _Origin,
    _Value,
    _field_reference,
    _param_types,
    _quote_literal,
    all_registers,
    explicit_arguments,
    first_register,
)
from ..registry.loader import IntentSinkDef, Registries
from ..textutil import safe_text

log = get_logger(__name__)

_INTENT = "Landroid/content/Intent;"
_COMPONENT_NAME = "Landroid/content/ComponentName;"
_PACKAGE_MANAGER = "Landroid/content/pm/PackageManager;"
_URI = "Landroid/net/Uri;"
_CLASS = "Ljava/lang/Class;"
_CONTEXT = "Landroid/content/Context;"
_STRING = "Ljava/lang/String;"
#: Cap on setter/alias instructions walked for one sink call.
_SETTER_WINDOW = 400
#: Cap on ``return-object`` sites followed for one helper.
_MAX_RETURN_SITES = 8
#: How far after ``new-instance`` the matching ``<init>`` is looked for.
_INIT_REACH = 8
_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):")
#: Intent methods that return the receiver (``setAction``, ``addFlags``, ...).
_CHAIN_RETURN = "Landroid/content/Intent;"


@dataclass
class IntentState:
    """What is known about one Intent object and where each part came from."""

    action: list[_Value] = field(default_factory=list)
    package: list[_Value] = field(default_factory=list)
    component: list[_Value] = field(default_factory=list)
    data: list[_Value] = field(default_factory=list)
    mime: list[_Value] = field(default_factory=list)
    categories: list[_Value] = field(default_factory=list)
    extras_keys: list[str] = field(default_factory=list)
    construction: _Origin | None = None
    unknown: bool = False
    #: A package-specific factory (``getLaunchIntentForPackage``) pins the app.
    pinned: bool = False

    def add(self, field_name: str, item: _Value, *, first_wins: bool = False) -> None:
        values: list[_Value] = getattr(self, field_name)
        if first_wins:
            values.clear()
        for existing in values:
            if existing.kind == item.kind and existing.value == item.value:
                for part in [item.origin, *item.parts]:
                    if part is not None and part not in existing.parts:
                        existing.parts.append(part)
                return
        values.append(item)

    def merge(self, other: "IntentState") -> None:
        for name in ("action", "package", "component", "data", "mime", "categories"):
            for item in getattr(other, name):
                self.add(name, item)
        for key in other.extras_keys:
            if key not in self.extras_keys:
                self.extras_keys.append(key)
        if self.construction is None:
            self.construction = other.construction
        self.unknown = self.unknown or other.unknown
        self.pinned = self.pinned or other.pinned


def _scheme_of(value: str) -> str:
    match = _SCHEME.match(value.strip())
    return f"{match.group(1).lower()}:" if match else ""


def _descriptor_to_dotted(descriptor: str) -> str:
    text = descriptor or ""
    if text.startswith("L") and text.endswith(";"):
        text = text[1:-1]
    return text.replace("/", ".")


class IntentResolver(UriResolver):
    """Resolve the Intent argument of every intent sink call backwards."""

    def __init__(
        self,
        extracted: Any,
        registries: Registries,
        config: Config,
        disasm_dir: Path | None = None,
        *,
        package: str | None = None,
        own_components: Iterable[str] = (),
    ) -> None:
        super().__init__(extracted, registries, config, disasm_dir)
        self.package = (package or "").strip()
        self.own_components = {value for value in own_components if value}
        #: (class descriptor, field name) -> framework action constant.
        self._constants: dict[tuple[str, str], str] = {}
        for reference, value in registries.intent_constants.items():
            cut = reference.rfind("->")
            if cut < 0:
                continue
            owner = reference[:cut]
            member = reference[cut + 2 :].split(":", 1)[0]
            self._constants[(owner, member)] = value
        # The call-forwarding USSD codes come from the indicator set itself, so
        # the resolver and F11_T03 can never disagree about them.
        definition = registries.indicator_sets.get("IND_USSD_FORWARDING") or {}
        self.ussd_prefixes = [
            str(value).strip() for value in definition.get("values") or [] if str(value)
        ]

    # -- scalar values (strings, class references) -------------------------
    def _scalar(self, key, method, position: int, register: int, depth: int, seen) -> Candidates:
        if self._expired_budget():
            return Candidates(unknown=True)
        defs = self._reaching_defs(method, position, register)
        if not defs:
            parameter = self._scalar_parameter(key, method, register, depth, seen)
            return parameter if parameter is not None else Candidates()
        result = Candidates()
        for index in sorted(defs)[:8]:
            result.merge(self._scalar_value(key, method, index, depth, seen))
        return result

    def _scalar_value(self, key, method, index: int, depth: int, seen) -> Candidates:
        insn = method.insns[index]
        name = insn.name
        if name.startswith("const-string"):
            value = insn.literal
            if not isinstance(value, str):
                return Candidates(unknown=True)
            origin = self._origin(key, insn, _quote_literal(value), "literal")
            return Candidates(values=[_Value("string", value, origin, [origin])])
        if name.startswith("const-class"):
            descriptor = insn.class_descriptor or ""
            if not descriptor:
                return Candidates(unknown=True)
            shows = descriptor
            origin = self._origin(key, insn, shows, "literal")
            return Candidates(values=[_Value("class", descriptor, origin, [origin])])
        if name.startswith("const"):
            return Candidates()
        if name.startswith(("sget-object", "iget-object")):
            reference = _field_reference(insn)
            if reference is None:
                return Candidates(unknown=True)
            known = self._constants.get(
                (insn.class_descriptor or "", insn.member_name or "")
            )
            owner = reference[0]
            simple = owner[1:-1].rsplit("/", 1)[-1] if owner.startswith("L") else owner
            shows = (
                _quote_literal(known)
                if known is not None
                else f"{simple}->{reference[1]}"
            )
            origin = self._origin(key, insn, shows, "field")
            if known is not None:
                return Candidates(
                    values=[_Value("string", known, origin, [origin])]
                )
            return self._scalar_field(reference, key[0], depth, seen, origin)
        if name.startswith("move-result"):
            return self._scalar_call(key, method, index - 1, depth, seen)
        if name.startswith(("move-object", "move")):
            registers = all_registers(insn)
            if len(registers) < 2:
                return Candidates(unknown=True)
            return self._scalar(key, method, index, registers[1], depth, seen)
        if name.startswith("check-cast"):
            return self._scalar(key, method, index, first_register(insn) or 0, depth, seen)
        return Candidates(unknown=True)

    def _scalar_call(self, key, method, position: int, depth: int, seen) -> Candidates:
        if position < 0:
            return Candidates(unknown=True)
        insn = method.insns[position]
        if not insn.name.startswith("invoke-"):
            return Candidates(unknown=True)
        owner = insn.class_descriptor or ""
        member = insn.member_name or ""
        args = explicit_arguments(insn)
        if owner == _URI and member == "parse" and args:
            return self._scalar(key, method, position, args[0], depth, seen)
        if owner in ("Ljava/lang/String;", "Ljava/lang/StringBuilder;") and args:
            receiver = all_registers(insn)
            if len(receiver) >= 2:
                base = self._scalar(key, method, position, receiver[0], depth, seen)
                tail = self._scalar(key, method, position, args[0], depth, seen)
                return _concat(base, tail)
        # An app helper that returns the value is followed like a parameter.
        return self._scalar_return(owner, member, insn.descriptor or "", key[0], depth, seen)

    def _scalar_field(
        self, reference: tuple[str, str], source: str, depth: int, seen, origin: _Origin | None
    ) -> Candidates:
        seen_key = (source, f"{reference[0]}->{reference[1]}")
        if seen_key in seen or depth >= MAX_DEPTH:
            return Candidates(unknown=True)
        self._build_index()
        writes = self._field_writes.get((source, *reference), [])
        if not writes:
            return Candidates(unknown=True)
        result = Candidates()
        for key, position in writes[:20]:
            method = self._method(key)
            if method is None or position >= len(method.insns):
                continue
            register = first_register(method.insns[position])
            if register is None:
                continue
            result.merge(
                self._scalar(key, method, position, register, depth + 1, seen | {seen_key})
            )
        if not result.values and not result.unknown:
            result.unknown = True
        if origin is not None:
            for value in result.values:
                if value.origin is None:
                    value.origin = origin
                    if origin not in value.parts:
                        value.parts.append(origin)
        return result

    def _scalar_parameter(self, key, method, register: int, depth: int, seen) -> Candidates | None:
        slot = self._parameter_slot(method, register)
        if slot is None or depth >= MAX_DEPTH:
            return None
        self._build_index()
        reference = (key[0], key[1], key[2], (key[3] or "").replace(" ", ""))
        sites = self._call_sites.get(reference, [])
        result = Candidates()
        followed = 0
        for caller_key, position in sites:
            if followed >= 8:
                break
            caller = self._method(caller_key)
            if caller is None or position >= len(caller.insns):
                continue
            arguments = explicit_arguments(caller.insns[position])
            if slot >= len(arguments):
                continue
            followed += 1
            result.merge(
                self._scalar(caller_key, caller, position, arguments[slot], depth + 1, seen)
            )
        return result if followed else None

    @staticmethod
    def _parameter_slot(method, register: int) -> int | None:
        count = method.register_count
        if not count:
            return None
        incoming = len(method.params) + (0 if method.is_static else 1)
        first = count - incoming
        if register < first:
            return None
        slot = register - first
        if not method.is_static:
            if slot == 0:
                return None
            slot -= 1
        return slot if 0 <= slot < len(method.params) else None

    def _scalar_return(
        self, owner: str, member: str, descriptor: str, source: str, depth: int, seen
    ) -> Candidates:
        """Follow ``return-object`` of an app helper method."""
        if not owner.startswith("L") or owner.startswith("Landroid/"):
            return Candidates(unknown=True)
        if depth >= MAX_DEPTH:
            return Candidates(unknown=True)
        callee_key = (source, owner, member, descriptor.replace(" ", ""))
        seen_key = (source, f"{owner}->{member}{descriptor}")
        if seen_key in seen:
            return Candidates(unknown=True)
        callee = self._method(callee_key)
        if callee is None:
            return Candidates(unknown=True)
        result = Candidates()
        sites = 0
        for index, insn in enumerate(callee.insns):
            if not insn.name.startswith("return-object"):
                continue
            register = first_register(insn)
            if register is None:
                continue
            sites += 1
            if sites > _MAX_RETURN_SITES:
                break
            result.merge(
                self._scalar(
                    callee_key, callee, index, register, depth + 1, seen | {seen_key}
                )
            )
        return result

    # -- ComponentName -----------------------------------------------------
    def _component_parts(self, key, method, position: int, register: int, depth: int, seen):
        """``new ComponentName(pkg, cls)`` -> (package candidates, class candidates)."""
        defs = self._reaching_defs(method, position, register)
        package = Candidates()
        klass = Candidates()
        for index in sorted(defs)[:4]:
            insn = method.insns[index]
            if insn.name.startswith(("move-object", "move")):
                registers = all_registers(insn)
                if len(registers) >= 2:
                    sub_pkg, sub_cls = self._component_parts(
                        key, method, index, registers[1], depth, seen
                    )
                    package.merge(sub_pkg)
                    klass.merge(sub_cls)
                continue
            if insn.name.startswith("new-instance"):
                # new ComponentName(pkg, cls): the arguments are on the
                # constructor call that follows.
                for offset in range(index + 1, min(len(method.insns), index + _INIT_REACH)):
                    call = method.insns[offset]
                    if not call.name.startswith("invoke-direct"):
                        continue
                    if (call.class_descriptor or "") != _COMPONENT_NAME:
                        continue
                    registers = all_registers(call)
                    if not registers or registers[0] != register:
                        continue
                    args = explicit_arguments(call)
                    if len(args) >= 2:
                        package.merge(self._scalar(key, method, offset, args[0], depth, seen))
                        klass.merge(self._scalar(key, method, offset, args[1], depth, seen))
                    break
                continue
            if not insn.name.startswith("move-result"):
                continue
            call_index = index - 1
            if call_index < 0:
                continue
            call = method.insns[call_index]
            if (call.class_descriptor or "") != _COMPONENT_NAME:
                continue
            args = explicit_arguments(call)
            if len(args) < 2:
                continue
            package.merge(self._scalar(key, method, call_index, args[0], depth, seen))
            klass.merge(self._scalar(key, method, call_index, args[1], depth, seen))
        return package, klass

    # -- Intent values -----------------------------------------------------
    def _intent_of(self, key, method, position: int, register: int, depth: int, seen) -> IntentState:
        if self._expired_budget():
            return IntentState(unknown=True)
        defs = self._reaching_defs(method, position, register)
        if not defs:
            parameter = self._intent_parameter(key, method, register, depth, seen)
            return parameter if parameter is not None else IntentState(unknown=True)
        state = IntentState()
        for index in sorted(defs)[:8]:
            state.merge(self._intent_value(key, method, index, register, depth, seen))
        return state

    def _intent_value(self, key, method, index: int, register: int, depth: int, seen) -> IntentState:
        insn = method.insns[index]
        name = insn.name
        if name.startswith("new-instance"):
            if not (insn.class_descriptor or "").startswith(_INTENT[:-1]):
                return IntentState(unknown=True)
            return self._from_constructor(key, method, index, register, depth, seen)
        if name.startswith("move-result"):
            return self._from_call(key, method, index - 1, depth, seen)
        if name.startswith(("move-object", "move")):
            registers = all_registers(insn)
            if len(registers) < 2:
                return IntentState(unknown=True)
            return self._intent_of(key, method, index, registers[1], depth, seen)
        if name.startswith("check-cast"):
            return self._intent_of(key, method, index, first_register(insn) or 0, depth, seen)
        if name.startswith(("sget-object", "iget-object")):
            reference = _field_reference(insn)
            if reference is None:
                return IntentState(unknown=True)
            origin = self._origin(key, insn, f"{reference[0]}->{reference[1]}", "field")
            return self._intent_field(reference, key[0], depth, seen, origin)
        return IntentState(unknown=True)

    def _intent_field(
        self, reference: tuple[str, str], source: str, depth: int, seen, origin: _Origin | None
    ) -> IntentState:
        seen_key = (source, f"{reference[0]}->{reference[1]}")
        if seen_key in seen or depth >= MAX_DEPTH:
            return IntentState(unknown=True)
        self._build_index()
        writes = self._field_writes.get((source, *reference), [])
        if not writes:
            return IntentState(unknown=True)
        state = IntentState()
        for key, position in writes[:20]:
            method = self._method(key)
            if method is None or position >= len(method.insns):
                continue
            register = first_register(method.insns[position])
            if register is None:
                continue
            written = self._intent_of(
                key, method, position, register, depth + 1, seen | {seen_key}
            )
            # The setters ran before the field was written, not at the read.
            self._apply_setters(key, method, position, register, written, depth + 1, seen)
            state.merge(written)
        if state.construction is None and origin is not None:
            state.construction = origin
        return state

    def _from_constructor(self, key, method, index: int, register: int, depth: int, seen) -> IntentState:
        """Read the ``<init>`` that follows ``new-instance`` for this register."""
        state = IntentState()
        state.construction = self._origin(key, method.insns[index], "new Intent()", "literal")
        init_index = None
        for offset in range(index + 1, min(len(method.insns), index + _INIT_REACH)):
            insn = method.insns[offset]
            if not insn.name.startswith("invoke-direct"):
                continue
            if not (insn.class_descriptor or "").startswith(_INTENT[:-1]):
                continue
            registers = all_registers(insn)
            if not registers or registers[0] != register:
                continue
            init_index = offset
            break
        if init_index is None:
            state.unknown = True
            return state
        insn = method.insns[init_index]
        params = _param_types(insn.descriptor or "")
        args = explicit_arguments(insn)
        if len(params) == 1 and params[0] == _INTENT and args:
            # Intent(Intent): a copy keeps the source state.
            return self._intent_of(key, method, init_index, args[0], depth, seen)
        position = 0
        for param in params:
            if position >= len(args):
                break
            register_arg = args[position]
            position += 2 if param in ("J", "D") else 1
            if param == _STRING:
                values = self._scalar(key, method, init_index, register_arg, depth, seen)
                for value in values.values:
                    state.add("action", value, first_wins=True)
                state.unknown = state.unknown or (not values.values and values.unknown)
            elif param == _URI:
                values = self._scalar(key, method, init_index, register_arg, depth, seen)
                for value in values.values:
                    state.add("data", value, first_wins=True)
            elif param == _CLASS:
                values = self._scalar(key, method, init_index, register_arg, depth, seen)
                for value in values.values:
                    state.add("component", value, first_wins=True)
            elif param == _COMPONENT_NAME:
                package, klass = self._component_parts(
                    key, method, init_index, register_arg, depth, seen
                )
                for value in package.values:
                    state.add("package", value, first_wins=True)
                for value in klass.values:
                    state.add("component", value, first_wins=True)
        return state

    def _from_call(self, key, method, position: int, depth: int, seen) -> IntentState:
        if position < 0:
            return IntentState(unknown=True)
        insn = method.insns[position]
        if not insn.name.startswith("invoke-"):
            return IntentState(unknown=True)
        owner = insn.class_descriptor or ""
        member = insn.member_name or ""
        args = explicit_arguments(insn)
        state = IntentState()
        origin = self._origin(
            key, insn, f"{owner.rsplit('/', 1)[-1][:-1]}->{member}", "literal"
        )
        if owner == _PACKAGE_MANAGER and member in (
            "getLaunchIntentForPackage",
            "getLeanbackLaunchIntentForPackage",
        ):
            state.construction = origin
            state.pinned = True
            if args:
                values = self._scalar(key, method, position, args[0], depth, seen)
                for value in values.values:
                    state.add("package", value, first_wins=True)
                if not values.values:
                    state.unknown = True
            return state
        if owner == _INTENT and member == "createChooser" and args:
            inner = self._intent_of(key, method, position, args[0], depth, seen)
            if inner.construction is None:
                inner.construction = origin
            return inner
        if owner == _INTENT and member == "parseUri" and args:
            state.construction = origin
            values = self._scalar(key, method, position, args[0], depth, seen)
            for value in values.values:
                state.add("data", value, first_wins=True)
                state.add("action", _Value("string", "android.intent.action.VIEW", value.origin, list(value.parts)), first_wins=True)
            if not values.values:
                state.unknown = True
            return state
        descriptor = (insn.descriptor or "").replace(" ", "")
        if owner == _INTENT and descriptor.endswith(_CHAIN_RETURN):
            # setAction(...)/addFlags(...) return the receiver: the result is the
            # same Intent, so keep following the receiver object.
            registers = all_registers(insn)
            if registers:
                state = self._intent_of(key, method, position, registers[0], depth, seen)
                if state.construction is None:
                    state.construction = origin
                return state
        # An app helper that returns an Intent.
        if owner.startswith("L") and not owner.startswith("Landroid/"):
            inner = self._intent_return(owner, member, descriptor, key[0], depth, seen)
            if inner is not None:
                if inner.construction is None:
                    inner.construction = origin
                return inner
        return IntentState(unknown=True)

    def _intent_return(self, owner: str, member: str, descriptor: str, source: str, depth: int, seen):
        if depth >= MAX_DEPTH:
            return None
        callee_key = (source, owner, member, descriptor)
        seen_key = (source, f"{owner}->{member}{descriptor}")
        if seen_key in seen:
            return None
        callee = self._method(callee_key)
        if callee is None:
            return None
        state = IntentState()
        sites = 0
        for index, insn in enumerate(callee.insns):
            if not insn.name.startswith("return-object"):
                continue
            register = first_register(insn)
            if register is None:
                continue
            sites += 1
            if sites > _MAX_RETURN_SITES:
                break
            returned = self._intent_of(
                callee_key, callee, index, register, depth + 1, seen | {seen_key}
            )
            # Setters in the helper ran before its return.
            self._apply_setters(
                callee_key, callee, index, register, returned, depth + 1, seen
            )
            state.merge(returned)
        return state

    def _intent_parameter(self, key, method, register: int, depth: int, seen) -> IntentState | None:
        slot = self._parameter_slot(method, register)
        if slot is None or depth >= MAX_DEPTH:
            return None
        self._build_index()
        reference = (key[0], key[1], key[2], (key[3] or "").replace(" ", ""))
        sites = self._call_sites.get(reference, [])
        state = IntentState()
        followed = 0
        for caller_key, position in sites:
            if followed >= 8:
                break
            caller = self._method(caller_key)
            if caller is None or position >= len(caller.insns):
                continue
            arguments = explicit_arguments(caller.insns[position])
            if slot >= len(arguments):
                continue
            followed += 1
            passed = self._intent_of(
                caller_key, caller, position, arguments[slot], depth + 1, seen
            )
            # The caller configured the Intent before passing it.
            self._apply_setters(
                caller_key, caller, position, arguments[slot], passed, depth + 1, seen
            )
            state.merge(passed)
        return state if followed else None

    # -- setters -----------------------------------------------------------
    @staticmethod
    def _alias_registers(method, position: int, register: int) -> set[int]:
        """Every register that holds the same Intent object before the sink."""
        aliases = {register}
        changed = True
        while changed:
            changed = False
            for index in range(0, min(position, len(method.insns))):
                insn = method.insns[index]
                if not insn.name.startswith("move-result") and insn.name.startswith(
                    ("move-object", "move")
                ):
                    registers = all_registers(insn)
                    if len(registers) >= 2 and registers[1] in aliases and registers[0] not in aliases:
                        aliases.add(registers[0])
                        changed = True
                    continue
                if not insn.name.startswith("move-result"):
                    continue
                call_index = index - 1
                if call_index < 0:
                    continue
                call = method.insns[call_index]
                receivers = all_registers(call)
                if not receivers or receivers[0] not in aliases:
                    continue
                result = first_register(insn)
                if result is not None and result not in aliases:
                    aliases.add(result)
                    changed = True
        return aliases

    def _apply_setters(self, key, method, position: int, register: int, state: IntentState, depth: int, seen) -> None:
        """Apply the setter/factory calls that configured this Intent, in order."""
        aliases = self._alias_registers(method, position, register)
        start = max(0, position - _SETTER_WINDOW)
        # Forward order: a later setter replaces an earlier one, so the call
        # closest to the sink decides the final value.
        for index in range(start, position):
            insn = method.insns[index]
            if not insn.name.startswith("invoke-"):
                continue
            registers = all_registers(insn)
            if not registers or registers[0] not in aliases:
                continue
            owner = insn.class_descriptor or ""
            member = insn.member_name or ""
            args = explicit_arguments(insn)
            if owner != _INTENT:
                if owner == _COMPONENT_NAME and member == "<init>" and len(args) >= 2:
                    package, klass = self._component_parts(key, method, index, registers[0], depth, seen)
                    for value in package.values:
                        state.add("package", value, first_wins=True)
                    for value in klass.values:
                        state.add("component", value, first_wins=True)
                continue
            if member == "setAction" and args:
                self._set_scalar(state, "action", key, method, index, args[0], depth, seen)
            elif member == "setPackage" and args:
                self._set_scalar(state, "package", key, method, index, args[0], depth, seen)
                state.pinned = state.pinned or bool(state.package)
            elif member == "setData" and args:
                self._set_scalar(state, "data", key, method, index, args[0], depth, seen)
            elif member in ("setDataAndType",) and args:
                self._set_scalar(state, "data", key, method, index, args[0], depth, seen)
                if len(args) > 1:
                    self._set_scalar(state, "mime", key, method, index, args[1], depth, seen)
            elif member == "setType" and args:
                self._set_scalar(state, "mime", key, method, index, args[0], depth, seen)
            elif member == "addCategory" and args:
                values = self._scalar(key, method, index, args[0], depth, seen)
                for value in values.values:
                    state.add("categories", value)
            elif member == "putExtra" and args:
                values = self._scalar(key, method, index, args[0], depth, seen)
                for value in values.values:
                    # Record the key name only: never the value.
                    if value.value not in state.extras_keys:
                        state.extras_keys.append(value.value)
            elif member == "setClassName" and len(args) >= 2:
                self._set_scalar(state, "package", key, method, index, args[0], depth, seen)
                klass = self._scalar(key, method, index, args[1], depth, seen)
                for value in klass.values:
                    state.add(
                        "component",
                        _Value("class", self._class_descriptor(value.value), value.origin, list(value.parts)),
                        first_wins=True,
                    )
                state.pinned = True
            elif member == "setClass" and args:
                self._set_scalar(state, "component", key, method, index, args[0], depth, seen)
                state.pinned = True
            elif member == "setComponent" and args:
                package, klass = self._component_parts(key, method, index, args[0], depth, seen)
                for value in package.values:
                    state.add("package", value, first_wins=True)
                for value in klass.values:
                    state.add("component", value, first_wins=True)
                state.pinned = True

    def _set_scalar(self, state, name: str, key, method, position: int, register: int, depth: int, seen) -> None:
        values = self._scalar(key, method, position, register, depth, seen)
        for value in values.values:
            if name == "component":
                value = _Value(
                    "class", self._class_descriptor(value.value), value.origin, list(value.parts)
                )
            state.add(name, value, first_wins=True)

    @staticmethod
    def _class_descriptor(value: str) -> str:
        text = (value or "").strip()
        if not text:
            return ""
        if text.startswith("L") and text.endswith(";"):
            return text
        return "L" + text.replace(".", "/") + ";"

    # -- destination -------------------------------------------------------
    def _own(self, package: str, component: str) -> bool:
        dotted = _descriptor_to_dotted(component)
        if component and (
            dotted in self.own_components
            or component in self.own_components
        ):
            return True
        if not self.package:
            return False
        if package:
            return package == self.package or package.startswith(f"{self.package}.")
        if dotted:
            return dotted == self.package or dotted.startswith(f"{self.package}.")
        return False

    def _destination(self, state: IntentState) -> tuple[str, str, _Value | None, str]:
        """(scope, label, the value that decided it, intent type)."""
        package = next(
            (value for value in state.package if value.value.strip()), None
        )
        component = next(
            (value for value in state.component if value.value.strip()), None
        )
        derived_package = ""
        if component is not None and not (package is not None and package.value):
            dotted = _descriptor_to_dotted(component.value)
            derived_package = dotted.rsplit(".", 1)[0] if "." in dotted else ""
        target_package = (package.value.strip() if package is not None else "") or derived_package
        if target_package and self._own(target_package, component.value if component else ""):
            label = f"Own app ({target_package})"
            return "own_app", label, package or component, "internal"
        if target_package:
            name = self.registries.intent_packages.get(target_package)
            label = f"{name} ({target_package})" if name else target_package
            return "external_app", label, package or component, "launch_other_app"
        action = next((value for value in state.action if value.value), None)
        if action is not None:
            action_value = action.value.strip()
            if action_value == "android.intent.action.VIEW":
                # VIEW is data-dependent: a browser only for an http(s) Uri.
                data = next((value for value in state.data if value.value), None)
                if data is not None:
                    rule = self._data_destination(data.value)
                    if rule is not None:
                        label, scope, intent_type = rule
                        return scope, label, data, intent_type
                return "unknown", "", action, ""
            row = self.registries.intent_actions.get(action_value)
            if row is not None:
                return (
                    row.get("scope", "unknown"),
                    row.get("label", action_value),
                    action,
                    str(row.get("type") or ""),
                )
            for prefix in self.registries.intent_action_prefixes:
                if action_value.startswith(str(prefix.get("prefix") or "")):
                    return (
                        str(prefix.get("scope") or "unknown"),
                        str(prefix.get("label") or action_value),
                        action,
                        str(prefix.get("type") or ""),
                    )
        data = next((value for value in state.data if value.value), None)
        if data is not None:
            rule = self._data_destination(data.value)
            if rule is not None:
                label, scope, intent_type = rule
                return scope, label, data, intent_type
        return "unknown", "", None, ""

    def _data_destination(self, value: str) -> tuple[str, str, str] | None:
        text = value.strip().lower()
        for rule in self.registries.intent_data_rules:
            prefix = str(rule.get("prefix") or "").lower()
            if prefix and text.startswith(prefix):
                return (
                    str(rule.get("label") or prefix),
                    str(rule.get("scope") or "unknown"),
                    str(rule.get("type") or ""),
                )
        return None

    def _is_ussd_forwarding(self, value: str) -> bool:
        """True for a ``tel:`` Uri that starts with an ``IND_USSD_FORWARDING`` code."""
        text = (value or "").strip().lower()
        if not text:
            return False
        bare = text[4:] if text.startswith("tel:") else text
        for prefix in self.ussd_prefixes:
            code = prefix.strip().lower()
            if not code:
                continue
            if text.startswith(code):
                return True
            if code.startswith("tel:") and bare.startswith(code[4:]):
                return True
        return False

    def _action_type(self, value: str) -> str:
        row = self.registries.intent_actions.get((value or "").strip())
        if row is not None:
            return str(row.get("type") or "")
        for prefix in self.registries.intent_action_prefixes:
            if (value or "").strip().startswith(str(prefix.get("prefix") or "")):
                return str(prefix.get("type") or "")
        return ""

    def _intent_type(self, state: IntentState, scope: str, resolution: str) -> str:
        """Classify the resolved intent with the registry's fixed vocabulary."""
        if resolution == "unresolved":
            return "unresolved"
        if scope == "own_app":
            return "internal"
        data = next((value for value in state.data if value.value), None)
        if data is not None and self._is_ussd_forwarding(data.value):
            return "dialer_call"
        action = next((value for value in state.action if value.value), None)
        if action is not None:
            intent_type = self._action_type(action.value)
            if intent_type:
                return intent_type
        if data is not None:
            rule = self._data_destination(data.value)
            if rule is not None and rule[2]:
                return rule[2]
        if scope == "external_app":
            return "launch_other_app"
        return "other_implicit"

    # -- one sink call -----------------------------------------------------
    def resolve_hit(self, hit: ApiHit, sink: IntentSinkDef) -> IntentFinding:
        key = (
            hit.location.source or "base",
            hit.location.class_name,
            hit.location.method,
            hit.location.descriptor,
        )
        sink_location = Location(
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
        finding = IntentFinding(
            sink_id=sink.sink_id,
            sink_api=f"{sink.class_descriptor}->{sink.method_name}",
            kind=sink.kind,  # type: ignore[arg-type]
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
            sink_location=sink_location,
        )
        self._deadline = time.monotonic() + 1.5
        self._expired = False
        try:
            self._build_index()
            method = self._method(key)
            if method is None:
                finding.detail = "sink call site could not be re-read"
                return finding
            index = method.offset_index().get(hit.location.offset)
            if index is None:
                finding.detail = "sink call offset not found in the method"
                return finding
            insn = method.insns[index]
            arguments = explicit_arguments(insn)
            if sink.intent_index >= len(arguments):
                finding.detail = f"Intent argument {sink.intent_index} is out of range"
                return finding
            register = arguments[sink.intent_index]
            state = self._intent_of(key, method, index, register, 0, frozenset())
            self._apply_setters(key, method, index, register, state, 0, frozenset())
            action = next((value for value in state.action if value.value), None)
            data = next((value for value in state.data if value.value), None)
            mime = next((value for value in state.mime if value.value), None)
            package = next((value for value in state.package if value.value), None)
            component = next((value for value in state.component if value.value), None)
            scope, label, decisive, _intent_type = self._destination(state)
            if data is not None and self._is_ussd_forwarding(data.value):
                # A call-forwarding MMI code reaches the dialer, not a plain
                # dial screen: label it for the report and flag it for F11_T03.
                scope = "system_capability"
                label = "Dialer: call forwarding code"
                decisive = data
                finding.ussd_forwarding = True
            explicit = bool(
                (package is not None and package.value)
                or (component is not None and component.value)
                or state.pinned
            )
            if not state.action and not state.package and not state.component and not state.data:
                resolution = "unresolved"
            elif state.unknown:
                resolution = "partial" if (label or action or data) else "unresolved"
            else:
                resolution = "resolved" if label else ("partial" if action or data else "unresolved")
            finding.action = action.value.strip() if action is not None else ""
            finding.target_package = package.value.strip() if package is not None else ""
            finding.target_component = _descriptor_to_dotted(component.value) if component is not None else ""
            finding.data = IntentData(
                uri=data.value.strip() if data is not None else "",
                scheme=_scheme_of(data.value) if data is not None else "",
            )
            finding.mime = mime.value.strip() if mime is not None else ""
            finding.categories = sorted({value.value for value in state.categories if value.value})
            finding.extras_keys = list(state.extras_keys)
            finding.destination_scope = scope  # type: ignore[assignment]
            finding.destination_label = label or (finding.target_package or finding.action or "unknown")
            finding.intent_type = self._intent_type(state, scope, resolution)
            finding.resolution = resolution  # type: ignore[assignment]
            finding.explicitness = (
                "unresolved"
                if resolution == "unresolved"
                else ("explicit" if explicit else "implicit")
            )
            finding.is_finding = (
                resolution != "unresolved"
                and scope not in ("own_app", "unknown")
            )
            finding.candidates = [
                value.value
                for value in [*state.package, *state.action, *state.component, *state.data]
                if value.value
            ][:12]
            if decisive is not None and decisive.origin is not None and decisive.origin.line > 0:
                finding.destination_location = decisive.origin.location()
            if state.construction is not None and state.construction.line > 0:
                finding.construction_location = state.construction.location()
            if not finding.destination_location:
                finding.destination_location = sink_location.model_copy()
            if not finding.construction_location:
                finding.construction_location = sink_location.model_copy()
            if scope == "own_app":
                finding.detail = "the intent targets the app itself"
            elif resolution == "unresolved":
                finding.detail = "the Intent argument could not be resolved"
            elif scope == "unknown":
                finding.detail = "the destination could not be decided"
            return finding
        except Exception as exc:  # pragma: no cover - defensive
            self._note(
                f"intent resolution failed at {hit.location.smali_file}:{hit.location.line}: "
                f"{type(exc).__name__}: {exc}"
            )
            finding.detail = f"resolution error: {type(exc).__name__}"
            return finding


def _concat(base: Candidates, tail: Candidates) -> Candidates:
    values: list[_Value] = []
    for first in base.values:
        for second in tail.values:
            values.append(_Value("string", first.value + second.value, first.origin, list(first.parts)))
    if not values:
        return Candidates(unknown=True)
    return Candidates(values=values, unknown=base.unknown or tail.unknown)


# ---------------------------------------------------------------------------
# Phase result
# ---------------------------------------------------------------------------
@dataclass
class IntentResult:
    findings: list[IntentFinding] = field(default_factory=list)
    sink_calls: int = 0
    limitations: list[str] = field(default_factory=list)
    index_truncated: bool = False

    def to_json(self) -> dict[str, Any]:
        by_scope: dict[str, int] = {}
        by_resolution: dict[str, int] = {}
        for finding in self.findings:
            by_scope[finding.destination_scope] = by_scope.get(finding.destination_scope, 0) + 1
            by_resolution[finding.resolution] = by_resolution.get(finding.resolution, 0) + 1
        return {
            "sink_calls": self.sink_calls,
            "by_scope": dict(sorted(by_scope.items())),
            "by_resolution": dict(sorted(by_resolution.items())),
            "unresolved": self.unresolved_count(),
            "intent_summary": summarize_intent_types(self.findings),
            "limitations": list(self.limitations),
            "index_truncated": self.index_truncated,
            "intent_findings": [finding.model_dump() for finding in self.findings],
        }

    def write(self, path: Path) -> None:
        path.write_text(
            json.dumps(self.to_json(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    def unresolved_count(self) -> int:
        return sum(1 for finding in self.findings if finding.resolution == "unresolved")

    def findings_for(
        self,
        scopes: Iterable[str],
        actions: Iterable[str] = (),
        explicitness: str = "",
        intent_types: Iterable[str] = (),
        ussd_forwarding: bool | None = None,
    ) -> list[IntentFinding]:
        wanted_scopes = set(scopes)
        wanted_actions = {action.strip() for action in actions if action}
        wanted_types = {str(value) for value in intent_types if str(value)}
        rows: list[IntentFinding] = []
        for finding in self.findings:
            if not finding.is_finding:
                continue
            if finding.destination_scope not in wanted_scopes:
                continue
            if wanted_actions and finding.action not in wanted_actions:
                continue
            if explicitness and finding.explicitness != explicitness:
                continue
            if wanted_types and finding.intent_type not in wanted_types:
                continue
            if ussd_forwarding is not None and finding.ussd_forwarding != ussd_forwarding:
                continue
            rows.append(finding)
        return rows

    def summary(self) -> str:
        resolved = sum(1 for row in self.findings if row.resolution == "resolved")
        partial = sum(1 for row in self.findings if row.resolution == "partial")
        return (
            f"{self.sink_calls} intent sink call(s): {resolved} resolved, "
            f"{partial} partial, {self.unresolved_count()} unresolved"
        )


def summarize_intent_types(findings: Iterable[IntentFinding]) -> dict[str, dict[str, Any]]:
    """``{intent_type: {count, destinations[]}}`` over the given findings."""
    counts: dict[str, int] = {}
    destinations: dict[str, set[str]] = {}
    for finding in findings:
        name = finding.intent_type or "unresolved"
        counts[name] = counts.get(name, 0) + 1
        bucket = destinations.setdefault(name, set())
        if finding.is_finding and finding.destination_label:
            bucket.add(finding.destination_label)
    return {
        name: {"count": counts[name], "destinations": sorted(destinations.get(name, set()))}
        for name in sorted(counts)
    }


def analyze_intent(
    hits_path: Path,
    extracted: Any,
    registries: Registries,
    config: Config,
    *,
    package: str | None = None,
    own_components: Iterable[str] = (),
) -> IntentResult:
    """Resolve the Intent argument of every intent sink call found in phase 2."""
    result = IntentResult()
    if not registries.intent_sinks:
        return result
    resolver = IntentResolver(
        extracted,
        registries,
        config,
        disasm_dir=hits_path.parent / "disasm",
        package=package,
        own_components=own_components,
    )
    for hit in iter_hits(hits_path):
        sink = registries.intent_sink_by_id.get(hit.api_id)
        if sink is None:
            continue
        result.sink_calls += 1
        result.findings.append(resolver.resolve_hit(hit, sink))
    result.limitations = list(resolver.limitations)
    result.index_truncated = resolver.index_truncated
    log.debug("intent destinations: %s", result.summary())
    return result
