"""A tiny DEX writer for tests.

The fixtures are synthetic, benign and built in-process: no sample is
downloaded and nothing is ever executed.  Only the handful of instruction
formats the tests need are implemented.
"""
from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass, field

ACC_PUBLIC = 0x1
ACC_PRIVATE = 0x2
ACC_STATIC = 0x8
ACC_FINAL = 0x10
ACC_CONSTRUCTOR = 0x10000


def uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def parse_member(ref) -> tuple[str, str, str]:
    """Accept either a tuple or smali ``Lcls;->name(proto)`` / ``name:type``."""
    if isinstance(ref, tuple):
        return ref
    cls, rest = str(ref).split("->", 1)
    if "(" in rest:
        name, proto = rest.split("(", 1)
        return (cls, name, "(" + proto)
    name, field_type = rest.split(":", 1)
    return (cls, name, field_type)


def _shorty_char(descriptor: str) -> str:
    if descriptor.startswith(("L", "[")):
        return "L"
    return descriptor


def _split_proto(proto: str) -> tuple[str, list[str]]:
    inside, ret = proto.strip()[1:].split(")", 1)
    params: list[str] = []
    index = 0
    while index < len(inside):
        start = index
        while inside[index] == "[":
            index += 1
        if inside[index] == "L":
            index = inside.index(";", index) + 1
        else:
            index += 1
        params.append(inside[start:index])
    return ret, params


@dataclass
class FieldSpec:
    name: str
    type: str
    access: int = ACC_PUBLIC


@dataclass
class MethodSpec:
    name: str
    proto: str
    access: int = ACC_PUBLIC
    code: list[tuple] | None = None


@dataclass
class ClassSpec:
    name: str
    superclass: str | None
    interfaces: list[str] = field(default_factory=list)
    fields: list[FieldSpec] = field(default_factory=list)
    methods: list[MethodSpec] = field(default_factory=list)

    def add_method(self, name: str, proto: str, access: int = ACC_PUBLIC, code=None) -> MethodSpec:
        method = MethodSpec(name, proto, access, code)
        self.methods.append(method)
        return method


class DexBuilder:
    def __init__(self, source_file: str = "Fixture.java") -> None:
        self.classes: list[ClassSpec] = []
        self.method_refs: set[tuple[str, str, str]] = set()
        self.field_refs: set[tuple[str, str, str]] = set()
        self.strings: set[str] = {source_file}
        self.source_file = source_file

    def add_class(
        self,
        name: str,
        superclass: str | None = "Ljava/lang/Object;",
        interfaces: list[str] | None = None,
    ) -> ClassSpec:
        spec = ClassSpec(name, superclass, list(interfaces or []))
        self.classes.append(spec)
        return spec

    # -- instruction encoding ---------------------------------------------
    @staticmethod
    def _insn_words(insn: tuple) -> int:
        """Code units the encoded instruction occupies (needed for branches)."""
        op = insn[0]
        if op in ("const/4", "move-object", "move-result-object", "return-void",
                  "return-object", "move-result", "goto"):
            return 1
        if op in ("if-eqz", "if-nez"):
            return 2
        if op == "const":
            return 3
        return 2

    def _encode(
        self,
        insn: tuple,
        method: MethodSpec,
        index: int = 0,
        word_offsets: dict[int, int] | None = None,
    ) -> list[int]:
        op = insn[0]
        if op == "sput-object":
            _, register, ref = insn
            return [0x69 | (register << 8), self._field_index(ref)]
        if op == "iget-object":
            _, dest, source, ref = insn
            return [0x54 | (dest << 8), self._field_index(ref) | (source << 12)]
        if op == "iput-object":
            _, value, target, ref = insn
            return [0x5B | (value << 8), self._field_index(ref) | (target << 12)]
        if op == "move-result-object":
            _, register = insn
            return [0x0C | (register << 8)]
        if op == "move-result":
            _, register = insn
            return [0x0A | (register << 8)]
        if op == "check-cast":
            _, register, descriptor = insn
            return [0x1F | (register << 8), self._type_index(descriptor)]
        if op == "return-object":
            _, register = insn
            return [0x11 | (register << 8)]
        if op in ("if-eqz", "if-nez"):
            _, register, target = insn
            opcode = 0x38 if op == "if-eqz" else 0x39
            offsets = word_offsets or {}
            delta = offsets.get(int(target), 0) - offsets.get(index, 0)
            return [opcode | (register << 8), delta & 0xFFFF]
        if op == "goto":
            _, target = insn
            offsets = word_offsets or {}
            delta = offsets.get(int(target), 0) - offsets.get(index, 0)
            return [0x28 | ((delta & 0xFF) << 8)]
        if op == "const/4":
            _, register, value = insn
            return [0x12 | (register << 8) | ((value & 0xF) << 12)]
        if op == "const/16":
            _, register, value = insn
            return [0x13 | (register << 8), value & 0xFFFF]
        if op == "const":
            _, register, value = insn
            return [0x14 | (register << 8), value & 0xFFFF, (value >> 16) & 0xFFFF]
        if op == "const-string":
            _, register, text = insn
            return [0x1A | (register << 8), self._string_index(text)]
        if op == "const-class":
            _, register, descriptor = insn
            return [0x1C | (register << 8), self._type_index(descriptor)]
        if op == "new-instance":
            _, register, descriptor = insn
            return [0x22 | (register << 8), self._type_index(descriptor)]
        if op == "sget-object":
            _, register, ref = insn
            return [0x62 | (register << 8), self._field_index(ref)]
        if op == "move-object":
            _, dest, src = insn
            return [0x07 | (dest << 8) | (src << 12)]
        if op == "return-void":
            return [0x0E]
        if op in (
            "invoke-virtual",
            "invoke-static",
            "invoke-direct",
            "invoke-super",
            "invoke-interface",
        ):
            _, registers, ref = insn
            opcode = {
                "invoke-virtual": 0x6E,
                "invoke-super": 0x6F,
                "invoke-direct": 0x70,
                "invoke-static": 0x71,
                "invoke-interface": 0x72,
            }[op]
            count = len(registers)
            padded = list(registers) + [0] * (5 - count)
            c, d, e, f, g = padded
            first = opcode | (g << 8) | (count << 12)
            second = self._method_index(ref)
            third = c | (d << 4) | (e << 8) | (f << 12)
            return [first, second, third]
        if op in (
            "invoke-virtual/range",
            "invoke-static/range",
            "invoke-direct/range",
        ):
            _, registers, ref = insn
            opcode = {
                "invoke-virtual/range": 0x74,
                "invoke-direct/range": 0x76,
                "invoke-static/range": 0x77,
            }[op]
            first = registers[0]
            count = len(registers)
            return [opcode | (count << 8), self._method_index(ref), first]
        raise ValueError(f"unsupported fixture opcode {op}")

    # -- pools -------------------------------------------------------------
    def _string_index(self, text: str) -> int:
        return self._strings.index(text)

    def _type_index(self, descriptor: str) -> int:
        return self._types.index(self._type_of[descriptor])

    def _field_index(self, ref) -> int:
        return self._fields.index(parse_member(ref))

    def _method_index(self, ref) -> int:
        return self._methods.index(parse_member(ref))

    def _collect(self) -> None:
        types: set[str] = set()
        fields: set[tuple[str, str, str]] = set()
        methods: set[tuple[str, str, str]] = set()
        protos: set[tuple[str, tuple[str, ...]]] = set()

        def add_type(descriptor: str) -> None:
            if descriptor:
                types.add(descriptor)
                self.strings.add(descriptor)

        for spec in self.classes:
            add_type(spec.name)
            if spec.superclass:
                add_type(spec.superclass)
            for interface in spec.interfaces:
                add_type(interface)
            for field_spec in spec.fields:
                add_type(field_spec.type)
                self.strings.add(field_spec.name)
                fields.add((spec.name, field_spec.name, field_spec.type))
            for method in spec.methods:
                self.strings.add(method.name)
                ret, params = _split_proto(method.proto)
                add_type(ret)
                for param in params:
                    add_type(param)
                shorty = _shorty_char(ret) + "".join(_shorty_char(p) for p in params)
                self.strings.add(shorty)
                protos.add((ret, tuple(params)))
                methods.add((spec.name, method.name, method.proto))
                for insn in method.code or []:
                    if insn[0].startswith("invoke-"):
                        ref = parse_member(insn[2])
                        add_type(ref[0])
                        self.strings.add(ref[1])
                        ret2, params2 = _split_proto(ref[2])
                        add_type(ret2)
                        for param in params2:
                            add_type(param)
                        self.strings.add(
                            _shorty_char(ret2) + "".join(_shorty_char(p) for p in params2)
                        )
                        protos.add((ret2, tuple(params2)))
                        methods.add(ref)
                    elif insn[0] in ("sget-object", "sput-object"):
                        ref = parse_member(insn[2])
                        add_type(ref[0])
                        add_type(ref[2])
                        self.strings.add(ref[1])
                        fields.add(ref)
                    elif insn[0] in ("iget-object", "iput-object"):
                        ref = parse_member(insn[3])
                        add_type(ref[0])
                        add_type(ref[2])
                        self.strings.add(ref[1])
                        fields.add(ref)
                    elif insn[0] == "const-string":
                        self.strings.add(insn[2])
                    elif insn[0] == "const-class":
                        add_type(insn[2])
                    elif insn[0] == "new-instance":
                        add_type(insn[2])
                    elif insn[0] == "check-cast":
                        add_type(insn[2])

        self._types_set = types
        self._fields_set = fields
        self._methods_set = methods
        self._protos_set = protos

    # -- build -------------------------------------------------------------
    def build(self) -> bytes:
        self._collect()
        # surrogatepass keeps lone surrogates (which hostile DEX files really
        # contain) encodable in the fixture writer; Androguard sees MUTF-8.
        strings = sorted(
            self.strings, key=lambda value: value.encode("utf-16-be", "surrogatepass")
        )
        self._strings = strings
        string_index = {value: index for index, value in enumerate(strings)}
        self._type_of = {value: value for value in self._types_set}
        types = sorted(self._types_set, key=lambda value: string_index[value])
        self._types = types
        type_index = {value: index for index, value in enumerate(types)}

        protos = sorted(
            self._protos_set,
            key=lambda item: (
                type_index[item[0]],
                tuple(type_index[p] for p in item[1]),
            ),
        )
        self._protos = protos
        proto_index = {item: index for index, item in enumerate(protos)}

        fields = sorted(
            self._fields_set,
            key=lambda ref: (type_index[ref[0]], string_index[ref[1]], type_index[ref[2]]),
        )
        self._fields = fields
        methods = sorted(
            self._methods_set,
            key=lambda ref: (type_index[ref[0]], string_index[ref[1]], proto_index[_split_proto(ref[2])[0], tuple(_split_proto(ref[2])[1])]),
        )
        self._methods = methods

        class_defs = sorted(self.classes, key=lambda spec: type_index[spec.name])
        data_base = (
            0x70
            + 4 * len(strings)
            + 4 * len(types)
            + 12 * len(protos)
            + 8 * len(fields)
            + 8 * len(methods)
            + 32 * len(class_defs)
        )
        data = bytearray()

        def add(blob: bytes, align: int = 1) -> int:
            while (data_base + len(data)) % align:
                data.append(0)
            offset = data_base + len(data)
            data.extend(blob)
            return offset

        string_offsets = []
        for value in strings:
            encoded = value.encode("utf-8", "surrogatepass")
            string_offsets.append(
                add(
                    uleb(len(value.encode("utf-16-le", "surrogatepass")) // 2)
                    + encoded
                    + b"\x00"
                )
            )

        proto_params_off = []
        for _, params in protos:
            if not params:
                proto_params_off.append(0)
                continue
            blob = struct.pack("<I", len(params)) + b"".join(
                struct.pack("<H", type_index[p]) for p in params
            )
            proto_params_off.append(add(blob, 4))

        interface_offsets: dict[str, int] = {}
        for spec in class_defs:
            if not spec.interfaces:
                continue
            blob = struct.pack("<I", len(spec.interfaces)) + b"".join(
                struct.pack("<H", type_index[value]) for value in spec.interfaces
            )
            interface_offsets[spec.name] = add(blob, 4)

        code_offsets: dict[tuple[str, str, str], int] = {}
        for spec in class_defs:
            for method in spec.methods:
                if method.code is None:
                    continue
                words: list[int] = []
                max_reg = 0
                outs = 0
                word_offsets: dict[int, int] = {}
                cursor = 0
                for index, insn in enumerate(method.code):
                    word_offsets[index] = cursor
                    cursor += self._insn_words(insn)
                for index, insn in enumerate(method.code):
                    words.extend(self._encode(insn, method, index, word_offsets))
                    regs = [value for value in insn[1:] if isinstance(value, int)]
                    if insn[0].startswith("invoke-"):
                        regs = list(insn[1])
                        outs = max(outs, len(regs))
                    if regs:
                        max_reg = max(max_reg, max(regs))
                ret, params = _split_proto(method.proto)
                ins_size = len(params) + (0 if method.access & ACC_STATIC else 1)
                registers = max(ins_size, max_reg + 0) + 1
                header = struct.pack(
                    "<HHHHII", registers, ins_size, outs, 0, 0, len(words)
                )
                blob = header + b"".join(struct.pack("<H", word & 0xFFFF) for word in words)
                code_offsets[(spec.name, method.name, method.proto)] = add(blob, 4)

        class_data_offsets: dict[str, int] = {}
        for spec in class_defs:
            static_fields = sorted(
                (field_ for field_ in spec.fields if field_.access & ACC_STATIC),
                key=lambda field_: fields.index((spec.name, field_.name, field_.type)),
            )
            instance_fields = sorted(
                (field_ for field_ in spec.fields if not field_.access & ACC_STATIC),
                key=lambda field_: fields.index((spec.name, field_.name, field_.type)),
            )
            direct = []
            virtual = []
            for method in spec.methods:
                index = methods.index((spec.name, method.name, method.proto))
                entry = (index, method)
                if method.access & (ACC_STATIC | ACC_PRIVATE) or method.name == "<init>":
                    direct.append(entry)
                else:
                    virtual.append(entry)
            direct.sort(key=lambda item: item[0])
            virtual.sort(key=lambda item: item[0])
            blob = bytearray()
            blob.extend(uleb(len(static_fields)))
            blob.extend(uleb(len(instance_fields)))
            blob.extend(uleb(len(direct)))
            blob.extend(uleb(len(virtual)))
            for group in (static_fields, instance_fields):
                previous = 0
                for field_ in group:
                    index = fields.index((spec.name, field_.name, field_.type))
                    blob.extend(uleb(index - previous))
                    previous = index
                    blob.extend(uleb(field_.access))
            for group in (direct, virtual):
                previous = 0
                for index, method in group:
                    blob.extend(uleb(index - previous))
                    previous = index
                    blob.extend(uleb(method.access))
                    code_off = code_offsets.get((spec.name, method.name, method.proto), 0)
                    blob.extend(uleb(code_off))
            class_data_offsets[spec.name] = add(bytes(blob))

        # Map list (required by Androguard to enumerate the DEX).
        map_entries: list[tuple[int, int, int]] = [
            (0x0000, 1, 0),
            (0x0001, len(strings), 0x70),
            (0x0002, len(types), 0x70 + 4 * len(strings)),
            (0x0003, len(protos), 0x70 + 4 * len(strings) + 4 * len(types)),
            (
                0x0004,
                len(fields),
                0x70 + 4 * len(strings) + 4 * len(types) + 12 * len(protos),
            ),
            (
                0x0005,
                len(methods),
                0x70 + 4 * len(strings) + 4 * len(types) + 12 * len(protos) + 8 * len(fields),
            ),
            (
                0x0006,
                len(class_defs),
                0x70
                + 4 * len(strings)
                + 4 * len(types)
                + 12 * len(protos)
                + 8 * len(fields)
                + 8 * len(methods),
            ),
        ]
        if string_offsets:
            map_entries.append((0x2002, len(strings), string_offsets[0]))
        type_list_offsets = [offset for offset in proto_params_off if offset] + list(
            interface_offsets.values()
        )
        if type_list_offsets:
            map_entries.append((0x1001, len(type_list_offsets), min(type_list_offsets)))
        if code_offsets:
            map_entries.append((0x2001, len(code_offsets), min(code_offsets.values())))
        if class_data_offsets:
            map_entries.append((0x2000, len(class_data_offsets), min(class_data_offsets.values())))
        while (data_base + len(data)) % 4:
            data.append(0)
        map_off = data_base + len(data)
        map_entries.append((0x1000, 1, map_off))
        map_entries.sort(key=lambda item: item[2])
        map_blob = struct.pack("<I", len(map_entries)) + b"".join(
            struct.pack("<HHII", kind, 0, count, offset)
            for kind, count, offset in map_entries
        )
        data.extend(map_blob)

        header = bytearray(0x70)
        header[0:8] = b"dex\n035\x00"
        struct.pack_into("<I", header, 0x34, map_off)
        struct.pack_into("<I", header, 0x20, 0)
        struct.pack_into("<I", header, 0x24, 0x70)
        struct.pack_into("<I", header, 0x28, 0x12345678)
        struct.pack_into("<I", header, 0x38, len(strings))
        struct.pack_into("<I", header, 0x3C, 0x70)
        struct.pack_into("<I", header, 0x40, len(types))
        struct.pack_into("<I", header, 0x44, 0x70 + 4 * len(strings))
        struct.pack_into("<I", header, 0x48, len(protos))
        struct.pack_into("<I", header, 0x4C, 0x70 + 4 * len(strings) + 4 * len(types))
        struct.pack_into(
            "<I", header, 0x50, len(fields)
        )
        struct.pack_into(
            "<I",
            header,
            0x54,
            0x70 + 4 * len(strings) + 4 * len(types) + 12 * len(protos),
        )
        struct.pack_into("<I", header, 0x58, len(methods))
        struct.pack_into(
            "<I",
            header,
            0x5C,
            0x70 + 4 * len(strings) + 4 * len(types) + 12 * len(protos) + 8 * len(fields),
        )
        struct.pack_into("<I", header, 0x60, len(class_defs))
        struct.pack_into(
            "<I",
            header,
            0x64,
            0x70
            + 4 * len(strings)
            + 4 * len(types)
            + 12 * len(protos)
            + 8 * len(fields)
            + 8 * len(methods),
        )
        struct.pack_into("<I", header, 0x68, len(data))
        struct.pack_into("<I", header, 0x6C, data_base)

        body = bytearray()
        body.extend(b"".join(struct.pack("<I", offset) for offset in string_offsets))
        body.extend(b"".join(struct.pack("<I", string_index[value]) for value in types))
        for index, (ret, params) in enumerate(protos):
            shorty = _shorty_char(ret) + "".join(_shorty_char(p) for p in params)
            body.extend(
                struct.pack(
                    "<III", string_index[shorty], type_index[ret], proto_params_off[index]
                )
            )
        for class_name, name, type_name in fields:
            body.extend(
                struct.pack(
                    "<HHI",
                    type_index[class_name],
                    type_index[type_name],
                    string_index[name],
                )
            )
        for class_name, name, proto in methods:
            ret, params = _split_proto(proto)
            body.extend(
                struct.pack(
                    "<HHI",
                    type_index[class_name],
                    proto_index[(ret, tuple(params))],
                    string_index[name],
                )
            )
        for spec in class_defs:
            body.extend(
                struct.pack(
                    "<IIIIIIII",
                    type_index[spec.name],
                    ACC_PUBLIC,
                    type_index[spec.superclass] if spec.superclass else 0xFFFFFFFF,
                    interface_offsets.get(spec.name, 0),
                    string_index[self.source_file],
                    0,
                    class_data_offsets[spec.name],
                    0,
                )
            )

        payload = bytes(header) + bytes(body) + bytes(data)
        payload = bytearray(payload)
        struct.pack_into("<I", payload, 0x20, len(payload))
        signature = hashlib.sha1(bytes(payload[32:])).digest()
        payload[12:32] = signature
        checksum = zlib.adler32(bytes(payload[12:])) & 0xFFFFFFFF
        struct.pack_into("<I", payload, 8, checksum)
        return bytes(payload)
