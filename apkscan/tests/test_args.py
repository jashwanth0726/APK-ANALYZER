from __future__ import annotations

import sys
from pathlib import Path

from apkscan.androguard_compat import ResolvedInstruction, parse_dex
from apkscan.p7_args.args import _resolve_register


def insn(name, registers, literal=None, text=None, kind=None, descriptor=None):
    return ResolvedInstruction(
        opcode=0,
        name=name,
        offset=0,
        absolute_offset=None,
        text=text or name,
        kind=kind,
        class_descriptor=descriptor,
        registers=registers,
        literal=literal,
    )


def test_const_and_move_chain():
    instructions = [
        insn("const/16", [0], literal=2, text="const/16 v0, 0x2"),
        insn("move-object", [1, 0], text="move-object v1, v0"),
        insn("invoke-virtual", [1], text="invoke-virtual {v1}"),
    ]
    resolved = _resolve_register(instructions, 2, 1)
    assert resolved.state == "resolved"
    assert resolved.value == 2


def test_const_string_is_resolved():
    instructions = [
        insn("const-string", [3], literal="sms:", text='const-string v3, "sms:"', kind="string"),
        insn("invoke-virtual", [3], text="invoke-virtual {v3}"),
    ]
    resolved = _resolve_register(instructions, 1, 3)
    assert resolved.state == "resolved"
    assert resolved.value == "sms:"


def test_unresolved_when_no_constant_write():
    instructions = [
        insn("invoke-virtual", [0, 1], text="invoke-virtual {v0, v1}"),
        insn("invoke-virtual", [1], text="invoke-virtual {v1}"),
    ]
    resolved = _resolve_register(instructions, 1, 1)
    assert resolved.state == "unresolved"


def test_move_result_is_partial():
    instructions = [
        insn("move-result", [0], text="move-result v0"),
        insn("invoke-virtual", [0], text="invoke-virtual {v0}"),
    ]
    resolved = _resolve_register(instructions, 1, 0)
    assert resolved.state == "partial"


def test_range_invoke_exposes_all_registers(tmp_path: Path):
    sys.path.insert(0, str(Path(__file__).parent / "fixtures"))
    import build

    dex = parse_dex(build.sms_dex(), "classes.dex")
    klass = dex.find_class("Lcom/example/smsfixture/SmsReceiver;")
    method = next(item for item in klass.methods() if item.name == "onReceive")
    range_call = [
        item for item in method.instructions() if item.name == "invoke-virtual/range"
    ][0]
    assert range_call.registers == [0, 1, 2, 3, 4, 5]
    assert range_call.class_descriptor == "Landroid/telephony/SmsManager;"
    assert range_call.member_name == "sendTextMessage"
