"""Physical-line handling shared by the disassembly writer and the viewer.

The report links evidence to ``disasm/<Class>.smali`` line numbers, and the
viewer numbers the same file again.  The two can only agree when a line break
means exactly one thing: ``"\\n"``.  ``str.splitlines`` also breaks on form
feed, vertical tab, the C1 separators (0x85) and U+2028/U+2029, so a single
string constant containing one of them would shift every line number after it.

Two rules keep writer and viewer in step:

* the writer escapes every character that could start or break a physical line
  before it writes it (:func:`escape_control_characters`,
  :func:`escape_smali_string`);
* everyone who numbers a written file splits it with :func:`split_lines`, which
  splits on ``"\\n"`` and nothing else.
"""
from __future__ import annotations

#: Characters escaped by name; everything else in the control ranges becomes
#: ``\uXXXX`` so the escaped form is unambiguous.
_NAMED_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _needs_escape(code: int) -> bool:
    """True for a character Python's ``splitlines`` would treat as a break."""
    return (
        code < 0x20
        or 0x7F <= code <= 0x9F
        or code in (0x2028, 0x2029)
        # Unpaired surrogates cannot be encoded as UTF-8; escape them too so a
        # written line is always representable.
        or 0xD800 <= code <= 0xDFFF
    )


def _escape_character(char: str) -> str:
    named = _NAMED_ESCAPES.get(char)
    if named is not None:
        return named
    return f"\\u{ord(char):04x}"


def escape_control_characters(text: str) -> str:
    """Escape every character that could break or split a physical line.

    Backslashes and quotes are left alone: a reader of the smali text keeps
    whatever escaping the disassembler already produced.
    """
    if not text:
        return text
    out: list[str] = []
    for char in text:
        if char in _NAMED_ESCAPES or _needs_escape(ord(char)):
            out.append(_escape_character(char))
        else:
            out.append(char)
    return "".join(out)


def escape_smali_string(value: str) -> str:
    """Escape a DEX string as the body of a smali string literal.

    Backslash and double quote are escaped as smali requires, and every control
    character or Unicode line separator becomes a visible ``\\uXXXX`` escape so
    the literal can never span two physical lines.
    """
    out: list[str] = []
    for char in value:
        if char == "\\":
            out.append("\\\\")
        elif char == '"':
            out.append('\\"')
        elif char in _NAMED_ESCAPES or _needs_escape(ord(char)):
            out.append(_escape_character(char))
        else:
            out.append(char)
    return "".join(out)


def split_lines(text: str) -> list[str]:
    """Split ``text`` into physical lines on ``"\\n"`` only.

    A single trailing terminator is dropped so the result matches the writer's
    1-based counter: element ``n - 1`` is line ``n``.
    """
    if not text:
        return []
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines
