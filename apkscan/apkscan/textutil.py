"""Text sanitisation for hostile DEX content.

An obfuscated DEX may contain unpaired UTF-16 surrogates in its string pool.
Python keeps those in ``str`` but refuses to encode them as UTF-8, which used
to abort the whole class while writing smali.  ``safe_text`` turns every
undecodable code point into its literal backslash escape (``\\ud800``), so the
content is preserved in reviewable form and the line count never changes.
"""
from __future__ import annotations

import json
from typing import Any


def safe_text(value: object) -> str:
    """Return ``value`` as a UTF-8 encodable string.

    Encoding with ``errors="backslashreplace"`` and decoding again replaces
    lone surrogates with the literal text ``\\ud800`` (and any other
    unencodable code point with its escape), which is exactly what an analyst
    needs to see in a smali file.
    """
    if isinstance(value, str):
        text = value
    elif value is None:
        return ""
    else:
        text = str(value)
    try:
        return text.encode("utf-8", "backslashreplace").decode("utf-8")
    except UnicodeDecodeError:  # pragma: no cover - defensive
        return text.encode("utf-8", "replace").decode("utf-8")


def jsonl(payload: dict[str, Any]) -> str:
    """Serialise one JSONL record with ASCII escapes only.

    ``ensure_ascii=True`` keeps lone surrogates out of the byte stream even if
    a value bypassed :func:`safe_text`.
    """
    return json.dumps(payload, sort_keys=True, ensure_ascii=True) + "\n"


def json_text(payload: Any) -> str:
    """Serialise a JSON document with a trailing newline, ASCII-escaped."""
    return json.dumps(payload, ensure_ascii=True) + "\n"
