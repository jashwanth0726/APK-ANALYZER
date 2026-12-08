"""Opt-in static decryption of literal-key payloads (FIX 7).

The dropper locator (``p7_args.droppers``) records, for a decrypt-and-write
chain, the algorithm and whether the key came from a plain DEX string
constant.  When ``--try-static-decrypt`` is on, this module applies exactly
that algorithm to exactly that asset -- no code from the sample is ever
executed -- and accepts the result only when it is a real DEX, ZIP/APK or ELF.

Supported plans are deliberately narrow:

* ``AES/ECB/*`` with a 16/24/32-byte constant key,
* ``AES/CBC/*`` with a constant key *and* a constant 16-byte IV,
* ``XOR`` with a constant key.

Anything else is reported as ``static_decrypt_failed`` with a reason.  The key
value never reaches a report: only its provenance and length do, and the
decrypted payload is written under ``<sample out>/unpacked/``.
"""
from __future__ import annotations

import hashlib
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from ..config import Config
from ..logging_util import get_logger

if TYPE_CHECKING:  # pragma: no cover - typing only, avoids an import cycle
    from ..p7_args.droppers import PayloadDecryption

log = get_logger(__name__)

MAX_DECRYPT_BYTES = 64 * 1024 * 1024
_SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]")
_MAGIC_EXT = {"dex": "dex", "zip": "apk", "elf": "so"}


def payload_magic(data: bytes) -> str:
    """``dex``, ``zip``, ``elf`` or an empty string for an invalid payload."""
    if len(data) >= 0x70 and data[:4] == b"dex\n" and data[4:7].isdigit():
        return "dex"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if data.startswith(b"\x7fELF"):
        return "elf"
    return ""


@dataclass
class DecryptOutcome:
    finding: "PayloadDecryption"
    ok: bool
    reason: str = ""
    magic: str = ""
    name: str = ""
    path: Path | None = None
    sha256: str = ""

    def to_json(self) -> dict:
        payload = self.finding.to_json()
        payload.update(
            {
                "status": "decrypted" if self.ok else "static_decrypt_failed",
                "reason": self.reason,
                "magic": self.magic,
                "output": str(self.path.name) if self.path else "",
                "sha256": self.sha256,
            }
        )
        return payload


def read_asset(apk_path: Path, name: str, config: Config) -> bytes:
    """Read one top-level entry from the original APK, bounded in size."""
    if not name:
        raise ValueError("no asset name")
    with zipfile.ZipFile(apk_path) as archive:
        try:
            info = archive.getinfo(name)
        except KeyError as exc:
            raise ValueError(f"asset not found: {name}") from exc
        if info.file_size > min(MAX_DECRYPT_BYTES, config.max_uncompressed_bytes):
            raise ValueError(f"payload exceeds the size limit ({info.file_size} bytes)")
        if info.flag_bits & 0x1:
            info.flag_bits &= ~0x1
        try:
            with archive.open(info) as handle:
                data = handle.read(MAX_DECRYPT_BYTES + 1)
        except NotImplementedError:
            # A non-standard compression method is an anti-analysis trick.
            # Use the same lenient recovery phase 1 applies, never crash the
            # whole run on an asset read.
            from .extract import _read_entry_lenient

            data, _method = _read_entry_lenient(apk_path, info, config)
            if data is None:
                raise ValueError(
                    f"asset {name}: compression method {info.compress_type} is "
                    "not standard and could not be recovered"
                ) from None
    if len(data) > MAX_DECRYPT_BYTES:
        raise ValueError("payload exceeds the size limit")
    return data


def _unpad(data: bytes) -> bytes:
    if not data:
        return data
    pad = data[-1]
    if 1 <= pad <= 16 and len(data) >= pad and data[-pad:] == bytes([pad]) * pad:
        return data[:-pad]
    return data


def _decrypt(algorithm: str, key: bytes, iv: bytes | None, data: bytes) -> bytes:
    upper = algorithm.upper()
    if upper.startswith("XOR"):
        if not key:
            raise ValueError("XOR key is empty")
        return bytes(byte ^ key[index % len(key)] for index, byte in enumerate(data))
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except Exception as exc:  # pragma: no cover - optional dependency
        raise RuntimeError(f"cryptography is not installed: {exc}") from exc
    if "AES" not in upper:
        raise ValueError(f"unsupported algorithm {algorithm!r}")
    if "ECB" in upper:
        mode = modes.ECB()
    elif "CBC" in upper:
        if not iv or len(iv) != 16:
            raise ValueError("AES/CBC needs a constant 16-byte IV")
        mode = modes.CBC(iv)
    else:
        raise ValueError(f"unsupported AES mode in {algorithm!r}")
    decryptor = Cipher(algorithms.AES(key), mode).decryptor()
    return decryptor.update(data) + decryptor.finalize()


def decrypt_payload(
    finding: "PayloadDecryption",
    apk_path: Path,
    outdir: Path,
    config: Config,
) -> DecryptOutcome:
    """Apply the recorded plan once; never raise for a hostile asset."""
    outcome = DecryptOutcome(finding=finding, ok=False)
    if not finding.asset:
        outcome.reason = "the decryptor's input asset could not be resolved"
        return outcome
    if finding.key_source != "constant_string" or not finding.key:
        outcome.reason = f"key source {finding.key_source!r} is not a literal"
        return outcome
    try:
        data = read_asset(apk_path, finding.asset, config)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        outcome.reason = str(exc)
        return outcome
    try:
        decrypted = _decrypt(finding.algorithm, finding.key, finding.iv, data)
    except (RuntimeError, ValueError) as exc:
        outcome.reason = str(exc)
        return outcome

    candidates = [decrypted]
    unpadded = _unpad(decrypted)
    if unpadded != decrypted:
        candidates.insert(0, unpadded)
    for candidate in candidates:
        magic = payload_magic(candidate)
        if not magic:
            continue
        name = _output_name(finding.asset, magic)
        path = outdir / "unpacked" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(candidate)
        outcome.ok = True
        outcome.magic = magic
        outcome.name = name
        outcome.path = path
        outcome.sha256 = hashlib.sha256(candidate).hexdigest()
        outcome.reason = "decrypted and validated as " + magic
        log.info("static decrypt: %s -> %s (%s)", finding.asset, name, magic)
        return outcome

    outcome.reason = "decrypted bytes are not a DEX, ZIP/APK or ELF"
    return outcome


def _output_name(asset: str, magic: str) -> str:
    stem = Path(asset.replace("\\", "/")).name
    stem = _SAFE_NAME.sub("_", stem) or "payload"
    if "." in stem:
        stem = stem.rsplit(".", 1)[0]
    return f"{stem}.{_MAGIC_EXT[magic]}"
