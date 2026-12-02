"""Runtime configuration and registry file discovery."""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

API_REGISTRY_NAME = "api_registry_v2_4_smali.json"
FEATURE_REGISTRY_NAME = "feature_registry_F01_F55_v3_2.json"

#: Extensions that may legitimately carry compressed media, mapped to the
#: container tags whose magic bytes justify skipping the entropy heuristic.
#: A file is exempt only when *both* the extension and the magic agree; a DEX
#: or ELF renamed to ``.mp3``/``.png`` is still reported as a mismatch.
EXEMPT_MEDIA_FORMATS: dict[str, tuple[str, ...]] = {
    ".mp3": ("id3", "mpeg_frame"),
    ".ogg": ("ogg",),
    ".oga": ("ogg",),
    ".png": ("png",),
    ".jpg": ("jpeg",),
    ".jpeg": ("jpeg",),
    ".gif": ("gif",),
    ".webp": ("webp",),
    ".mp4": ("ftyp",),
    ".m4a": ("ftyp",),
    ".m4v": ("ftyp",),
    ".3gp": ("ftyp",),
    ".zip": ("zip",),
    ".jar": ("zip",),
    ".apk": ("zip",),
}

INDEX_MODES = ("full", "hits-only")


@dataclass(slots=True)
class Config:
    """All tunable limits. Defaults are safe for hostile input."""

    max_uncompressed_bytes: int = 512 * 1024 * 1024
    max_compression_ratio: float = 200.0
    max_archive_entries: int = 50_000
    max_dex_files: int = 64
    max_class_errors: int = 50
    max_string_bytes: int = 200_000
    scan_asset_strings: bool = True
    max_asset_string_bytes: int = 256 * 1024
    json_array_max_bytes: int = 32 * 1024 * 1024
    full_report: bool = False
    no_manifest: bool = False
    verbose: bool = False
    entropy_threshold: float = 7.2
    max_hits_in_json: int = 200_000
    index_mode: str = "hits-only"

    @classmethod
    def from_cli(cls, **kwargs: object) -> "Config":
        config = cls()
        for key, value in kwargs.items():
            if value is not None and hasattr(config, key):
                setattr(config, key, value)
        return config


def _candidates() -> list[Path]:
    here = Path(__file__).resolve()
    roots = [here.parents[1], here.parents[2], Path.cwd(), Path.cwd().parent]
    paths: list[Path] = []
    for root in roots:
        paths.append(root / "registries")
        paths.append(root)
    env = os.environ.get("APKSCAN_REGISTRY_DIR")
    if env:
        paths.insert(0, Path(env))
    return paths


def find_registry_dir(explicit: str | Path | None = None) -> Path:
    """Locate the directory that holds the two registry JSON files."""
    if explicit:
        path = Path(explicit)
        if (path / API_REGISTRY_NAME).is_file():
            return path
        raise FileNotFoundError(f"registry directory has no {API_REGISTRY_NAME}: {path}")
    seen: set[Path] = set()
    for candidate in _candidates():
        if candidate in seen:
            continue
        seen.add(candidate)
        if (candidate / API_REGISTRY_NAME).is_file() and (
            candidate / FEATURE_REGISTRY_NAME
        ).is_file():
            return candidate
    raise FileNotFoundError(
        "could not locate the registry JSON files; pass --registry-dir or set "
        "APKSCAN_REGISTRY_DIR"
    )


def fail(message: str) -> None:
    print(f"apkscan: error: {message}", file=sys.stderr)
