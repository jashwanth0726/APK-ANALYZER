"""Runtime configuration and registry file discovery."""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

#: Registry file names.  The actual names are chosen later; these placeholders
#: are deliberately obvious so a half-migrated tree fails loudly rather than
#: silently picking a stale file.
API_REGISTRY_NAME = "api_registry_PLACEHOLDER.json"
FEATURE_REGISTRY_NAME = "feature_registry_PLACEHOLDER.json"
MANIFEST_SIGNALS_NAME = "manifest_signals.json"
LIBRARY_FINGERPRINTS_NAME = "library_fingerprints.json"
PACKER_FINGERPRINTS_NAME = "packer_fingerprints.json"

#: A root (first package segment) with at least this many classes is a
#: candidate for renamed-library detection.
RENAMED_LIB_MIN_CLASSES = 50
#: Fraction of a root's classes (weighted by class count) whose second- or
#: third-level sub-package must match one library family.
RENAMED_LIB_MATCH_RATIO = 0.6

#: A non-media asset at least this large, with this entropy and no recognised
#: magic, is treated as an encrypted or unknown payload.
ENCRYPTED_PAYLOAD_MIN_BYTES = 256 * 1024
ENCRYPTED_PAYLOAD_ENTROPY = 7.9
ENCRYPTED_PAYLOAD_SAMPLE_BYTES = 1024 * 1024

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

#: A class that defines this many distinct methods whose signatures match one
#: library family's ``method_signatures`` is library evidence (never a name).
LIBRARY_METHOD_SIGNATURE_MIN = 2

#: A class that contains this many distinct characteristic strings of one
#: library family is library evidence even when its methods were renamed.
LIBRARY_STRING_FINGERPRINT_MIN = 2

#: Thresholds for the manifest-versus-DEX completeness verdict (CHANGE 4).
COMPLETENESS_COMPLETE_RATIO = 0.9
COMPLETENESS_PARTIAL_RATIO = 0.3

#: A ZIP entry whose encryption flag is set is only "fake" when most entries
#: carry it; a single stray flag is an ordinary encryption feature.
FAKE_ENCRYPTION_RATIO = 0.5

#: Loader/unpacker APIs.  A class that invokes at least two *distinct* entries
#: from this set is treated as loader context, which caps API-only evidence.
LOADER_API_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("Ljavax/crypto/Cipher;", "*"),
    ("Ldalvik/system/DexClassLoader;", "*"),
    ("Ldalvik/system/PathClassLoader;", "*"),
    ("Ljava/util/zip/ZipInputStream;", "*"),
    ("Ljava/util/zip/Inflater;", "*"),
    ("Ljava/lang/reflect/Method;", "invoke"),
    ("Ljava/lang/Class;", "forName"),
)
LOADER_API_MIN_DISTINCT = 2

#: ``accessibilityFlags`` bit names (Android AccessibilityServiceInfo).
ACCESSIBILITY_FLAG_BITS: dict[int, str] = {
    0x1: "flagDefault",
    0x2: "flagIncludeNotImportantViews",
    0x4: "flagRequestTouchExplorationMode",
    0x8: "flagRequestEnhancedWebAccessibility",
    0x10: "flagReportViewIds",
    0x20: "flagRequestFilterKeyEvents",
    0x40: "flagRetrieveInteractiveWindows",
    0x80: "flagRequestAccessibilityButton",
    0x100: "flagRequestFingerprintGestures",
    0x200: "flagRequestShortcutWarningDialogSpokenFeedback",
    0x400: "flagRequestAudioCapture",
    0x800: "flagRequestTakeScreenshot",
}

#: ``accessibilityEventTypes`` bit names (subset used by evidence rules).
ACCESSIBILITY_EVENT_BITS: dict[int, str] = {
    0x1: "typeViewClicked",
    0x2: "typeViewLongClicked",
    0x4: "typeViewSelected",
    0x8: "typeViewFocused",
    0x10: "typeViewTextChanged",
    0x20: "typeWindowStateChanged",
    0x40: "typeWindowContentChanged",
    0x80: "typeViewScrolled",
    0x100: "typeViewHoverEnter",
    0x200: "typeViewHoverExit",
    0x8000: "typeNotificationStateChanged",
    0x100000: "typeGestureDetectionStart",
    0x200000: "typeGestureDetectionEnd",
}
ACCESSIBILITY_TYPE_ALL_MASK = 0xFFFFFFFF

#: ``foregroundServiceType`` bit names (subset relevant to manifest signals).
FOREGROUND_SERVICE_TYPE_BITS: dict[int, str] = {
    0x1: "dataSync",
    0x2: "mediaPlayback",
    0x4: "phoneCall",
    0x8: "location",
    0x10: "connectedDevice",
    0x20: "mediaProjection",
    0x40: "camera",
    0x80: "microphone",
}


@dataclass(slots=True)
class Config:
    """All tunable limits. Defaults are safe for hostile input."""

    max_uncompressed_bytes: int = 512 * 1024 * 1024
    max_archive_uncompressed_bytes: int = 2 * 1024 * 1024 * 1024
    max_apk_bytes: int = 2 * 1024 * 1024 * 1024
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
    #: Opt-in call graph (``--call-graph``).  Without it phase 3.5 never runs:
    #: no edges, no entry points, no reach_* fields, no reachability report.
    call_graph: bool = False
    #: Deprecated alias for "no reachability".  It is ignored in normal mode
    #: (there is nothing to disable) and with --call-graph it falls back to the
    #: static, graph-free engine.
    no_reachability: bool = False
    #: Write debug artefacts (reachability.json).
    debug: bool = False
    #: Maximum hops kept in a reported entry -> hit path (the spec's 8 hops).
    reach_max_path_hops: int = 8
    #: Maximum BFS depth, so a hostile call graph cannot stall the analysis.
    reach_max_bfs_hops: int = 64
    #: FIX 7, opt-in and experimental: apply a literal key found by the dropper
    #: locator to its candidate asset and analyze validated output as a child.
    try_static_decrypt: bool = False
    nested_max_depth: int = 3
    nested_max_unpacked_bytes: int = 64 * 1024 * 1024
    nested_max_entries: int = 5_000
    nested_max_compression_ratio: float = 100.0
    #: Native (ELF) scanning limits.  Hostile samples can hold huge binaries;
    #: the parser is bounded so a single file cannot stall the analysis.
    max_native_files: int = 256
    max_native_strings: int = 4_000
    max_native_string_length: int = 4_096
    max_native_string_bytes: int = 8 * 1024 * 1024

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
    # A wheel install ships the registries as package data next to this file.
    paths.append(here.parent / "registries")
    for root in roots:
        paths.append(root / "registries")
        paths.append(root)
    env = os.environ.get("APKSCAN_REGISTRY_DIR")
    if env:
        paths.insert(0, Path(env))
    return paths


def find_registry_dir(explicit: str | Path | None = None) -> Path:
    """Locate the directory that holds the registry files."""
    api_name, feature_name = API_REGISTRY_NAME, FEATURE_REGISTRY_NAME
    if explicit:
        path = Path(explicit)
        if (path / api_name).is_file() and (path / feature_name).is_file():
            return path
        raise FileNotFoundError(
            f"registry files not found: expected {api_name} and {feature_name} in {path}"
        )
    seen: set[Path] = set()
    for candidate in _candidates():
        if candidate in seen:
            continue
        seen.add(candidate)
        if (candidate / api_name).is_file() and (candidate / feature_name).is_file():
            return candidate
    raise FileNotFoundError(
        f"registry files not found: expected {api_name} and {feature_name}; "
        f"pass --registry-dir or set APKSCAN_REGISTRY_DIR"
    )


def fail(message: str) -> None:
    print(f"apkscan: error: {message}", file=sys.stderr)
