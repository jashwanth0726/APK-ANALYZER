"""Detection of renamed (re-rooted) known libraries.

A packer can defeat a prefix deny-list by moving a library under an
arbitrary root (``Ltlydtdl/media3/exoplayer/...``).  The library's own
sub-package layout survives such a rename, so a root whose classes mostly
fall under one family's known sub-packages is reclassified as library code.

The classifier only ever *adds* a library origin for a root that the normal
prefix rules do not already classify.  Roots that hold the manifest package,
a declared component, the application class or the ``appComponentFactory``
are never reclassified, and a root with fewer than
``RENAMED_LIB_MIN_CLASSES`` classes is left untouched, so ordinary obfuscated
app code is not swallowed by accident.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Iterable

from ..config import RENAMED_LIB_MATCH_RATIO, RENAMED_LIB_MIN_CLASSES
from ..logging_util import get_logger

log = get_logger(__name__)

#: Roots shared by unrelated packages.  Reclassifying ``com`` wholesale would
#: swallow lookalike app packages such as ``Lcom/google/android/gmsevil/``,
#: so these roots are never treated as a renamed-library root.
SHARED_ROOTS = frozenset(
    {"com", "org", "net", "io", "gov", "edu", "java", "javax", "android"}
)


@dataclass
class RenamedLibrary:
    root: str
    family: str
    classes: int
    match_ratio: float
    #: Descriptor prefix, e.g. ``Ltlydtdl/``.
    prefix: str = ""
    origin_reason: str = ""

    def to_json(self) -> dict:
        return {
            "root": self.root,
            "family": self.family,
            "classes": self.classes,
            "match_ratio": round(self.match_ratio, 4),
        }


def _segments(descriptor: str) -> list[str]:
    inner = descriptor
    if inner.startswith("L"):
        inner = inner[1:]
    if inner.endswith(";"):
        inner = inner[:-1]
    return [part for part in inner.split("/") if part]


def root_of_name(name: str) -> str:
    """The first package segment of a class name or descriptor."""
    if name.startswith("L") and name.endswith(";"):
        segments = _segments(name)
    else:
        segments = [part for part in name.replace("/", ".").split(".") if part]
    return segments[0] if segments else ""


def protected_roots(names: Iterable[str]) -> set[str]:
    return {root for root in (root_of_name(name) for name in names) if root}


def detect_renamed_libraries(
    class_names: Iterable[str],
    fingerprints: dict[str, Iterable[str]],
    protected_names: Iterable[str] = (),
    min_classes: int = RENAMED_LIB_MIN_CLASSES,
    min_ratio: float = RENAMED_LIB_MATCH_RATIO,
) -> list[RenamedLibrary]:
    """Return every root that looks like a renamed copy of a known library."""
    families: dict[str, set[str]] = {
        family: {path.strip("/") for path in paths if path}
        for family, paths in fingerprints.items()
    }
    if not families:
        return []
    guarded = protected_roots(protected_names)
    groups: dict[str, list[str]] = defaultdict(list)
    for descriptor in class_names:
        segments = _segments(descriptor)
        if len(segments) < 2:
            continue
        groups[segments[0]].append(descriptor)

    findings: list[RenamedLibrary] = []
    for root, descriptors in sorted(groups.items()):
        if root in guarded:
            log.debug("renamed-library: root %s contains declared code, skipped", root)
            continue
        if root in SHARED_ROOTS:
            log.debug("renamed-library: root %s is a shared namespace, skipped", root)
            continue
        if len(descriptors) < min_classes:
            continue
        scores: dict[str, int] = defaultdict(int)
        for descriptor in descriptors:
            segments = _segments(descriptor)
            second = segments[1]
            third = "/".join(segments[1:3]) if len(segments) > 2 else second
            for family, paths in families.items():
                if second in paths or third in paths:
                    scores[family] += 1
        if not scores:
            continue
        family, matched = max(scores.items(), key=lambda item: (item[1], item[0]))
        ratio = matched / len(descriptors)
        if ratio < min_ratio:
            continue
        findings.append(
            RenamedLibrary(
                root=root,
                family=family,
                classes=len(descriptors),
                match_ratio=ratio,
                prefix=f"L{root}/",
                origin_reason=f"renamed_library:{family}:{root}",
            )
        )
        log.info(
            "renamed-library: root %s looks like %s (%.1f%% of %d classes)",
            root,
            family,
            ratio * 100,
            len(descriptors),
        )
    return findings


@dataclass
class RenamedPrefixMap:
    """Lookup from descriptor prefix to the reason it is library code."""

    prefixes: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_findings(cls, findings: Iterable[RenamedLibrary]) -> "RenamedPrefixMap":
        return cls({finding.prefix: finding.origin_reason for finding in findings if finding.prefix})

    def reason_for(self, descriptor: str) -> str | None:
        best: str | None = None
        best_length = -1
        for prefix, reason in self.prefixes.items():
            if descriptor.startswith(prefix) and len(prefix) > best_length:
                best = reason
                best_length = len(prefix)
        return best
