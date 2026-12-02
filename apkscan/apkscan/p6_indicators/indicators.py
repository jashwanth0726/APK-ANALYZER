"""Phase 6: string/indicator analysis.

Matching is literal substring matching (case-insensitive) for every declared
type.  Values such as ``\\d{4,8}`` are registry literals and are matched as the
literal text, never compiled as a regex.  ``package_name`` additionally
requires token boundaries so ``com.foo.bar`` does not match
``com.foo.barley``.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator

from ..config import Config
from ..logging_util import get_logger
from ..models import IndicatorHit, Location
from ..p1_extract.extract import Extracted
from ..p3_apimatch.matcher import OriginClassifier
from ..registry.loader import Registries

log = get_logger(__name__)

_MAX_HITS_PER_KEY = 50


@dataclass
class IndicatorResult:
    hits: list[IndicatorHit] = field(default_factory=list)
    by_set: dict[str, list[IndicatorHit]] = field(default_factory=dict)
    by_technique: dict[str, list[IndicatorHit]] = field(default_factory=dict)
    scanned_strings: int = 0
    unique_strings: int = 0

    def to_json(self) -> dict[str, Any]:
        return {
            "scanned_strings": self.scanned_strings,
            "unique_strings": self.unique_strings,
            "counts": {
                "sets": {key: len(value) for key, value in sorted(self.by_set.items())},
                "techniques": {
                    key: len(value) for key, value in sorted(self.by_technique.items())
                },
            },
            "hits": [hit.model_dump() for hit in self.hits],
        }

    def write(self, path: Path) -> None:
        path.write_text(json.dumps(self.to_json(), indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _matches(kind: str, needle: str, haystack: str) -> bool:
    if not needle:
        return False
    lowered = haystack.lower()
    target = needle.lower()
    if kind == "package_name":
        if target not in lowered:
            return False
        pattern = r"(?<![a-z0-9_.])" + re.escape(target) + r"(?![a-z0-9_])"
        return re.search(pattern, lowered) is not None
    if kind == "intent_action":
        return lowered == target
    return target in lowered


def _iter_dex_strings(path: Path) -> Iterator[dict[str, Any]]:
    if not path.is_file():
        return
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                yield json.loads(line)


def _xml_strings(extracted: Extracted) -> Iterable[tuple[str, str]]:
    for name, data in sorted(extracted.xml_resources.items()):
        try:
            text = data.decode("utf-8", "replace")
        except Exception:  # pragma: no cover
            continue
        yield name, text
    for name, data in sorted(getattr(extracted, "text_assets", {}).items()):
        try:
            text = data.decode("utf-8", "replace")
        except Exception:  # pragma: no cover
            continue
        yield name, text


def evaluate_indicators(
    strings_path: Path,
    registries: Registries,
    origins: OriginClassifier,
    extracted: Extracted,
    config: Config,
) -> IndicatorResult:
    result = IndicatorResult()
    needles: list[tuple[str, str, str, str, str]] = []
    # (kind, value, name_kind, name, strength)
    for set_id, definition in sorted(registries.indicator_sets.items()):
        kind = str(definition.get("type") or "string_contains")
        for value in definition.get("values") or []:
            needles.append((kind, str(value), "set", set_id, "strong"))
    for technique in registries.techniques.values():
        for entry in technique.indicators:
            needles.append(
                (
                    str(entry.get("type") or "string_contains"),
                    str(entry.get("value") or ""),
                    "technique",
                    technique.technique_id,
                    "weak" if str(entry.get("strength") or "strong") == "weak" else "strong",
                )
            )
    needles = [needle for needle in needles if needle[1]]
    counts: dict[tuple[str, str], int] = {}

    def consider(
        value: str,
        location: Location,
        origin: str,
        kind_override: str | None = None,
        origin_reason: str = "",
    ) -> None:
        if not value:
            return
        result.scanned_strings += 1
        lowered = value.lower()
        for kind, needle, name_kind, name, strength in needles:
            key = (name_kind, name)
            if counts.get(key, 0) >= _MAX_HITS_PER_KEY:
                continue
            if not _matches(kind, needle, value):
                continue
            counts[key] = counts.get(key, 0) + 1
            hit = IndicatorHit(
                set_id=name if name_kind == "set" else "",
                technique_id=name if name_kind == "technique" else "",
                value=needle,
                type=kind,
                # Native strings and asset names corroborate only; they can
                # never make a technique detected on their own (FIX 2.5).
                strength=(
                    "weak" if origin in ("library", "native", "asset_name") else strength
                ),
                location=location,
                origin=origin,  # type: ignore[arg-type]
                origin_reason=origin_reason,
                kind=kind_override or ("indicator_set" if name_kind == "set" else "technique_indicator"),
            )
            result.hits.append(hit)
            if name_kind == "set":
                result.by_set.setdefault(name, []).append(hit)
            else:
                result.by_technique.setdefault(name, []).append(hit)

    seen: dict[str, Location] = {}
    for record in _iter_dex_strings(strings_path):
        value = str(record.get("value") or "")
        if len(value) < 4:
            continue
        if value in seen:
            continue
        location = Location(
            dex=str(record.get("dex") or ""),
            class_name=str(record.get("class") or ""),
            method=str(record.get("method") or ""),
            descriptor=str(record.get("descriptor") or ""),
            offset=int(record.get("offset") or 0),
            smali_file=str(record.get("smali_file") or ""),
            line=int(record.get("line") or 0),
        )
        seen[value] = location
        origin = origins.classify(location.class_name) if location.class_name else "unknown"
        consider(
            value,
            location,
            origin,
            origin_reason=origins.renamed_reason(location.class_name) or "",
        )
    result.unique_strings = len(seen)

    # FIX 2.4: native strings and asset paths are extra string sources so the
    # registry's own IND_PACKER_LIBS can match a library name inside a .so or
    # next to it.  They are weak evidence and never app-origin.
    for library in extracted.native_libraries:
        location = Location(
            dex="native",
            class_name="",
            method="",
            smali_file=library.path,
            line=0,
            source="native",
        )
        for value in library.strings:
            if len(value) >= 4:
                consider(value, location, "native", "native")
    for asset in extracted.assets:
        path = str(asset.get("path") or "")
        if not path:
            continue
        location = Location(
            dex="asset",
            class_name="",
            method="",
            smali_file=path,
            line=0,
            source="asset_name",
        )
        consider(path, location, "asset_name", "asset_name")

    if config.scan_asset_strings:
        for name, text in _xml_strings(extracted):
            location = Location(
                dex="resources",
                class_name="",
                method="",
                descriptor="",
                offset=0,
                smali_file=name,
                line=0,
                source="resource",
            )
            for line in text.splitlines():
                if len(line) >= 4:
                    consider(line.strip(), location, "app", "resource")
    log.debug(
        "indicator hits: %d over %d unique strings", len(result.hits), result.unique_strings
    )
    return result
