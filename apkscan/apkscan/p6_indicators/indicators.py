"""Phase 6: string/indicator analysis.

Matching rules (FIX 2).  Values such as ``\\d{4,8}`` are registry literals and
are matched as the literal text, never compiled as a regex.  Every comparison
is case-insensitive.

* ``package_name`` requires token boundaries, so ``com.foo.bar`` does not
  match ``com.foo.barley``.
* ``intent_action`` is an exact comparison: the whole string must be the
  action.
* ``uri_scheme``, ``host_or_path``, ``content_uri`` and ``mime_type`` keep
  their substring semantics; their values carry punctuation (``tel:**21*``,
  ``/v1/messages``,   ``application/vnd...``) and are matched inside larger strings on purpose.
* ``content_uri`` is **anchored**: ``content://sms`` matches
  ``content://sms/inbox`` but not ``content://smsfoo``; the value must be the
  whole string or be followed by ``/``, ``?``, ``#`` or ``;``.
* ``command`` matches shell command strings as whole tokens/phrases, so ``su``
  does not match ``result`` and ``am force-stop`` does not match
  ``xam force-stopped``.
* ``string_contains`` is type-aware:
    - a value of at most four alphanumeric characters (``otp``, ``pin``,
      ``cvv``) matches whole tokens only; the haystack is split on
      non-alphanumeric characters and camelCase boundaries, so ``hotpink``
      and ``NotProvisionedException`` do not match ``otp`` while ``enter otp``,
      ``OTP_CODE`` and ``getOtp`` do.
    - a value that starts with a dot is a file extension and matches only at
      the end of the string or immediately before a quote, slash,
      backslash or whitespace; ``.so`` does not match ``.software`` and
      ``.enc`` does not match ``.ENCODINGS``.
    - a longer pure alphabetic word (five or more characters) matches
      case-insensitively but never in the middle of a longer alphabetic word,
      so ``xposed`` does not match ``exposeDummy`` while
      ``de.robv.android.xposed`` still matches.
    - every other value keeps plain case-insensitive substring matching.

Indicator origin is the class that holds the string, classified by the same
``OriginClassifier`` used for API hits (including renamed-library roots);
library, native and asset-name origins are always ``weak`` (FIX 1).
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


_TOKEN_SPLIT = re.compile(r"[^A-Za-z0-9]+")
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
#: Characters that terminate a file extension.  A dot value must sit at the end
#: of the string or immediately before one of these.
_EXTENSION_TERMINATORS = frozenset("\"'`/\\!? \t\r\n")


def _tokens(text: str) -> set[str]:
    """Split on non-alphanumerics and camelCase boundaries, lowercased."""
    tokens: set[str] = set()
    for chunk in _TOKEN_SPLIT.split(text):
        if not chunk:
            continue
        for part in _CAMEL_BOUNDARY.sub(" ", chunk).split():
            if part:
                tokens.add(part.lower())
    return tokens


def _matches_extension(target: str, lowered: str) -> bool:
    """A dot value matches only a real extension boundary (FIX 2.2)."""
    start = 0
    while True:
        index = lowered.find(target, start)
        if index < 0:
            return False
        end = index + len(target)
        if end == len(lowered) or lowered[end] in _EXTENSION_TERMINATORS:
            return True
        start = index + 1


_URI_TERMINATORS = frozenset("/?#;")


def _matches_anchored_uri(target: str, lowered: str) -> bool:
    start = 0
    while True:
        index = lowered.find(target, start)
        if index < 0:
            return False
        end = index + len(target)
        before_ok = index == 0 or not (
            lowered[index - 1].isalnum() or lowered[index - 1] == "_"
        )
        if before_ok and (end == len(lowered) or lowered[end] in _URI_TERMINATORS):
            return True
        start = index + 1


def _matches_command(needle: str, haystack: str) -> bool:
    if " " not in needle.strip():
        return needle.lower() in _tokens(haystack)
    phrase = r"\s+".join(re.escape(part) for part in needle.lower().split())
    pattern = r"(?<![A-Za-z0-9_])" + phrase + r"(?![A-Za-z0-9_])"
    return re.search(pattern, haystack.lower()) is not None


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
    if kind == "content_uri":
        # Anchored so a specific provider path cannot match a lookalike prefix.
        return _matches_anchored_uri(target, lowered)
    if kind == "command":
        return _matches_command(needle, haystack)
    if kind in ("uri_scheme", "host_or_path", "mime_type"):
        # Values of these types are punctuation-heavy fragments and are matched
        # inside larger strings on purpose (``sms:`` in ``sms:12345``).
        return target in lowered
    # ``string_contains`` (the default) is type-aware.
    if len(needle) <= 4 and needle.isalnum():
        return target in _tokens(haystack)
    if needle.startswith("."):
        return _matches_extension(target, lowered)
    if len(needle) >= 5 and needle.isalpha():
        # A pure word must be a whole token: ``xposed`` matches
        # ``de.robv.android.xposed`` and ``XposedBridge`` but not
        # ``exposeDummy`` (FIX 2.3).
        return target in _tokens(haystack)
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
    _cluster_command_dispatch(result, registries)
    log.debug(
        "indicator hits: %d over %d unique strings", len(result.hits), result.unique_strings
    )
    return result


def _cluster_command_dispatch(
    result: IndicatorResult, registries: Registries
) -> None:
    """C2 protocol heuristic: 3+ command tokens dispatched from one method.

    A remote-control loop usually switches on short command strings (``ping``,
    ``shell``, ``upload`` ...).  Seeing three or more distinct tokens in one
    class method is supporting evidence for F28_T03; a single token is not.
    """
    if "IND_C2_DISPATCH" not in registries.indicator_sets:
        return
    by_method: dict[tuple[str, str], list[IndicatorHit]] = {}
    for hit in result.by_set.get("IND_C2_TOKENS", []):
        if hit.origin != "app" or not hit.location.method:
            continue
        key = (hit.location.class_name, hit.location.method)
        by_method.setdefault(key, []).append(hit)
    for (_class, _method), hits in sorted(by_method.items()):
        values = sorted({hit.value for hit in hits})
        if len(values) < 3:
            continue
        synthetic = IndicatorHit(
            set_id="IND_C2_DISPATCH",
            value=f"dispatch method handles {len(values)} command tokens",
            type="method_cluster",
            strength="strong",
            location=hits[0].location,
            origin="app",
            origin_reason="command_dispatch_cluster",
            kind="indicator_set",
        )
        result.hits.append(synthetic)
        result.by_set.setdefault("IND_C2_DISPATCH", []).append(synthetic)
