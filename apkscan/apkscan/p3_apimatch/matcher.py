"""Phase 3: resolve registry signatures against typed instructions.

The compiler emits the *static* receiver type, so a call written inside
``Lcom/evil/Svc;`` that extends ``AccessibilityService`` references
``Lcom/evil/Svc;->getRootInActiveWindow()``.  Every lookup therefore walks the
app hierarchy and reports which ancestor matched.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable, Iterator

from ..androguard_compat import ResolvedInstruction
from ..config import (
    LIBRARY_METHOD_SIGNATURE_MIN,
    LIBRARY_STRING_FINGERPRINT_MIN,
    LOADER_API_MIN_DISTINCT,
    LOADER_API_SIGNATURES,
)
from ..logging_util import get_logger
from ..models import ApiHit, Location
from ..registry.api_index import ApiIndex
from ..registry.loader import ApiEntry, Registries
from ..textutil import safe_text

log = get_logger(__name__)

INVOKE_PREFIX = "invoke-"
FIELD_READ_PREFIXES = ("sget", "iget")
CLASS_REF_OPS = {"new-instance", "const-class", "check-cast", "instance-of"}
FRAMEWORK_NAMESPACES = (
    "Landroid/",
    "Ljava/",
    "Ljavax/",
    "Ldalvik/",
    "Lsun/",
    "Ljunit/",
    "Lorg/json/",
    "Lorg/xml/",
    "Lorg/w3c/",
)


class Hierarchy:
    """App class -> superclass/interfaces, with transitive ancestor lookup."""

    def __init__(self, classes: Iterable[tuple[str, str | None, list[str]]] | None = None) -> None:
        self.parents: dict[str, list[str]] = {}
        self._cache: dict[str, list[str]] = {}
        if classes:
            for name, superclass, interfaces in classes:
                self.add(name, superclass, interfaces)

    def add(self, name: str, superclass: str | None, interfaces: list[str]) -> None:
        parents = [value for value in (superclass, *interfaces) if value]
        if parents:
            self.parents[name] = parents
        self._cache.pop(name, None)

    def ancestors(self, descriptor: str, depth: int = 32) -> list[str]:
        """Return the class and all app-known ancestors, breadth first."""
        if descriptor in self._cache:
            return self._cache[descriptor]
        result: list[str] = []
        queue = [descriptor]
        seen: set[str] = set()
        while queue and len(result) < depth:
            current = queue.pop(0)
            if current in seen:
                continue
            seen.add(current)
            result.append(current)
            queue.extend(self.parents.get(current, []))
        self._cache[descriptor] = result
        return result

    def is_app_class(self, descriptor: str) -> bool:
        return descriptor in self.parents

    def framework_ancestor(self, descriptor: str, framework_classes: set[str]) -> str | None:
        for ancestor in self.ancestors(descriptor)[1:]:
            if ancestor in framework_classes:
                return ancestor
        return None


def _package_prefix(package: str | None) -> str | None:
    if not package:
        return None
    return f"L{package.replace('.', '/')}/"


def _class_package(descriptor: str) -> str:
    """The package directory of a descriptor (``Lx/y/Z;`` -> ``Lx/y/``)."""
    index = descriptor.rfind("/")
    return descriptor[: index + 1] if index >= 0 else descriptor


def _well_formed(descriptor: str) -> bool:
    return (
        isinstance(descriptor, str)
        and len(descriptor) > 2
        and descriptor.startswith("L")
        and descriptor.endswith(";")
    )


class OriginClassifier:
    """Classify the *calling* class from evidence, never from its name.

    Evidence that decides an origin, strongest first:

    * the manifest's own package (app, high);
    * the class hierarchy against ``structural_ancestors``,
      a renamed library root found by ``renamed_libs``, the signatures of
      methods the class itself defines (``method_signatures``) and the
      characteristic strings it contains (``characteristic_strings``), all in
      ``library_fingerprints.json`` (library);
    * an exactly declared manifest component, or the package of one (app);
      an explicit library fingerprint still wins over this package hint.

    A package name is only a **hint**: a class that matches a denylist prefix
    but has no structural, hierarchical or signature evidence is ``unknown``
    with ``origin_reason=library_name_hint:<prefix>``.  It is never named
    ``library`` on the strength of its package alone, and never ``app`` either.

    R8/ProGuard output in short roots (``La/a/``, ``Lt7/``, ``Lk6/``) is
    ``unknown``: without a fingerprint there is no way to tell app code from a
    re-rooted library, and assuming app was the largest source of false
    positives on real samples.  Any other unattributed class falls back to
    ``app`` with ``origin_confidence=low`` and a reported limitation.

    ``origin_confidence`` is ``high`` only for the trusted packages above.
    """

    def __init__(
        self,
        registries: Registries,
        package: str | None,
        component_prefixes: Iterable[str] | None = None,
        renamed_prefixes: dict[str, str] | None = None,
        structural_ancestors: dict[str, str] | None = None,
        hierarchy: Hierarchy | None = None,
        class_signatures: dict[str, set[str]] | None = None,
        library_method_signatures: dict[str, set[str]] | None = None,
        declared_classes: Iterable[str] | None = None,
        class_strings: dict[str, set[str]] | None = None,
        library_characteristic_strings: dict[str, set[str]] | None = None,
    ) -> None:
        #: Denylist prefixes are a hint only; they never assign an origin.
        self.prefixes = tuple(registries.library_prefixes)
        self.package_prefix = _package_prefix(package)
        self.component_prefixes = tuple(
            prefix for prefix in (component_prefixes or ()) if prefix
        )
        #: Descriptor prefix -> reason, for roots reclassified by
        #: ``renamed_libs.detect_renamed_libraries``.
        self.renamed_prefixes = dict(renamed_prefixes or {})
        #: Library ancestor descriptor -> family, from
        #: ``library_fingerprints.json``'s ``structural_ancestors`` section.
        self.structural_ancestors = dict(structural_ancestors or {})
        self.hierarchy = hierarchy
        #: Class descriptor -> the ``name(descriptor)`` strings it defines.
        #: Kept by reference: phase 2 fills it while scanning, so hits seen
        #: later in the same pass must see the signatures of their class.
        self.class_signatures = (
            class_signatures if class_signatures is not None else {}
        )
        #: Library family -> distinctive method signatures.
        self.library_method_signatures = library_method_signatures or {}
        #: Descriptors the manifest declares exactly (components, application,
        #: appComponentFactory).  Being declared is ownership evidence, so even
        #: an obfuscated short-root name is app code.
        self.declared_classes = set(declared_classes or ())
        #: Class descriptor -> the string constants its methods contain (also
        #: filled during the same pass, so kept by reference).
        self.class_strings = class_strings if class_strings is not None else {}
        #: Library family -> characteristic strings only that family contains.
        self.library_characteristic_strings = library_characteristic_strings or {}
        self._string_families: dict[str, str | None] = {}

    def renamed_reason(self, descriptor: str) -> str | None:
        best: str | None = None
        best_length = -1
        for prefix, reason in self.renamed_prefixes.items():
            if descriptor.startswith(prefix) and len(prefix) > best_length:
                best = reason
                best_length = len(prefix)
        return best

    def structural_family(self, descriptor: str) -> str | None:
        """The library family this class inherits from, if any.

        Matched on the class hierarchy, not the class name, so an obfuscated
        ``La/b;`` that extends ``AppCompatActivity`` is still library code.
        """
        if not self.structural_ancestors or self.hierarchy is None:
            return None
        for ancestor in self.hierarchy.ancestors(descriptor)[1:]:
            family = self.structural_ancestors.get(ancestor)
            if family:
                return family
        return None

    def declared_library_component(self, descriptor: str) -> str | None:
        """A manifest-declared component that lives in a known library root.

        ``androidx.core.app.CoreComponentFactory``, ``androidx.work.*`` and
        ``androidx.core.content.FileProvider`` are registered by the manifest
        but are library code, never app code.  The evidence is the declaration
        *plus* a curated library prefix: neither alone is enough.
        """
        if not (descriptor in self.declared_classes or any(
            descriptor.startswith(prefix) for prefix in self.component_prefixes
        )):
            return None
        return self.library_name_hint(descriptor)

    def origin_reason(self, descriptor: str) -> str:
        """Why a non-simple origin was assigned (report and debugging)."""
        renamed = self.renamed_reason(descriptor)
        if renamed:
            return renamed
        declared_library = self.declared_library_component(descriptor)
        if declared_library:
            return f"declared_library_component:{declared_library}"
        if self.structural_family(descriptor):
            return f"structural_library:{self.structural_family(descriptor)}"
        signature_family = self.method_signature_family(descriptor)
        if signature_family:
            return f"method_signature:{signature_family}"
        string_family = self.characteristic_string_family(descriptor)
        if string_family:
            return f"characteristic_string:{string_family}"
        hint = self.library_name_hint(descriptor)
        if hint:
            return f"library_name_hint:{hint}"
        if not self.is_trusted(descriptor) and self._obfuscated_root(descriptor):
            return "obfuscated_root"
        return ""

    def library_name_hint(self, descriptor: str) -> str | None:
        """The first denylist prefix that matches, if any (a hint, not proof)."""
        for prefix in self.prefixes:
            if descriptor.startswith(prefix):
                return prefix
        return None

    def method_signature_family(self, descriptor: str) -> str | None:
        """The library family whose distinctive methods this class defines.

        Matched on the method bodies the class itself declares: R8 renames
        methods too, but a class that keeps ``execute(Lokhttp3/Request;)...``
        and ``newCall(Lokhttp3/Request;)...`` is okhttp3 code whatever its
        class name says.  At least ``LIBRARY_METHOD_SIGNATURE_MIN`` distinct
        matches are required, so one coincidental signature is not evidence.
        """
        if not self.library_method_signatures:
            return None
        defined = self.class_signatures.get(descriptor)
        if not defined:
            return None
        # Androguard renders descriptors with a space between parameters
        # (``(Ljava/lang/String; Ljava/lang/Class;)...``); the registry stores
        # them compactly.  Compare without whitespace so a renamed library is
        # recognised on real DEX output too.
        normalized = {value.replace(" ", "") for value in defined}
        for family, signatures in self.library_method_signatures.items():
            if (
                len(normalized & {value.replace(" ", "") for value in signatures})
                >= LIBRARY_METHOD_SIGNATURE_MIN
            ):
                return family
        return None

    def characteristic_string_family(self, descriptor: str) -> str | None:
        """The library family whose characteristic strings this class holds.

        A renamed copy keeps a few distinctive literals (provider meta-data
        errors, class-name strings, protocol messages).  Two distinct matches
        are required so one shared word cannot mislabel app code.
        """
        if descriptor in self._string_families:
            return self._string_families[descriptor]
        family: str | None = None
        values = self.class_strings.get(descriptor)
        if values and self.library_characteristic_strings:
            lowered = {value.lower() for value in values}
            for candidate, needles in self.library_characteristic_strings.items():
                if len(lowered & {needle.lower() for needle in needles}) >= (
                    LIBRARY_STRING_FINGERPRINT_MIN
                ):
                    family = candidate
                    break
        if family is not None:
            # Only positive results are cached: a class is classified while
            # its own methods are still being scanned, so a negative answer
            # now may simply mean its strings have not all been seen yet.
            self._string_families[descriptor] = family
        return family

    def is_library(self, descriptor: str) -> bool:
        return bool(
            self.renamed_reason(descriptor)
            or self.declared_library_component(descriptor)
            or self.structural_family(descriptor)
            or self.method_signature_family(descriptor)
            or self.characteristic_string_family(descriptor)
        )

    def is_framework(self, descriptor: str) -> bool:
        return descriptor.startswith(FRAMEWORK_NAMESPACES)

    def is_trusted(self, descriptor: str) -> bool:
        """Under the manifest package or a declared component package."""
        if self.package_prefix and descriptor.startswith(self.package_prefix):
            return True
        if descriptor in self.declared_classes:
            return True
        return any(descriptor.startswith(prefix) for prefix in self.component_prefixes)

    @staticmethod
    def _obfuscated_root(descriptor: str) -> bool:
        """True for a one- or two-character root such as ``La/`` or ``Lk6/``.

        R8/ProGuard emits its own classes into these roots, but also re-roots
        bundled libraries there, so nothing in them is app evidence unless a
        manifest component or a structural fingerprint says otherwise.
        """
        inner = descriptor[1:-1] if descriptor.endswith(";") else descriptor[1:]
        root = inner.split("/", 1)[0]
        return len(root) <= 2

    def classify(self, descriptor: str) -> str:
        if not _well_formed(descriptor):
            return "unknown"
        if self.is_framework(descriptor):
            return "unknown"
        # The manifest package is ownership proof: an app's own MainActivity
        # legitimately extends AppCompatActivity and stays app code.
        if self.package_prefix and descriptor.startswith(self.package_prefix):
            return "app"
        # An explicit library fingerprint (hierarchy, method signatures,
        # characteristic strings, renamed root) beats the *package* of a
        # declared component: a declared WorkManager service is still library
        # code, and package names are never trusted on their own.
        if self.is_library(descriptor):
            return "library"
        if self.is_trusted(descriptor):
            return "app"
        if self._obfuscated_root(descriptor):
            return "unknown"
        if self.library_name_hint(descriptor):
            # A package name is a hint, never proof: report the class as
            # unattributed instead of guessing library or app.
            return "unknown"
        return "app"

    def confidence(self, descriptor: str) -> str:
        # Any inferred origin is low; only manifest-owned code is high.
        if self.package_prefix and descriptor.startswith(self.package_prefix):
            return "high"
        if descriptor in self.declared_classes:
            return "high"
        if any(descriptor.startswith(prefix) for prefix in self.component_prefixes):
            return "high"
        return "low"

    def classify_with_confidence(self, descriptor: str) -> tuple[str, str]:
        return self.classify(descriptor), self.confidence(descriptor)


class Matcher:
    def __init__(
        self,
        registries: Registries,
        api_index: ApiIndex,
        hierarchy: Hierarchy,
        origins: OriginClassifier,
    ) -> None:
        self.registries = registries
        self.api_index = api_index
        self.hierarchy = hierarchy
        self.origins = origins
        self.framework_classes = set(registries.framework_ancestors)
        # Calling class -> distinct loader/unpacker API signatures it invokes.
        self.loader_calls: dict[str, set[str]] = defaultdict(set)

    # -- signature checks -------------------------------------------------
    @staticmethod
    def _exact_ok(entry: ApiEntry, descriptor: str | None) -> bool:
        if entry.match_mode != "exact":
            return True
        if not entry.descriptors:
            return True
        return bool(descriptor) and descriptor == entry.descriptors[0]

    def _candidates(self, descriptor: str | None) -> Iterator[tuple[str, str]]:
        if not descriptor:
            return iter(())
        first = self.hierarchy.ancestors(descriptor)[0]
        chain = self.hierarchy.ancestors(descriptor)
        return iter(
            (candidate, "direct" if index == 0 else f"ancestor:{candidate}")
            for index, candidate in enumerate(chain)
            if candidate
        )

    def note_loader_invocation(self, insn: ResolvedInstruction, caller: str) -> None:
        """Record direct loader/unpacker API use by the calling class."""
        descriptor = insn.class_descriptor
        if not descriptor:
            return
        for class_descriptor, member in LOADER_API_SIGNATURES:
            if descriptor != class_descriptor:
                continue
            if member != "*" and insn.member_name != member:
                continue
            self.loader_calls[caller].add(f"{class_descriptor}->{insn.member_name or member}")

    def loader_context_packages(self) -> set[str]:
        """Packages whose classes invoke at least two distinct loader APIs."""
        return {
            _class_package(caller)
            for caller, calls in self.loader_calls.items()
            if len(calls) >= LOADER_API_MIN_DISTINCT
        }

    def match_instruction(
        self, insn: ResolvedInstruction, caller: str, location: Location
    ) -> list[ApiHit]:
        hits: list[ApiHit] = []
        seen: set[tuple[str, str]] = set()
        self.note_loader_invocation(insn, caller)
        name = insn.name
        kind = insn.kind
        if kind is None:
            if name.startswith(INVOKE_PREFIX) and insn.member_name:
                kind = "method"
            elif name.startswith(FIELD_READ_PREFIXES):
                kind = "field"
            elif name in CLASS_REF_OPS:
                kind = "type"
        if kind == "method" and name.startswith(INVOKE_PREFIX) and insn.member_name:
            match_type = (
                "constructor_invocation"
                if insn.member_name == "<init>"
                else "method_invocation"
            )
            for candidate, via in self._candidates(insn.class_descriptor):
                for entry in self.api_index.for_member(candidate, insn.member_name):
                    if entry.match_type != match_type:
                        continue
                    if not self._exact_ok(entry, insn.descriptor):
                        continue
                    key = (entry.api_id, via)
                    if key in seen:
                        continue
                    seen.add(key)
                    hits.append(self._hit(entry, location, caller, via, match_type, insn.text))
        elif kind == "field" and name.startswith(FIELD_READ_PREFIXES) and insn.member_name:
            for candidate, via in self._candidates(insn.class_descriptor):
                for entry in self.api_index.for_member(candidate, insn.member_name):
                    if entry.match_type != "field_read":
                        continue
                    if not self._exact_ok(entry, insn.descriptor):
                        continue
                    key = (entry.api_id, via)
                    if key in seen:
                        continue
                    seen.add(key)
                    hits.append(
                        self._hit(entry, location, caller, via, "field_read", insn.text)
                    )
        elif kind == "type" and name in CLASS_REF_OPS and insn.class_descriptor:
            for entry in self.api_index.for_class_reference(insn.class_descriptor):
                if entry.match_type != "class_reference":
                    continue
                key = (entry.api_id, "direct")
                if key in seen:
                    continue
                seen.add(key)
                hits.append(
                    self._hit(entry, location, caller, "direct", "class_reference", insn.text)
                )
        return hits

    def match_callback(
        self,
        owner: str,
        method_name: str,
        location: Location,
        instruction_text: str,
    ) -> list[ApiHit]:
        hits: list[ApiHit] = []
        for entry in self.api_index.for_callback(method_name):
            if entry.match_type != "callback_override":
                continue
            if owner == entry.class_descriptor:
                continue
            for ancestor in self.hierarchy.ancestors(owner)[1:]:
                if ancestor != entry.class_descriptor:
                    continue
                hits.append(
                    self._hit(
                        entry,
                        location,
                        owner,
                        f"ancestor:{ancestor}",
                        "callback_override",
                        instruction_text,
                    )
                )
                break
        return hits

    def match_class_header(
        self,
        owner: str,
        superclass: str | None,
        interfaces: list[str],
        line: int,
        smali_file: str,
        dex: str,
        source: str = "base",
    ) -> list[ApiHit]:
        hits: list[ApiHit] = []
        for descriptor in [value for value in (superclass, *interfaces) if value]:
            for entry in self.api_index.for_class_reference(descriptor):
                location = Location(
                    dex=dex,
                    class_name=owner,
                    method="<class>",
                    descriptor=descriptor,
                    offset=0,
                    smali_file=smali_file,
                    line=line,
                    source=source,
                )
                hits.append(
                    self._hit(
                        entry,
                        location,
                        owner,
                        "direct",
                        "class_reference",
                        f".super/.implements {descriptor}",
                    )
                )
        return hits

    def _hit(
        self,
        entry: ApiEntry,
        location: Location,
        caller: str,
        via: str,
        match_type: str,
        text: str,
    ) -> ApiHit:
        origin, confidence = self.origins.classify_with_confidence(caller)
        return ApiHit(
            api_id=entry.api_id,
            location=location,
            origin=origin,  # type: ignore[arg-type]
            origin_confidence=confidence,  # type: ignore[arg-type]
            origin_reason=self.origins.origin_reason(caller),
            calling_class=safe_text(caller),
            matched_via=via,
            match_type=match_type,
            instruction_text=safe_text(text),
            dex_source=(location.source if location.source not in ("", "dex") else "base"),
        )
