"""Dynamic code loading detection (always on, independent of the call graph).

The detector consumes the call sites phase 2 recorded while disassembling.  It
needs no graph: with or without ``--call-graph`` every app-origin use of a
class loader, reflective lookup or native loader is reported, together with
whether the loaded path/dex/class name was a constant in the same method.

Kinds and how they affect the ``present`` flag:

* ``dex_loader``      -- DexClassLoader / InMemoryDexClassLoader /
                        PathClassLoader / BaseDexClassLoader / DexFile.loadDex
                        (present);
* ``class_loader``    -- Class.forName / ClassLoader.loadClass (present only
                        when the loaded name is *not* a constant, as the spec
                        asks: a constant name is ordinary static dispatch);
* ``reflection``      -- Method.invoke / getMethod / getDeclaredMethod /
                        setAccessible (present only when unresolved);
* ``native_load``     -- System.load / System.loadLibrary / Runtime.load
                        (present);
* ``package_context`` -- Context.createPackageContext (listed, never enough
                        on its own);
* ``package_installer``-- PackageInstaller sessions (listed; installing a
                        package is not loading code into this process).

Library-origin call sites are reported separately in
``library_dynamic_loading`` and never raise the banner, unless the caller's
reachability proves app code drives it (``--call-graph``) or its origin is
unknown.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

#: ``(class descriptor, member name) -> kind``.  Every pair has a registry entry
#: (``registries/seeds/api_registry.psv``), so the api_id is resolved from the
#: loaded registry rather than hard-coded here.
DYNAMIC_LOADING_SIGNATURES: dict[tuple[str, str], str] = {
    ("Ldalvik/system/DexClassLoader;", "<init>"): "dex_loader",
    ("Ldalvik/system/InMemoryDexClassLoader;", "<init>"): "dex_loader",
    ("Ldalvik/system/PathClassLoader;", "<init>"): "dex_loader",
    ("Ldalvik/system/BaseDexClassLoader;", "<init>"): "dex_loader",
    ("Ldalvik/system/DexFile;", "loadDex"): "dex_loader",
    ("Ldalvik/system/DexClassLoader;", "loadClass"): "class_loader",
    ("Ldalvik/system/InMemoryDexClassLoader;", "loadClass"): "class_loader",
    ("Ldalvik/system/PathClassLoader;", "loadClass"): "class_loader",
    ("Ljava/lang/ClassLoader;", "loadClass"): "class_loader",
    ("Ljava/lang/Class;", "forName"): "class_loader",
    ("Ljava/lang/reflect/Method;", "invoke"): "reflection",
    ("Ljava/lang/Class;", "getMethod"): "reflection",
    ("Ljava/lang/Class;", "getDeclaredMethod"): "reflection",
    ("Ljava/lang/reflect/Method;", "setAccessible"): "reflection",
    ("Ljava/lang/System;", "load"): "native_load",
    ("Ljava/lang/System;", "loadLibrary"): "native_load",
    ("Ljava/lang/Runtime;", "load"): "native_load",
    ("Ljava/lang/Runtime;", "loadLibrary"): "native_load",
    ("Landroid/content/Context;", "createPackageContext"): "package_context",
    ("Landroid/content/pm/PackageInstaller;", "openSession"): "package_installer",
    ("Landroid/content/pm/PackageInstaller$Session;", "openWrite"): "package_installer",
    ("Landroid/content/pm/PackageInstaller$Session;", "commit"): "package_installer",
}

#: Kinds that make dynamic loading *present* on their own, when the calling
#: code is proven app code.
ALWAYS_PRESENT_KINDS = frozenset({"dex_loader", "native_load"})

#: Kinds that are only present when the loaded target is unresolved.
UNRESOLVED_PRESENT_KINDS = frozenset({"class_loader", "reflection"})

#: Kinds listed for information and never able to raise the banner.
INFORMATIONAL_KINDS = frozenset({"package_context", "package_installer"})

#: ``System.loadLibrary("foo")`` loads a library packaged with the APK: ordinary
#: native use, a native coverage note rather than a dynamic-loading verdict.
ORDINARY_NATIVE_MEMBERS = frozenset({"loadLibrary"})

KIND_LABELS = {
    "dex_loader": "DEX/class loader",
    "class_loader": "class loading",
    "reflection": "reflection",
    "native_load": "native library load",
    "package_context": "package context class loading",
    "package_installer": "package installer",
}


def dynamic_kind(class_descriptor: str | None, member: str | None) -> str:
    """The detector kind of a call target, or ``""`` when it is unrelated."""
    if not class_descriptor or not member:
        return ""
    return DYNAMIC_LOADING_SIGNATURES.get((class_descriptor, member), "")


def api_kind_map(api_entries: Iterable[Any]) -> dict[str, str]:
    """api_id -> detector kind, from the loaded API registry."""
    mapping: dict[str, str] = {}
    for entry in api_entries:
        if isinstance(entry, dict):
            descriptor = str(entry.get("class_descriptor") or "")
            member = str(
                entry.get("method_name")
                or entry.get("constructor_name")
                or entry.get("field_name")
                or ""
            )
            api_id = str(entry.get("api_id") or "")
        else:
            descriptor = str(getattr(entry, "class_descriptor", ""))
            member = str(getattr(entry, "member_name", ""))
            api_id = str(getattr(entry, "api_id", ""))
        kind = dynamic_kind(descriptor, member)
        if kind:
            mapping[api_id] = kind
    return mapping


@dataclass
class DynamicCallSite:
    class_name: str
    method: str
    line: int
    smali_file: str
    api_id: str
    api: str
    kind: str
    constant: str | None = None
    origin: str = "unknown"
    origin_confidence: str = "low"
    #: Filled only with ``--call-graph``.
    reach_class: str = ""
    reach_state: str = ""
    reach_entry: str = ""
    reach_path: list[str] = field(default_factory=list)

    @property
    def constant_state(self) -> str:
        return "constant" if self.constant else "unresolved"

    @property
    def member(self) -> str:
        return self.api.split("->", 1)[1] if "->" in self.api else ""

    @property
    def is_ordinary_native(self) -> bool:
        return self.kind == "native_load" and self.member in ORDINARY_NATIVE_MEMBERS

    @property
    def app_origin(self) -> bool:
        """Proven app code only: an unknown origin is not app evidence (B2)."""
        if self.reach_class:
            return self.reach_class in ("app_reachable", "library_driven")
        return self.origin == "app"

    def to_json(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "class": self.class_name,
            "method": self.method,
            "line": self.line,
            "smali_file": self.smali_file,
            "api_id": self.api_id,
            "api": self.api,
            "kind": self.kind,
            "kind_label": KIND_LABELS.get(self.kind, self.kind),
            "origin": self.origin,
            "origin_confidence": self.origin_confidence,
            "constant": self.constant,
            "constant_state": self.constant_state,
            "member": self.member,
            "ordinary_native_loading": self.is_ordinary_native,
        }
        if self.reach_class:
            payload.update(
                {
                    "reach_class": self.reach_class,
                    "reach_state": self.reach_state or "unknown",
                    "reach_entry": self.reach_entry,
                    "reach_path": self.reach_path,
                }
            )
        return payload

    def location(self) -> str:
        return f"{self.class_name}->{self.method}"

    def summary(self) -> str:
        target = f"{KIND_LABELS.get(self.kind, self.kind)} ({self.api})"
        constant = (
            f", loaded target {self.constant!r}" if self.constant else ", target unresolved"
        )
        return (
            f"{target} at {self.location()} (line {self.line}){constant}"
        )


@dataclass
class DynamicLoadingResult:
    present: bool = False
    #: App-origin call sites that are real dynamic loading (DEX/native).
    loader_call_sites: list[DynamicCallSite] = field(default_factory=list)
    #: Every other app-origin call site (reflection, loadLibrary, installs).
    call_sites: list[DynamicCallSite] = field(default_factory=list)
    library_call_sites: list[DynamicCallSite] = field(default_factory=list)
    #: Constant-target reflection / class loading and library-origin reflection.
    reflection_sites: list[DynamicCallSite] = field(default_factory=list)
    #: ``System.loadLibrary`` -- packaged native code, a coverage note only.
    ordinary_native_loading: list[DynamicCallSite] = field(default_factory=list)
    reachability_used: bool = False

    def annotate(self, reach: Any) -> None:
        """Attach reachability to every call site (``--call-graph`` only)."""
        if reach is None or not getattr(reach, "enabled", False):
            return
        self.reachability_used = True
        every = [
            *self.loader_call_sites,
            *self.call_sites,
            *self.library_call_sites,
            *self.reflection_sites,
            *self.ordinary_native_loading,
        ]
        for site in every:
            node = getattr(site, "_node", f"{site.class_name}->{site.method}")
            site.reach_class = reach.reach_class(node)
            site.reach_state = reach.state_name(node)
            if site.reach_class in ("app_reachable", "library_driven", "possibly_reachable"):
                site.reach_entry = reach.entry_for(node)
                site.reach_path = reach.path_for(node)
        self._recompute_present()

    def _triggers(self, site: DynamicCallSite) -> bool:
        """The main banner rule (B2): app-driven real loaders only."""
        if not site.app_origin:
            return False
        if site.kind == "dex_loader":
            return True
        if site.kind == "native_load":
            # System.load/Runtime.load of a path is dynamic loading;
            # loadLibrary of a packaged library is ordinary native use.
            return not site.is_ordinary_native
        # Class lookup and reflection alone do not load an external payload.
        if site.kind in UNRESOLVED_PRESENT_KINDS:
            return False
        return False

    def _recompute_present(self) -> None:
        self.present = any(
            self._triggers(site)
            for site in [*self.loader_call_sites, *self.call_sites, *self.library_call_sites]
        )

    def summary(self) -> str:
        if self.present:
            triggering = [
                site
                for site in [*self.loader_call_sites, *self.call_sites, *self.library_call_sites]
                if self._triggers(site)
            ]
            first = sorted(triggering, key=lambda site: (site.smali_file, site.line))[0]
            reach = (
                f" (reachability: {first.reach_class or 'unknown'})"
                if self.reachability_used
                else ""
            )
            return "Dynamic code loading present: " + first.summary() + reach
        informational = len(self.library_call_sites) + len(self.reflection_sites)
        if informational:
            return (
                "No app-origin dynamic code loading; "
                f"{informational} informational reflection/library call site(s) recorded"
            )
        if self.ordinary_native_loading:
            return (
                "No app-origin dynamic code loading; "
                f"{len(self.ordinary_native_loading)} ordinary native library load(s) "
                "(packaged .so, coverage noted)"
            )
        return "No dynamic code loading found"

    def to_json(self) -> dict[str, Any]:
        return {
            "present": self.present,
            "summary": self.summary(),
            "banner_rule": (
                "app-origin loader presence (normal mode), or reachable DEX loader / "
                "System.load of a path (graph mode); reflection alone is informational"
            ),
            "loader_call_sites": [site.to_json() for site in self.loader_call_sites],
            "call_sites": [site.to_json() for site in self.call_sites],
            "library_dynamic_loading": [
                site.to_json() for site in self.library_call_sites
            ],
            "reflection_sites": [site.to_json() for site in self.reflection_sites],
            "ordinary_native_loading": [
                site.to_json() for site in self.ordinary_native_loading
            ],
            "reachability_used": self.reachability_used,
        }


def detect_dynamic_loading(
    calls: Iterable[dict[str, Any]],
    origins: Any,
    api_kinds: dict[str, str] | None = None,
) -> DynamicLoadingResult:
    """Classify the phase-2 dynamic-loading call sites by caller origin."""
    result = DynamicLoadingResult()
    kinds = dict(api_kinds or {})
    for raw in calls:
        api_id = str(raw.get("api_id") or "")
        kind = str(raw.get("kind") or kinds.get(api_id) or "")
        if not kind:
            continue
        class_name = str(raw.get("class") or "")
        site = DynamicCallSite(
            class_name=class_name,
            method=str(raw.get("method") or ""),
            line=int(raw.get("line") or 0),
            smali_file=str(raw.get("smali_file") or ""),
            api_id=api_id,
            api=str(raw.get("api") or ""),
            kind=kind,
            constant=(str(raw["constant"]) if raw.get("constant") else None),
            origin=origins.classify(class_name) if class_name else "unknown",
            origin_confidence=(
                origins.confidence(class_name) if class_name else "low"
            ),
        )
        # Keep the canonical node so ``annotate`` does not need the descriptor.
        site._node = str(raw.get("node") or f"{class_name}->{site.method}")
        # B2: one site belongs to exactly one bucket.  Constant reflection and
        # reflection/class loading in library or unknown code are informational;
        # an unknown origin is never promoted to app evidence.
        if site.is_ordinary_native:
            result.ordinary_native_loading.append(site)
            continue
        if site.kind in UNRESOLVED_PRESENT_KINDS and (
            site.origin != "app" or site.constant
        ):
            result.reflection_sites.append(site)
            continue
        if site.origin == "app":
            if site.kind in ALWAYS_PRESENT_KINDS:
                result.loader_call_sites.append(site)
            else:
                result.call_sites.append(site)
        else:
            result.library_call_sites.append(site)
    result.loader_call_sites = [
        site for site in result.loader_call_sites if not site.is_ordinary_native
    ]
    result._recompute_present()
    return result


def incomplete_reasons(
    dynamic: DynamicLoadingResult,
    *,
    encrypted_payloads: bool = False,
    native_loader: bool = False,
    declared_components_missing: int = 0,
) -> list[str]:
    """Why reachability cannot be trusted to prove *absence* of a path."""
    reasons: list[str] = []
    # B3: only a *real* loader (DEX or System.load of a path) that app code can
    # drive makes absence unprovable.  Reflection, constant class loading and
    # library/unknown call sites never do.
    loader_sites = [
        site for site in [*dynamic.loader_call_sites, *dynamic.call_sites, *dynamic.library_call_sites] if dynamic._triggers(site)
    ]
    if loader_sites:
        reasons.append(
            "code is loaded at runtime ("
            + ", ".join(sorted({site.api for site in loader_sites})[:4])
            + ")"
        )
    if encrypted_payloads:
        reasons.append("an encrypted or unknown payload was not unpacked")
    if native_loader:
        reasons.append("a native loader with JNI exports is present")
    if declared_components_missing:
        reasons.append(
            f"{declared_components_missing} manifest component class(es) are "
            "missing from the analysed DEX"
        )
    return reasons
