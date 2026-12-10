"""Phase 3.5: decide which methods an entry point can actually reach.

The call graph comes from the *same* disassembly pass that produced the hits:
``invoke-*`` instructions give the edges, ``const-string`` values give possible
reflection targets.  Entry points are the places Android itself can start
execution:

* manifest-declared components (activity, service, receiver, provider) and the
  Application class;
* lifecycle and callback methods (``onCreate``, ``onStartCommand``,
  ``onReceive``, ``onAccessibilityEvent``, ``onNotificationPosted``, ...);
* static initializers (``<clinit>``);
* ``Thread``/``Runnable``/``AsyncTask``/``Handler`` targets;
* listener callbacks (``onClick``, ``afterTextChanged``, ...);
* reflection targets named by constant strings (``Class.forName("com.x.Y")``).

A hit is ``reachable_from_entry=True`` when a shortest walk from an entry
point reaches its method, ``False`` when the method exists in the analysed code
but no entry point reaches it (dead code), and ``None`` when reachability
cannot be decided (analysis disabled, method not in the graph, or no entry
point was resolved at all).  Hops are bounded by ``reach_max_bfs_hops`` and the
reported path by ``reach_max_path_hops``.

Every reached node also gets a reach class:

* ``app_reachable`` -- the owning entry point is app-origin;
* ``library_driven`` -- reachable only from a library-origin manifest component;
* ``unreachable`` -- no entry point reaches it;
* ``unknown`` -- the entry point's ownership itself cannot be decided.

The *intent frame* is the first app-origin frame on the path whose callee is
library or unknown code: the place where app code hands control to a bundled
library on the way to the hit.
"""
from __future__ import annotations

import json
import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from ..config import Config
from ..logging_util import get_logger
from ..models import ApiHit, method_node, node_label, node_source
from ..p5_manifest.manifest import ManifestInfo

log = get_logger(__name__)

#: Methods Android or an app framework can invoke without an in-app caller.
LIFECYCLE_METHODS = frozenset(
    {
        "onCreate",
        "onCreateView",
        "onStart",
        "onStartCommand",
        "onResume",
        "onPause",
        "onStop",
        "onDestroy",
        "onRestart",
        "onNewIntent",
        "onActivityResult",
        "onBind",
        "onUnbind",
        "onReceive",
        "onHandleIntent",
        "onAccessibilityEvent",
        "onInterrupt",
        "onServiceConnected",
        "onServiceDisconnected",
        "onNotificationPosted",
        "onNotificationRemoved",
        "onListenerConnected",
        "onCreateViewHolder",
        "onBindViewHolder",
        "onClick",
        "onItemClick",
        "onMenuItemClick",
        "onOptionsItemSelected",
        "onKeyDown",
        "onTouch",
        "onTouchEvent",
        "doInBackground",
        "onPreExecute",
        "onPostExecute",
        "onProgressUpdate",
        "run",
        "handleMessage",
        "afterTextChanged",
        "beforeTextChanged",
        "onTextChanged",
        "onLocationChanged",
        "onSensorChanged",
        "onReceiveResult",
        "onSuccess",
        "onFailure",
        "onResponse",
        "onActivityCreated",
        "onSaveInstanceState",
        "onConfigurationChanged",
        "onLowMemory",
        "onTrimMemory",
        "onWindowFocusChanged",
        "onRequestPermissionsResult",
    }
)

#: Callback interface descriptor -> the methods it invokes.
CALLBACK_INTERFACES: dict[str, tuple[str, ...]] = {
    "Ljava/lang/Runnable;": ("run",),
    "Landroid/view/View$OnClickListener;": ("onClick",),
    "Landroid/view/View$OnLongClickListener;": ("onLongClick",),
    "Landroid/view/View$OnTouchListener;": ("onTouch",),
    "Landroid/view/View$OnKeyListener;": ("onKey",),
    "Landroid/widget/AdapterView$OnItemClickListener;": ("onItemClick",),
    "Landroid/widget/CompoundButton$OnCheckedChangeListener;": ("onCheckedChanged",),
    "Landroid/text/TextWatcher;": (
        "afterTextChanged",
        "beforeTextChanged",
        "onTextChanged",
    ),
    "Landroid/os/Handler$Callback;": ("handleMessage",),
    "Landroid/content/DialogInterface$OnClickListener;": ("onClick",),
    "Landroid/content/DialogInterface$OnDismissListener;": ("onDismiss",),
    "Landroid/hardware/SensorEventListener;": (
        "onSensorChanged",
        "onAccuracyChanged",
    ),
    "Landroid/location/LocationListener;": (
        "onLocationChanged",
        "onStatusChanged",
        "onProviderEnabled",
        "onProviderDisabled",
    ),
    "Landroid/media/AudioManager$OnAudioFocusChangeListener;": (
        "onAudioFocusChange",
    ),
    "Lkotlin/jvm/functions/Function0;": ("invoke",),
    "Lkotlin/jvm/functions/Function1;": ("invoke",),
}

#: Thread-like base classes and the methods they invoke on the sample's class.
THREAD_BASES: dict[str, tuple[str, ...]] = {
    "Ljava/lang/Thread;": ("run",),
    "Ljava/util/concurrent/Callable;": ("call",),
    "Landroid/os/AsyncTask;": (
        "doInBackground",
        "onPreExecute",
        "onPostExecute",
        "onProgressUpdate",
    ),
}

_ENTRY_PRIORITY = {
    "manifest_component": 0,
    "application": 1,
    "lifecycle_callback": 2,
    "static_initializer": 3,
    "thread_target": 4,
    "listener_callback": 5,
    "reflection_target": 6,
}

_DOTTED_CLASS = re.compile(r"^[A-Za-z_$][\w$]*(?:\.[\w$]+)+$")


@dataclass(slots=True)
class EntryPoint:
    node: str
    kind: str
    detail: str = ""
    origin: str = "app"
    #: ``app``, ``manifest_library``, ``heuristic`` or ``unknown``: the root
    #: category reachability is kept for (A3).  Classification is derived from
    #: the full set of categories that reach a method, never from BFS order.
    category: str = "app"
    #: A confirmed root is one Android itself starts (manifest component,
    #: Application).  Heuristic roots (an ordinary lifecycle method, a thread
    #: or listener target) are possible roots only.
    confirmed: bool = True

    def to_json(self) -> dict[str, object]:
        return {
            "node": self.node,
            "kind": self.kind,
            "detail": self.detail,
            "origin": self.origin,
            "category": self.category,
            "confirmed": self.confirmed,
        }


@dataclass
class ReachResult:
    enabled: bool = False
    entries: list[EntryPoint] = field(default_factory=list)
    #: Node -> the entry node that first reached it (BFS order is stable).
    reached: dict[str, str] = field(default_factory=dict)
    #: Node -> shortest entry -> node path, capped at ``max_path_hops``.
    paths: dict[str, list[str]] = field(default_factory=dict)
    graph_nodes: set[str] = field(default_factory=set)
    class_nodes: dict[str, list[str]] = field(default_factory=dict)
    #: Node -> origin of the entry point that reached it (app/library/unknown).
    entry_origins: dict[str, str] = field(default_factory=dict)
    #: Node -> app_reachable / library_driven / unknown.
    reach_classes: dict[str, str] = field(default_factory=dict)
    #: Node -> first app frame that calls into library/unknown code.
    intent_frames: dict[str, str] = field(default_factory=dict)
    #: Node -> ``{"class", "method", "descriptor", "smali_file", "line"}`` so
    #: report path frames can link to the exact smali line.
    node_info: dict[str, dict[str, str]] = field(default_factory=dict)
    #: Non-empty when the analysis is incomplete: an unreached method might be
    #: reached by dynamically loaded code, so "unreachable" becomes "unknown".
    incomplete_reason: str = ""
    max_path_hops: int = 8
    #: Node -> every root category that reaches it (app, manifest_library,
    #: heuristic, unknown).  Classification reads this set, not BFS order, so a
    #: method reached from both an app entry and a library component keeps both.
    root_categories: dict[str, set[str]] = field(default_factory=dict)
    #: Node -> full shortest path length in hops, before display truncation.
    total_hops: dict[str, int] = field(default_factory=dict)
    #: Node -> the entry node of the highest-precedence root category.
    entry_nodes: dict[str, str] = field(default_factory=dict)
    #: Graph limits that were applied (A3): omitted edges and depth caps.
    truncated_paths: int = 0
    depth_capped: bool = False
    omitted_edges: int = 0
    unresolved_edges: int = 0

    #: Root category precedence: an app path always wins over a library one.
    CATEGORY_ORDER = ("app", "manifest_library", "heuristic", "unknown")

    @property
    def incomplete(self) -> bool:
        return bool(self.incomplete_reason or self.depth_capped)

    # -- lookups -----------------------------------------------------------
    def state(self, node: str) -> bool | None:
        if not self.enabled:
            return None
        if node in self.reached:
            return True
        if not self.entries or node not in self.graph_nodes:
            return None
        if self.incomplete:
            # There may be an entry point inside code this analysis cannot
            # see; claiming dead code would be dishonest.
            return None
        return False

    def class_state(self, class_name: str, source: str = "base") -> bool | None:
        """Reachability of a class-level hit (``.super``/``.implements``)."""
        nodes = self.class_nodes.get(f"{source}\x1f{class_name}") or []
        if not self.enabled or not self.entries or not nodes:
            return None
        if any(node in self.reached for node in nodes):
            return True
        if self.incomplete:
            return None
        return False

    def entry_for(self, node: str) -> str:
        return self.reached.get(node, "")

    def path_for(self, node: str) -> list[str]:
        path = self.paths.get(node)
        return list(path) if path else []

    def reach_class(self, node: str) -> str:
        if not self.enabled:
            return "unknown"
        if node in self.reached:
            return self.reach_classes.get(node, "unknown")
        if not self.entries or node not in self.graph_nodes:
            return "unknown"
        if self.incomplete:
            return "unknown"
        return "unreachable"

    def state_name(self, node: str) -> str:
        """A3 state: reachable / possibly_reachable / not_reached / unknown."""
        if not self.enabled:
            return "not_evaluated"
        reach_class = self.reach_class(node)
        if reach_class == "app_reachable":
            return "reachable"
        if reach_class == "library_driven":
            return "reachable"
        if reach_class == "possibly_reachable":
            return "possibly_reachable"
        if reach_class == "unreachable":
            return "not_reached"
        return "unknown"

    def path_bundle(self, node: str) -> tuple[list[str], int, bool]:
        """Display path, total hops, and whether the display path is truncated.

        Truncation keeps the start and the destination, so a reader can always
        see where the walk began and which method was reached.
        """
        path = self.paths.get(node) or []
        total = self.total_hops.get(node, max(0, len(path) - 1))
        if len(path) <= self.max_path_hops + 1:
            return list(path), total, False
        keep = max(2, self.max_path_hops)
        return [*path[: keep - 1], path[-1]], total, True

    def intent_frame(self, node: str) -> str:
        return self.intent_frames.get(node, "")

    def class_reach_class(self, class_name: str, source: str = "base") -> str:
        """Reach class of a class-level hit (``.super``/``.implements``)."""
        nodes = self.class_nodes.get(f"{source}\x1f{class_name}") or []
        if not self.enabled or not self.entries or not nodes:
            return "unknown"
        reached = [self.reach_class(node) for node in nodes if node in self.reached]
        if not reached:
            return "unknown" if self.incomplete else "unreachable"
        if "app_reachable" in reached:
            return "app_reachable"
        if "library_driven" in reached:
            return "library_driven"
        if "possibly_reachable" in reached:
            return "possibly_reachable"
        return reached[0]

    # -- reporting ---------------------------------------------------------
    def to_json(self) -> dict[str, Any]:
        kinds: dict[str, int] = {}
        for entry in self.entries:
            kinds[entry.kind] = kinds.get(entry.kind, 0) + 1
        return {
            "enabled": self.enabled,
            "entry_points": len(self.entries),
            "confirmed_entry_points": sum(1 for entry in self.entries if entry.confirmed),
            "heuristic_entry_points": sum(
                1 for entry in self.entries if not entry.confirmed
            ),
            "entry_point_kinds": dict(sorted(kinds.items())),
            "entries": [entry.to_json() for entry in self.entries[:500]],
            "graph_nodes": len(self.graph_nodes),
            "reached_nodes": len(self.reached),
            "max_path_hops": self.max_path_hops,
            "truncated_paths": self.truncated_paths,
            "depth_capped": self.depth_capped,
            "unresolved_edges": self.unresolved_edges,
            "reach_classes": {
                name: sum(1 for value in self.reach_classes.values() if value == name)
                for name in (
                    "app_reachable",
                    "library_driven",
                    "possibly_reachable",
                    "unknown",
                )
            },
            "root_categories": {
                name: sum(
                    1 for categories in self.root_categories.values() if name in categories
                )
                for name in self.CATEGORY_ORDER
            },
            "unreachable_nodes": sum(
                1
                for node in self.graph_nodes
                if node not in self.reached and self.entries
            ),
            "intent_frames": len(self.intent_frames),
            "incomplete": self.incomplete,
            "incomplete_reason": self.incomplete_reason,
        }


def _descriptor_from_dotted(value: str) -> str | None:
    if not _DOTTED_CLASS.match(value):
        return None
    return "L" + value.replace(".", "/") + ";"


def _split_reference(reference: str) -> tuple[str, str, str] | None:
    """``Lcls;->member(desc)`` -> ``(cls, member, desc)``.

    A reference without a descriptor (``Lcls;->run``) means "any overload with
    that name": callback and constructor edges are recorded before the target
    descriptor is known.
    """
    if "->" not in reference:
        return None
    owner, rest = reference.split("->", 1)
    if "(" not in rest:
        return owner, rest, ""
    member, descriptor = rest.split("(", 1)
    return owner, member, f"({descriptor}"


def _category(origin: str, confirmed: bool) -> str:
    if not confirmed:
        return "heuristic"
    if origin == "app":
        return "app"
    if origin == "library":
        return "manifest_library"
    return "unknown"


def _collect_entries(
    by_class: dict[tuple[str, str], dict[tuple[str, str], str]],
    app_classes: set[tuple[str, str]],
    declared: set[str],
    hierarchy: Any,
    origins: Any,
    application: str = "",
    component_types: dict[str, str] | None = None,
) -> dict[str, EntryPoint]:
    """Confirmed roots and heuristic possible roots, kept apart (A3).

    Confirmed: manifest-declared components (validated by the caller against
    class ancestry and the exact lifecycle descriptors available in the DEX)
    and the Application class.  Heuristic: an ordinary lifecycle method, a
    static initializer, a thread or listener target.  Heuristic roots still
    produce a path but only ``possibly_reachable``, never ``app_reachable``.
    """
    entries: dict[str, EntryPoint] = {}

    def add(
        node: str,
        kind: str,
        detail: str = "",
        origin: str = "app",
        confirmed: bool = True,
    ) -> None:
        current = entries.get(node)
        if current is None or _ENTRY_PRIORITY[kind] < _ENTRY_PRIORITY[current.kind]:
            entries[node] = EntryPoint(
                node=node,
                kind=kind,
                detail=detail,
                origin=origin,
                category=_category(origin, confirmed),
                confirmed=confirmed,
            )

    lifecycle = {
        "activity": {("onCreate", "(Landroid/os/Bundle;)V"), ("onStart", "()V"), ("onResume", "()V"), ("onPause", "()V"), ("onStop", "()V"), ("onDestroy", "()V"), ("onRestart", "()V"), ("onNewIntent", "(Landroid/content/Intent;)V"), ("onActivityResult", "(IILandroid/content/Intent;)V"), ("onRequestPermissionsResult", "(I[Ljava/lang/String;[I)V")},
        "service": {("onCreate", "()V"), ("onStartCommand", "(Landroid/content/Intent;II)I"), ("onBind", "(Landroid/content/Intent;)Landroid/os/IBinder;"), ("onDestroy", "()V"), ("onUnbind", "(Landroid/content/Intent;)Z"), ("onAccessibilityEvent", "(Landroid/view/accessibility/AccessibilityEvent;)V"), ("onInterrupt", "()V"), ("onHandleIntent", "(Landroid/content/Intent;)V"), ("onStartJob", "(Landroid/app/job/JobParameters;)Z"), ("onStopJob", "(Landroid/app/job/JobParameters;)Z")},
        "receiver": {("onReceive", "(Landroid/content/Context;Landroid/content/Intent;)V")},
        "provider": {("onCreate", "()Z"), ("query", "(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;"), ("insert", "(Landroid/net/Uri;Landroid/content/ContentValues;)Landroid/net/Uri;"), ("delete", "(Landroid/net/Uri;Ljava/lang/String;[Ljava/lang/String;)I"), ("update", "(Landroid/net/Uri;Landroid/content/ContentValues;Ljava/lang/String;[Ljava/lang/String;)I")},
        "application": {("onCreate", "()V"), ("attachBaseContext", "(Landroid/content/Context;)V")},
    }
    for source, class_name in sorted(by_class):
        methods = by_class[(source, class_name)]
        entry_origin = origins.classify(class_name)
        if class_name in declared:
            # Android starts a declared component itself, whatever its origin:
            # an app's activity or a library service the manifest registers
            # (WorkManager's SystemJobService).  Only real lifecycle methods and
            # the constructor are roots: a `<clinit>` is a heuristic one below.
            detail = (
                "manifest-declared component"
                if entry_origin == "app"
                else f"manifest component class ({entry_origin})"
            )
            if component_types is None:  # compatibility for callers without manifest metadata
                for (name, descriptor), node in methods.items():
                    if name == "<init>" or name in LIFECYCLE_METHODS:
                        add(node, "manifest_component", detail, entry_origin)
            else:
                component_type = component_types.get(class_name, "")
                expected = lifecycle.get(component_type, set())
                for member, descriptor in sorted(expected):
                    target = _resolve_target(
                        f"{class_name}->{member}{descriptor}", by_class, hierarchy, source
                    )
                    if target:
                        add(target, "manifest_component", detail, entry_origin)
                constructor = methods.get(("<init>", "()V"))
                if constructor and component_type:
                    add(constructor, "manifest_component", detail, entry_origin)
        if class_name == application and application:
            for (name, descriptor), node in methods.items():
                if (name, descriptor) in lifecycle["application"] or (name, descriptor) == ("<init>", "()V"):
                    add(node, "application", "Application class", entry_origin)
        if (source, class_name) not in app_classes:
            continue
        for (name, descriptor), node in methods.items():
            if name == "<clinit>":
                # Not every static initializer is an entry point: possible.
                add(
                    node,
                    "static_initializer",
                    "class initializer (possible)",
                    "app",
                    confirmed=False,
                )
            elif name in LIFECYCLE_METHODS:
                add(
                    node,
                    "lifecycle_callback",
                    f"{name} (possible)",
                    "app",
                    confirmed=False,
                )
        ancestors = hierarchy.ancestors(class_name) if hierarchy is not None else [class_name]
        for ancestor in ancestors:
            for callback in CALLBACK_INTERFACES.get(ancestor, ()):
                for (name, descriptor), node in methods.items():
                    if name == callback:
                        add(
                            node,
                            "listener_callback",
                            f"{ancestor}::{callback} (possible)",
                            "app",
                            confirmed=False,
                        )
            for target in THREAD_BASES.get(ancestor, ()):
                for (name, descriptor), node in methods.items():
                    if name == target:
                        add(
                            node,
                            "thread_target",
                            f"{ancestor}::{target} (possible)",
                            "app",
                            confirmed=False,
                        )
    return entries


def _source_order(source: str, by_class: dict[tuple[str, str], Any]) -> list[str]:
    """Resolve in the caller's loader first, then base, then any other."""
    sources = {item[0] for item in by_class}
    order = [source]
    if "base" not in order:
        order.append("base")
    order.extend(sorted(sources - set(order)))
    return order


def _resolve_target(
    reference: str,
    by_class: dict[tuple[str, str], dict[tuple[str, str], str]],
    hierarchy: Any,
    source: str = "base",
) -> str | None:
    split = _split_reference(reference)
    if split is None:
        return None
    owner, member, descriptor = split
    for candidate_source in _source_order(source, by_class):
        if not descriptor:
            # Name-only edge (callback/constructor): any overload with that name.
            methods = by_class.get((candidate_source, owner), {})
            candidates = sorted(
                node for (name, _desc), node in methods.items() if name == member
            )
            if candidates:
                return candidates[0]
            continue
        key = (member, descriptor)
        methods = by_class.get((candidate_source, owner))
        if methods and key in methods:
            return methods[key]
    if hierarchy is not None:
        for candidate_source in _source_order(source, by_class):
            for ancestor in hierarchy.ancestors(owner)[1:]:
                methods = by_class.get((candidate_source, ancestor))
                if methods and (
                    any(name == member for name, _desc in methods)
                    if not descriptor
                    else (member, descriptor) in methods
                ):
                    if not descriptor:
                        return sorted(
                            node
                            for (name, _desc), node in methods.items()
                            if name == member
                        )[0]
                    return methods[(member, descriptor)]
    return None


def analyze_reachability(
    *,
    method_nodes: dict[str, dict[str, str]],
    edges: dict[str, set[str]],
    reflection_strings: dict[str, set[str]],
    hierarchy: Any,
    origins: Any,
    manifest: ManifestInfo | None,
    declared_descriptors: Iterable[str],
    config: Config,
    incomplete_reason: str = "",
) -> ReachResult:
    """BFS from every resolvable entry point over the invoke-* call graph."""
    result = ReachResult(
        enabled=True,
        max_path_hops=config.reach_max_path_hops,
        incomplete_reason=incomplete_reason,
    )
    if config.no_reachability:
        return ReachResult(enabled=False, max_path_hops=config.reach_max_path_hops)

    by_class: dict[tuple[str, str], dict[tuple[str, str], str]] = {}
    for node, info in method_nodes.items():
        source = info.get("source") or node_source(node)
        info["source"] = source
        by_class.setdefault((source, info["class"]), {})[
            (info["method"], info["descriptor"].replace(" ", ""))
        ] = node
    result.graph_nodes = set(method_nodes)
    result.node_info = dict(method_nodes)
    result.class_nodes = {
        f"{source}\x1f{class_name}": sorted(methods.values())
        for (source, class_name), methods in by_class.items()
    }

    app_classes = {
        (source, class_name)
        for (source, class_name) in by_class
        if origins.classify(class_name) == "app"
    }
    # Only declarations whose exact class exists in the analysed DEX become
    # roots; a component that lives in an unseen payload is handled by the
    # completeness reasons instead (A6).
    declared_classes = {item[1] for item in by_class}
    declared = {
        descriptor
        for descriptor in declared_descriptors
        if descriptor in declared_classes
    }
    application = ""
    if manifest is not None and manifest.application_class:
        application = "L" + manifest.application_class.replace(".", "/") + ";"
        if application in declared_classes:
            declared.add(application)

    component_types = None if manifest is None else {
        "L" + str(c.get("name", "")).replace(".", "/") + ";": c.get("type", "")
        for c in manifest.components if c.get("name") and c.get("type") != "activity-alias"
    }
    if component_types is not None and application:
        component_types[application] = "application"
    entries = _collect_entries(
        by_class, app_classes, declared, hierarchy, origins, application, component_types
    )

    adjacency: dict[str, set[str]] = {}
    # Build descendant index once; possible dispatch is not runtime execution.
    descendants: dict[tuple[str, str], set[tuple[str, str]]] = {}
    if hierarchy is not None:
        for source, cls in by_class:
            for ancestor in hierarchy.ancestors(cls):
                descendants.setdefault((source, ancestor), set()).add((source, cls))
    for caller, references in edges.items():
        caller_source = node_source(caller)
        for reference in references:
            opcode, sep, raw = reference.partition("|")
            if not sep:  # legacy graph fixtures and API callers
                raw, opcode = reference, ""
            split = _split_reference(raw)
            if split is None:
                result.unresolved_edges += 1
                continue
            owner, member, descriptor = split
            descriptor = descriptor.replace(" ", "")
            raw = f"{owner}->{member}{descriptor}"
            targets = set()
            if not descriptor:
                # No guessed first overload.
                result.unresolved_edges += 1
                continue
            if opcode == "invoke-direct":
                target = by_class.get((caller_source, owner), {}).get((member, descriptor))
                if target is None:
                    target = by_class.get(("base", owner), {}).get((member, descriptor))
            elif opcode == "invoke-super" and hierarchy is not None:
                caller_class = method_nodes.get(caller, {}).get("class", "")
                parents = hierarchy.parents.get(caller_class, [])
                target = _resolve_target(
                    f"{parents[0]}->{member}{descriptor}",
                    by_class,
                    hierarchy,
                    caller_source,
                ) if parents else None
            else:
                target = _resolve_target(raw, by_class, hierarchy, caller_source)
            if target:
                targets.add(target)
            if opcode in ("invoke-virtual", "invoke-interface"):
                for child_source, child in descendants.get((caller_source, owner), ()):
                    candidate = _resolve_target(
                        f"{child}->{member}{descriptor}",
                        by_class,
                        hierarchy,
                        child_source,
                    )
                    if candidate:
                        targets.add(candidate)
            if targets:
                adjacency.setdefault(caller, set()).update(targets)
            else:
                result.unresolved_edges += 1
    # Reflection cannot be resolved from class-name strings alone.
    if reflection_strings:
        result.incomplete_reason = "; ".join(filter(None, (result.incomplete_reason, "reflective targets not fully resolved")))

    result.entries = sorted(
        entries.values(), key=lambda entry: (_ENTRY_PRIORITY[entry.kind], entry.node)
    )
    # Graph limits are reported, not silently applied (A3).
    result.omitted_edges = sum(
        1
        for caller in adjacency
        for target in adjacency[caller]
        if target not in method_nodes
    )

    # One BFS per root category, so classification derives from the *set* of
    # categories that reach a method (B1).  BFS discovery order can no longer
    # label an app path "library_driven" just because a library component was
    # two hops closer.
    per_category: dict[str, dict[str, str]] = {}
    for category in ReachResult.CATEGORY_ORDER[:-1]:
        sources = sorted(
            (entry for entry in result.entries if entry.category == category),
            key=lambda entry: entry.node,
        )
        if not sources:
            continue
        reached: dict[str, str] = {}
        paths: dict[str, list[str]] = {}
        hops: dict[str, int] = {}
        queue: deque[tuple[str, str, list[str], int]] = deque()
        for entry in sources:
            if entry.node in reached:
                continue
            reached[entry.node] = entry.node
            paths[entry.node] = [entry.node]
            hops[entry.node] = 0
            queue.append((entry.node, entry.node, [entry.node], 0))
        while queue:
            node, entry_node, path, depth_now = queue.popleft()
            if depth_now >= config.reach_max_bfs_hops:
                if adjacency.get(node):
                    result.depth_capped = True
                continue
            for target in sorted(adjacency.get(node, ())):
                if target in reached:
                    continue
                reached[target] = entry_node
                paths[target] = path + [target]
                hops[target] = depth_now + 1
                queue.append((target, entry_node, path + [target], depth_now + 1))
        per_category[category] = reached
        for node, entry_node in reached.items():
            result.root_categories.setdefault(node, set()).add(category)
            result.entry_nodes.setdefault(node, entry_node)
            result.paths.setdefault(node, paths[node])
            result.total_hops.setdefault(node, hops[node])
            if len(paths[node]) > config.reach_max_path_hops + 1:
                result.truncated_paths += 1

    # Merge in precedence order: app, manifest-library, heuristic, unknown.
    for node, categories in result.root_categories.items():
        for category in ReachResult.CATEGORY_ORDER:
            if category in categories:
                result.reached[node] = result.entry_nodes.get(node, "")
                result.reach_classes[node] = {
                    "app": "app_reachable",
                    "manifest_library": "library_driven",
                    "heuristic": "possibly_reachable",
                    "unknown": "unknown",
                }[category]
                break
    if result.depth_capped:
        result.incomplete_reason = "; ".join(filter(None, (result.incomplete_reason, "call graph traversal depth limit reached")))
    result.entry_origins = {
        node: next(
            (entry.origin for entry in result.entries if entry.node == entry_node),
            "unknown",
        )
        for node, entry_node in result.reached.items()
    }

    class_origin_cache: dict[str, str] = {}

    def class_origin(node: str) -> str:
        descriptor = node_label(node).split("->", 1)[0]
        if descriptor not in class_origin_cache:
            class_origin_cache[descriptor] = origins.classify(descriptor)
        return class_origin_cache[descriptor]

    for node, path in result.paths.items():
        for index in range(len(path) - 1):
            caller, callee = path[index], path[index + 1]
            if class_origin(caller) == "app" and class_origin(callee) != "app":
                result.intent_frames[node] = f"{caller} -> {callee}"
                break

    log.info(
        "reachability: %d entry point(s), %d/%d method(s) reachable",
        len(result.entries),
        len(result.reached),
        len(result.graph_nodes),
    )
    return result


def annotate_hits(hits_path: Path, reach: ReachResult) -> dict[str, int]:
    """Rewrite ``api_matches.jsonl`` with the reachability of every hit."""
    counts = {
        "reachable": 0,
        "possibly_reachable": 0,
        "library_driven": 0,
        "unreachable": 0,
        "unknown": 0,
    }
    if not reach.enabled or not hits_path.is_file():
        return counts
    lines: list[str] = []
    for raw in hits_path.read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        hit = ApiHit.model_validate(json.loads(raw))
        if hit.location.method == "<class>":
            node = ""
            state = reach.class_state(
                hit.location.class_name, hit.location.source or "base"
            )
            reach_class = reach.class_reach_class(
                hit.location.class_name, hit.location.source or "base"
            )
        else:
            node = method_node(
                hit.location.class_name,
                hit.location.method,
                hit.location.descriptor,
                hit.location.source or "base",
            )
            state = reach.state(node)
            reach_class = reach.reach_class(node)
        if state is True and reach_class == "unknown":
            # A path exists, but the entry point that reaches it is not proven
            # app code: honest ``unknown``, so the technique caps instead of
            # claiming the capability runs.
            state = None
        hit.reachable_from_entry = state
        hit.reach_class = reach_class
        hit.reach_state = reach.state_name(node)
        hit.reach_root_categories = sorted(reach.root_categories.get(node, set()))
        if state:
            path, total_hops, _truncated = reach.path_bundle(node)
            hit.reach_entry = reach.entry_for(node)
            hit.reach_path = path
            hit.reach_total_hops = total_hops
            hit.reach_intent_frame = reach.intent_frame(node)
        if state is True:
            if reach_class == "library_driven":
                counts["library_driven"] += 1
            elif reach_class == "possibly_reachable":
                counts["possibly_reachable"] += 1
            else:
                counts["reachable"] += 1
        elif state is False:
            counts["unreachable"] += 1
        else:
            counts["unknown"] += 1
        lines.append(json.dumps(hit.model_dump(), sort_keys=True, ensure_ascii=True))
    hits_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return counts
