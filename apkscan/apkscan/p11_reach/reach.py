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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from ..config import Config
from ..logging_util import get_logger
from ..models import ApiHit, method_node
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

    def to_json(self) -> dict[str, str]:
        return {
            "node": self.node,
            "kind": self.kind,
            "detail": self.detail,
            "origin": self.origin,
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
    max_path_hops: int = 8

    # -- lookups -----------------------------------------------------------
    def state(self, node: str) -> bool | None:
        if not self.enabled:
            return None
        if node in self.reached:
            return True
        if not self.entries or node not in self.graph_nodes:
            return None
        return False

    def class_state(self, class_name: str) -> bool | None:
        """Reachability of a class-level hit (``.super``/``.implements``)."""
        nodes = self.class_nodes.get(class_name) or []
        if not self.enabled or not self.entries or not nodes:
            return None
        if any(node in self.reached for node in nodes):
            return True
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
        return "unreachable"

    def intent_frame(self, node: str) -> str:
        return self.intent_frames.get(node, "")

    def class_reach_class(self, class_name: str) -> str:
        """Reach class of a class-level hit (``.super``/``.implements``)."""
        nodes = self.class_nodes.get(class_name) or []
        if not self.enabled or not self.entries or not nodes:
            return "unknown"
        reached = [self.reach_class(node) for node in nodes if node in self.reached]
        if not reached:
            return "unreachable"
        if "app_reachable" in reached:
            return "app_reachable"
        if "library_driven" in reached:
            return "library_driven"
        return reached[0]

    # -- reporting ---------------------------------------------------------
    def to_json(self) -> dict[str, Any]:
        kinds: dict[str, int] = {}
        for entry in self.entries:
            kinds[entry.kind] = kinds.get(entry.kind, 0) + 1
        return {
            "enabled": self.enabled,
            "entry_points": len(self.entries),
            "entry_point_kinds": dict(sorted(kinds.items())),
            "entries": [entry.to_json() for entry in self.entries[:500]],
            "graph_nodes": len(self.graph_nodes),
            "reached_nodes": len(self.reached),
            "max_path_hops": self.max_path_hops,
            "reach_classes": {
                name: sum(1 for value in self.reach_classes.values() if value == name)
                for name in ("app_reachable", "library_driven", "unknown")
            },
            "unreachable_nodes": sum(
                1
                for node in self.graph_nodes
                if node not in self.reached and self.entries
            ),
            "intent_frames": len(self.intent_frames),
        }


def _descriptor_from_dotted(value: str) -> str | None:
    if not _DOTTED_CLASS.match(value):
        return None
    return "L" + value.replace(".", "/") + ";"


def _split_reference(reference: str) -> tuple[str, str, str] | None:
    """``Lcls;->member(desc)`` -> ``(cls, member, desc)``."""
    if "->" not in reference:
        return None
    owner, rest = reference.split("->", 1)
    if "(" not in rest:
        return None
    member, descriptor = rest.split("(", 1)
    return owner, member, f"({descriptor}"


def _collect_entries(
    by_class: dict[str, dict[tuple[str, str], str]],
    app_classes: set[str],
    declared: set[str],
    hierarchy: Any,
    origins: Any,
) -> dict[str, EntryPoint]:
    entries: dict[str, EntryPoint] = {}

    def add(node: str, kind: str, detail: str = "", origin: str = "app") -> None:
        current = entries.get(node)
        if current is None or _ENTRY_PRIORITY[kind] < _ENTRY_PRIORITY[current.kind]:
            entries[node] = EntryPoint(
                node=node, kind=kind, detail=detail, origin=origin
            )

    for class_name in sorted(by_class):
        methods = by_class[class_name]
        if class_name in declared:
            # Android starts a declared component itself, whatever its origin:
            # an app's activity or a library service the manifest registers
            # (WorkManager's SystemJobService).  Lifecycle methods are the
            # entry points; constructors and static initializers are too.
            entry_origin = origins.classify(class_name)
            detail = (
                "manifest-declared component"
                if entry_origin == "app"
                else f"manifest component class ({entry_origin})"
            )
            for (name, descriptor), node in methods.items():
                if name in ("<init>", "<clinit>") or name in LIFECYCLE_METHODS:
                    add(node, "manifest_component", detail, entry_origin)
        if class_name not in app_classes:
            continue
        for (name, descriptor), node in methods.items():
            if name == "<clinit>":
                add(node, "static_initializer", "class initializer", "app")
            elif name in LIFECYCLE_METHODS:
                add(node, "lifecycle_callback", name, "app")
        ancestors = hierarchy.ancestors(class_name) if hierarchy is not None else [class_name]
        for ancestor in ancestors:
            for callback in CALLBACK_INTERFACES.get(ancestor, ()):
                for (name, descriptor), node in methods.items():
                    if name == callback:
                        add(node, "listener_callback", f"{ancestor}::{callback}", "app")
            for target in THREAD_BASES.get(ancestor, ()):
                for (name, descriptor), node in methods.items():
                    if name == target:
                        add(node, "thread_target", f"{ancestor}::{target}", "app")
    return entries


def _resolve_target(
    reference: str,
    by_class: dict[str, dict[tuple[str, str], str]],
    hierarchy: Any,
) -> str | None:
    split = _split_reference(reference)
    if split is None:
        return None
    owner, member, descriptor = split
    key = (member, descriptor)
    methods = by_class.get(owner)
    if methods and key in methods:
        return methods[key]
    if hierarchy is not None:
        for ancestor in hierarchy.ancestors(owner)[1:]:
            methods = by_class.get(ancestor)
            if methods and key in methods:
                return methods[key]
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
) -> ReachResult:
    """BFS from every resolvable entry point over the invoke-* call graph."""
    result = ReachResult(enabled=True, max_path_hops=config.reach_max_path_hops)
    if config.no_reachability:
        return ReachResult(enabled=False, max_path_hops=config.reach_max_path_hops)

    by_class: dict[str, dict[tuple[str, str], str]] = {}
    for node, info in method_nodes.items():
        by_class.setdefault(info["class"], {})[(info["method"], info["descriptor"])] = node
    result.graph_nodes = set(method_nodes)
    result.class_nodes = {
        class_name: sorted(methods.values()) for class_name, methods in by_class.items()
    }

    app_classes = {
        class_name
        for class_name in by_class
        if origins.classify(class_name) == "app"
    }
    declared = {
        descriptor
        for descriptor in declared_descriptors
        if descriptor in by_class
    }
    if manifest is not None and manifest.application_class:
        application = "L" + manifest.application_class.replace(".", "/") + ";"
        if application in by_class:
            declared.add(application)

    entries = _collect_entries(by_class, app_classes, declared, hierarchy, origins)

    adjacency: dict[str, set[str]] = {}
    for caller, references in edges.items():
        for reference in references:
            target = _resolve_target(reference, by_class, hierarchy)
            if target:
                adjacency.setdefault(caller, set()).add(target)

    # Reflection: a constant string that names an analysed class makes that
    # class's initializers/constructors reachable from the caller and is an
    # entry point itself (the platform can load a class named at runtime).
    for caller in sorted(reflection_strings):
        for value in sorted(reflection_strings[caller]):
            descriptor = _descriptor_from_dotted(value)
            if descriptor is None or descriptor not in by_class:
                continue
            methods = by_class[descriptor]
            targets = [
                node
                for (name, _descriptor), node in methods.items()
                if name in ("<clinit>", "<init>")
            ]
            if not targets:
                continue
            for target in targets:
                adjacency.setdefault(caller, set()).add(target)
                entries.setdefault(
                    target,
                    EntryPoint(
                        node=target,
                        kind="reflection_target",
                        detail=f"reflected class {value}",
                        origin=origins.classify(descriptor),
                    ),
                )

    result.entries = sorted(
        entries.values(), key=lambda entry: (_ENTRY_PRIORITY[entry.kind], entry.node)
    )

    # Multi-source BFS: the first entry to reach a node owns its path.
    queue: list[tuple[str, str, list[str]]] = []
    for entry in result.entries:
        if entry.node in result.reached:
            continue
        result.reached[entry.node] = entry.node
        result.paths[entry.node] = [entry.node]
        queue.append((entry.node, entry.node, [entry.node]))
    depth: dict[str, int] = {entry.node: 0 for entry in result.entries}
    while queue:
        node, entry_node, path = queue.pop(0)
        if depth.get(node, 0) >= config.reach_max_bfs_hops:
            continue
        for target in sorted(adjacency.get(node, ())):
            if target in result.reached:
                continue
            result.reached[target] = entry_node
            next_path = path + [target]
            result.paths[target] = next_path[: config.reach_max_path_hops]
            depth[target] = depth.get(node, 0) + 1
            queue.append((target, entry_node, next_path))

    # Classify every reached node by the ownership of the entry point that
    # reached it, and record the first app frame that hands control to
    # non-app code (the intent frame).
    entry_origin = {entry.node: entry.origin for entry in result.entries}
    result.entry_origins = {
        node: entry_origin.get(entry_node, "unknown")
        for node, entry_node in result.reached.items()
    }
    for node, origin in result.entry_origins.items():
        if origin == "app":
            result.reach_classes[node] = "app_reachable"
        elif origin == "library":
            result.reach_classes[node] = "library_driven"
        else:
            result.reach_classes[node] = "unknown"

    class_origin_cache: dict[str, str] = {}

    def class_origin(node: str) -> str:
        descriptor = node.split("->", 1)[0]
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
            state = reach.class_state(hit.location.class_name)
            reach_class = reach.class_reach_class(hit.location.class_name)
        else:
            node = method_node(
                hit.location.class_name,
                hit.location.method,
                hit.location.descriptor,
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
        if state:
            hit.reach_entry = reach.entry_for(node)
            hit.reach_path = reach.path_for(node)
            hit.reach_intent_frame = reach.intent_frame(node)
        if state is True:
            if reach_class == "library_driven":
                counts["library_driven"] += 1
            else:
                counts["reachable"] += 1
        elif state is False:
            counts["unreachable"] += 1
        else:
            counts["unknown"] += 1
        lines.append(json.dumps(hit.model_dump(), sort_keys=True, ensure_ascii=True))
    hits_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return counts
