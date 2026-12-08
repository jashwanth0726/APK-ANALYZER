"""Round 10 backlog regressions: reachability, dynamic loading, output, safety."""
from __future__ import annotations

import json
import zipfile
from pathlib import Path

import build_callgraph
import pytest
from conftest import run_cli, sample_dir

from apkscan.config import Config
from apkscan.models import Report, method_node
from apkscan.p3_apimatch.matcher import OriginClassifier
from apkscan.p11_reach.reach import ReachResult, analyze_reachability
from apkscan.p12_dynamic.dynamic import (
    detect_dynamic_loading,
    incomplete_reasons,
)

# ---------------------------------------------------------------------------
# Fixtures: an origin classifier stub with no registry dependency.
# ---------------------------------------------------------------------------


class _Origins:
    """Minimal stand-in for OriginClassifier: app unless in the library set."""

    def __init__(self, library=(), unknown=()):
        self.library = set(library)
        self.unknown = set(unknown)

    def classify(self, descriptor: str) -> str:
        if descriptor in self.library:
            return "library"
        if descriptor in self.unknown:
            return "unknown"
        return "app"

    def confidence(self, descriptor: str) -> str:
        return "high" if descriptor not in self.unknown else "low"


def _graph(*triples):
    """``(caller, callee)`` -> method_nodes/edges with unique descriptors."""
    nodes: dict[str, dict[str, str]] = {}
    edges: dict[str, set[str]] = {}

    def register(class_name: str, name: str = "m"):
        descriptor = "()V"
        nodes[method_node(class_name, name, descriptor)] = {
            "class": class_name,
            "method": name,
            "descriptor": descriptor,
            "smali_file": class_name.strip("L;").replace("/", "_") + ".smali",
            "line": 1,
        }
        return method_node(class_name, name, descriptor)

    for caller, callee in triples:
        caller_node = register(*caller) if isinstance(caller, tuple) else register(caller)
        callee_node = register(*callee) if isinstance(callee, tuple) else register(callee)
        subject = caller[0] if isinstance(caller, tuple) else caller
        target = callee[0] if isinstance(callee, tuple) else callee
        member = callee[1] if isinstance(callee, tuple) else "m"
        edges.setdefault(caller_node, set()).add(f"{target}->{member}()V")
        nodes.setdefault(callee_node, {})
        del subject
    return nodes, edges


def _reach(nodes, edges, declared, origins, incomplete=""):
    return analyze_reachability(
        method_nodes=nodes,
        edges=edges,
        reflection_strings={},
        hierarchy=None,
        origins=origins,
        manifest=None,
        declared_descriptors=declared,
        config=Config(call_graph=True, reach_max_bfs_hops=64),
        incomplete_reason=incomplete,
    )


# ---------------------------------------------------------------------------
# B1 / A3: classification comes from the root categories, not traversal order.
# ---------------------------------------------------------------------------


def test_app_path_wins_even_when_a_library_path_is_shorter():
    """R10/B1: a hit an APP entry reaches is app_reachable.

    The app entry needs two hops; a library manifest component reaches the same
    method in one.  BFS discovery order used to label it library_driven and lose
    F37; the classification must consider every root category.
    """
    nodes, edges = _graph(
        (("Lcom/app/Main;", "onCreate"), ("Lcom/app/Helper;", "g")),
        (("Lcom/app/Helper;", "g"), ("Landroid/app/job/JobScheduler;", "schedule")),
        (("Landroidx/core/Lib;", "onCreate"), ("Landroid/app/job/JobScheduler;", "schedule")),
    )
    origins = _Origins(library={"Landroidx/core/Lib;"})
    reach = _reach(
        nodes,
        edges,
        ["Lcom/app/Main;", "Landroidx/core/Lib;"],
        origins,
    )
    target = method_node("Landroid/app/job/JobScheduler;", "schedule", "()V")
    assert reach.reach_class(target) == "app_reachable"
    assert reach.state_name(target) == "reachable"
    assert reach.entry_for(target) == method_node(
        "Lcom/app/Main;", "onCreate", "()V"
    )
    assert reach.root_categories[target] == {"app", "manifest_library"}


def test_library_only_path_is_library_driven_and_heuristic_is_possible():
    nodes, edges = _graph(
        (("Landroidx/core/Lib;", "onCreate"), ("Landroidx/core/Worker;", "run")),
    )
    origins = _Origins(library={"Landroidx/core/Lib;", "Landroidx/core/Worker;"})
    reach = _reach(nodes, edges, ["Landroidx/core/Lib;"], origins)
    library_target = method_node("Landroidx/core/Worker;", "run", "()V")
    assert reach.reach_class(library_target) == "library_driven"

    # An ordinary lifecycle method is a heuristic root: possible, not proven.
    nodes2, edges2 = _graph(("Lcom/app/Plain;", ("Lcom/app/Other;", "helper")))
    reach2 = analyze_reachability(
        method_nodes={
            **nodes2,
            method_node("Lcom/app/Plain;", "onCreate", "()V"): {
                "class": "Lcom/app/Plain;",
                "method": "onCreate",
                "descriptor": "()V",
                "smali_file": "Plain.smali",
                "line": 3,
            },
        },
        edges={method_node("Lcom/app/Plain;", "onCreate", "()V"): {"Lcom/app/Other;->helper()V"}},
        reflection_strings={},
        hierarchy=None,
        origins=_Origins(),
        manifest=None,
        declared_descriptors=[],
        config=Config(call_graph=True),
    )
    assert reach2.reach_class(method_node("Lcom/app/Other;", "helper", "()V")) == (
        "possibly_reachable"
    )
    assert reach2.state_name(method_node("Lcom/app/Other;", "helper", "()V")) == (
        "possibly_reachable"
    )


def test_missing_edge_cannot_produce_an_unconditional_dead_code_claim():
    nodes, edges = _graph(("Lcom/app/A;", ("Lcom/app/B;", "n")))
    origins = _Origins()
    reach = _reach(nodes, edges, ["Lcom/app/A;"], origins, incomplete="code is loaded at runtime")
    target = method_node("Lcom/app/B;", "n", "()V")
    assert reach.state(target) is not False
    assert reach.reach_class(target) == "unknown"
    assert reach.to_json()["incomplete"] is True


def test_declared_library_component_is_never_app():
    """R10/B1: androidx/firebase manifest components are library origin."""
    origins = OriginClassifier(
        registries=_StubRegistries(),
        package="com.example.app",
        component_prefixes=["Landroidx/core/"],
        declared_classes={"Landroidx/core/app/CoreComponentFactory;"},
    )
    assert origins.classify("Landroidx/core/app/CoreComponentFactory;") == "library"
    assert origins.origin_reason("Landroidx/core/app/CoreComponentFactory;").startswith(
        "declared_library_component:"
    )
    # The app's own package still wins over every hint.
    assert origins.classify("Lcom/example/app/Main;") == "app"


class _StubRegistries:
    library_prefixes = ("Landroidx/", "Lcom/google/firebase/")
    structural_ancestors: dict[str, str] = {}
    library_method_signatures: dict[str, list[str]] = {}
    library_characteristic_strings: dict[str, list[str]] = {}


# ---------------------------------------------------------------------------
# B2 / B3: the dynamic-loading banner and completeness rules.
# ---------------------------------------------------------------------------


#: One distinct calling class per origin, so a single detect() call can hold
#: rows of different origins (the detector classifies by class descriptor).
_ORIGIN_CLASS = {
    "app": "Lcom/app/Main;",
    "library": "Landroidx/lib/Main;",
    "unknown": "La/Main;",
}


def _site(origin, api, kind, constant=None):
    class_name = _ORIGIN_CLASS[origin]
    return {
        "class": class_name,
        "method": "m",
        "line": 4,
        "smali_file": class_name.strip("L;") + ".smali",
        "api_id": "API1",
        "api": api,
        "kind": kind,
        "constant": constant,
        "node": method_node(class_name, "m", "()V"),
    }


def _detect(rows, origins=None):
    origins = origins or _Origins(
        library={"Landroidx/lib/Main;"}, unknown={"La/Main;"}
    )
    return detect_dynamic_loading(rows, origins)


def test_unknown_origin_reflection_never_raises_the_banner():
    rows = [
        _site("unknown", "Ljava/lang/Class;->getMethod", "reflection"),
        _site("library", "Ljava/lang/Class;->forName", "class_loader"),
    ]
    result = _detect(rows)
    assert result.present is False
    assert result.call_sites == []
    assert len(result.reflection_sites) == 2
    assert "informational" in result.summary()


def test_constant_and_unresolved_reflection_are_informational():
    constant = _detect(
        [_site("app", "Ljava/lang/Class;->forName", "class_loader", "com.x.Y")],
        _Origins(),
    )
    assert constant.present is False
    assert len(constant.reflection_sites) == 1
    assert constant.reflection_sites[0].constant_state == "constant"

    unresolved = _detect(
        [_site("app", "Ljava/lang/Class;->forName", "class_loader")], _Origins()
    )
    assert unresolved.present is False
    assert unresolved.call_sites and unresolved.call_sites[0].constant_state == "unresolved"


def test_load_library_is_ordinary_native_loading_but_system_load_is_present():
    ordinary = _detect(
        [_site("app", "Ljava/lang/System;->loadLibrary", "native_load", "foo")],
        _Origins(),
    )
    assert ordinary.present is False
    assert len(ordinary.ordinary_native_loading) == 1

    dynamic = _detect(
        [_site("app", "Ljava/lang/System;->load", "native_load", "/data/local/tmp/x.so")],
        _Origins(),
    )
    assert dynamic.present is True
    assert dynamic.loader_call_sites[0].kind == "native_load"


def test_completeness_is_not_degraded_by_reflection():
    rows = [
        _site("app", "Ljava/lang/Class;->forName", "class_loader"),
        _site("app", "Ljava/lang/reflect/Method;->invoke", "reflection"),
        _site("unknown", "Ljava/lang/Class;->getMethod", "reflection"),
    ]
    result = _detect(rows)
    assert incomplete_reasons(result) == []

    with_loader = _detect(
        [_site("app", "Ldalvik/system/DexClassLoader;-><init>", "dex_loader", "/x.dex")],
        _Origins(),
    )
    reasons = incomplete_reasons(with_loader, declared_components_missing=2)
    assert any("loaded at runtime" in reason for reason in reasons)
    assert any("missing from the analysed DEX" in reason for reason in reasons)


def test_loader_site_reachability_is_separate_from_presence():
    rows = [_site("app", "Ldalvik/system/DexClassLoader;-><init>", "dex_loader", "/x.dex")]
    result = _detect(rows, _Origins())
    reach = ReachResult(enabled=True, entries=[], graph_nodes=set())
    result.annotate(reach)
    site = result.loader_call_sites[0]
    assert site.reach_class == "unknown"
    assert site.reach_state == "unknown"
    payload = result.to_json()
    assert payload["loader_call_sites"][0]["reach_state"] == "unknown"


# ---------------------------------------------------------------------------
# B4: default output is small, complete, and debug artefacts are opt-in.
# ---------------------------------------------------------------------------

DEFAULT_FILES = {"report.json", "report.html", "manifest.xml"}
DEBUG_ONLY = {
    "evaluation.json",
    "preliminary_features.json",
    "api_matches.jsonl",
    "arg_results.json",
    "indicators.json",
    "primitives.json",
    "manifest_evidence.json",
    "disassembly_index.jsonl",
    "strings.jsonl",
    "extraction_report.json",
}


def _analyze(tmp_path, apk, *extra):
    outdir = tmp_path / "out"
    result = run_cli("analyze", str(apk), "-o", str(outdir), *extra)
    assert result.exit_code == 0, result.output
    return sample_dir(outdir)


def test_default_output_is_small_and_has_no_duplicate_hit_file(tmp_path):
    apk = build_callgraph.four_case_apk(tmp_path)
    sample = _analyze(tmp_path, apk, "--call-graph")
    files = {path.name for path in sample.iterdir() if path.is_file()}
    assert DEFAULT_FILES <= files
    assert not (files & DEBUG_ONLY)
    assert not (sample / "api_matches.json").exists()
    assert not (sample / "registry_issues.json").exists() or (
        sample / "registry_issues.json"
    ).stat().st_size > 0
    # No empty viewer/ or dex/ directory.
    for name in ("viewer", "dex"):
        path = sample / name
        assert not path.exists() or any(path.rglob("*"))
    total = sum(
        path.stat().st_size for path in sample.rglob("*") if path.is_file()
    )
    assert total < 15 * 1024 * 1024

    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    assert report["coverage"]["graph"]["status"] in ("analysed", "incomplete")
    assert report["runtime_execution"]["status"] == "not_evaluated"
    assert report["disasm_error_summary"]["count"] == 0


def test_debug_writes_the_internal_artefacts(tmp_path):
    apk = build_callgraph.four_case_apk(tmp_path)
    sample = _analyze(tmp_path, apk, "--call-graph", "--debug")
    for name in (
        "evaluation.json",
        "api_matches.jsonl",
        "indicators.json",
        "reachability.json",
    ):
        assert (sample / name).is_file(), name
    assert not (sample / "api_matches.json").exists()


def test_normal_mode_keeps_reachability_out_of_the_html(tmp_path):
    """report.json still records the mode; the HTML no longer banners it."""
    apk = build_callgraph.four_case_apk(tmp_path)
    sample = _analyze(tmp_path, apk)
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    assert report["mode"] == "normal"
    assert report["coverage"]["graph"]["status"] == "not_analysed"
    html = (sample / "report.html").read_text(encoding="utf-8")
    assert "Reachability not analysed" not in html
    assert "Modelled reachability" not in html


# ---------------------------------------------------------------------------
# A1: the per-hit contract keeps the concepts apart.
# ---------------------------------------------------------------------------


def test_every_hit_carries_the_shared_contract(tmp_path):
    apk = build_callgraph.four_case_apk(tmp_path)
    sample = _analyze(tmp_path, apk, "--call-graph")
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    hits = [hit for hit in report["api_matches"] if hit["contract"]]
    assert hits
    for hit in hits:
        contract = hit["contract"]
        assert contract["api_id"] == hit["api_id"]
        assert contract["runtime_execution"] == "not_evaluated"
        assert set(contract["code_origin"]) == {"type", "confidence", "reasons"}
        assert "state" in contract["reachability"]
        assert contract["location"]["smali_file"] == hit["location"]["smali_file"]
        assert contract["location"]["smali_line"] == hit["location"]["line"]
        assert "invocation_present" in contract
    # A library hit keeps its registry tier: origin never downgrades it.
    assert any(hit["registry_tier"] for hit in hits)


# ---------------------------------------------------------------------------
# A8: the HTML environment escapes APK-derived text.
# ---------------------------------------------------------------------------


def test_report_html_escapes_apk_derived_text(tmp_path):
    from apkscan.p10_report.report import write_reports

    disasm_dir = tmp_path / "disasm"
    disasm_dir.mkdir()

    class _Disasm:
        method_nodes: dict = {}
        disasm_dir = tmp_path / "disasm"

    (tmp_path / "out").mkdir()
    report = Report()
    report.manifest = {"package": "<img src=x onerror=alert(1)>", "components": []}
    report.dynamic_code_loading = {
        "present": True,
        "summary": "<script>x</script>",
        "loader_call_sites": [],
        "call_sites": [],
        "reflection_sites": [],
        "ordinary_native_loading": [],
        "library_dynamic_loading": [],
    }
    write_reports(tmp_path / "out", report, _Disasm(), Config())
    html = (tmp_path / "out" / "report.html").read_text(encoding="utf-8")
    assert "<script>x</script>" not in html
    assert "&lt;script&gt;x&lt;/script&gt;" in html


# ---------------------------------------------------------------------------
# A9 / T24: the wheel ships the template and the registries.
# ---------------------------------------------------------------------------


def test_packaged_template_and_registries_are_present():
    package = Path(__file__).resolve().parents[1] / "apkscan"
    assert (package / "p10_report" / "templates" / "report.html.j2").is_file()
    bundled = package / "registries"
    for name in (
        "library_fingerprints.json",
        "manifest_signals.json",
        "packer_fingerprints.json",
    ):
        assert (bundled / name).is_file(), name
    # The bundled copies must match the root registries exactly.
    root = Path(__file__).resolve().parents[2] / "registries"
    for name in (path.name for path in bundled.glob("*.json")):
        assert (bundled / name).read_bytes() == (root / name).read_bytes(), name


# ---------------------------------------------------------------------------
# C1-C4: real samples are not in the workspace; skip explicitly, never pass.
# ---------------------------------------------------------------------------

REAL_SAMPLES = {
    "fast_cleaner": ("d40788be8e33", "Fast Cleaner"),
    "file_manager": ("0374615eeca4", "File Manager"),
    "crygms": ("7f981fc12dcb", "com.nobra.crygms.tktols"),
    "btmob": ("a892f1ef2e53", "BTMOB"),
}


@pytest.mark.parametrize("name", sorted(REAL_SAMPLES))
def test_real_sample_regressions(name):
    sha_prefix, label = REAL_SAMPLES[name]
    candidates = list(Path(".").glob(f"*{sha_prefix}*.apk")) + list(
        Path(".").glob(f"samples/*{sha_prefix}*")
    )
    if not candidates:
        pytest.skip(
            f"{label} ({sha_prefix}) is not in the workspace: real-sample "
            "regression C1-C4 not run"
        )
    sample = _analyze(Path(candidates[0]).parent, candidates[0], "--call-graph")
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    detected = {
        item["feature_id"]
        for item in report["features"]
        if item["status"] == "detected"
    }
    if name == "fast_cleaner":
        assert "F37" in detected
        assert report["dynamic_code_loading"]["present"] is False
        components = report["reachability"]["reach_classes"]
        assert components["app_reachable"] > 0
    elif name == "file_manager":
        forbidden = {"F01", "F03", "F10", "F19", "F20", "F25", "F26", "F28", "F29"}
        assert not detected & forbidden
    elif name == "crygms":
        assert {"F05", "F06", "F07", "F20"} <= detected
    elif name == "btmob":
        assert report["dynamic_code_loading"]["present"] is True
