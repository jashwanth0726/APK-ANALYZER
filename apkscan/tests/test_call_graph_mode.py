"""Opt-in call graph: normal mode never runs it, --call-graph applies it."""
from __future__ import annotations

import json

import build_callgraph
from conftest import run_cli, sample_dir


def analyze(tmp_path, apk, *extra, html: bool = False, debug: bool = True):
    outdir = tmp_path / "out"
    arguments = ["analyze", str(apk), "-o", str(outdir)]
    if debug:
        arguments.append("--debug")
    if not html:
        arguments.append("--json-only")
    result = run_cli(*arguments, *extra)
    assert result.exit_code == 0, result.output
    sample = sample_dir(outdir)
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    return report, sample


def technique(report, technique_id):
    return next(item for item in report["techniques"] if item["technique_id"] == technique_id)


def sms_hits(report):
    return [hit for hit in report["api_matches"] if hit["api_id"] == "API000089"]


def test_normal_mode_never_runs_reachability(monkeypatch, tmp_path):
    def boom(**_kwargs):
        raise AssertionError("p11_reach ran without --call-graph")

    monkeypatch.setattr("apkscan.cli.analyze_reachability", boom)
    apk = build_callgraph.four_case_apk(tmp_path)
    report, sample = analyze(tmp_path, apk, html=True)

    assert report["mode"] == "normal"
    assert "reachability" not in report
    dumped = (sample / "report.json").read_text(encoding="utf-8")
    for key in (
        "reachable_from_entry",
        "reach_class",
        "reach_path",
        "reach_entry",
        "dead_code_evidence",
    ):
        assert f'"{key}"' not in dumped
    assert "unreachable_hits" not in report["stats"]
    assert not (sample / "reachability.json").exists()

    # No reachability fields anywhere: hits keep their origin only.
    assert all("reach_class" not in hit for hit in sms_hits(report))
    assert technique(report, "F20_T01")["status"] == "detected"

    html = (sample / "report.html").read_text(encoding="utf-8")
    assert "Reachability not analysed" in html
    assert "Reachability</h2>" not in html
    assert "dead code" not in html.lower()


def test_call_graph_four_cases(tmp_path):
    apk = build_callgraph.four_case_apk(tmp_path)
    report, _sample = analyze(tmp_path, apk, "--call-graph")

    assert report["mode"] == "call_graph"
    assert report["reachability"]["enabled"] is True
    assert report["reachability"]["incomplete"] is False

    hits = {
        (hit["calling_class"], hit["location"]["method"]): hit for hit in sms_hits(report)
    }
    # 1. App method reachable from the app component.
    reachable = hits[("Lcom/example/cg/Worker;", "reachable")]
    assert reachable["reachable_from_entry"] is True
    assert reachable["reach_class"] == "app_reachable"
    assert reachable["reach_entry"].startswith("Lcom/example/cg/MainActivity;->onCreate")
    assert len(reachable["reach_path"]) >= 2

    # 2. App method nothing calls: dead code, never capability.
    dead = hits[("Lcom/example/cg/Worker;", "dead")]
    assert dead["reachable_from_entry"] is False
    assert dead["reach_class"] == "unreachable"
    assert dead["reach_path"] == []

    # 3. Library class reachable only from the library manifest component.
    library = hits[("Lq/z;", "onCreate")]
    assert library["reachable_from_entry"] is True
    assert library["reach_class"] == "library_driven"

    # 4. Thread.start() from the app entry makes Bg.run app-reachable.  A
    # Thread subclass target is also a direct entry point, so the shortest
    # path may start there; either way it is app-reachable, never dead code.
    thread = hits[("Lcom/example/cg/Bg;", "run")]
    assert thread["reachable_from_entry"] is True
    assert thread["reach_class"] == "app_reachable"
    assert thread["reach_path"][0] in (
        "Lcom/example/cg/Bg;->run()V",
        "Lcom/example/cg/MainActivity;->onCreate(Landroid/os/Bundle;)V",
    )

    sms = technique(report, "F20_T01")
    assert sms["status"] == "detected"
    assert any(row["method"] == "dead" for row in sms["dead_code_evidence"])
    assert any(row["class"] == "Lq/z;" for row in sms["library_evidence"])
    assert report["stats"]["reachable_hits"] >= 2
    assert report["stats"]["unreachable_hits"] >= 1
    assert report["stats"]["library_driven_hits"] >= 1

    # A declared app Activity extending a framework class stays an APP entry;
    # only the genuinely library component is a library entry.
    entries = {entry["node"]: entry for entry in report["reachability"]["entries"]}
    assert any(
        node.startswith("Lcom/example/cg/MainActivity;") and entry["origin"] == "app"
        for node, entry in entries.items()
    )
    assert any(
        node.startswith("Lq/z;") and entry["origin"] == "library"
        for node, entry in entries.items()
    )


def test_thread_start_and_new_instance_edges_are_recorded(tmp_path):
    """``new-instance`` + ``Thread.start()`` produce a callback edge."""
    from apkscan.config import Config, find_registry_dir
    from apkscan.p1_extract.extract import extract_apk
    from apkscan.p2_disasm.disasm import Disassembly
    from apkscan.p5_manifest.manifest import (
        component_package_prefixes,
        declared_class_names,
        read_package,
    )
    from apkscan.registry.api_index import ApiIndex
    from apkscan.registry.loader import load_registries

    apk = build_callgraph.four_case_apk(tmp_path)
    config = Config()
    config.call_graph = True
    registries = load_registries(find_registry_dir())
    extracted = extract_apk(apk, tmp_path / "out", config)
    disassembly = Disassembly(
        tmp_path / "out",
        registries,
        ApiIndex(registries.api_entries),
        config,
    ).run(
        extracted.dex_files,
        read_package(extracted.manifest_xml),
        component_package_prefixes(extracted.manifest_xml),
        protected_classes=declared_class_names(extracted.manifest_xml),
    )
    entry = "Lcom/example/cg/MainActivity;->onCreate(Landroid/os/Bundle;)V"
    assert "Lcom/example/cg/Bg;-><init>" in disassembly.edges[entry]
    assert "Lcom/example/cg/Bg;->run" in disassembly.edges[entry]

    # Without the flag nothing is recorded at all.
    config.call_graph = False
    plain = Disassembly(
        tmp_path / "plain",
        registries,
        ApiIndex(registries.api_entries),
        config,
    ).run(
        extracted.dex_files,
        read_package(extracted.manifest_xml),
        component_package_prefixes(extracted.manifest_xml),
        protected_classes=declared_class_names(extracted.manifest_xml),
    )
    assert plain.edges == {}
    assert plain.method_nodes == {}


def test_missing_declared_component_makes_unreachable_unknown(tmp_path):
    apk = build_callgraph.loader_apk(tmp_path)
    report, sample = analyze(tmp_path, apk, "--call-graph", "--debug", html=True)

    reachability = report["reachability"]
    assert reachability["incomplete"] is True
    assert "missing" in reachability["incomplete_reason"]
    assert any(
        "reachability incomplete" in reason
        for reason in report["analysis_completeness_reasons"]
    )
    assert any(
        item["kind"] == "reachability_incomplete" for item in report["limitations"]
    )

    dead_hits = [
        hit
        for hit in sms_hits(report)
        if hit["location"]["method"] == "dead"
    ]
    assert dead_hits
    assert all(hit["reachable_from_entry"] is None for hit in dead_hits)
    assert all(hit["reach_class"] == "unknown" for hit in dead_hits)

    sms = technique(report, "F20_T01")
    assert sms["status"] == "partial_evidence"
    assert sms["cap_reason"] == "reachability_unknown"
    assert sms["dead_code_evidence"] == []

    dynamic = report["dynamic_code_loading"]
    assert dynamic["present"] is True
    assert "DexClassLoader" in dynamic["summary"]
    assert dynamic["loader_call_sites"][0]["constant"].endswith("payload.dex")

    # --debug wrote the call-graph artefact; without it the file is absent.
    assert (sample / "reachability.json").is_file()
    plain_report, plain_sample = analyze(
        tmp_path / "plain", apk, "--call-graph", debug=False
    )
    assert plain_report["reachability"]["incomplete"] is True
    assert not (plain_sample / "reachability.json").exists()

    html = (sample / "report.html").read_text(encoding="utf-8")
    assert "Dynamic code loading is present in this app" in html
    assert "Reachability incomplete:" in html


def test_encrypted_payload_marks_payload_unresolved_and_reach_incomplete(tmp_path):
    apk = build_callgraph.loader_apk(tmp_path, encrypted=True)
    report, _sample = analyze(tmp_path, apk, "--call-graph")

    assert report["analysis_completeness"] != "complete"
    assert report["reachability"]["incomplete"] is True
    assert "encrypted" in report["reachability"]["incomplete_reason"]
    sms = technique(report, "F20_T01")
    assert sms["status"] == "not_evaluated"
    assert sms["cap_reason"] == "payload_unresolved"
    assert report["dynamic_code_loading"]["present"] is True
