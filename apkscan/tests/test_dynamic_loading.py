"""Dynamic code loading is detected with and without --call-graph."""
from __future__ import annotations

import json

import build_callgraph
from conftest import run_cli, sample_dir


def analyze(tmp_path, apk, *extra, html: bool = False):
    outdir = tmp_path / "out"
    arguments = ["analyze", str(apk), "-o", str(outdir)]
    if not html:
        arguments.append("--json-only")
    result = run_cli(*arguments, *extra)
    assert result.exit_code == 0, result.output
    sample = sample_dir(outdir)
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    return report, sample


def test_loader_detected_in_normal_mode(tmp_path):
    apk = build_callgraph.loader_apk(tmp_path)
    report, _sample = analyze(tmp_path, apk)

    dynamic = report["dynamic_code_loading"]
    assert dynamic["present"] is True
    assert dynamic["reachability_used"] is False
    # B2: real loaders are their own bucket (banner evidence).
    site = dynamic["loader_call_sites"][0]
    assert site["kind"] == "dex_loader"
    assert site["api"] == "Ldalvik/system/DexClassLoader;-><init>"
    assert site["origin"] == "app"
    assert site["constant_state"] == "constant"
    assert site["constant"].endswith("payload.dex")
    assert all("reach_class" not in row for row in dynamic["loader_call_sites"])
    assert "DexClassLoader" in dynamic["summary"]


def test_loader_detected_in_call_graph_mode_with_reachability(tmp_path):
    apk = build_callgraph.loader_apk(tmp_path)
    report, _sample = analyze(tmp_path, apk, "--call-graph")

    dynamic = report["dynamic_code_loading"]
    assert dynamic["present"] is True
    assert dynamic["reachability_used"] is True
    site = dynamic["loader_call_sites"][0]
    assert site["reach_class"] == "app_reachable"
    assert site["reach_state"] == "reachable"
    assert site["reach_path"][0].startswith("Lcom/example/cg/MainActivity;->onCreate")


def test_library_only_loader_does_not_raise_the_banner(tmp_path):
    apk = build_callgraph.library_loader_apk(tmp_path)
    report, sample = analyze(tmp_path, apk, "--call-graph", html=True)

    dynamic = report["dynamic_code_loading"]
    assert dynamic["present"] is False
    assert dynamic["call_sites"] == []
    assert len(dynamic["library_dynamic_loading"]) == 1
    library_site = dynamic["library_dynamic_loading"][0]
    assert library_site["origin"] == "library"
    assert library_site["reach_class"] == "library_driven"
    assert "informational" in dynamic["summary"]

    html = (sample / "report.html").read_text(encoding="utf-8")
    assert "Dynamic code loading is present in this app" not in html
    assert "Library dynamic loading" in html


def test_unresolved_reflection_is_listed_as_present(tmp_path):
    apk = build_callgraph.loader_apk(tmp_path, reflection=True)
    report, _sample = analyze(tmp_path, apk)
    dynamic = report["dynamic_code_loading"]
    kinds = {
        row["kind"]
        for row in [*dynamic["loader_call_sites"], *dynamic["call_sites"]]
    }
    assert {"dex_loader", "class_loader"} <= kinds
    reflection_site = next(
        row
        for row in [*dynamic["loader_call_sites"], *dynamic["call_sites"]]
        if row["kind"] == "class_loader"
    )
    assert reflection_site["api"].startswith("Ljava/lang/Class;->forName")
    assert reflection_site["constant_state"] == "unresolved"
    assert dynamic["present"] is True


def _dynamic_total(report: dict) -> int:
    dynamic = report["dynamic_code_loading"]
    return sum(
        len(dynamic.get(name) or [])
        for name in (
            "loader_call_sites",
            "call_sites",
            "reflection_sites",
            "library_dynamic_loading",
            "ordinary_native_loading",
        )
    )


def _shown_counts(html: str) -> tuple[int, int]:
    import re

    match = re.search(
        r"Showing (\d+) of (\d+) dynamic loading and reflection findings", html
    )
    assert match, "the dynamic section must state how many findings it shows"
    return int(match.group(1)), int(match.group(2))


def test_html_shows_twenty_dynamic_findings_and_json_keeps_all(tmp_path):
    """The display limit is presentation only; report.json keeps every finding."""
    apk = build_callgraph.many_dynamic_apk(tmp_path)
    for extra in ((), ("--call-graph",)):
        outdir = tmp_path / ("cg" if extra else "normal")
        result = run_cli("analyze", str(apk), "-o", str(outdir), *extra)
        assert result.exit_code == 0, result.output
        sample = sample_dir(outdir)
        report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
        html = (sample / "report.html").read_text(encoding="utf-8")

        total = _dynamic_total(report)
        assert total == 25
        shown, stated_total = _shown_counts(html)
        assert shown == 20
        assert stated_total == total
        assert "The remaining 5 findings are available in report.json" in html

        # The banner still reflects detection, independent of the display cap.
        assert report["dynamic_code_loading"]["present"] is True
        assert "Dynamic code loading is present in this app" in html

        # Every omitted finding is still in the JSON payload.
        dynamic = report["dynamic_code_loading"]
        assert len(dynamic["loader_call_sites"]) == 1
        assert len(dynamic["call_sites"]) == 12
        assert len(dynamic["ordinary_native_loading"]) == 12

        # Every displayed dynamic link resolves to a page and its exact anchor.
        section = html[html.index(">Dynamic code loading<"):html.index("<h2>Reachability</h2>") if "<h2>Reachability</h2>" in html else html.index("<h2>Manifest")]
        import re
        from urllib.parse import unquote

        for href in re.findall(r'href="(viewer/[^"]+)"', section):
            path_part, _, anchor_id = href.partition("#")
            target = sample / unquote(path_part)
            assert target.is_file(), f"dead dynamic link {href}"
            assert f'id="{anchor_id}"' in target.read_text(encoding="utf-8")


def test_dynamic_limit_combines_all_five_collections():
    from apkscan.p10_report.report import dynamic_presentation

    def site(
        origin: str, kind: str, index: int, *, reach: str = "", tag: str = ""
    ) -> dict:
        row = {
            "kind": kind,
            "kind_label": kind,
            "api": f"Lx;->{tag}m{index}",
            "class": f"Lx/{tag}C{index};",
            "method": f"{tag}m{index}",
            "smali_file": f"x/{tag}C{index}.smali",
            "line": index + 1,
            "origin": origin,
            "constant": None,
            "constant_state": "unresolved",
        }
        if reach:
            row["reach_class"] = reach
        return row

    dynamic = {
        "loader_call_sites": [
            site("app", "dex_loader", index, tag="l") for index in range(5)
        ],
        "call_sites": [
            site("app", "class_loader", index, reach="app_reachable", tag="c")
            for index in range(5)
        ],
        "reflection_sites": [
            site("app", "reflection", index, tag="r") for index in range(5)
        ],
        "library_dynamic_loading": [
            site("library", "dex_loader", index, tag="lib") for index in range(5)
        ],
        "ordinary_native_loading": [
            site("app", "native_load", index, tag="n") for index in range(5)
        ],
    }
    view = dynamic_presentation(dynamic)
    assert view["total"] == 25
    assert view["shown"] == 20
    assert len(view["rows"]) == 20
    # 20 across the five collections combined, not 20 per collection.
    assert len({row["_collection"] for row in view["rows"]}) == 4
    assert not [row for row in view["rows"] if row["_collection"] == "ordinary_native_loading"]


def test_executable_payload_loading_is_prioritised_over_reflection():
    from apkscan.p10_report.report import dynamic_presentation

    reflection = [
        {
            "kind": "reflection",
            "kind_label": "reflection",
            "api": f"Ljava/lang/Class;->forName{i}",
            "class": f"La/R{i};",
            "method": "run",
            "smali_file": f"a/R{i}.smali",
            "line": 3,
            "origin": "app",
            "constant": None,
            "constant_state": "unresolved",
        }
        for i in range(30)
    ]
    loader = {
        "kind": "dex_loader",
        "kind_label": "DEX/class loader",
        "api": "Ldalvik/system/DexClassLoader;-><init>",
        "class": "La/Loader;",
        "method": "onCreate",
        "smali_file": "a/Loader.smali",
        "line": 9,
        "origin": "app",
        "constant": "/data/payload.dex",
        "constant_state": "constant",
        "reach_class": "app_reachable",
    }
    view = dynamic_presentation(
        {"reflection_sites": reflection, "loader_call_sites": [loader]}
    )
    assert view["shown"] == 20
    assert view["rows"][0]["_collection"] == "loader_call_sites"
    assert view["omitted"] == 11
