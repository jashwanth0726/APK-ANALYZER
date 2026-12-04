"""Every report location must link to an existing viewer file and line."""
from __future__ import annotations

import json
import re
from urllib.parse import quote, unquote

import build_callgraph
from conftest import run_cli, sample_dir

HREF = re.compile(r'href="([^"]+)"')


def analyze_html(tmp_path, apk, *extra):
    outdir = tmp_path / "out"
    result = run_cli("analyze", str(apk), "-o", str(outdir), *extra)
    assert result.exit_code == 0, result.output
    sample = sample_dir(outdir)
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    html = (sample / "report.html").read_text(encoding="utf-8")
    return report, sample, html


def test_every_href_resolves_to_a_file_and_anchor(tmp_path):
    apk = build_callgraph.links_apk(tmp_path)
    report, sample, html = analyze_html(tmp_path, apk)

    hrefs = HREF.findall(html)
    assert hrefs
    for href in hrefs:
        if href.startswith(("http://", "https://", "#", "mailto:")):
            continue
        path_part, _, anchor = href.partition("#")
        target = sample / unquote(path_part)
        assert target.is_file(), f"dead link {href}"
        if anchor:
            body = target.read_text(encoding="utf-8")
            assert f'id="{anchor}"' in body, f"missing anchor {href}"

    # Every API hit links to its own smali file and exact line.
    for hit in report["api_matches"]:
        location = hit["location"]
        smali_file = location.get("smali_file") or ""
        if not smali_file:
            continue
        expected = (
            "viewer/"
            + quote(smali_file, safe="/")
            + f".html#L{location['line']}"
        )
        assert expected in html, f"missing location link for {hit['api_id']}"

    # An inner class keeps its ``$`` percent-encoded in the URL and on disk.
    assert "Foo%241.smali.html#L" in html
    assert (sample / "disasm" / "com/example/cg/Foo$1.smali").is_file()

    # Dynamic-loading call sites share the same link scheme.
    dynamic = report["dynamic_code_loading"]
    sites = [
        *dynamic.get("loader_call_sites", []),
        *dynamic.get("call_sites", []),
        *dynamic.get("reflection_sites", []),
    ]
    assert sites
    for site in sites:
        expected = (
            "viewer/"
            + quote(site["smali_file"], safe="/")
            + f".html#L{site['line']}"
        )
        assert expected in html

    # Manifest components link to the decoded manifest.
    assert 'href="manifest.xml"' in html
    assert (sample / "manifest.xml").is_file()


def test_link_encoder_handles_spaces_and_never_emits_a_dead_link(tmp_path):
    from apkscan.p10_report.report import ReportLinks

    disasm = tmp_path / "disasm"
    smali = disasm / "com" / "example" / "my dir" / "A.smali"
    smali.parent.mkdir(parents=True)
    smali.write_text(".class LA;\n\n    return-void\n", encoding="utf-8")

    links = ReportLinks(tmp_path / "out", disasm)
    links.prepare({"com/example/my dir/A.smali"})

    assert (
        links.href("com/example/my dir/A.smali", 2)
        == "viewer/com/example/my%20dir/A.smali.html#L2"
    )
    page = tmp_path / "out" / "viewer" / "com" / "example" / "my dir" / "A.smali.html"
    assert page.is_file()
    assert 'id="L2"' in page.read_text(encoding="utf-8")

    missing = links.link("com/example/nope.smali", 3, "nope:3")
    assert "<a" not in str(missing)
    assert "nope:3" in str(missing)

    escape = links.link("../../outside.smali", 1, "outside:1")
    assert "<a" not in str(escape)


def _row_link_labels(html: str, url: str) -> set[str]:
    import html as html_module

    pattern = re.compile(
        r'<a class="loc" href="' + re.escape(url) + r'">([^<]*)</a>'
    )
    return {html_module.unescape(match.group(1)) for match in pattern.finditer(html)}


def test_class_method_and_location_share_the_same_evidence_link(tmp_path):
    """All three columns point at the same recorded smali line, in both modes."""
    apk = build_callgraph.links_apk(tmp_path)
    for extra in ((), ("--call-graph",)):
        outdir = tmp_path / ("cg" if extra else "normal")
        result = run_cli("analyze", str(apk), "-o", str(outdir), *extra)
        assert result.exit_code == 0, result.output
        sample = sample_dir(outdir)
        report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
        html = (sample / "report.html").read_text(encoding="utf-8")

        hit = next(
            row
            for row in report["api_matches"]
            if row["location"].get("smali_file") and row["location"].get("line")
        )
        location = hit["location"]
        expected = (
            "viewer/" + quote(location["smali_file"], safe="/") + f".html#L{location['line']}"
        )
        labels = _row_link_labels(html, expected)
        assert hit["calling_class"] in labels
        assert location["method"] + location["descriptor"] in labels
        assert f"{location['dex']}:{location['line']}" in labels
        page = sample / unquote(expected.partition("#")[0])
        assert page.is_file()
        assert f'id="L{location["line"]}"' in page.read_text(encoding="utf-8")


def test_multidex_and_inner_class_links_resolve(tmp_path):
    apk = build_callgraph.multidex_apk(tmp_path)
    result = run_cli("analyze", str(apk), "-o", str(tmp_path / "out"), "--call-graph")
    assert result.exit_code == 0, result.output
    sample = sample_dir(tmp_path / "out")
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    html = (sample / "report.html").read_text(encoding="utf-8")

    secondary = [
        row
        for row in report["api_matches"]
        if row["calling_class"] == "Lcom/example/cg/Secondary;"
    ]
    assert secondary, "the second dex must be disassembled and matched"
    row = secondary[0]
    expected = (
        "viewer/"
        + quote(row["location"]["smali_file"], safe="/")
        + f".html#L{row['location']['line']}"
    )
    assert expected in html
    page = sample / unquote(expected.partition("#")[0])
    assert page.is_file()
    assert f'id="L{row["location"]["line"]}"' in page.read_text(encoding="utf-8")

    # Inner class: ``$`` stays percent-encoded in the URL and on disk.
    assert "Foo%241.smali.html#L" in html
    assert (sample / "disasm" / "com/example/cg/Foo$1.smali").is_file()


def test_missing_smali_and_invalid_line_render_plain_text(tmp_path):
    from apkscan.p10_report.report import ReportLinks

    disasm = tmp_path / "disasm"
    smali = disasm / "com" / "example" / "B.smali"
    smali.parent.mkdir(parents=True)
    smali.write_text(".class LB;\n\n    return-void\n", encoding="utf-8")

    links = ReportLinks(tmp_path / "out", disasm)
    links.prepare({"com/example/B.smali"})

    # A line past the end of the page is not a link, even though the page exists.
    assert links.href("com/example/B.smali", 999) == ""
    plain = str(links.link("com/example/B.smali", 999, "B:999"))
    assert "<a" not in plain and "B:999" in plain

    # A missing source file is plain text too.
    missing = str(links.link("com/example/Missing.smali", 1, "Missing:1"))
    assert "<a" not in missing

    # Overloaded methods/evidence at different lines keep their own anchors.
    assert links.href("com/example/B.smali", 1).endswith("#L1")
    assert links.href("com/example/B.smali", 3).endswith("#L3")


def test_viewer_pages_are_written_on_demand_past_the_prepare_limit(tmp_path):
    from apkscan.p10_report.report import _VIEWER_FILE_LIMIT, ReportLinks

    disasm = tmp_path / "disasm"
    targets = []
    total = _VIEWER_FILE_LIMIT + 5
    for index in range(total):
        rel = f"com/example/C{index:04d}.smali"
        path = disasm / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(".class LC;\n\n    return-void\n", encoding="utf-8")
        targets.append(rel)

    links = ReportLinks(tmp_path / "out", disasm)
    links.prepare(targets)
    assert len(links._available) == _VIEWER_FILE_LIMIT

    late = targets[-1]
    url = links.href(late, 2)
    assert url, "a displayed finding past the preparation limit must still link"
    assert url.startswith("viewer/") and url.endswith(".html#L2")
    page = tmp_path / "out" / unquote(url.partition("#")[0])
    assert page.is_file()
    assert 'id="L2"' in page.read_text(encoding="utf-8")
