"""Payload tables: 10 relevance rows, full viewer pages, per-blob pages.

report.html shows only the first ten relevance-sorted payload rows and links
the complete list; resource files inside a nested archive collapse into one
summary row.  Every encrypted or suspicious payload gets a short hashed viewer
page, with a hex dump of its first 512 bytes and its raw bytes when they fit
the saving budget.
"""
from __future__ import annotations

import html
import json
import re
import zipfile
from pathlib import Path

import build_v3
import pytest
from conftest import run_cli, sample_dir

ROOT = Path(__file__).resolve().parents[2]
REGISTRY_DIR = ROOT / "registries"
COUNT_LINE = (
    r"Payload inventory: (\d+) entries \((\d+) DEX, (\d+) native, "
    r"(\d+) encrypted/unknown, (\d+) resources\)"
)


def analyse(tmp_path: Path, name: str, *extra: str):
    apk = build_v3.build(tmp_path, name)
    outdir = tmp_path / f"out-{name}"
    result = run_cli(
        "analyze",
        str(apk),
        "-o",
        str(outdir),
        "--registry-dir",
        str(REGISTRY_DIR),
        *extra,
    )
    assert result.exit_code == 0, result.output
    sample = sample_dir(outdir)
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    return apk, sample, report


def section(text: str, heading: str) -> str:
    """The HTML between ``heading`` and the next ``<h2>``."""
    start = text.index(heading)
    end = text.find("<h2>", start + len(heading))
    return text[start : end if end != -1 else len(text)]


def first_table(html: str) -> str:
    return html.split("<table>", 1)[1].split("</table>", 1)[0]


def short_hex_line(data: bytes, offset: int = 0) -> str:
    block = data[offset : offset + 16]
    hex_part = " ".join(f"{byte:02x}" for byte in block)
    ascii_part = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in block)
    return f"{offset:08x}  {hex_part:<47}  |{ascii_part}|"


# ---------------------------------------------------------------------------
# 3: media magic, not the name or entropy, decides.
# ---------------------------------------------------------------------------
def test_launcher_icons_are_media_and_not_encrypted(tmp_path):
    _apk, _sample, report = analyse(tmp_path, "payload_nested_media")
    findings = report["extraction"]["findings"]
    flagged = {
        finding["path"]
        for finding in findings
        if finding["code"] in ("encrypted_payload", "possible_packed_payload")
    }
    assert not [path for path in flagged if "ic_launcher" in path]
    # A random blob with a .png name and no PNG magic is still reported.
    assert "assets/logo.png" in flagged
    row = next(
        item
        for item in report["extraction"]["payload_inventory"]
        if item["path"] == "assets/logo.png"
    )
    assert row["outcome"] == "encrypted_or_unknown"
    icons = [
        item
        for item in report["extraction"]["nested_entries"]
        if "ic_launcher" in item["path"]
    ]
    assert len(icons) == 3
    assert all(item["kind"] == "media" for item in icons)


def test_nested_inspection_never_flags_a_media_magic():
    from apkscan.config import Config
    from apkscan.p1_extract.nested import inspect_payload

    payload = build_v3.zip_bytes(
        {
            "res/mipmap-hdpi/ic_launcher.png": build_v3.PNG_HEADER + b"\x00" * 64,
            "res/mipmap-hdpi/ic_launcher.webp": build_v3.WEBP_HEADER + b"\x01" * 64,
            "res/mipmap-hdpi/ic_launcher_foreground": build_v3.PNG_HEADER
            + b"\x02" * 64,
        }
    )
    report = inspect_payload("assets/apk/target.apk", payload, Config())
    assert not [item for item in report.findings if item.code == "encrypted_payload"]
    inner = [item for item in report.payloads if "!" in item["path"]]
    assert len(inner) == 3
    assert {item["kind"] for item in inner} == {"media"}
    assert {item["outcome"] for item in inner} == {"unpacked_other"}


# ---------------------------------------------------------------------------
# 1: ten relevance rows, the count line, resource summaries, "Show all".
# ---------------------------------------------------------------------------
def test_payload_inventory_shows_ten_rows_and_links_the_full_list(tmp_path):
    _apk, sample, report = analyse(tmp_path, "payload_inventory_large")
    text = (sample / "report.html").read_text(encoding="utf-8")
    inventory = report["extraction"]["payload_inventory"]
    block = section(text, "<h2>Payload inventory</h2>")

    table = first_table(block)
    assert table.count("<tr>") == 11, table[:500]
    # Rows are relevance-ordered: the ten shown rows are all encrypted blobs.
    assert table.count(">blob<") == 10
    # The DEX row of the nested container is not in the first ten.
    assert "unpacked_valid_dex" not in table
    assert re.search(COUNT_LINE, block)
    total, dex, native, encrypted, resources = map(
        int, re.search(COUNT_LINE, block).groups()
    )
    assert total == len(inventory)
    assert resources == 4
    assert dex == 1
    assert encrypted == 12
    assert "resource files (not listed)" in block
    assert 'href="viewer/payload-inventory.html"' in block
    # The button carries the full row count (summary rows included).
    rows = re.search(r"Show all (\d+) payloads", block)
    assert rows
    # The <details> fallback only appears for a list below 200 rows.
    assert "<details><summary>All " in block

    page = (sample / "viewer" / "payload-inventory.html").read_text(encoding="utf-8")
    page_rows = page.split("<table>", 1)[1].split("</table>", 1)[0].count("<tr>")
    assert page_rows - 1 == int(rows.group(1)) > 10
    assert "assets/apk/target.apk" in page
    # report.json keeps every row, including the collapsed resources.
    assert any(item["path"].endswith("!res/mipmap-hdpi/ic_launcher.png") for item in inventory)


# ---------------------------------------------------------------------------
# 2: payload analysis: ten rows, no 50-row cap, no empty columns.
# ---------------------------------------------------------------------------
def test_payload_analysis_has_ten_rows_and_no_empty_columns(tmp_path):
    _apk, sample, _report = analyse(tmp_path, "payload_inventory_large")
    text = (sample / "report.html").read_text(encoding="utf-8")
    block = section(text, "<h2>Payload analysis</h2>")

    assert "showing 50 of" not in text
    assert "DEX count" not in block
    assert "Features found" not in block
    assert "Classes" not in first_table(block).split("</tr>", 1)[0]
    table = first_table(block)
    assert table.count("<tr>") == 11
    assert 'href="viewer/payload-analysis.html"' in block
    page = (sample / "viewer" / "payload-analysis.html").read_text(encoding="utf-8")
    assert page.count("<tr>") > 11
    assert "resource files (not listed)" in page


# ---------------------------------------------------------------------------
# 4: every reported blob links to a written page with its bytes.
# ---------------------------------------------------------------------------
def test_each_reported_blob_links_to_a_written_page(tmp_path):
    apk, sample, report = analyse(tmp_path, "payload_nested_media")
    text = (sample / "report.html").read_text(encoding="utf-8")
    links = set(re.findall(r'href="(viewer/payload/[0-9a-f]+\.html)"', text))
    assert len(links) == 2
    pages = {}
    for link in links:
        page = sample / link
        assert page.is_file(), link
        assert len(page.stem) == 10
        pages[page.read_text(encoding="utf-8")] = page

    page_text = next(text for text in pages if "assets/logo.png" in text)
    page = pages[page_text]
    # The page is HTML: the ASCII column is escaped, so compare the unescaped
    # text with the blob's real bytes.
    body = html.unescape(page_text)
    data = zipfile.ZipFile(apk).read("assets/logo.png")
    assert short_hex_line(data) in body
    assert f"{len(data)} bytes" in body
    assert 'class="muted">raw bytes not saved' not in body
    bin_link = re.search(r'href="(\.\./\.\./payloads/[0-9a-f]+\.bin)"', body)
    assert bin_link, body[:800]
    blob = (page.parent / bin_link.group(1)).resolve()
    assert blob.is_file()
    assert blob.read_bytes() == data


def test_a_three_hundred_character_nested_path_works(tmp_path):
    _apk, sample, report = analyse(tmp_path, "payload_inventory_large")
    longest = max(report["extraction"]["payload_inventory"], key=lambda row: len(row["path"]))
    assert len(longest["path"]) > 300
    pages = list((sample / "viewer" / "payload").glob("*.html"))
    assert pages
    assert all(len(page.stem) == 10 for page in pages)
    assert any(
        longest["path"] in page.read_text(encoding="utf-8") for page in pages
    )
    text = (sample / "report.html").read_text(encoding="utf-8")
    assert "..." in text


def test_a_blob_over_the_cap_gets_a_page_but_no_raw_bytes(tmp_path):
    _apk, sample, _report = analyse(
        tmp_path, "payload_nested_media", "--payload-save-max-bytes", "1024"
    )
    text = (sample / "report.html").read_text(encoding="utf-8")
    links = set(re.findall(r'href="(viewer/payload/[0-9a-f]+\.html)"', text))
    assert len(links) == 2
    bodies = [(sample / link).read_text(encoding="utf-8") for link in links]
    logo = next(body for body in bodies if "assets/logo.png" in body)
    assert "raw bytes not saved" in logo
    assert "payloads/" not in logo
    bins = sample / "payloads"
    assert not bins.exists() or not any(bins.iterdir())
