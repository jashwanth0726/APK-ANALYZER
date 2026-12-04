"""Round 12: synthetic regression tests independent of Androguard."""
from __future__ import annotations

import json
import re
import zlib
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import unquote

import pytest

from apkscan.androguard_compat import ResolvedInstruction
from apkscan.config import Config
from apkscan.evidence import eligible_api, reachability
from apkscan.models import ApiHit, FeatureResult, Location, Report, TechniqueResult, method_node
from apkscan.p4_mapping.mapping import PreliminaryMapping, TechniqueHits, map_hits
from apkscan.p5_manifest.manifest import ManifestInfo
from apkscan.p6_indicators.indicators import IndicatorResult
from apkscan.p7_args.args import ArgAnalysis, invocation_arguments
from apkscan.p8_primitives.primitives import PrimitiveResult
from apkscan.p9_engine.engine import Engine
from apkscan.p10_report.report import STATUS_LEGEND, finding_sort_key, write_reports, ReportLinks
from apkscan.p11_reach.reach import analyze_reachability
from apkscan.p12_dynamic.dynamic import DynamicCallSite, DynamicLoadingResult, incomplete_reasons
from apkscan.p3_apimatch.matcher import Hierarchy
from apkscan.registry.feature_index import FeatureIndex
from apkscan.p1_extract.nested import _decompress_zlib
from test_engine import api_hit, manifest_with


def make_engine(registries, mapping=None, manifest=None, primitives=None, **kwargs):
    return Engine(registries, FeatureIndex(registries), mapping or PreliminaryMapping({}),
                  manifest or ManifestInfo(available=True, package='com.example'),
                  IndicatorResult(), primitives or PrimitiveResult(), ArgAnalysis(), Config(), **kwargs)


def test_wallet_failed_primitive_does_not_become_partial(registries):
    # Reproduces the screenshot: two generic overlay API IDs, no overlay
    # permission/accessibility service and no wallet-specific indicators.
    primitive = PrimitiveResult({'PRIM_OVERLAY_WINDOW': {'status': 'partial', 'distinct_count': 2, 'min_distinct': 1, 'requires_detail': 'permission missing; no accessibility service'}})
    result = make_engine(registries, primitives=primitive).evaluate_technique(registries.techniques['F11_T03'])
    assert result.status in ('context_required', 'not_detected')
    assert not result.evidence_basis
    assert all(not c.satisfied for c in result.clause_results if c.role == 'required')


@pytest.mark.parametrize('origin', ['library', 'unknown'])
def test_reachable_library_evidence_preserves_primary_tier(registries, tmp_path, origin):
    hit = api_hit('API000089', origin)
    hit.reach_class = 'app_reachable'
    hit.reachable_from_entry = True
    file = tmp_path / 'hits.jsonl'
    file.write_text(hit.model_dump_json() + '\n')
    mapping = map_hits(file, registries, FeatureIndex(registries), Config())
    assert hit.api_id in mapping.techniques['F20_T01'].distinct('primary')
    result = make_engine(registries, mapping, manifest_with('F20_T01', True)).evaluate_technique(registries.techniques['F20_T01'])
    assert result.status == 'detected'
    assert result.evidence_basis == 'mixed' and hit.api_id in result.confirming_apis
    assert result.evidence[0].origin == origin


def test_no_api_hit_truncation_before_evaluation(registries, tmp_path):
    hit = api_hit('API000089')
    file = tmp_path / 'hits.jsonl'
    file.write_text(''.join(hit.model_copy(update={'location': hit.location.model_copy(update={'line': i+1})}).model_dump_json()+'\n' for i in range(15)))
    mapping = map_hits(file, registries, FeatureIndex(registries), Config(max_hits_in_json=100))
    assert len(mapping.techniques['F20_T01'].tiers['primary']) == 15
    assert mapping.to_json()['techniques']['F20_T01']['tiers']['primary']['hits_truncated'] == 14


def test_partial_payload_preserves_positive_findings(registries):
    mapping = PreliminaryMapping({'F20_T01': TechniqueHits(feature_id='F20', tiers={'primary': [api_hit('API000089')]})})
    engine = make_engine(registries, mapping, manifest_with('F20_T01', True), payload_unresolved=True)
    _, techniques = engine.run()
    by_id = {t.technique_id: t for t in techniques}
    assert by_id['F20_T01'].status == 'detected'
    assert by_id['F11_T03'].status == 'not_evaluated'


def test_reachability_eligibility_and_dual_roots():
    hit = api_hit('API000089', 'library')
    assert not eligible_api(hit)
    hit.reachable_from_entry = True
    hit.reach_class = 'app_reachable'
    hit.reach_root_categories = ['app', 'manifest_library']
    assert eligible_api(hit)
    assert not eligible_api(hit, 'generic')
    assert reachability(hit)['from_app_entry'] and reachability(hit)['from_library_entry']
    hit.reachable_from_entry = False
    assert not eligible_api(hit)


def test_reachable_library_loader_and_reflection_warning():
    loader = DynamicCallSite('Llib/X;', 'm', 1, 'X.smali', '', 'Ldalvik/system/DexClassLoader;-><init>', 'dex_loader', origin='library', reach_class='app_reachable')
    reflection = DynamicCallSite('Lapp/X;', 'm', 2, 'X.smali', '', 'Ljava/lang/reflect/Method;->setAccessible', 'reflection', origin='app')
    result = DynamicLoadingResult(call_sites=[reflection])
    result._recompute_present()
    assert not result.present
    result.library_call_sites.append(loader)
    result._recompute_present()
    assert result.present and incomplete_reasons(result)
    assert 'DexClassLoader' in result.summary()


@pytest.mark.parametrize(('opcode','registers','descriptor','expected'), [
    ('invoke-static', [0,1,2,3], '(JILjava/lang/String;)V', [0,2,3]),
    ('invoke-virtual/range', [3,4,5,6,7], '(DJ)V', [4,6]),
    ('invoke-static', [7], '(Ljava/lang/String;)V', [7]),
    ('invoke-direct', [2,3], '(I)V', [3]),
])
def test_explicit_arguments(opcode, registers, descriptor, expected):
    insn = ResolvedInstruction(0, opcode, 0, None, '', descriptor=descriptor, registers=registers)
    assert invocation_arguments(insn) == expected


def test_bounded_decompression():
    payload, complete = _decompress_zlib(zlib.compress(b'Z'*100000), 100)
    assert len(payload) <= 100 and not complete


def test_interface_dispatch_and_depth_limit():
    main = method_node('Lapp/Main;', 'onCreate', '()V')
    impl = method_node('Lapp/Impl;', 'collect', '()V')
    leaf = method_node('Lapp/Leaf;', 'work', '()V')
    nodes = {n: {'class': cls, 'method': name, 'descriptor': '()V', 'line': 1, 'smali_file': cls[1:-1]+'.smali'} for n,cls,name in [(main,'Lapp/Main;','onCreate'),(impl,'Lapp/Impl;','collect'),(leaf,'Lapp/Leaf;','work')]}
    edges = {main: {'invoke-interface|Lapp/Provider;->collect()V'}, impl: {'invoke-static|Lapp/Leaf;->work()V'}}
    hierarchy = Hierarchy([('Lapp/Impl;', 'Ljava/lang/Object;', ['Lapp/Provider;'])])
    origins = SimpleNamespace(classify=lambda cls:'app')
    args = dict(method_nodes=nodes, edges=edges, reflection_strings={}, hierarchy=hierarchy, origins=origins, manifest=None, declared_descriptors=['Lapp/Main;'])
    reach = analyze_reachability(**args, config=Config(call_graph=True))
    assert reach.reach_class(impl) == 'app_reachable'
    assert reach.reach_class(leaf) == 'app_reachable'
    capped = analyze_reachability(**args, config=Config(call_graph=True, reach_max_bfs_hops=1))
    assert capped.incomplete and capped.state(leaf) is None


@pytest.mark.parametrize('mode', ['normal', 'call_graph'])
def test_actual_html_status_order_single_dynamic_table_exact_links(tmp_path, mode):
    disasm = tmp_path / 'disasm'
    path = 'classes2/com/example/Foo$1.smali'
    source = disasm / path
    source.parent.mkdir(parents=True)
    source.write_text('.class LFoo;\n.method public m()V\nreturn-void\n.end method\n')
    hit = api_hit('API000275')
    hit.location = Location(dex='classes2.dex', class_name='Lcom/example/Foo$1;', method='m', descriptor='()V', smali_file=path, line=3)
    hit.calling_class = hit.location.class_name
    if mode == 'call_graph':
        hit.reachable_from_entry = True
        hit.reach_class = 'app_reachable'
    strong = TechniqueResult(technique_id='F22_T01', feature_id='F22', technique_name='IMEI', severity='high', status='detected', evidence_basis='api_primary', confirming_apis=[hit.api_id], hits=[hit])
    weak = TechniqueResult(technique_id='F11_T03', feature_id='F11', technique_name='Wallet', severity='critical', status='context_required')
    features = [FeatureResult(feature_id='F11', feature_name='Wallet', status=weak.status, severity='critical', techniques=[weak]), FeatureResult(feature_id='F22', feature_name='IMEI', status=strong.status, severity='high', evidence_basis='api_primary', techniques=[strong])]
    dynamic = {key: [] for key in ('loader_call_sites','call_sites','reflection_sites','ordinary_native_loading','library_dynamic_loading')}
    for index in range(250):
        dynamic[list(dynamic)[index%5]].append({'kind':'reflection', 'kind_label':'reflection', 'api':f'Lx;->m{index}', 'class':'Lx;', 'method':f'm{index}', 'smali_file':path, 'line':3, 'origin':'library', 'constant_state':'unresolved'})
    dynamic.update(present=True, summary='loader evidence <script>bad()</script>')
    report = Report(mode=mode, features=features, techniques=[weak,strong], api_matches=[hit], status_legend=STATUS_LEGEND, dynamic_code_loading=dynamic)
    out = tmp_path / 'out';out.mkdir()
    write_reports(out, report, SimpleNamespace(disasm_dir=disasm, method_nodes={}), Config())
    html = (out/'report.html').read_text()
    assert html.index('F22 IMEI') < html.index('F11 Wallet')
    assert '&amp;mdash;' not in html
    table = re.search(r'<table id="dynamic-findings">(.*?)</table>', html, re.S).group(1)
    assert table.count('<tr>') == 21
    assert 'Showing 20 of 250' in html
    assert 'Dynamic code loading is present' in html
    assert '&lt;script&gt;bad()&lt;/script&gt;' in html
    assert 'viewer/classes2/com/example/Foo%241.smali.html#L3' in html
    for link in re.findall(r'href="(viewer/[^\"]+)"', html):
        file, _, anchor = link.partition('#')
        assert f'id="{anchor}"' in (out/unquote(file)).read_text()
    payload = json.loads((out/'report.json').read_text())['dynamic_code_loading']
    assert sum(len(payload[k]) for k in list(dynamic)[:5]) == 250
    assert [f.feature_id for f in sorted(features, key=finding_sort_key)] == ['F22','F11']
    assert not ReportLinks(out, disasm).href(path, -1)
