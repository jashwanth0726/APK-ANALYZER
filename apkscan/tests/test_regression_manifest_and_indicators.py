"""Regression tests for the fifth review round (dropper sample false positives)."""
from __future__ import annotations

import json

import build
import pytest
from conftest import run_cli, sample_dir

from apkscan.config import Config
from apkscan.models import (
    ApiHit,
    IndicatorHit,
    Location,
    ManifestEvidence,
    SampleInfo,
)
from apkscan.p1_extract.extract import Extracted
from apkscan.p3_apimatch.matcher import OriginClassifier
from apkscan.p4_mapping.mapping import PreliminaryMapping, TechniqueHits
from apkscan.p5_manifest.manifest import ManifestInfo
from apkscan.p6_indicators.indicators import (
    IndicatorResult,
    _matches,
    evaluate_indicators,
)
from apkscan.p7_args.args import ArgAnalysis
from apkscan.p8_primitives.primitives import PrimitiveResult
from apkscan.p9_engine.engine import Engine
from apkscan.registry.feature_index import FeatureIndex


def analyze(tmp_path, apk, *extra, json_only=True):
    arguments = ["analyze", str(apk), "-o", str(tmp_path), *extra]
    if json_only:
        arguments.append("--json-only")
    result = run_cli(*arguments)
    assert result.exit_code == 0, result.output
    sample = sample_dir(tmp_path)
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    return report, sample


def technique(report, technique_id):
    return next(item for item in report["techniques"] if item["technique_id"] == technique_id)


def feature(report, feature_id):
    return next(item for item in report["features"] if item["feature_id"] == feature_id)


LOCATION = Location(
    dex="classes.dex",
    class_name="Lcom/example/Main;",
    method="go",
    descriptor="()V",
    offset=2,
    smali_file="com/example/Main.smali",
    line=7,
)


# ---------------------------------------------------------------------------
# FIX 2: boundary-aware indicator matching
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "haystack",
    ["hotpink", "NotProvisionedException", "photo", "pinboard"],
)
def test_short_values_do_not_match_inside_words(haystack):
    assert not _matches("string_contains", "otp", haystack)
    assert not _matches("string_contains", "pin", haystack)


@pytest.mark.parametrize(
    "haystack",
    ["enter otp", "OTP_CODE", "getOtp", "otp", "your otp is"],
)
def test_short_values_match_whole_tokens(haystack):
    assert _matches("string_contains", "otp", haystack)


def test_extensions_need_a_real_boundary():
    assert not _matches("string_contains", ".so", "software")
    assert not _matches("string_contains", ".so", ".software")
    assert not _matches("string_contains", ".enc", ".ENCODINGS")
    assert _matches("string_contains", ".so", "lib/x86/libshell.so")
    assert _matches("string_contains", ".dex", "classes.dex")
    assert _matches("string_contains", ".enc", 'payload.enc"')


def test_long_words_need_word_boundaries():
    assert not _matches("string_contains", "xposed", "exposeDummySeekMap")
    assert _matches("string_contains", "xposed", "de.robv.android.xposed")
    assert _matches("string_contains", "xposed", "XposedBridge")


def test_typed_values_keep_their_semantics():
    assert _matches("intent_action", "android.intent.action.VIEW", "android.intent.action.VIEW")
    assert not _matches(
        "intent_action", "android.intent.action.VIEW", "android.intent.action.VIEW_SETTINGS"
    )
    assert _matches("uri_scheme", "sms:", "sms:12345")
    assert _matches("host_or_path", "/v1/messages", "https://api.anthropic.com/v1/messages")
    assert _matches("mime_type", "image/*", "image/*")
    assert _matches("package_name", "com.foo.bar", "com.foo.bar")
    assert not _matches("package_name", "com.foo.bar", "com.foo.barley")


def test_sample_false_strings_do_not_match(tmp_path, registries):
    """The five false strings from the sample produce no strong indicator."""
    values = ["hotpink", "NotProvisionedException", "exposeDummySeekMap", ".software", ".ENCODINGS"]
    path = tmp_path / "strings.jsonl"
    path.write_text(
        "\n".join(
            json.dumps(
                {
                    "dex": "classes.dex",
                    "class": "Lcom/example/app/Main;",
                    "method": "run",
                    "descriptor": "()V",
                    "offset": index,
                    "smali_file": "com/example/app/Main.smali",
                    "line": index + 1,
                    "value": value,
                }
            )
            for index, value in enumerate(values)
        )
        + "\n",
        encoding="utf-8",
    )
    origins = OriginClassifier(registries, "com.example.app")
    result = evaluate_indicators(path, registries, origins, Extracted(sample=SampleInfo()), Config())
    assert result.hits == []


# ---------------------------------------------------------------------------
# FIX 1: indicator origin uses the API-hit classification
# ---------------------------------------------------------------------------


def _indicator_hit(tmp_path, registries, class_name):
    path = tmp_path / "strings.jsonl"
    path.write_text(
        json.dumps(
            {
                "dex": "classes.dex",
                "class": class_name,
                "method": "m",
                "descriptor": "()V",
                "offset": 0,
                "smali_file": "x.smali",
                "line": 1,
                "value": "password",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    origins = OriginClassifier(
        registries,
        "com.example.app",
        [],
        {"Ltlydtdl/": "renamed_library:androidx:tlydtdl"},
    )
    result = evaluate_indicators(
        path, registries, origins, Extracted(sample=SampleInfo()), Config()
    )
    hits = [hit for hit in result.hits if hit.value == "password"]
    assert hits, result.hits
    return hits[0]


def test_indicator_in_renamed_library_is_weak_and_library(tmp_path, registries):
    hit = _indicator_hit(
        tmp_path, registries, "Ltlydtdl/credentials/PasswordCredential;"
    )
    assert hit.origin == "library"
    assert hit.strength == "weak"
    assert hit.origin_reason == "renamed_library:androidx:tlydtdl"


def test_indicator_in_app_class_is_strong(tmp_path, registries):
    hit = _indicator_hit(tmp_path, registries, "Lcom/example/app/Login;")
    assert hit.origin == "app"
    assert hit.strength == "strong"


# ---------------------------------------------------------------------------
# FIX 3 + 4: generic-tier evidence and the loader cap
# ---------------------------------------------------------------------------


def api_hit(api_id: str, loader_context: bool = False) -> ApiHit:
    return ApiHit(
        api_id=api_id,
        location=LOCATION,
        origin="app",
        calling_class="Lcom/example/Main;",
        match_type="method_invocation",
        instruction_text="invoke-virtual {v0, v1}",
        loader_context=loader_context,
    )


def engine_result(
    registries,
    technique_id: str,
    api_ids: list[str],
    indicators: list[IndicatorHit] | None = None,
    evidence: list[ManifestEvidence] | None = None,
    loader_context: bool = False,
):
    technique = registries.techniques[technique_id]
    tiers = {tier: [] for tier in ("primary", "supporting", "contextual", "generic")}
    for api_id in api_ids:
        for tier, ids in technique.apis.items():
            if api_id in ids:
                tiers[tier].append(api_hit(api_id, loader_context))
                break
    mapping = PreliminaryMapping(
        techniques={
            technique_id: TechniqueHits(feature_id=technique.feature_id, tiers=tiers)
        }
    )
    manifest = ManifestInfo(available=True, package="com.example")
    manifest.evidence = {technique_id: evidence or []}
    result = IndicatorResult(by_technique={technique_id: indicators or []})
    engine = Engine(
        registries,
        FeatureIndex(registries),
        mapping,
        manifest,
        result,
        PrimitiveResult(),
        ArgAnalysis(),
        Config(),
    )
    _features, techniques = engine.run()
    return next(item for item in techniques if item.technique_id == technique_id)


def test_generic_tier_api_hits_are_context_required(registries):
    result = engine_result(registries, "F20_T02", ["API000244", "API000314"])
    assert result.status == "context_required"


def test_strong_indicator_with_generic_apis_requires_context(registries):
    indicator = IndicatorHit(
        technique_id="F20_T02",
        value="android.intent.action.SENDTO",
        type="intent_action",
        strength="strong",
        location=LOCATION,
        origin="app",
    )
    result = engine_result(
        registries, "F20_T02", ["API000244", "API000314"], indicators=[indicator]
    )
    assert result.status == "context_required"


def test_reflective_execution_with_only_method_invoke_is_context_required(registries):
    result = engine_result(registries, "F41_T03", ["API000406"])
    assert result.status == "context_required"


def _corroborating_sms_permission() -> ManifestEvidence:
    # Round 6 demoted the F08 File APIs to the generic tier, so this check
    # uses a primary API (SmsManager) to isolate the loader cap itself.
    return ManifestEvidence(
        technique_id="F20_T01",
        kind="permission",
        strength="corroborating",
        satisfied=True,
        detail="android.permission.SEND_SMS",
        values=["android.permission.SEND_SMS"],
    )


def test_loader_cap_ignores_corroborating_permissions(registries):
    result = engine_result(
        registries,
        "F20_T01",
        ["API000089"],
        evidence=[_corroborating_sms_permission()],
        loader_context=True,
    )
    assert result.status == "partial_evidence"
    assert result.loader_context_capped is True
    assert any(
        "corroborating permissions do not lift this cap" in reason
        for reason in result.reasons
    )


def test_same_hits_from_a_non_loader_class_stay_detected(registries):
    result = engine_result(
        registries,
        "F20_T01",
        ["API000089"],
        evidence=[_corroborating_sms_permission()],
        loader_context=False,
    )
    assert result.status == "detected"
    assert result.loader_context_capped is False


# ---------------------------------------------------------------------------
# FIX 5: library-only grouping
# ---------------------------------------------------------------------------


def test_library_only_feature_is_grouped_in_the_html(tmp_path):
    apk = build.library_only_apk(tmp_path)
    result = run_cli("analyze", str(apk), "-o", str(tmp_path / "out"))
    assert result.exit_code == 0, result.output
    sample = sample_dir(tmp_path / "out")
    report = json.loads((sample / "report.json").read_text(encoding="utf-8"))
    item = technique(report, "F20_T02")
    assert item["status"] == "context_required"
    assert item["evidence_origin_summary"] == "library_only"
    html = (sample / "report.html").read_text(encoding="utf-8")
    assert "Library-only evidence (not attributed to app code)" in html


# ---------------------------------------------------------------------------
# FIX 6: dropper locator on the sample-shaped fixture
# ---------------------------------------------------------------------------


def test_dropper_sample_regression(tmp_path):
    apk = build.dropper_apk(tmp_path)
    report, sample = analyze(tmp_path, apk, json_only=False)

    # G: the encrypted payload was not unpacked, so only the dropper-visible
    # techniques are evaluated; everything else is not_evaluated, never partial
    # from loader/library noise.
    for technique_id in (
        "F08_T01",
        "F08_T03",
        "F10_T01",
        "F44_T02",
        "F40_T02",
        "F41_T02",
        "F20_T02",
        "F33_T02",
        "F34_T03",
        "F41_T03",
    ):
        result = technique(report, technique_id)
        assert result["status"] == "not_evaluated", (technique_id, result["reasons"])
        assert result["cap_reason"] == "payload_unresolved", technique_id
        assert any("payload_unresolved" in reason for reason in result["reasons"])

    assert technique(report, "F35_T01")["status"] == "detected"
    assert report["dropper_verdict"] == "likely_dropper"

    behaviours = report["behavior_findings"]
    decryption = behaviours["payload_decryption"]
    assert decryption and decryption[0]["algorithm"] == build.DROPPER_CIPHER
    assert decryption[0]["key_source"] == "constant_string"
    assert decryption[0]["key_length"] == 16
    assert decryption[0]["asset"] == build.DROPPER_ASSET

    installer = behaviours["installer_session"]
    assert installer and installer[0]["permission_declared"] is True
    assert {"createSession", "openSession", "openWrite", "commit"} <= set(
        installer[0]["steps"]
    )

    toggles = behaviours["component_toggle"]
    assert toggles and toggles[0]["state"] == 2
    assert toggles[0]["state_name"] == "COMPONENT_ENABLED_STATE_DISABLED"

    assert "Behaviour findings (dropper locator)" in (
        sample / "report.html"
    ).read_text(encoding="utf-8")


def test_dropper_key_value_is_never_written_to_a_report(tmp_path):
    apk = build.dropper_apk(tmp_path)
    _report, sample = analyze(tmp_path, apk)
    for path in sample.rglob("*"):
        if path.suffix in (".json", ".html") and path.name != "strings.jsonl":
            assert build.DROPPER_KEY not in path.read_text(
                encoding="utf-8", errors="replace"
            ), f"key value leaked into {path}"


def test_plain_cipher_without_a_write_chain_is_not_a_dropper(tmp_path):
    apk = build.plain_cipher_apk(tmp_path)
    report, _sample = analyze(tmp_path, apk)
    assert report["behavior_findings"]["payload_decryption"] == []
    assert report["dropper_verdict"] == "none"


# ---------------------------------------------------------------------------
# FIX 7: opt-in static decryption
# ---------------------------------------------------------------------------


def _aes_ecb(data: bytes, key: str) -> bytes:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    padding = 16 - len(data) % 16
    padded = data + bytes([padding]) * padding
    encryptor = Cipher(algorithms.AES(key.encode("utf-8")), modes.ECB()).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def test_static_decrypt_analyzes_a_child_sample(tmp_path):
    payload = build.simple_class_dex("Lx/decrypted;")
    apk = build.dropper_apk(tmp_path, payload=_aes_ecb(payload, build.DROPPER_KEY))
    report, sample = analyze(tmp_path, apk, "--try-static-decrypt")

    outcomes = report["behavior_findings"]["static_decrypt"]
    assert outcomes and outcomes[0]["status"] == "decrypted"
    assert outcomes[0]["magic"] == "dex"

    children = report["children"]
    assert len(children) == 1
    child_report_path = sample / "child" / children[0]["sha256"] / "report.json"
    assert child_report_path.is_file()
    child_report = json.loads(child_report_path.read_text(encoding="utf-8"))
    assert child_report["parent_sha256"] == report["sample"]["sha256"]
    assert child_report["sample"]["sha256"] == children[0]["sha256"]

    for path in sample.rglob("*"):
        if path.suffix in (".json", ".html") and path.name != "strings.jsonl":
            assert build.DROPPER_KEY not in path.read_text(
                encoding="utf-8", errors="replace"
            ), f"key value leaked into {path}"


def test_static_decrypt_with_a_wrong_key_fails_cleanly(tmp_path):
    payload = build.simple_class_dex("Lx/decrypted;")
    apk = build.dropper_apk(tmp_path, payload=_aes_ecb(payload, "fedcba9876543210"))
    report, _sample = analyze(tmp_path, apk, "--try-static-decrypt")
    outcomes = report["behavior_findings"]["static_decrypt"]
    assert outcomes and outcomes[0]["status"] == "static_decrypt_failed"
    assert report["children"] == []
    codes = {
        item["code"] for item in report["extraction"]["findings"]
    }
    assert "static_decrypt_failed" in codes
