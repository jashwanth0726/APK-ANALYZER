"""Tests for shared primitive ``requires`` parsing (BUG 2)."""
from __future__ import annotations

import json

from apkscan.models import ApiHit, Location
from apkscan.p5_manifest.manifest import ManifestInfo
from apkscan.p8_primitives.primitives import (
    _condition_ok,
    evaluate_primitives,
    manifest_condition_problems,
)

LOCATION = Location(
    dex="classes.dex",
    class_name="Lq/a;",
    method="run",
    descriptor="()V",
    smali_file="q/a.smali",
    line=4,
)


def hit(api_id: str) -> ApiHit:
    return ApiHit(
        api_id=api_id,
        location=LOCATION,
        origin="app",
        calling_class="Lq/a;",
        match_type="method_invocation",
        instruction_text="invoke-virtual",
    )


def evaluate(tmp_path, registries, manifest, api_ids):
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "hits.jsonl"
    path.write_text(
        "".join(json.dumps(hit(api_id).model_dump()) + "\n" for api_id in api_ids),
        encoding="utf-8",
    )
    return evaluate_primitives(path, registries, manifest)


def manifest(**kwargs) -> ManifestInfo:
    return ManifestInfo(available=True, **kwargs)


def test_overlay_window_satisfied_by_system_alert_window(tmp_path, registries):
    result = evaluate(
        tmp_path,
        registries,
        manifest(permissions=["android.permission.SYSTEM_ALERT_WINDOW"]),
        ["API000166"],
    )
    overlay = result.get("PRIM_OVERLAY_WINDOW")
    assert overlay["status"] == "satisfied"
    assert overlay["requires_ok"] is True
    assert "SYSTEM_ALERT_WINDOW" in overlay["requires_detail"]


def test_overlay_window_satisfied_by_accessibility_service(tmp_path, registries):
    result = evaluate(
        tmp_path,
        registries,
        manifest(accessibility_services=[{"name": "com.x.Svc"}]),
        ["API000166"],
    )
    overlay = result.get("PRIM_OVERLAY_WINDOW")
    assert overlay["status"] == "satisfied"
    assert "accessibility" in overlay["requires_detail"]


def test_overlay_window_unsatisfied_without_manifest_condition(tmp_path, registries):
    result = evaluate(tmp_path, registries, manifest(), ["API000166"])
    overlay = result.get("PRIM_OVERLAY_WINDOW")
    assert overlay["status"] == "partial"
    assert overlay["requires_ok"] is False


def test_all_five_primitives_satisfied_and_unsatisfied(tmp_path, registries):
    satisfied_cases = {
        "PRIM_SMS_SEND": (
            ["API000089"],
            manifest(permissions=["android.permission.SEND_SMS"]),
        ),
        "PRIM_ACCESSIBILITY_READ": (
            ["API000158", "API000159", "API000160"],
            manifest(accessibility_services=[{"name": "com.x.Svc"}]),
        ),
        "PRIM_ACCESSIBILITY_ACT": (
            ["API000341"],
            manifest(accessibility_services=[{"name": "com.x.Svc"}]),
        ),
        "PRIM_NOTIFICATION_LISTENER": (
            ["API000216"],
            manifest(
                components=[
                    {
                        "type": "service",
                        "permission": "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
                    }
                ]
            ),
        ),
    }
    for primitive_id, (api_ids, condition_manifest) in satisfied_cases.items():
        result = evaluate(
            tmp_path / primitive_id, registries, condition_manifest, api_ids
        )
        assert result.get(primitive_id)["status"] == "satisfied", primitive_id

        unsatisfied = evaluate(
            tmp_path / f"{primitive_id}-bare", registries, manifest(), api_ids
        )
        assert unsatisfied.get(primitive_id)["status"] == "partial", primitive_id


def test_notification_listener_requires_component_permission(tmp_path, registries):
    # The permission being held by the app is not enough; it must be declared
    # on the service component.
    result = evaluate(
        tmp_path,
        registries,
        manifest(permissions=["android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"]),
        ["API000216"],
    )
    assert result.get("PRIM_NOTIFICATION_LISTENER")["status"] == "partial"


def test_string_condition_is_understood_by_condition_ok():
    ok, detail = _condition_ok("accessibility_service_declared", manifest())
    assert (ok, detail) == (False, "no accessibility service")

    ok, detail = _condition_ok(
        {"manifest_any_of": ["permission:android.permission.SYSTEM_ALERT_WINDOW"]},
        manifest(permissions=["android.permission.SYSTEM_ALERT_WINDOW"]),
    )
    assert ok is True
    assert "held" in detail


def test_unknown_condition_is_reported_as_a_problem():
    ok, detail = _condition_ok("made_up_condition", manifest())
    assert ok is False
    assert "unknown manifest condition" in detail

    problems = manifest_condition_problems(
        {"manifest_any_of": ["made_up_condition", {"manifest": "also_bogus"}]}
    )
    assert any("made_up_condition" in problem for problem in problems)
    assert any("also_bogus" in problem for problem in problems)
    assert manifest_condition_problems({"surprise_key": True})
    assert manifest_condition_problems(
        {"manifest": "permission:android.permission.SEND_SMS"}
    ) == []
