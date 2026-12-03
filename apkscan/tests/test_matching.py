from __future__ import annotations

from apkscan.androguard_compat import ResolvedInstruction
from apkscan.models import Location
from apkscan.p3_apimatch.matcher import Hierarchy, Matcher, OriginClassifier
from apkscan.registry.api_index import ApiIndex
from apkscan.registry.loader import ApiEntry

LOCATION = Location(
    dex="classes.dex",
    class_name="Lcom/example/Evil;",
    method="m",
    descriptor="()V",
    offset=4,
    smali_file="com/example/Evil.smali",
    line=10,
)


def entry(api_id, descriptor, member, member_type, match_type, mode="all_overloads", types=()):
    return ApiEntry(
        api_id=api_id,
        class_descriptor=descriptor,
        member_name=member,
        member_type=member_type,
        match_type=match_type,
        match_mode=mode,
        descriptors=tuple(types),
        api_source="android_sdk",
    )


def build_matcher(entries, parents=None, package="com.example"):
    hierarchy = Hierarchy(parents or [])
    registries = type("R", (), {"library_prefixes": ("Lcom/google/android/gms/", "Landroidx/"), "framework_ancestors": {}})()
    origins = OriginClassifier(registries, package)
    return Matcher(registries, ApiIndex(entries), hierarchy, origins)


def insn(**kwargs) -> ResolvedInstruction:
    base = dict(
        opcode=0x6E,
        name="invoke-virtual",
        offset=4,
        absolute_offset=None,
        text="invoke-virtual {v0}, X",
        registers=[0],
    )
    base.update(kwargs)
    return ResolvedInstruction(**base)


def test_method_invocation_direct():
    api = entry("API1", "Landroid/telephony/SmsManager;", "sendTextMessage", "method", "method_invocation")
    matcher = build_matcher([api])
    hits = matcher.match_instruction(
        insn(
            class_descriptor="Landroid/telephony/SmsManager;",
            member_name="sendTextMessage",
            descriptor="(Ljava/lang/String;)V",
        ),
        "Lcom/example/Evil;",
        LOCATION,
    )
    assert [hit.api_id for hit in hits] == ["API1"]
    assert hits[0].matched_via == "direct"
    assert hits[0].origin == "app"


def test_exact_mode_requires_descriptor_and_all_overloads_ignores_it():
    exact = entry("API1", "Landroid/telephony/SmsManager;", "sendTextMessage", "method", "method_invocation", "exact", ["(I)V"])
    loose = entry("API2", "Landroid/telephony/SmsManager;", "sendTextMessage", "method", "method_invocation")
    matcher = build_matcher([exact, loose])
    hits = matcher.match_instruction(
        insn(
            class_descriptor="Landroid/telephony/SmsManager;",
            member_name="sendTextMessage",
            descriptor="(J)V",
        ),
        "Lcom/example/Evil;",
        LOCATION,
    )
    assert [hit.api_id for hit in hits] == ["API2"]


def test_constructor_invocation():
    api = entry("API2", "Landroid/accessibilityservice/GestureDescription$Builder;", "<init>", "constructor", "constructor_invocation")
    matcher = build_matcher([api])
    hits = matcher.match_instruction(
        insn(
            name="invoke-direct",
            class_descriptor="Landroid/accessibilityservice/GestureDescription$Builder;",
            member_name="<init>",
            descriptor="()V",
        ),
        "Lcom/example/Evil;",
        LOCATION,
    )
    assert [hit.api_id for hit in hits] == ["API2"]
    assert hits[0].match_type == "constructor_invocation"


def test_field_read():
    api = entry("API3", "Landroid/provider/Telephony$Sms;", "CONTENT_URI", "field", "field_read", "exact", ["Landroid/net/Uri;"])
    matcher = build_matcher([api])
    hits = matcher.match_instruction(
        insn(
            name="sget-object",
            class_descriptor="Landroid/provider/Telephony$Sms;",
            member_name="CONTENT_URI",
            descriptor="Landroid/net/Uri;",
        ),
        "Lcom/example/Evil;",
        LOCATION,
    )
    assert [hit.api_id for hit in hits] == ["API3"]


def test_class_reference():
    api = entry("API4", "Landroid/accessibilityservice/AccessibilityService;", "", "class", "class_reference")
    matcher = build_matcher([api])
    hits = matcher.match_instruction(
        insn(
            name="new-instance",
            kind="type",
            class_descriptor="Landroid/accessibilityservice/AccessibilityService;",
        ),
        "Lcom/example/Evil;",
        LOCATION,
    )
    assert [hit.api_id for hit in hits] == ["API4"]


def test_callback_override_through_hierarchy():
    api = entry("API5", "Landroid/content/BroadcastReceiver;", "onReceive", "callback", "callback_override")
    matcher = build_matcher([api], [("Lcom/example/Receiver;", "Landroid/content/BroadcastReceiver;", [])])
    hits = matcher.match_callback("Lcom/example/Receiver;", "onReceive", LOCATION, ".method onReceive")
    assert [hit.api_id for hit in hits] == ["API5"]
    assert hits[0].matched_via == "ancestor:Landroid/content/BroadcastReceiver;"


def test_hierarchy_resolver_matches_framework_api_through_app_subclass():
    api = entry(
        "API6",
        "Landroid/accessibilityservice/AccessibilityService;",
        "getRootInActiveWindow",
        "method",
        "method_invocation",
    )
    matcher = build_matcher([api], [("Lcom/example/Svc;", "Landroid/accessibilityservice/AccessibilityService;", [])])
    hits = matcher.match_instruction(
        insn(
            class_descriptor="Lcom/example/Svc;",
            member_name="getRootInActiveWindow",
            descriptor="()Landroid/view/accessibility/AccessibilityNodeInfo;",
        ),
        "Lcom/example/Svc;",
        LOCATION,
    )
    assert [hit.api_id for hit in hits] == ["API6"]
    assert hits[0].matched_via == "ancestor:Landroid/accessibilityservice/AccessibilityService;"


def test_library_denylist_is_exact_prefix_not_lookalike():
    registries = type("R", (), {"library_prefixes": ("Lcom/google/android/gms/",), "framework_ancestors": {}})()
    classifier = OriginClassifier(registries, "com.example")
    assert classifier.classify("Lcom/google/android/gms/net/GmsNet;") == "library"
    assert classifier.is_library("Lcom/google/android/gmsevil/Payload;") is False
    assert classifier.classify("Lcom/google/android/gmsevil/Payload;") == "app"
    assert classifier.classify("Lcom/example/Main;") == "app"
    assert classifier.confidence("Lcom/example/Main;") == "high"
    assert classifier.confidence("Lcom/google/android/gmsevil/Payload;") == "low"


def test_short_obfuscated_root_is_never_app():
    """A1: R8 output in one/two-character roots is unknown, not app."""
    registries = type("R", (), {"library_prefixes": ("Lcom/google/android/gms/",), "framework_ancestors": {}})()
    classifier = OriginClassifier(registries, "com.x.y")
    origin, confidence = classifier.classify_with_confidence("Lbc/a;")
    assert (origin, confidence) == ("unknown", "low")
    assert classifier.origin_reason("Lbc/a;") == "obfuscated_root"


def test_declared_component_root_is_app_even_when_short():
    registries = type("R", (), {"library_prefixes": (), "framework_ancestors": {}})()
    classifier = OriginClassifier(registries, "com.x.y", ["Lbc/"])
    assert classifier.classify("Lbc/a;") == "app"
    assert classifier.confidence("Lbc/a;") == "high"


def test_framework_and_malformed_descriptors_stay_unknown():
    registries = type("R", (), {"library_prefixes": ("Landroidx/",), "framework_ancestors": {}})()
    classifier = OriginClassifier(registries, "com.x.y")
    assert classifier.classify("Landroid/telephony/SmsManager;") == "unknown"
    assert classifier.classify("") == "unknown"
    assert classifier.classify("not-a-descriptor") == "unknown"


def test_component_package_prefix_raises_confidence():
    registries = type("R", (), {"library_prefixes": (),
                              "framework_ancestors": {}})()
    classifier = OriginClassifier(
        registries, "com.x.y", ["Lcom/rockliffe/"]
    )
    origin, confidence = classifier.classify_with_confidence(
        "Lcom/rockliffe/Sync;",
    )
    assert (origin, confidence) == ("app", "high")
    assert classifier.classify_with_confidence("Lq/a;") == ("unknown", "low")
