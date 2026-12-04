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


def test_library_package_name_is_only_a_hint_never_an_origin():
    """A denylist prefix cannot label a class library or app on its own."""
    registries = type("R", (), {"library_prefixes": ("Lcom/google/android/gms/",), "framework_ancestors": {}})()
    classifier = OriginClassifier(registries, "com.example")
    origin, confidence = classifier.classify_with_confidence(
        "Lcom/google/android/gms/net/GmsNet;"
    )
    assert (origin, confidence) == ("unknown", "low")
    assert classifier.is_library("Lcom/google/android/gms/net/GmsNet;") is False
    assert (
        classifier.origin_reason("Lcom/google/android/gms/net/GmsNet;")
        == "library_name_hint:Lcom/google/android/gms/"
    )
    # The prefix is exact: a look-alike package is not even a hint.
    assert classifier.classify("Lcom/google/android/gmsevil/Payload;") == "app"
    assert classifier.classify("Lcom/example/Main;") == "app"
    assert classifier.confidence("Lcom/example/Main;") == "high"
    assert classifier.confidence("Lcom/google/android/gmsevil/Payload;") == "low"


def test_structural_ancestor_is_library_evidence():
    registries = type("R", (), {"library_prefixes": (), "framework_ancestors": {}})()
    hierarchy = Hierarchy([("La/b;", "Landroidx/appcompat/app/AppCompatActivity;", [])])
    classifier = OriginClassifier(
        registries,
        "com.example",
        structural_ancestors={"Landroidx/appcompat/app/AppCompatActivity;": "androidx"},
        hierarchy=hierarchy,
    )
    assert classifier.classify("La/b;") == "library"
    assert classifier.origin_reason("La/b;") == "structural_library:androidx"


def test_defined_library_method_signatures_are_library_evidence():
    registries = type("R", (), {"library_prefixes": (), "framework_ancestors": {}})()
    signatures = {
        "okhttp3": {
            "newCall(Lokhttp3/Request;)Lokhttp3/Call;",
            "execute(Lokhttp3/Request;)Lokhttp3/Response;",
        }
    }
    classifier = OriginClassifier(
        registries,
        "com.example",
        class_signatures={
            "Lx/y;": set(signatures["okhttp3"]),
            "Lcom/x/z;": {"newCall(Lokhttp3/Request;)Lokhttp3/Call;"},
        },
        library_method_signatures=signatures,
    )
    assert classifier.classify("Lx/y;") == "library"
    assert classifier.origin_reason("Lx/y;") == "method_signature:okhttp3"
    # One matching signature is not enough evidence.
    assert classifier.classify("Lcom/x/z;") == "app"


def test_characteristic_strings_are_library_evidence():
    registries = type("R", (), {"library_prefixes": (), "framework_ancestors": {}})()
    classifier = OriginClassifier(
        registries,
        "com.example",
        class_strings={
            "Lz/q;": {
                "Failed to parse android.support.FILE_PROVIDER_PATHS meta-data",
                "androidx.core.content.FileProvider",
            },
            "Lcom/other/One;": {"androidx.core.content.FileProvider"},
        },
        library_characteristic_strings={
            "androidx": {
                "Failed to parse android.support.FILE_PROVIDER_PATHS meta-data",
                "androidx.core.content.FileProvider",
            }
        },
    )
    assert classifier.classify("Lz/q;") == "library"
    assert classifier.origin_reason("Lz/q;") == "characteristic_string:androidx"
    # One matching literal is not enough evidence.
    assert classifier.classify("Lcom/other/One;") == "app"


def test_declared_component_with_library_fingerprint_is_library():
    """A declared component is app code unless a real fingerprint says library."""
    registries = type("R", (), {"library_prefixes": (), "framework_ancestors": {}})()
    signatures = {
        "gson": {
            "toJson(Ljava/lang/Object;)Ljava/lang/String;",
            "fromJson(Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;",
        }
    }
    classifier = OriginClassifier(
        registries,
        "com.example",
        ["Lcom/lib/"],
        class_signatures={"Lcom/lib/Sync;": set(signatures["gson"])},
        library_method_signatures=signatures,
        declared_classes={"Lcom/lib/Sync;", "Lbc/a;"},
    )
    assert classifier.classify("Lcom/lib/Sync;") == "library"
    # Being declared is ownership evidence for an otherwise unattributed class.
    assert classifier.classify("Lbc/a;") == "app"
    assert classifier.confidence("Lbc/a;") == "high"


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
