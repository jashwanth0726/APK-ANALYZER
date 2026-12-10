"""Synthetic APK fixtures for the v3 registry (provider access + API features).

Every APK is built in-process from a tiny DEX writer; nothing is downloaded
and nothing is executed.  One scenario = one APK = one exact expectation set,
written in ``tests/test_registry_v3.py``.
"""
from __future__ import annotations

import io
import os
import zipfile
from pathlib import Path
from typing import Any, Iterable

from dexgen import ACC_PUBLIC, ACC_STATIC, ACC_CONSTRUCTOR, DexBuilder, FieldSpec

PACKAGE = "com.example.v3fixture"
MAIN = "Lcom/example/v3fixture/Main;"
QUERY = (
    "Landroid/content/ContentResolver;->query(Landroid/net/Uri;[Ljava/lang/String;"
    "Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;"
)
INSERT = (
    "Landroid/content/ContentResolver;->insert(Landroid/net/Uri;"
    "Landroid/content/ContentValues;)Landroid/net/Uri;"
)
DELETE = (
    "Landroid/content/ContentResolver;->delete(Landroid/net/Uri;Ljava/lang/String;"
    "[Ljava/lang/String;)I"
)
OBSERVER = (
    "Landroid/content/ContentResolver;->registerContentObserver(Landroid/net/Uri;Z"
    "Landroid/database/ContentObserver;)V"
)
URI_PARSE = "Landroid/net/Uri;->parse(Ljava/lang/String;)Landroid/net/Uri;"
BUILDER_AUTHORITY = (
    "Landroid/net/Uri$Builder;->authority(Ljava/lang/String;)Landroid/net/Uri$Builder;"
)
BUILDER_BUILD = "Landroid/net/Uri$Builder;->build()Landroid/net/Uri;"
APPEND_PATH = (
    "Landroid/net/Uri;->withAppendedPath(Landroid/net/Uri;Ljava/lang/String;)"
    "Landroid/net/Uri;"
)
APPEND_ID = (
    "Landroid/content/ContentUris;->withAppendedId(Landroid/net/Uri;J)Landroid/net/Uri;"
)
NEW_INSERT = (
    "Landroid/content/ContentProviderOperation;->newInsert(Landroid/net/Uri;)"
    "Landroid/content/ContentProviderOperation;"
)
APPLY_BATCH = (
    "Landroid/content/ContentResolver;->applyBatch(Ljava/lang/String;Ljava/util/ArrayList;)"
    "[Landroid/content/ContentProviderResult;"
)
CLIENT_QUERY = (
    "Landroid/content/ContentProviderClient;->query(Landroid/net/Uri;[Ljava/lang/String;"
    "Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;"
)
LOADER_CTOR = (
    "Landroid/content/CursorLoader;-><init>(Landroid/content/Context;Landroid/net/Uri;"
    "[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)V"
)
ASYNC_START_QUERY = (
    "Landroid/content/AsyncQueryHandler;->startQuery(ILjava/lang/Object;Landroid/net/Uri;"
    "[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)"
    "Landroid/database/Cursor;"
)
SMS_GET_MESSAGES = (
    "Landroid/provider/Telephony$Sms$Intents;->getMessagesFromIntent(Landroid/content/Intent;)"
    "[Landroid/telephony/SmsMessage;"
)
SMS_CREATE_FROM_PDU = (
    "Landroid/telephony/SmsMessage;->createFromPdu([B)Landroid/telephony/SmsMessage;"
)
SMS_BODY = "Landroid/telephony/SmsMessage;->getMessageBody()Ljava/lang/String;"
SMS_SENDER = (
    "Landroid/telephony/SmsMessage;->getDisplayOriginatingAddress()Ljava/lang/String;"
)
SMS_TIMESTAMP = "Landroid/telephony/SmsMessage;->getTimestampMillis()J"
CONTACTS_URI = "Landroid/provider/ContactsContract$Contacts;->CONTENT_URI:Landroid/net/Uri;"
CALLLOG_URI = "Landroid/provider/CallLog$Calls;->CONTENT_URI:Landroid/net/Uri;"
SMS_URI = "Landroid/provider/Telephony$Sms;->CONTENT_URI:Landroid/net/Uri;"

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="{package}" android:versionCode="1" android:versionName="1.0">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="{target_sdk}"/>
{permissions}  <application android:label="V3Fixture">
    <activity android:name=".Main" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
{components}  </application>
</manifest>
"""


# ---------------------------------------------------------------------------
# Instruction helpers
# ---------------------------------------------------------------------------
def string(register: int, value: str) -> list[tuple]:
    return [("const-string", register, value)]


def parse(register: int, value: str) -> list[tuple]:
    """``register = Uri.parse("value")``."""
    return [
        ("const-string", register, value),
        ("invoke-static", [register], URI_PARSE),
        ("move-result-object", register),
    ]


def query(register: int = 1) -> list[tuple]:
    """``resolver.query(register, ...)`` with the Uri in the first argument."""
    return [("invoke-virtual/range", [0, register, register, register, register, register], QUERY)]


def insert(register: int = 1) -> list[tuple]:
    return [("invoke-virtual", [0, register, register], INSERT)]


def delete(register: int = 1) -> list[tuple]:
    return [("invoke-virtual/range", [0, register, register, register], DELETE)]


def observe(register: int = 1) -> list[tuple]:
    return [("invoke-virtual/range", [0, register, register, register], OBSERVER)]


def call_static(registers: Iterable[int], reference: str) -> list[tuple]:
    registers = list(registers)
    if len(registers) <= 5:
        return [("invoke-static", registers, reference)]
    return [("invoke-static/range", registers, reference)]


def call_virtual(registers: Iterable[int], reference: str) -> list[tuple]:
    registers = list(registers)
    if len(registers) <= 5:
        return [("invoke-virtual", registers, reference)]
    return [("invoke-virtual/range", registers, reference)]


def method_call(reference: str) -> list[tuple]:
    """A receiver-based call with placeholder arguments on registers 1..n."""
    return [("invoke-virtual", [0, 1, 1, 1], reference)]


#: Every character that Python's ``str.splitlines`` treats as a line break but
#: that is not a ``\n``.  A const-string containing one of them must not split
#: the written smali line.
LINE_BREAKERS = "\n\r\t\x0b\x0c\x1c\x1d\x1e\x1f\x7f\x85\u2028\u2029"


# ---------------------------------------------------------------------------
# APK builder
# ---------------------------------------------------------------------------
def _component_xml(entry: dict[str, Any]) -> str:
    kind = entry.get("kind", "service")
    extra = ""
    if entry.get("permission"):
        extra += f' android:permission="{entry["permission"]}"'
    exported = entry.get("exported", True)
    if exported is True:
        extra += ' android:exported="true"'
    elif exported is False:
        extra += ' android:exported="false"'
    # ``exported: None`` leaves the attribute out so the implicit (intent
    # filter + targetSdk) rule can be exercised.
    inner = ""
    if entry.get("action"):
        inner = (
            "\n      <intent-filter>"
            f'\n        <action android:name="{entry["action"]}"/>'
            "\n      </intent-filter>"
        )
    return (
        f'    <{kind} android:name="{entry["name"]}"{extra}>{inner}\n    </{kind}>\n'
    )


def manifest(**spec: Any) -> str:
    permissions = "".join(
        f'  <uses-permission android:name="{name}"/>\n'
        for name in spec.get("permissions") or ()
    )
    components = "".join(_component_xml(entry) for entry in spec.get("components") or ())
    return MANIFEST.format(
        package=spec.get("package", PACKAGE),
        target_sdk=spec.get("target_sdk", 33),
        permissions=permissions,
        components=components,
    )


def dex(spec: dict[str, Any]) -> bytes:
    builder = DexBuilder("Main.java")
    main = builder.add_class(MAIN, "Landroid/app/Activity;")
    for field_spec in spec.get("fields") or ():
        main.fields.append(FieldSpec(field_spec["name"], "Landroid/net/Uri;", ACC_STATIC))
    main.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    clinit = spec.get("static_init")
    if clinit:
        main.add_method("<clinit>", "()V", ACC_STATIC, [*clinit, ("return-void",)])
    body = list(spec.get("main_code") or [])
    if not body or not str(body[-1][0]).startswith("return"):
        body.append(("return-void",))
    main.add_method("onCreate", "(Landroid/os/Bundle;)V", ACC_PUBLIC, body)
    for extra_method in spec.get("main_methods") or ():
        code = list(extra_method["code"]) or [("return-void",)]
        if not str(code[-1][0]).startswith("return"):
            code.append(("return-void",))
        main.add_method(
            extra_method["name"], extra_method["proto"], ACC_PUBLIC, code
        )
    for extra in spec.get("classes") or ():
        klass = builder.add_class(extra["name"], extra.get("super", "Ljava/lang/Object;"))
        klass.add_method(
            "<init>",
            "()V",
            ACC_PUBLIC | ACC_CONSTRUCTOR,
            [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
        )
        for method in extra.get("methods") or ():
            code = list(method[2]) or [("return-void",)]
            if not str(code[-1][0]).startswith("return"):
                code.append(("return-void",))
            klass.add_method(method[0], method[1], ACC_PUBLIC, code)
    return builder.build()


def write_apk(path: Path, spec: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("classes.dex", dex(spec))
        archive.writestr("AndroidManifest.xml", manifest(**spec))
        for name, data in (spec.get("extra_files") or {}).items():
            archive.writestr(name, data)
    return path


def zip_bytes(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# Provider-access scenarios
# ---------------------------------------------------------------------------
def _provider_scenarios() -> dict[str, dict[str, Any]]:
    scenarios: dict[str, dict[str, Any]] = {}

    scenarios["provider_contacts_const"] = {
        "permissions": ["android.permission.READ_CONTACTS"],
        "main_code": [*parse(1, "content://com.android.contacts/contacts"), *query(1)],
    }
    scenarios["provider_contacts_field"] = {
        "permissions": ["android.permission.READ_CONTACTS"],
        "main_code": [("sget-object", 1, CONTACTS_URI), *query(1)],
    }
    scenarios["provider_calllog_appended_path"] = {
        "permissions": ["android.permission.READ_CALL_LOG"],
        "main_code": [
            ("sget-object", 1, CALLLOG_URI),
            *string(2, "calls"),
            *call_static([1, 2], APPEND_PATH),
            ("move-result-object", 1),
            *query(1),
        ],
    }
    scenarios["provider_contacts_appended_id"] = {
        "permissions": ["android.permission.READ_CONTACTS"],
        "main_code": [
            ("sget-object", 1, CONTACTS_URI),
            ("const/16", 2, 1),
            *call_static([1, 2, 3], APPEND_ID),
            ("move-result-object", 1),
            *query(1),
        ],
    }
    scenarios["provider_sms_builder"] = {
        "permissions": ["android.permission.READ_SMS"],
        "main_code": [
            ("new-instance", 2, "Landroid/net/Uri$Builder;"),
            ("invoke-direct", [2], "Landroid/net/Uri$Builder;-><init>()V"),
            *string(3, "sms"),
            *call_virtual([2, 3], BUILDER_AUTHORITY),
            ("move-result-object", 2),
            *call_virtual([2], BUILDER_BUILD),
            ("move-result-object", 1),
            *query(1),
        ],
    }
    scenarios["provider_sms_concat"] = {
        "permissions": ["android.permission.READ_SMS"],
        "main_code": [
            ("new-instance", 2, "Ljava/lang/StringBuilder;"),
            ("invoke-direct", [2], "Ljava/lang/StringBuilder;-><init>()V"),
            *string(3, "content://"),
            *call_virtual(
                [2, 3],
                "Ljava/lang/StringBuilder;->append(Ljava/lang/String;)"
                "Ljava/lang/StringBuilder;",
            ),
            ("move-result-object", 2),
            *string(3, "sms"),
            *call_virtual(
                [2, 3],
                "Ljava/lang/StringBuilder;->append(Ljava/lang/String;)"
                "Ljava/lang/StringBuilder;",
            ),
            ("move-result-object", 2),
            *call_virtual([2], "Ljava/lang/StringBuilder;->toString()Ljava/lang/String;"),
            ("move-result-object", 1),
            ("invoke-static", [1], URI_PARSE),
            ("move-result-object", 1),
            *query(1),
        ],
    }
    scenarios["provider_sms_parameter"] = {
        "permissions": ["android.permission.READ_SMS"],
        "main_code": [
            *parse(2, "content://sms/inbox"),
            ("invoke-virtual", [0, 2], f"{MAIN}->read(Landroid/net/Uri;)V"),
        ],
        "main_methods": [
            {
                "name": "read",
                "proto": "(Landroid/net/Uri;)V",
                # v5 is the Uri parameter; copy it into the argument slot.
                "code": [("move-object", 1, 5), *query(1)],
            }
        ],
    }
    scenarios["provider_sms_static_field"] = {
        "permissions": ["android.permission.READ_SMS"],
        "fields": [{"name": "SMS_URI"}],
        "static_init": [*parse(0, "content://sms"), ("sput-object", 0, f"{MAIN}->SMS_URI:Landroid/net/Uri;")],
        "main_code": [
            ("sget-object", 1, f"{MAIN}->SMS_URI:Landroid/net/Uri;"),
            *query(1),
        ],
    }
    scenarios["provider_sms_branch"] = {
        "permissions": ["android.permission.READ_SMS"],
        "main_code": [
            *parse(1, "content://sms"),
            ("const/4", 5, 1),
            ("if-nez", 5, 8),
            *parse(1, "content://sms/inbox"),
            *query(1),
        ],
    }
    # The client object is the receiver (v1), so the Uri is the first argument
    # (v2): a range invoke needs contiguous registers from the receiver on.
    scenarios["provider_contacts_client"] = {
        "permissions": ["android.permission.READ_CONTACTS"],
        "main_code": [
            ("sget-object", 2, CONTACTS_URI),
            ("invoke-virtual/range", [1, 2, 2, 2, 2, 2], CLIENT_QUERY),
        ],
    }
    # CursorLoader(Context, Uri, ...): the Uri is explicit argument 1 (v3).
    scenarios["provider_contacts_loader"] = {
        "permissions": ["android.permission.READ_CONTACTS"],
        "main_code": [
            ("sget-object", 3, CONTACTS_URI),
            ("new-instance", 1, "Landroid/content/CursorLoader;"),
            ("invoke-direct/range", [1, 1, 3, 3, 3, 3, 3], LOADER_CTOR),
        ],
    }
    # startQuery(token, cookie, uri, ...): the Uri is explicit argument 2 (v4).
    scenarios["provider_sms_async"] = {
        "permissions": ["android.permission.READ_SMS"],
        "main_code": [
            ("const/4", 2, 0),
            ("const/4", 3, 0),
            ("sget-object", 4, SMS_URI),
            (
                "invoke-virtual/range",
                [1, 1, 2, 3, 4, 4, 4, 4],
                ASYNC_START_QUERY,
            ),
        ],
    }
    scenarios["provider_contacts_apply_batch"] = {
        "permissions": ["android.permission.WRITE_CONTACTS"],
        "main_code": [
            *string(1, "com.android.contacts"),
            ("invoke-virtual/range", [0, 1, 2], APPLY_BATCH),
        ],
    }
    scenarios["provider_contacts_new_insert"] = {
        "permissions": ["android.permission.WRITE_CONTACTS"],
        "main_code": [("sget-object", 1, CONTACTS_URI), *call_static([1], NEW_INSERT)],
    }
    scenarios["provider_sms_insert"] = {
        "permissions": [
            "android.permission.READ_SMS",
            "android.permission.WRITE_SMS",
        ],
        "main_code": [("sget-object", 1, SMS_URI), *insert(1)],
    }
    scenarios["provider_sms_observe"] = {
        "permissions": ["android.permission.READ_SMS"],
        "main_code": [("sget-object", 1, SMS_URI), *observe(1)],
    }
    # Every line-breaking character sits in a const-string right before the
    # sink call: the recorded line must still point at the invoke instruction.
    scenarios["provider_control_chars"] = {
        "permissions": ["android.permission.READ_SMS"],
        "main_code": [
            *string(1, "before" + LINE_BREAKERS + "after"),
            *string(2, "quote \" and backslash \\ are literal"),
            *parse(1, "content://sms/inbox"),
            *query(1),
        ],
    }

    # -- negatives -------------------------------------------------------
    scenarios["provider_media_query"] = {
        "permissions": ["android.permission.READ_EXTERNAL_STORAGE"],
        "main_code": [
            *parse(1, "content://media/external/images/media"),
            *query(1),
        ],
    }
    scenarios["provider_settings_query"] = {
        "main_code": [*parse(1, "content://settings/system"), *query(1)],
    }
    scenarios["provider_string_only"] = {
        "main_code": [*string(1, "content://sms"), *string(2, "content://com.android.contacts")],
    }
    scenarios["provider_unresolved_query"] = {
        "main_code": [*query(1)],
    }
    scenarios["provider_library_query"] = {
        "main_code": [
            ("invoke-virtual", [0], "Landroidx/scope/Leak;->run()V"),
        ],
        "classes": [
            {
                "name": "Landroidx/scope/Leak;",
                "super": "Ljava/lang/Object;",
                "methods": [
                    ("run", "()V", [*parse(1, "content://sms"), *query(1)]),
                ],
            }
        ],
    }
    scenarios["provider_unreachable_query"] = {
        "main_code": [("return-void",)],
        "main_methods": [
            {
                "name": "dead",
                "proto": "()V",
                "code": [*parse(1, "content://sms"), *query(1)],
            }
        ],
    }
    return scenarios


# ---------------------------------------------------------------------------
# API-feature scenarios
# ---------------------------------------------------------------------------
def _api_scenarios() -> dict[str, dict[str, Any]]:
    scenarios: dict[str, dict[str, Any]] = {}
    sms_received = "android.provider.Telephony.SMS_RECEIVED"

    scenarios["api_incoming_sms"] = {
        "permissions": ["android.permission.RECEIVE_SMS"],
        "components": [{"kind": "receiver", "name": ".SmsReceiver", "action": sms_received}],
        "classes": [
            {
                "name": "Lcom/example/v3fixture/SmsReceiver;",
                "super": "Landroid/content/BroadcastReceiver;",
                "methods": [
                    (
                        "onReceive",
                        "(Landroid/content/Context;Landroid/content/Intent;)V",
                        [
                            (
                                "invoke-static",
                                [1],
                                "Landroid/provider/Telephony$Sms$Intents;"
                                "->getMessagesFromIntent(Landroid/content/Intent;)"
                                "[Landroid/telephony/SmsMessage;",
                            )
                        ],
                    )
                ],
            }
        ],
    }
    scenarios["api_incoming_sms_near"] = {
        "permissions": ["android.permission.RECEIVE_SMS"],
        "main_code": [("invoke-virtual", [0], SMS_BODY)],
    }
    # The actual content read: obtain the message and read sender/time/body in
    # the same method.
    scenarios["api_incoming_sms_content"] = {
        "permissions": ["android.permission.RECEIVE_SMS"],
        "components": [{"kind": "receiver", "name": ".SmsReceiver", "action": sms_received}],
        "classes": [
            {
                "name": "Lcom/example/v3fixture/SmsReceiver;",
                "super": "Landroid/content/BroadcastReceiver;",
                "methods": [
                    (
                        "onReceive",
                        "(Landroid/content/Context;Landroid/content/Intent;)V",
                        [
                            ("invoke-static", [1], SMS_GET_MESSAGES),
                            ("invoke-virtual", [0], SMS_SENDER),
                            ("invoke-virtual", [0], SMS_TIMESTAMP),
                            ("invoke-virtual", [0], SMS_BODY),
                        ],
                    )
                ],
            }
        ],
    }
    scenarios["api_incoming_sms_create_from_pdu"] = {
        "permissions": ["android.permission.READ_SMS"],
        "main_code": [
            ("invoke-static", [1], SMS_CREATE_FROM_PDU),
            ("invoke-virtual", [0], SMS_BODY),
        ],
    }
    # The two sides in different methods of the same class: no pair, so the
    # getter stays generic evidence (documented rule).
    scenarios["api_incoming_sms_split_methods"] = {
        "permissions": ["android.permission.READ_SMS"],
        "main_code": [("invoke-static", [1], SMS_CREATE_FROM_PDU)],
        "main_methods": [
            {
                "name": "read",
                "proto": "()V",
                "code": [("invoke-virtual", [0], SMS_BODY)],
            }
        ],
    }
    scenarios["api_send_sms"] = {
        "permissions": ["android.permission.SEND_SMS"],
        "main_code": method_call("Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Landroid/app/PendingIntent;Landroid/app/PendingIntent;)V"),
    }
    scenarios["api_send_sms_no_permission"] = {
        "main_code": method_call("Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Landroid/app/PendingIntent;Landroid/app/PendingIntent;)V"),
    }
    scenarios["api_send_sms_intent"] = {
        "main_code": [*string(1, "android.intent.action.SENDTO"), *string(2, "smsto:12345")],
    }
    scenarios["api_sim_state"] = {
        "main_code": method_call("Landroid/telephony/TelephonyManager;->getSimState()I"),
    }
    scenarios["api_sim_state_near"] = {
        "main_code": method_call(
            "Landroid/telephony/TelephonyManager;->getSimSerialNumber()Ljava/lang/String;"
        ),
    }
    scenarios["api_network_operator"] = {
        "main_code": [
            *method_call("Landroid/telephony/TelephonyManager;->getNetworkOperator()Ljava/lang/String;"),
            *method_call(
                "Landroid/telephony/TelephonyManager;->getNetworkOperatorName()Ljava/lang/String;"
            ),
        ],
    }
    scenarios["api_sim_operator"] = {
        "main_code": method_call(
            "Landroid/telephony/TelephonyManager;->getSimOperator()Ljava/lang/String;"
        ),
    }
    scenarios["api_sim_operator_near"] = {
        "main_code": [("invoke-virtual", [0], "Landroidx/scope/SimHelper;->read()V")],
        "classes": [
            {
                "name": "Landroidx/scope/SimHelper;",
                "super": "Ljava/lang/Object;",
                "methods": [
                    (
                        "read",
                        "()V",
                        [
                            *method_call(
                                "Landroid/telephony/TelephonyManager;"
                                "->getSimOperator()Ljava/lang/String;"
                            )
                        ],
                    )
                ],
            }
        ],
    }
    scenarios["api_phone_number"] = {
        "main_code": method_call(
            "Landroid/telephony/TelephonyManager;->getLine1Number()Ljava/lang/String;"
        ),
    }
    scenarios["api_imei"] = {
        "main_code": [
            *method_call("Landroid/telephony/TelephonyManager;->getImei()Ljava/lang/String;"),
            *method_call("Landroid/telephony/TelephonyManager;->getImei(I)Ljava/lang/String;"),
        ],
    }
    scenarios["api_imei_near"] = {
        "main_code": [("invoke-virtual", [0], "Lcom/google/android/gms/scope/IdHelper;->read()V")],
        "classes": [
            {
                "name": "Lcom/google/android/gms/scope/IdHelper;",
                "super": "Ljava/lang/Object;",
                "methods": [
                    (
                        "read",
                        "()V",
                        [
                            *method_call(
                                "Landroid/telephony/TelephonyManager;->getImei()Ljava/lang/String;"
                            )
                        ],
                    )
                ],
            }
        ],
    }
    scenarios["api_iccid"] = {
        "main_code": method_call(
            "Landroid/telephony/TelephonyManager;->getSimSerialNumber()Ljava/lang/String;"
        ),
    }
    # A real Intent that carries the settings action to the sink: F10_T01 rests
    # on the resolved destination, not on a co-occurring string.
    scenarios["api_intent_access"] = {
        "main_code": [
            ("new-instance", 1, INTENT),
            ("invoke-direct", [1], INTENT_CTOR),
            *string(2, "android.settings.ACCESSIBILITY_SETTINGS"),
            *intent_set_chain(1, 2, SET_ACTION),
            ("invoke-virtual", [0, 1], CONTEXT_START),
        ],
    }
    # VIEW with no data: the destination cannot be decided, so nothing detects.
    scenarios["api_intent_access_near"] = {
        "main_code": [
            ("new-instance", 1, INTENT),
            ("invoke-direct", [1], INTENT_CTOR),
            *string(2, "android.intent.action.VIEW"),
            *intent_set_chain(1, 2, SET_ACTION),
            ("invoke-virtual", [0, 1], CONTEXT_START),
        ],
    }
    scenarios["api_call_place"] = {
        "permissions": ["android.permission.CALL_PHONE"],
        "main_code": [("invoke-virtual/range", [0, 1, 1, 1], "Landroid/telecom/TelecomManager;->placeCall(Landroid/net/Uri;Landroid/os/Bundle;)V")],
    }
    scenarios["api_call_dial_only"] = {
        "permissions": ["android.permission.CALL_PHONE"],
        "main_code": [*string(1, "android.intent.action.DIAL"), *string(2, "tel:12345")],
    }
    scenarios["api_call_ussd"] = {
        "main_code": [("invoke-virtual/range", [0, 1, 1, 1, 1], "Landroid/telephony/TelephonyManager;->sendUssdRequest(Ljava/lang/String;Landroid/telephony/TelephonyManager$UssdResponseCallback;Landroid/os/Handler;)V")],
    }
    scenarios["api_call_forwarding"] = {
        "permissions": ["android.permission.CALL_PHONE"],
        "main_code": [*string(1, "tel:*21*1234#")],
    }
    scenarios["api_call_forwarding_no_permission"] = {
        "main_code": [*string(1, "tel:*21*1234#")],
    }
    scenarios["api_call_answer"] = {
        "main_code": method_call("Landroid/telecom/TelecomManager;->acceptRingingCall()V"),
    }
    scenarios["api_notification_listener"] = {
        "components": [
            {
                "kind": "service",
                "name": ".Notif",
                "permission": "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
                "action": "android.service.notification.NotificationListenerService",
            }
        ],
        "classes": [
            {
                "name": "Lcom/example/v3fixture/Notif;",
                "super": "Landroid/service/notification/NotificationListenerService;",
                "methods": [
                    (
                        "dump",
                        "()V",
                        [
                            *method_call(
                                "Landroid/service/notification/NotificationListenerService;"
                                "->getActiveNotifications()"
                                "[Landroid/service/notification/StatusBarNotification;"
                            )
                        ],
                    )
                ],
            }
        ],
    }
    scenarios["api_notification_extract"] = {
        "components": [
            {
                "kind": "service",
                "name": ".Notif",
                "permission": "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
                "action": "android.service.notification.NotificationListenerService",
            }
        ],
        "classes": [
            {
                "name": "Lcom/example/v3fixture/Notif;",
                "super": "Landroid/service/notification/NotificationListenerService;",
                "methods": [
                    (
                        "onNotificationPosted",
                        "(Landroid/service/notification/StatusBarNotification;)V",
                        [
                            *method_call(
                                "Landroid/service/notification/StatusBarNotification;"
                                "->getNotification()Landroid/app/Notification;"
                            ),
                            *method_call(
                                "Landroid/service/notification/StatusBarNotification;"
                                "->getPackageName()Ljava/lang/String;"
                            ),
                        ],
                    )
                ],
            }
        ],
    }
    scenarios["api_notification_declared_only"] = {
        "components": [
            {
                "kind": "service",
                "name": ".Notif",
                "permission": "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
                "action": "android.service.notification.NotificationListenerService",
            }
        ],
        "classes": [
            {
                "name": "Lcom/example/v3fixture/Notif;",
                "super": "Landroid/service/notification/NotificationListenerService;",
                "methods": [("onCreate", "()V", [])],
            }
        ],
    }
    scenarios["api_boot"] = {
        "permissions": ["android.permission.RECEIVE_BOOT_COMPLETED"],
        "components": [
            {
                "kind": "receiver",
                "name": ".BootReceiver",
                "action": "android.intent.action.BOOT_COMPLETED",
            }
        ],
        "classes": [
            {
                "name": "Lcom/example/v3fixture/BootReceiver;",
                "super": "Landroid/content/BroadcastReceiver;",
                "methods": [("onReceive", "(Landroid/content/Context;Landroid/content/Intent;)V", [])],
            }
        ],
    }
    scenarios["api_boot_permission_only"] = {
        "permissions": ["android.permission.RECEIVE_BOOT_COMPLETED"],
    }
    scenarios["api_foreground"] = {
        "permissions": ["android.permission.FOREGROUND_SERVICE"],
        "components": [{"kind": "service", "name": ".FgService"}],
        "classes": [
            {
                "name": "Lcom/example/v3fixture/FgService;",
                "super": "Landroid/app/Service;",
                "methods": [
                    (
                        "onCreate",
                        "()V",
                        [
                            *call_virtual(
                                [0, 1, 1],
                                "Landroid/app/Service;->startForeground(ILandroid/app/Notification;)V",
                            )
                        ],
                    )
                ],
            }
        ],
    }
    scenarios["api_foreground_no_service"] = {
        "permissions": ["android.permission.FOREGROUND_SERVICE"],
        "classes": [
            {
                "name": "Lcom/example/v3fixture/FgService;",
                "super": "Landroid/app/Service;",
                "methods": [
                    (
                        "onCreate",
                        "()V",
                        [
                            *call_virtual(
                                [0, 1, 1],
                                "Landroid/app/Service;->startForeground(ILandroid/app/Notification;)V",
                            )
                        ],
                    )
                ],
            }
        ],
    }
    scenarios["api_persistent_both"] = {
        "permissions": [
            "android.permission.RECEIVE_BOOT_COMPLETED",
            "android.permission.FOREGROUND_SERVICE",
        ],
        "components": [
            {
                "kind": "receiver",
                "name": ".BootReceiver",
                "action": "android.intent.action.BOOT_COMPLETED",
            },
            {"kind": "service", "name": ".FgService"},
        ],
        "classes": [
            {
                "name": "Lcom/example/v3fixture/BootReceiver;",
                "super": "Landroid/content/BroadcastReceiver;",
                "methods": [("onReceive", "(Landroid/content/Context;Landroid/content/Intent;)V", [])],
            },
            {
                "name": "Lcom/example/v3fixture/FgService;",
                "super": "Landroid/app/Service;",
                "methods": [
                    (
                        "onCreate",
                        "()V",
                        [
                            *call_virtual(
                                [0, 1, 1],
                                "Landroid/app/Service;->startForeground(ILandroid/app/Notification;)V",
                            )
                        ],
                    )
                ],
            },
        ],
    }
    scenarios["api_permissions_only"] = {
        "permissions": [
            "android.permission.RECEIVE_BOOT_COMPLETED",
            "android.permission.READ_SMS",
            "android.permission.READ_CONTACTS",
            "android.permission.SEND_SMS",
        ],
    }
    return scenarios


INTENT = "Landroid/content/Intent;"
INTENT_CTOR = "Landroid/content/Intent;-><init>()V"
INTENT_CTOR_ACTION = "Landroid/content/Intent;-><init>(Ljava/lang/String;)V"
INTENT_CTOR_CONTEXT_CLASS = (
    "Landroid/content/Intent;-><init>(Landroid/content/Context;Ljava/lang/Class;)V"
)
SET_ACTION = "Landroid/content/Intent;->setAction(Ljava/lang/String;)Landroid/content/Intent;"
SET_DATA = "Landroid/content/Intent;->setData(Landroid/net/Uri;)Landroid/content/Intent;"
SET_TYPE = "Landroid/content/Intent;->setType(Ljava/lang/String;)Landroid/content/Intent;"
SET_CLASS_NAME = (
    "Landroid/content/Intent;->setClassName(Ljava/lang/String;Ljava/lang/String;)"
    "Landroid/content/Intent;"
)
SET_COMPONENT = (
    "Landroid/content/Intent;->setComponent(Landroid/content/ComponentName;)"
    "Landroid/content/Intent;"
)
ADD_FLAGS = "Landroid/content/Intent;->addFlags(I)Landroid/content/Intent;"
CONTEXT_START = "Landroid/content/Context;->startActivity(Landroid/content/Intent;)V"
ACTIVITY_START_FOR_RESULT = (
    "Landroid/app/Activity;->startActivityForResult(Landroid/content/Intent;I)V"
)
LAUNCH_INTENT = (
    "Landroid/content/pm/PackageManager;->getLaunchIntentForPackage(Ljava/lang/String;)"
    "Landroid/content/Intent;"
)
COMPONENT_CTOR = (
    "Landroid/content/ComponentName;-><init>(Ljava/lang/String;Ljava/lang/String;)V"
)
ACTION_IMAGE_CAPTURE = (
    "Landroid/provider/MediaStore;->ACTION_IMAGE_CAPTURE:Ljava/lang/String;"
)


def intent_set_chain(register: int, argument: int, reference: str) -> list[tuple]:
    """``register = register.reference(argument)``: the chained setter idiom."""
    return [("invoke-virtual", [register, argument], reference), ("move-result-object", register)]


def intent_set_chain2(register: int, first: int, second: int, reference: str) -> list[tuple]:
    """The same chained idiom for a two-argument setter."""
    return [
        ("invoke-virtual", [register, first, second], reference),
        ("move-result-object", register),
    ]


def _intent_scenarios() -> dict[str, dict[str, Any]]:
    scenarios: dict[str, dict[str, Any]] = {}

    # (i) The sample: getLaunchIntentForPackage("com.whatsapp") -> addFlags ->
    # startActivity(Intent).  The package comes from a package-specific factory.
    scenarios["intent_whatsapp_launch"] = {
        "main_code": [
            *string(1, "com.whatsapp"),
            ("invoke-virtual", [0, 1], LAUNCH_INTENT),
            ("move-result-object", 1),
            ("const/4", 2, 0),
            *intent_set_chain(1, 2, ADD_FLAGS),
            ("invoke-virtual", [0, 1], CONTEXT_START),
        ],
    }
    # (ii) MediaStore.ACTION_IMAGE_CAPTURE via sget-object -> camera.
    scenarios["intent_camera_capture"] = {
        "main_code": [
            ("sget-object", 1, ACTION_IMAGE_CAPTURE),
            ("new-instance", 2, INTENT),
            ("invoke-direct", [2], INTENT_CTOR),
            *intent_set_chain(2, 1, SET_ACTION),
            ("const/4", 3, 0),
            ("invoke-virtual", [0, 2, 3], ACTIVITY_START_FOR_RESULT),
        ],
    }
    # (iii) setClassName(package, class).
    scenarios["intent_gmail_explicit"] = {
        "main_code": [
            *string(1, "com.google.android.gm"),
            *string(2, "com.google.android.gm.ComposeActivity"),
            ("new-instance", 3, INTENT),
            ("invoke-direct", [3], INTENT_CTOR),
            *intent_set_chain2(3, 1, 2, SET_CLASS_NAME),
            ("invoke-virtual", [0, 3], CONTEXT_START),
        ],
    }
    # (iv) new ComponentName(pkg, cls) + setComponent.
    scenarios["intent_component"] = {
        "main_code": [
            ("new-instance", 1, "Landroid/content/ComponentName;"),
            *string(2, "org.telegram.messenger"),
            *string(3, "org.telegram.messenger.LaunchActivity"),
            ("invoke-direct", [1, 2, 3], COMPONENT_CTOR),
            ("new-instance", 4, INTENT),
            ("invoke-direct", [4], INTENT_CTOR),
            *intent_set_chain(4, 1, SET_COMPONENT),
            ("invoke-virtual", [0, 4], CONTEXT_START),
        ],
    }
    # (v) Intent(Context, Class) to the app's own component: not a finding.
    scenarios["intent_own_app"] = {
        "main_code": [
            ("const-class", 1, MAIN),
            ("new-instance", 2, INTENT),
            ("invoke-direct", [2, 0, 1], INTENT_CTOR_CONTEXT_CLASS),
            ("invoke-virtual", [0, 2], CONTEXT_START),
        ],
    }
    # (vi) ACTION_VIEW + Uri.parse("https://example.com") -> browser.
    scenarios["intent_view_browser"] = {
        "main_code": [
            ("new-instance", 1, INTENT),
            ("invoke-direct", [1], INTENT_CTOR),
            *string(2, "android.intent.action.VIEW"),
            *intent_set_chain(1, 2, SET_ACTION),
            *parse(2, "https://example.com"),
            *intent_set_chain(1, 2, SET_DATA),
            ("invoke-virtual", [0, 1], CONTEXT_START),
        ],
    }
    # (vii) The Intent is built by a helper that returns it.
    scenarios["intent_helper_return"] = {
        "main_code": [
            ("invoke-virtual", [0], f"{MAIN}->buildIntent()Landroid/content/Intent;"),
            ("move-result-object", 1),
            ("invoke-virtual", [0, 1], CONTEXT_START),
        ],
        "main_methods": [
            {
                "name": "buildIntent",
                "proto": "()Landroid/content/Intent;",
                "code": [
                    *string(0, "com.whatsapp"),
                    ("invoke-virtual", [0, 0], LAUNCH_INTENT),
                    ("move-result-object", 0),
                    ("return-object", 0),
                ],
            }
        ],
    }
    # (viii) The Intent is passed as a parameter from the caller.
    scenarios["intent_parameter"] = {
        "main_code": [
            ("new-instance", 1, INTENT),
            ("invoke-direct", [1], INTENT_CTOR),
            *string(2, "android.settings.ACCESSIBILITY_SETTINGS"),
            *intent_set_chain(1, 2, SET_ACTION),
            ("invoke-virtual", [0, 1], f"{MAIN}->launch(Landroid/content/Intent;)V"),
        ],
        "main_methods": [
            {
                "name": "launch",
                "proto": "(Landroid/content/Intent;)V",
                # v5 is the Intent parameter (registers_size 6, one more for this).
                "code": [("invoke-virtual", [0, 5], CONTEXT_START)],
            }
        ],
    }
    # (ix) The Intent register is never written: unresolved, never detected.
    scenarios["intent_unresolved"] = {
        "main_code": [("invoke-virtual", [0, 1], CONTEXT_START)],
    }
    # (x) A sensitive settings string that never reaches a sink.
    scenarios["intent_settings_no_sink"] = {
        "main_code": [
            *string(1, "android.settings.ACCESSIBILITY_SETTINGS"),
            ("new-instance", 2, INTENT),
            ("invoke-direct", [2], INTENT_CTOR),
        ],
    }
    # (xi) Six different intent types in one APK: the report groups by type.
    # Each block gets its own registers, so no Intent can inherit an earlier
    # block's action or data.
    scenarios["intent_multi_type"] = {
        "main_code": [
            # camera: v1/v2
            ("sget-object", 1, ACTION_IMAGE_CAPTURE),
            ("new-instance", 2, INTENT),
            ("invoke-direct", [2], INTENT_CTOR),
            *intent_set_chain(2, 1, SET_ACTION),
            ("invoke-virtual", [0, 2], CONTEXT_START),
            # browser: v3/v4
            ("new-instance", 3, INTENT),
            ("invoke-direct", [3], INTENT_CTOR),
            *string(4, "android.intent.action.VIEW"),
            *intent_set_chain(3, 4, SET_ACTION),
            *parse(4, "https://example.com"),
            *intent_set_chain(3, 4, SET_DATA),
            ("invoke-virtual", [0, 3], CONTEXT_START),
            # dialer: v5/v6
            ("new-instance", 5, INTENT),
            ("invoke-direct", [5], INTENT_CTOR),
            *string(6, "android.intent.action.DIAL"),
            *intent_set_chain(5, 6, SET_ACTION),
            *parse(6, "tel:12345"),
            *intent_set_chain(5, 6, SET_DATA),
            ("invoke-virtual", [0, 5], CONTEXT_START),
            # share: v7/v8
            ("new-instance", 7, INTENT),
            ("invoke-direct", [7], INTENT_CTOR),
            *string(8, "android.intent.action.SEND"),
            *intent_set_chain(7, 8, SET_ACTION),
            *string(8, "text/plain"),
            *intent_set_chain(7, 8, SET_TYPE),
            ("invoke-virtual", [0, 7], CONTEXT_START),
            # system settings: v9/v10
            ("new-instance", 9, INTENT),
            ("invoke-direct", [9], INTENT_CTOR),
            *string(10, "android.settings.ACCESSIBILITY_SETTINGS"),
            *intent_set_chain(9, 10, SET_ACTION),
            ("invoke-virtual", [0, 9], CONTEXT_START),
            # market: v11/v12
            ("new-instance", 11, INTENT),
            ("invoke-direct", [11], INTENT_CTOR),
            *string(12, "android.intent.action.VIEW"),
            *intent_set_chain(11, 12, SET_ACTION),
            *parse(12, "market://details?id=com.example"),
            *intent_set_chain(11, 12, SET_DATA),
            ("invoke-virtual", [0, 11], CONTEXT_START),
        ],
    }
    # (xii) A call-forwarding code reaches the dialer through a real Intent.
    scenarios["intent_ussd_forwarding"] = {
        "permissions": ["android.permission.CALL_PHONE"],
        "main_code": [
            ("new-instance", 2, INTENT),
            ("invoke-direct", [2], INTENT_CTOR),
            *string(1, "android.intent.action.DIAL"),
            *intent_set_chain(2, 1, SET_ACTION),
            *parse(1, "tel:*61*1234567890#"),
            *intent_set_chain(2, 1, SET_DATA),
            ("invoke-virtual", [0, 2], CONTEXT_START),
        ],
    }
    # (xiii) The same intent without CALL_PHONE: intent evidence, no detection.
    scenarios["intent_ussd_no_permission"] = {
        "main_code": [
            ("new-instance", 2, INTENT),
            ("invoke-direct", [2], INTENT_CTOR),
            *string(1, "android.intent.action.DIAL"),
            *intent_set_chain(2, 1, SET_ACTION),
            *parse(1, "tel:*21*1234567890#"),
            *intent_set_chain(2, 1, SET_DATA),
            ("invoke-virtual", [0, 2], CONTEXT_START),
        ],
    }
    # (xiv) One forwarding dial and one plain dial: both are dialer_call, but
    # each sink call is listed once even though the forwarding one also
    # satisfies F11_T03.
    scenarios["intent_dial_two"] = {
        "permissions": ["android.permission.CALL_PHONE"],
        "main_code": [
            # forwarding: v1/v2
            ("new-instance", 2, INTENT),
            ("invoke-direct", [2], INTENT_CTOR),
            *string(1, "android.intent.action.DIAL"),
            *intent_set_chain(2, 1, SET_ACTION),
            *parse(1, "tel:*21*1234567890#"),
            *intent_set_chain(2, 1, SET_DATA),
            ("invoke-virtual", [0, 2], CONTEXT_START),
            # plain: v3/v4
            ("new-instance", 4, INTENT),
            ("invoke-direct", [4], INTENT_CTOR),
            *string(3, "android.intent.action.DIAL"),
            *intent_set_chain(4, 3, SET_ACTION),
            *parse(3, "tel:12345"),
            *intent_set_chain(4, 3, SET_DATA),
            ("invoke-virtual", [0, 4], CONTEXT_START),
        ],
    }
    # (xv) A plain number is a dialer call, not a call-forwarding code.
    scenarios["intent_tel_plain"] = {
        "permissions": ["android.permission.CALL_PHONE"],
        "main_code": [
            ("new-instance", 2, INTENT),
            ("invoke-direct", [2], INTENT_CTOR),
            *string(1, "android.intent.action.DIAL"),
            *intent_set_chain(2, 1, SET_ACTION),
            *parse(1, "tel:12345"),
            *intent_set_chain(2, 1, SET_DATA),
            ("invoke-virtual", [0, 2], CONTEXT_START),
        ],
    }
    return scenarios


PNG_HEADER = b"\x89PNG\r\n\x1a\n"
WEBP_HEADER = b"RIFF\x00\x00\x00\x00WEBP"
AXML_HEADER = b"\x03\x00\x08\x00"


def _payload_scenarios() -> dict[str, dict[str, Any]]:
    """Payload fixtures: media magic, a large inventory and a 300-char path."""
    scenarios: dict[str, dict[str, Any]] = {}
    icons = {
        "res/mipmap-hdpi/ic_launcher.png": PNG_HEADER + os.urandom(1200),
        "res/mipmap-hdpi/ic_launcher.webp": WEBP_HEADER + os.urandom(900),
        # No extension: only the PNG magic says it is an image.
        "res/mipmap-hdpi/ic_launcher_foreground": PNG_HEADER + os.urandom(1100),
    }
    # The leading 0x13 keeps the blob from starting with a recognised magic
    # (``{`` is one), so the fixture is deterministic.
    blob_prefix = b"\x13"
    scenarios["payload_nested_media"] = {
        "extra_files": {
            "assets/apk/target.apk": zip_bytes(icons),
            # Random bytes with a .png name stay an encrypted or unknown blob.
            "assets/logo.png": blob_prefix + os.urandom(300 * 1024 - 1),
        }
    }
    long_container = "assets/apk/" + "a" * 60 + ".apk"
    long_entry = "assets/dat/" + "b" * 220 + ".bin"
    target = {
        "res/mipmap-hdpi/ic_launcher.png": PNG_HEADER + os.urandom(1400),
        "res/values/strings.xml": b"<?xml version=\"1.0\"?><resources/>",
        "AndroidManifest.xml": AXML_HEADER + os.urandom(64),
        "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n",
        "classes.dex": dex({}),
    }
    blobs = {
        f"assets/blob{index:02d}.bin": blob_prefix
        + os.urandom(300 * 1024 + index * 4096 - 1)
        for index in range(1, 12)
    }
    scenarios["payload_inventory_large"] = {
        "extra_files": {
            "assets/apk/target.apk": zip_bytes(target),
            long_container: zip_bytes(
                {long_entry: blob_prefix + os.urandom(64 * 1024 - 1)}
            ),
            **blobs,
        }
    }
    return scenarios


SCENARIOS: dict[str, dict[str, Any]] = {
    **_provider_scenarios(),
    **_api_scenarios(),
    **_intent_scenarios(),
    **_payload_scenarios(),
}


def build(tmp: Path, name: str) -> Path:
    spec = SCENARIOS[name]
    return write_apk(tmp / f"{name}.apk", spec)
