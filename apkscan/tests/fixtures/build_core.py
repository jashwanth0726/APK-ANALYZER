"""Fixtures for the per-capability core-profile tests.

Each capability has a *positive* APK (the capability must be reported as
detected) and a *near-miss* APK (the same visible surface, but missing the
piece that decides the detection, so it must not be reported as detected).

The APKs are synthetic and benign: they are built in-process and never run.
"""
from __future__ import annotations

import zipfile
from pathlib import Path
from typing import Any

from dexgen import ACC_CONSTRUCTOR, ACC_PUBLIC, DexBuilder

PACKAGE = "com.example.corefixture"
ACTIVITY = "Lcom/example/corefixture/MainActivity;"

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="{package}" android:versionCode="1" android:versionName="1.0">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
{permissions}  <application android:label="CoreFixture">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
{components}  </application>
</manifest>
"""

ACTIVITY_METHODS = [
    ("<init>", "()V", ACC_PUBLIC | ACC_CONSTRUCTOR,
     [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)]),
]


def call(ref: str, args: int = 0) -> tuple:
    """A method call the matcher can resolve (arguments are placeholders)."""
    if args:
        return ("invoke-virtual/range", [0, 1, 1, 1, 1, 1], ref)
    return ("invoke-virtual", [0], ref)


def string(value: str) -> tuple:
    return ("const-string", 0, value)


def field_read(ref: str) -> tuple:
    return ("sget-object", 0, ref)


CR_QUERY = call(
    "Landroid/content/ContentResolver;->query(Landroid/net/Uri;[Ljava/lang/String;"
    "Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;",
    args=5,
)
CR_INSERT = call(
    "Landroid/content/ContentResolver;->insert(Landroid/net/Uri;"
    "Landroid/content/ContentValues;)Landroid/net/Uri;",
    args=2,
)

#: capability -> feature, technique ids and the two fixture keyword sets.
CAPABILITIES: dict[str, dict[str, Any]] = {
    "contacts": {
        "feature": "F06",
        "techniques": ["F06_T01"],
        "positive": {
            "permissions": ["android.permission.READ_CONTACTS"],
            "code": [string("content://com.android.contacts"), CR_QUERY],
        },
        # R1: a generic query call is not evidence.  Without the provider URI
        # literal (or a contacts CONTENT_URI field read) there is no read.
        "negative": {
            "permissions": [
                "android.permission.READ_CONTACTS",
                "android.permission.WRITE_CONTACTS",
            ],
            "code": [CR_QUERY],
        },
    },
    "call_logs": {
        "feature": "F07",
        "techniques": ["F07_T01"],
        "positive": {
            "permissions": ["android.permission.READ_CALL_LOG"],
            "code": [string("content://call_log"), CR_QUERY],
        },
        "negative": {
            "permissions": ["android.permission.READ_CALL_LOG"],
            "code": [CR_QUERY],
        },
    },
    "sms_provider": {
        "feature": "F05",
        "techniques": ["F05_T01", "F05_T05"],
        "positive": {
            "permissions": [
                "android.permission.READ_SMS",
                "android.permission.WRITE_SMS",
            ],
            "code": [string("content://sms"), CR_QUERY, CR_INSERT],
        },
        "negative": {
            "permissions": [
                "android.permission.READ_SMS",
                "android.permission.WRITE_SMS",
            ],
            "code": [CR_QUERY],
        },
    },
    "incoming_sms": {
        "feature": "F05",
        "techniques": ["F05_T02"],
        "positive": {
            "permissions": ["android.permission.RECEIVE_SMS"],
            "code": [
                call(
                    "Landroid/telephony/SmsMessage;->createFromPdu([B)"
                    "Landroid/telephony/SmsMessage;",
                    args=1,
                )
            ],
        },
        # Parsing a body without a PDU/message-intent source is not reception.
        "negative": {
            "permissions": ["android.permission.RECEIVE_SMS"],
            "code": [call("Landroid/telephony/SmsMessage;->getMessageBody()Ljava/lang/String;")],
        },
    },
    "send_sms": {
        "feature": "F20",
        "techniques": ["F20_T01", "F20_T02"],
        "positive": {
            "permissions": ["android.permission.SEND_SMS"],
            "code": [
                call(
                    "Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;"
                    "Ljava/lang/String;Ljava/lang/String;Landroid/app/PendingIntent;"
                    "Landroid/app/PendingIntent;)V",
                    args=5,
                ),
                string("android.intent.action.SENDTO"),
            ],
        },
        # Sending without the SEND_SMS permission is never reported as detected.
        "negative": {
            "permissions": [],
            "code": [
                call(
                    "Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;"
                    "Ljava/lang/String;Ljava/lang/String;Landroid/app/PendingIntent;"
                    "Landroid/app/PendingIntent;)V",
                    args=5,
                )
            ],
        },
    },
    "notification_listener": {
        "feature": "F13",
        "techniques": ["F13_T01", "F13_T02"],
        "positive": {
            "services": [
                {
                    "name": ".NotifListener",
                    "permission": "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
                    "action": "android.service.notification.NotificationListenerService",
                }
            ],
            "extra_classes": [
                {
                    "name": "Lcom/example/corefixture/NotifListener;",
                    "super": "Landroid/service/notification/NotificationListenerService;",
                    "methods": [
                        (
                            "onNotificationPosted",
                            "(Landroid/service/notification/StatusBarNotification;)V",
                            [
                                call(
                                    "Landroid/service/notification/StatusBarNotification;"
                                    "->getNotification()Landroid/app/Notification;"
                                ),
                                call(
                                    "Landroid/service/notification/StatusBarNotification;"
                                    "->getPackageName()Ljava/lang/String;"
                                ),
                            ],
                        )
                    ],
                }
            ],
        },
        # Declared listener service, but nothing in the app ever reads a
        # notification, so the manifest declaration alone is not a detection.
        "negative": {
            "services": [
                {
                    "name": ".NotifListener",
                    "permission": "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
                    "action": "android.service.notification.NotificationListenerService",
                }
            ],
            "extra_classes": [
                {
                    "name": "Lcom/example/corefixture/NotifListener;",
                    "super": "Landroid/service/notification/NotificationListenerService;",
                    "methods": [],
                }
            ],
        },
    },
    "phone_number": {
        "feature": "F17",
        "techniques": ["F17_T01"],
        "positive": {
            "permissions": ["android.permission.READ_PHONE_STATE"],
            "code": [
                call("Landroid/telephony/TelephonyManager;->getLine1Number()Ljava/lang/String;")
            ],
        },
        "negative": {
            "permissions": ["android.permission.READ_PHONE_STATE"],
            "code": [
                call("Landroid/telephony/TelephonyManager;->getImei()Ljava/lang/String;")
            ],
        },
    },
    "imei": {
        "feature": "F22",
        "techniques": ["F22_T01"],
        "positive": {
            "permissions": ["android.permission.READ_PHONE_STATE"],
            "code": [
                call("Landroid/telephony/TelephonyManager;->getImei()Ljava/lang/String;"),
                call(
                    "Landroid/telephony/TelephonyManager;->getImei(I)Ljava/lang/String;"
                ),
            ],
        },
        "negative": {
            "permissions": ["android.permission.READ_PHONE_STATE"],
            "code": [
                call("Landroid/telephony/TelephonyManager;->getLine1Number()Ljava/lang/String;")
            ],
        },
    },
    "iccid": {
        "feature": "F23",
        "techniques": ["F23_T01", "F23_T02"],
        "positive": {
            "code": [
                call(
                    "Landroid/telephony/TelephonyManager;->getSimSerialNumber()"
                    "Ljava/lang/String;"
                ),
                call("Landroid/telephony/SubscriptionInfo;->getIccId()Ljava/lang/String;"),
            ],
        },
        "negative": {
            "code": [
                call(
                    "Landroid/telephony/TelephonyManager;->getSimOperator()"
                    "Ljava/lang/String;"
                )
            ],
        },
    },
    "sim_state": {
        "feature": "F56",
        "techniques": ["F56_T01"],
        "positive": {
            "code": [
                call("Landroid/telephony/TelephonyManager;->getSimState()I"),
                call("Landroid/telephony/TelephonyManager;->hasIccCard()Z"),
            ],
        },
        "negative": {
            "code": [
                call(
                    "Landroid/telephony/TelephonyManager;->getSimSerialNumber()"
                    "Ljava/lang/String;"
                )
            ],
        },
    },
    "network_operator": {
        "feature": "F57",
        "techniques": ["F57_T01", "F57_T02"],
        "positive": {
            "code": [
                call(
                    "Landroid/telephony/TelephonyManager;->getNetworkOperator()"
                    "Ljava/lang/String;"
                ),
                call(
                    "Landroid/telephony/TelephonyManager;->getNetworkOperatorName()"
                    "Ljava/lang/String;"
                ),
            ],
        },
        "negative": {
            "code": [
                call(
                    "Landroid/telephony/TelephonyManager;->getSimOperator()Ljava/lang/String;"
                )
            ],
        },
    },
    "sim_operator": {
        "feature": "F58",
        "techniques": ["F58_T01", "F58_T02"],
        "positive": {
            "code": [
                call(
                    "Landroid/telephony/TelephonyManager;->getSimOperator()Ljava/lang/String;"
                ),
                call(
                    "Landroid/telephony/TelephonyManager;->getSimOperatorName()"
                    "Ljava/lang/String;"
                ),
            ],
        },
        # The same call inside a library-prefixed class is not app evidence.
        "negative": {
            "code": [],
            "extra_classes": [
                {
                    "name": "Landroidx/telephony/SimHelper;",
                    "super": "Ljava/lang/Object;",
                    "methods": [
                        (
                            "read",
                            "()V",
                            [
                                call(
                                    "Landroid/telephony/TelephonyManager;"
                                    "->getSimOperator()Ljava/lang/String;"
                                )
                            ],
                        )
                    ],
                }
            ],
        },
    },
    "intent_access": {
        "feature": "F59",
        "techniques": ["F59_T01"],
        "positive": {
            "code": [
                string("android.settings.ACCESSIBILITY_SETTINGS"),
                string("android.settings.action.MANAGE_OVERLAY_PERMISSION"),
                call(
                    "Landroid/content/Context;->startActivity(Landroid/content/Intent;)V",
                    args=1,
                ),
            ],
        },
        "negative": {
            "code": [
                string("android.intent.action.VIEW"),
                call(
                    "Landroid/content/Context;->startActivity(Landroid/content/Intent;)V",
                    args=1,
                ),
            ],
        },
    },
    "call_control": {
        "feature": "F33",
        "techniques": ["F33_T01", "F33_T03", "F33_T04", "F33_T05"],
        "positive": {
            "permissions": [
                "android.permission.CALL_PHONE",
                "android.permission.ANSWER_PHONE_CALLS",
            ],
            "code": [
                call(
                    "Landroid/telecom/TelecomManager;->placeCall(Landroid/net/Uri;"
                    "Landroid/os/Bundle;)V",
                    args=2,
                ),
                call(
                    "Landroid/telephony/TelephonyManager;->sendUssdRequest("
                    "Ljava/lang/String;Landroid/telephony/TelephonyManager$"
                    "UssdResponseCallback;Landroid/os/Handler;)V",
                    args=3,
                ),
                string("tel:**21*"),
                string("android.intent.action.CALL"),
                call("Landroid/telecom/TelecomManager;->acceptRingingCall()V"),
                call("Landroid/telecom/TelecomManager;->endCall()Z"),
            ],
        },
        # ACTION_DIAL only opens the dialer: it must not be reported as control.
        "negative": {
            "permissions": ["android.permission.CALL_PHONE"],
            "code": [
                string("android.intent.action.DIAL"),
                call(
                    "Landroid/content/Intent;->setData(Landroid/net/Uri;)"
                    "Landroid/content/Intent;",
                    args=1,
                ),
            ],
        },
    },
    "persistence": {
        "feature": "F37",
        "techniques": ["F37_T01", "F37_T02", "F37_T04"],
        "positive": {
            "permissions": [
                "android.permission.RECEIVE_BOOT_COMPLETED",
                "android.permission.FOREGROUND_SERVICE",
            ],
            "receivers": [
                {"name": ".BootReceiver", "action": "android.intent.action.BOOT_COMPLETED"}
            ],
            "services": [{"name": ".FgService"}],
            "extra_classes": [
                {
                    "name": "Lcom/example/corefixture/FgService;",
                    "super": "Landroid/app/Service;",
                    "methods": [
                        ("onCreate", "()V",
                         [call("Landroid/app/Service;->startForeground(ILandroid/app/Notification;)V", args=2)]),
                    ],
                },
                {
                    "name": "Lcom/example/corefixture/BootReceiver;",
                    "super": "Landroid/content/BroadcastReceiver;",
                    "methods": [
                        ("onReceive",
                         "(Landroid/content/Context;Landroid/content/Intent;)V",
                         [string("android.intent.action.BOOT_COMPLETED")]),
                    ],
                },
            ],
        },
        # startForeground in a library-prefixed class is never app evidence.
        "negative": {
            "permissions": ["android.permission.FOREGROUND_SERVICE"],
            "services": [{"name": "androidx.core.FgHelper"}],
            "extra_classes": [
                {
                    "name": "Landroidx/core/FgHelper;",
                    "super": "Landroid/app/Service;",
                    "methods": [
                        ("onCreate", "()V",
                         [call("Landroid/app/Service;->startForeground(ILandroid/app/Notification;)V", args=2)]),
                    ],
                }
            ],
        },
    },
}


def _component_xml(kind: str, entry: dict[str, Any]) -> str:
    name = entry["name"]
    extra = ""
    if entry.get("permission"):
        extra += f'\n      android:permission="{entry["permission"]}"'
    inner = ""
    if entry.get("action"):
        inner = (
            "\n      <intent-filter>"
            f'\n        <action android:name="{entry["action"]}"/>'
            "\n      </intent-filter>"
        )
    return (
        f'    <{kind} android:name="{name}" android:exported="true"{extra}>'
        f"{inner}\n    </{kind}>"
    )


def manifest(**spec: Any) -> str:
    permissions = "".join(
        f'  <uses-permission android:name="{name}"/>\n'
        for name in spec.get("permissions") or ()
    )
    components = "".join(
        [_component_xml("service", entry) for entry in spec.get("services") or ()]
        + [_component_xml("receiver", entry) for entry in spec.get("receivers") or ()]
    )
    if components:
        components += "\n"
    return MANIFEST.format(
        package=PACKAGE, permissions=permissions, components=components
    )


def dex(spec: dict[str, Any]) -> bytes:
    builder = DexBuilder("MainActivity.java")
    activity = builder.add_class(ACTIVITY, "Landroid/app/Activity;")
    for name, proto, access, code in ACTIVITY_METHODS:
        activity.add_method(name, proto, access, code)
    body = list(spec.get("code") or [])
    if not body or not str(body[-1][0]).startswith("return"):
        body.append(("return-void",))
    activity.add_method("onCreate", "(Landroid/os/Bundle;)V", ACC_PUBLIC, body)
    for extra in spec.get("extra_classes") or ():
        klass = builder.add_class(
            extra["name"], extra.get("super", "Ljava/lang/Object;")
        )
        methods = list(extra.get("methods") or ())
        if not any(method[0] == "<init>" for method in methods):
            methods.insert(
                0,
                (
                    "<init>",
                    "()V",
                    [
                        ("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"),
                        ("return-void",),
                    ],
                ),
            )
        for name, proto, code in methods:
            body = list(code)
            if not body or not str(body[-1][0]).startswith("return"):
                body.append(("return-void",))
            klass.add_method(name, proto, ACC_PUBLIC, body)
    return builder.build()


def write_apk(path: Path, spec: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("classes.dex", dex(spec))
        archive.writestr("AndroidManifest.xml", manifest(**spec))
    return path


def build(tmp: Path, capability: str) -> dict[str, Any]:
    """Build both APKs of one capability; returns paths plus expectations."""
    entry = CAPABILITIES[capability]
    directory = tmp / capability
    return {
        "feature": entry["feature"],
        "techniques": entry["techniques"],
        "positive": write_apk(directory / "positive.apk", entry["positive"]),
        "negative": write_apk(directory / "negative.apk", entry["negative"]),
    }
