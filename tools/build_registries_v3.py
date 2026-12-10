#!/usr/bin/env python3
"""Generate the small v3 API/feature registries (single source of truth).

Run from anywhere::

    python tools/build_registries_v3.py            # write both copies
    python tools/build_registries_v3.py --check    # verify they are current

The script owns the data.  ``registries/*_v3.json`` and the packaged mirror
``apkscan/apkscan/registries/*_v3.json`` are *generated*; never hand-edit the
JSON, edit this file and re-run it.

Consistency is asserted before anything is written (and the two copies must be
byte-identical):

* every API id referenced by a feature exists, and every declared API id is
  referenced by at least one technique (no dangling ids, no unused ids);
* every provider sink is covered by at least one provider technique operation,
  and every declared resource is used;
* every technique can reach ``detected`` from a primary/supporting API, a
  required indicator, or a provider-access clause (never from a generic API);
* no technique lists an API in the ``generic`` tier;
* every indicator set is referenced and every referenced set exists;
* every URI field/authority points at a declared resource.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "apkscan" / "apkscan" / "registries"
ROOT_REGISTRIES = ROOT / "registries"
API_NAME = "api_registry_v3.json"
FEATURE_NAME = "feature_registry_v3.json"
DESTINATIONS_NAME = "intent_destinations.json"

TIERS = ("primary", "supporting", "contextual", "generic")
OPERATIONS = ("read", "write", "delete", "open", "observe")

# ---------------------------------------------------------------------------
# API signatures
# ---------------------------------------------------------------------------
#: ``key`` is the symbolic name features use; it is replaced by ``API0000NN``
#: in the generated JSON.  Ids are assigned in sorted key order so they stay
#: stable when the list is edited.
API_SPECS: list[tuple[str, dict[str, Any]]] = []


def _add(spec: tuple[str, dict[str, Any]]) -> None:
    API_SPECS.append(spec)


def method(key: str, class_descriptor: str, name: str, *, mode: str = "all_overloads") -> None:
    _add(
        (
            key,
            {
                "class_descriptor": class_descriptor,
                "method_name": name,
                "member_type": "method",
                "match_type": (
                    "constructor_invocation" if name == "<init>" else "method_invocation"
                ),
                "match_mode": mode,
                "api_source": "android_sdk",
            },
        )
    )


def field(key: str, class_descriptor: str, name: str) -> None:
    _add(
        (
            key,
            {
                "class_descriptor": class_descriptor,
                "field_name": name,
                "member_type": "field",
                "match_type": "field_read",
                "match_mode": "all_overloads",
                "api_source": "android_sdk",
            },
        )
    )


def callback(key: str, class_descriptor: str, name: str) -> None:
    _add(
        (
            key,
            {
                "class_descriptor": class_descriptor,
                "callback_name": name,
                "member_type": "callback",
                "match_type": "callback_override",
                "match_mode": "all_overloads",
                "api_source": "android_sdk",
            },
        )
    )


# -- incoming SMS -----------------------------------------------------------
method("sms.createFromPdu", "Landroid/telephony/SmsMessage;", "createFromPdu")
method(
    "sms.getMessagesFromIntent",
    "Landroid/provider/Telephony$Sms$Intents;",
    "getMessagesFromIntent",
)
# -- incoming SMS content (sender / body / time) ----------------------------
# Supporting tier only: a content getter on a message object is not evidence
# that the app receives SMS (the object can come from any path).
method("sms.getMessageBody", "Landroid/telephony/SmsMessage;", "getMessageBody")
method("sms.getDisplayMessageBody", "Landroid/telephony/SmsMessage;", "getDisplayMessageBody")
method("sms.getOriginatingAddress", "Landroid/telephony/SmsMessage;", "getOriginatingAddress")
method(
    "sms.getDisplayOriginatingAddress",
    "Landroid/telephony/SmsMessage;",
    "getDisplayOriginatingAddress",
)
method("sms.getEmailBody", "Landroid/telephony/SmsMessage;", "getEmailBody")
method("sms.getEmailFrom", "Landroid/telephony/SmsMessage;", "getEmailFrom")
method("sms.getTimestampMillis", "Landroid/telephony/SmsMessage;", "getTimestampMillis")
method("sms.getPdu", "Landroid/telephony/SmsMessage;", "getPdu")
method("sms.getUserData", "Landroid/telephony/SmsMessage;", "getUserData")
method("sms.getServiceCenterAddress", "Landroid/telephony/SmsMessage;", "getServiceCenterAddress")

# -- sending SMS ------------------------------------------------------------
method("sms.sendTextMessage", "Landroid/telephony/SmsManager;", "sendTextMessage")
method("sms.sendMultipartTextMessage", "Landroid/telephony/SmsManager;", "sendMultipartTextMessage")
method("sms.sendDataMessage", "Landroid/telephony/SmsManager;", "sendDataMessage")
method(
    "sms.sendTextMessageWithoutPersisting",
    "Landroid/telephony/SmsManager;",
    "sendTextMessageWithoutPersisting",
)

# -- SIM state --------------------------------------------------------------
method("telephony.getSimState", "Landroid/telephony/TelephonyManager;", "getSimState")
method("telephony.hasIccCard", "Landroid/telephony/TelephonyManager;", "hasIccCard")

# -- network operator -------------------------------------------------------
method("telephony.getNetworkOperator", "Landroid/telephony/TelephonyManager;", "getNetworkOperator")
method(
    "telephony.getNetworkOperatorName",
    "Landroid/telephony/TelephonyManager;",
    "getNetworkOperatorName",
)
method("telephony.serviceState.operatorNumeric", "Landroid/telephony/ServiceState;", "getOperatorNumeric")
method(
    "telephony.serviceState.operatorAlphaLong",
    "Landroid/telephony/ServiceState;",
    "getOperatorAlphaLong",
)

# -- SIM operator -----------------------------------------------------------
method("telephony.getSimOperator", "Landroid/telephony/TelephonyManager;", "getSimOperator")
method("telephony.getSimOperatorName", "Landroid/telephony/TelephonyManager;", "getSimOperatorName")
method("subscription.carrierName", "Landroid/telephony/SubscriptionInfo;", "getCarrierName")
method("subscription.mcc", "Landroid/telephony/SubscriptionInfo;", "getMccString")
method("subscription.mnc", "Landroid/telephony/SubscriptionInfo;", "getMncString")

# -- phone number -----------------------------------------------------------
method("telephony.getLine1Number", "Landroid/telephony/TelephonyManager;", "getLine1Number")
method("subscription.number", "Landroid/telephony/SubscriptionInfo;", "getNumber")
method("subscriptionManager.phoneNumber", "Landroid/telephony/SubscriptionManager;", "getPhoneNumber")
method("telecom.getLine1Number", "Landroid/telecom/TelecomManager;", "getLine1Number")

# -- identifiers ------------------------------------------------------------
method("telephony.getImei", "Landroid/telephony/TelephonyManager;", "getImei")
method("telephony.getDeviceId", "Landroid/telephony/TelephonyManager;", "getDeviceId")
method("telephony.getMeid", "Landroid/telephony/TelephonyManager;", "getMeid")
method("telephony.getSimSerialNumber", "Landroid/telephony/TelephonyManager;", "getSimSerialNumber")
method("subscription.iccId", "Landroid/telephony/SubscriptionInfo;", "getIccId")

# -- notification listener --------------------------------------------------
method(
    "notification.getActiveNotifications",
    "Landroid/service/notification/NotificationListenerService;",
    "getActiveNotifications",
)
callback(
    "notification.onNotificationPosted",
    "Landroid/service/notification/NotificationListenerService;",
    "onNotificationPosted",
)
callback(
    "notification.onNotificationRemoved",
    "Landroid/service/notification/NotificationListenerService;",
    "onNotificationRemoved",
)
method("statusbar.getNotification", "Landroid/service/notification/StatusBarNotification;", "getNotification")
method("statusbar.getPackageName", "Landroid/service/notification/StatusBarNotification;", "getPackageName")
field("notification.extras", "Landroid/app/Notification;", "extras")

# -- intents (supporting actions for the Intent-access technique) -----------
method("context.startActivity", "Landroid/content/Context;", "startActivity")
method("activity.startActivity", "Landroid/app/Activity;", "startActivity")

# -- call control -----------------------------------------------------------
method("telecom.placeCall", "Landroid/telecom/TelecomManager;", "placeCall")
method("telephony.sendUssdRequest", "Landroid/telephony/TelephonyManager;", "sendUssdRequest")
method("telecom.acceptRingingCall", "Landroid/telecom/TelecomManager;", "acceptRingingCall")
method("telecom.endCall", "Landroid/telecom/TelecomManager;", "endCall")
method("call.answer", "Landroid/telecom/Call;", "answer")
method("call.disconnect", "Landroid/telecom/Call;", "disconnect")
method("call.reject", "Landroid/telecom/Call;", "reject")
callback("incall.onCallAdded", "Landroid/telecom/InCallService;", "onCallAdded")

# -- foreground persistence -------------------------------------------------
method("service.startForeground", "Landroid/app/Service;", "startForeground")
method("context.startForegroundService", "Landroid/content/Context;", "startForegroundService")
method("activity.startForegroundService", "Landroid/app/Activity;", "startForegroundService")

# ---------------------------------------------------------------------------
# Provider sinks
# ---------------------------------------------------------------------------
SINK_SPECS: list[tuple[str, dict[str, Any]]] = []


def sink(
    key: str,
    class_descriptor: str,
    name: str,
    operation: str,
    *,
    index: int,
    kind: str = "uri",
    mode: str = "all_overloads",
) -> None:
    SINK_SPECS.append(
        (
            key,
            {
                "class_descriptor": class_descriptor,
                "method_name": name,
                "member_type": "method",
                "match_type": (
                    "constructor_invocation" if name == "<init>" else "method_invocation"
                ),
                "match_mode": mode,
                "uri_arg": {"index": index, "kind": kind},
                "operation": operation,
                "api_source": "android_sdk",
            },
        )
    )


RESOLVER = "Landroid/content/ContentResolver;"
CLIENT = "Landroid/content/ContentProviderClient;"

sink("cr.query", RESOLVER, "query", "read", index=0)
sink("cr.insert", RESOLVER, "insert", "write", index=0)
sink("cr.bulkInsert", RESOLVER, "bulkInsert", "write", index=0)
sink("cr.update", RESOLVER, "update", "write", index=0)
sink("cr.delete", RESOLVER, "delete", "delete", index=0)
sink("cr.openInputStream", RESOLVER, "openInputStream", "read", index=0)
sink("cr.openOutputStream", RESOLVER, "openOutputStream", "write", index=0)
sink("cr.openFileDescriptor", RESOLVER, "openFileDescriptor", "open", index=0)
sink("cr.openAssetFileDescriptor", RESOLVER, "openAssetFileDescriptor", "open", index=0)
sink("cr.registerContentObserver", RESOLVER, "registerContentObserver", "observe", index=0)
sink("cr.acquireContentProviderClient.uri", RESOLVER, "acquireContentProviderClient", "open", index=0)
sink(
    "cr.acquireContentProviderClient.authority",
    RESOLVER,
    "acquireContentProviderClient",
    "open",
    index=0,
    kind="authority",
)
sink("cr.applyBatch", RESOLVER, "applyBatch", "write", index=0, kind="authority")

sink(
    "operation.newInsert",
    "Landroid/content/ContentProviderOperation;",
    "newInsert",
    "write",
    index=0,
)
sink(
    "operation.newUpdate",
    "Landroid/content/ContentProviderOperation;",
    "newUpdate",
    "write",
    index=0,
)
sink(
    "operation.newDelete",
    "Landroid/content/ContentProviderOperation;",
    "newDelete",
    "delete",
    index=0,
)
sink(
    "operation.newAssertQuery",
    "Landroid/content/ContentProviderOperation;",
    "newAssertQuery",
    "read",
    index=0,
)

sink("activity.managedQuery", "Landroid/app/Activity;", "managedQuery", "read", index=0)

ASYNC = "Landroid/content/AsyncQueryHandler;"
sink("async.startQuery", ASYNC, "startQuery", "read", index=2)
sink("async.startInsert", ASYNC, "startInsert", "write", index=2)
sink("async.startUpdate", ASYNC, "startUpdate", "write", index=2)
sink("async.startDelete", ASYNC, "startDelete", "delete", index=2)

sink(
    "loader.cursor.<init>",
    "Landroid/content/CursorLoader;",
    "<init>",
    "read",
    index=1,
)
sink(
    "androidx.loader.cursor.<init>",
    "Landroidx/loader/content/CursorLoader;",
    "<init>",
    "read",
    index=1,
)

sink("client.query", CLIENT, "query", "read", index=0)
sink("client.insert", CLIENT, "insert", "write", index=0)
sink("client.update", CLIENT, "update", "write", index=0)
sink("client.delete", CLIENT, "delete", "delete", index=0)
sink("client.bulkInsert", CLIENT, "bulkInsert", "write", index=0)

# ---------------------------------------------------------------------------
# Intent sinks
# ---------------------------------------------------------------------------
#: ``intent_arg`` is the explicit-argument index of the Intent (the receiver is
#: already dropped), ``kind`` is what the call starts.
INTENT_SINK_SPECS: list[tuple[str, dict[str, Any]]] = []


def intent_sink(
    key: str,
    class_descriptor: str,
    name: str,
    kind: str,
    *,
    index: int = 0,
    mode: str = "all_overloads",
) -> None:
    INTENT_SINK_SPECS.append(
        (
            key,
            {
                "class_descriptor": class_descriptor,
                "method_name": name,
                "member_type": "method",
                "match_type": (
                    "constructor_invocation" if name == "<init>" else "method_invocation"
                ),
                "match_mode": mode,
                "intent_arg": {"index": index},
                "kind": kind,
                "api_source": "android_sdk",
            },
        )
    )


CONTEXT = "Landroid/content/Context;"
ACTIVITY = "Landroid/app/Activity;"
FRAGMENT = "Landroidx/fragment/app/Fragment;"
PENDING = "Landroid/app/PendingIntent;"

for _owner in (CONTEXT, ACTIVITY):
    _tag = "context" if _owner == CONTEXT else "activity"
    intent_sink(f"{_tag}.startActivity", _owner, "startActivity", "activity")
    intent_sink(f"{_tag}.startActivities", _owner, "startActivities", "activity")
    intent_sink(
        f"{_tag}.startActivityForResult", _owner, "startActivityForResult", "activity"
    )
    intent_sink(
        f"{_tag}.startActivityIfNeeded", _owner, "startActivityIfNeeded", "activity"
    )
    intent_sink(f"{_tag}.startService", _owner, "startService", "service")
    intent_sink(
        f"{_tag}.startForegroundService", _owner, "startForegroundService", "service"
    )
    intent_sink(f"{_tag}.bindService", _owner, "bindService", "service")
    intent_sink(f"{_tag}.sendBroadcast", _owner, "sendBroadcast", "broadcast")
    intent_sink(
        f"{_tag}.sendOrderedBroadcast", _owner, "sendOrderedBroadcast", "broadcast"
    )
    intent_sink(
        f"{_tag}.sendStickyBroadcast", _owner, "sendStickyBroadcast", "broadcast"
    )

intent_sink("fragment.startActivity", FRAGMENT, "startActivity", "activity")
intent_sink(
    "fragment.startActivityForResult", FRAGMENT, "startActivityForResult", "activity"
)

# PendingIntent.getActivity(Context, int, Intent, int): the Intent is argument 2.
intent_sink("pending.getActivity", PENDING, "getActivity", "activity", index=2)
intent_sink("pending.getService", PENDING, "getService", "service", index=2)
intent_sink("pending.getForegroundService", PENDING, "getForegroundService", "service", index=2)
intent_sink("pending.getBroadcast", PENDING, "getBroadcast", "broadcast", index=2)

# ---------------------------------------------------------------------------
# URI resources
# ---------------------------------------------------------------------------
#: authority -> resource id.  ``other`` means "a real provider this registry
#: deliberately does not model" (MediaStore, Settings, Calendar, Browser,
#: downloads); any authority absent from this table also resolves to ``other``.
AUTHORITIES: dict[str, str] = {
    "com.android.contacts": "contacts",
    "contacts": "contacts",
    "icc": "contacts",
    "call_log": "call_log",
    "sms": "sms",
    "mms": "sms",
    "mms-sms": "sms",
    "media": "other",
    "settings": "other",
    "com.android.calendar": "other",
    "calendar": "other",
    "browser": "other",
    "com.android.browser": "other",
    "downloads": "other",
    "com.android.providers.downloads": "other",
}

URI_RESOURCES: dict[str, str] = {
    "contacts": "Contact data (ContactsContract / legacy Contacts / SIM ADN)",
    "call_log": "Call log",
    "sms": "SMS/MMS database (Telephony provider)",
}

#: Static ``Uri`` fields -> provider authority.  Only fields whose value is a
#: real content authority are listed; ``other`` entries exist so that a common
#: MediaStore/Settings/Calendar query resolves to "other" instead of being
#: misreported as an unresolved provider access.
URI_FIELDS: list[tuple[str, str, str]] = [
    # ContactsContract
    ("Landroid/provider/ContactsContract$Contacts;", "CONTENT_URI", "com.android.contacts"),
    ("Landroid/provider/ContactsContract$Contacts;", "CONTENT_FILTER_URI", "com.android.contacts"),
    ("Landroid/provider/ContactsContract$Contacts;", "CONTENT_VCARD_URI", "com.android.contacts"),
    ("Landroid/provider/ContactsContract$Contacts;", "CONTENT_LOOKUP_URI", "com.android.contacts"),
    ("Landroid/provider/ContactsContract$Data;", "CONTENT_URI", "com.android.contacts"),
    ("Landroid/provider/ContactsContract$RawContacts;", "CONTENT_URI", "com.android.contacts"),
    (
        "Landroid/provider/ContactsContract$CommonDataKinds$Phone;",
        "CONTENT_URI",
        "com.android.contacts",
    ),
    (
        "Landroid/provider/ContactsContract$CommonDataKinds$Email;",
        "CONTENT_URI",
        "com.android.contacts",
    ),
    (
        "Landroid/provider/ContactsContract$CommonDataKinds$StructuredPostal;",
        "CONTENT_URI",
        "com.android.contacts",
    ),
    ("Landroid/provider/ContactsContract$Profile;", "CONTENT_URI", "com.android.contacts"),
    ("Landroid/provider/Contacts$People;", "CONTENT_URI", "contacts"),
    # Call log
    ("Landroid/provider/CallLog$Calls;", "CONTENT_URI", "call_log"),
    ("Landroid/provider/CallLog$Calls;", "CONTENT_FILTER_URI", "call_log"),
    # SMS / MMS
    ("Landroid/provider/Telephony$Sms;", "CONTENT_URI", "sms"),
    ("Landroid/provider/Telephony$Sms$Inbox;", "CONTENT_URI", "sms"),
    ("Landroid/provider/Telephony$Sms$Sent;", "CONTENT_URI", "sms"),
    ("Landroid/provider/Telephony$Sms$Draft;", "CONTENT_URI", "sms"),
    ("Landroid/provider/Telephony$Sms$Outbox;", "CONTENT_URI", "sms"),
    ("Landroid/provider/Telephony$Sms$Conversations;", "CONTENT_URI", "sms"),
    ("Landroid/provider/Telephony$Mms;", "CONTENT_URI", "mms"),
    ("Landroid/provider/Telephony$Mms$Inbox;", "CONTENT_URI", "mms"),
    ("Landroid/provider/Telephony$Mms$Sent;", "CONTENT_URI", "mms"),
    ("Landroid/provider/Telephony$MmsSms;", "CONTENT_URI", "mms-sms"),
    ("Landroid/provider/Telephony$Threads;", "CONTENT_URI", "mms-sms"),
    # Known providers this registry does not model: resolve to "other".
    ("Landroid/provider/MediaStore$Images$Media;", "EXTERNAL_CONTENT_URI", "media"),
    ("Landroid/provider/MediaStore$Images$Media;", "INTERNAL_CONTENT_URI", "media"),
    ("Landroid/provider/MediaStore$Video$Media;", "EXTERNAL_CONTENT_URI", "media"),
    ("Landroid/provider/MediaStore$Audio$Media;", "EXTERNAL_CONTENT_URI", "media"),
    ("Landroid/provider/Settings$System;", "CONTENT_URI", "settings"),
    ("Landroid/provider/Settings$Secure;", "CONTENT_URI", "settings"),
    ("Landroid/provider/Settings$Global;", "CONTENT_URI", "settings"),
    ("Landroid/provider/CalendarContract$Events;", "CONTENT_URI", "com.android.calendar"),
    ("Landroid/provider/Browser;", "BOOKMARKS_URI", "browser"),
]

# ---------------------------------------------------------------------------
# Indicators
# ---------------------------------------------------------------------------
INDICATOR_SETS: dict[str, dict[str, Any]] = {
    # SMS composition: an sms:/smsto: URI plus an explicit SENDTO action.
    "IND_SMS_COMPOSE_URI": {"type": "uri_scheme", "values": ["smsto:", "sms:"]},
    "IND_ACTION_SENDTO": {"type": "intent_action", "values": ["android.intent.action.SENDTO"]},
    # Intent access: implicit intents to sensitive system-management screens.
    # MY INTERPRETATION (documented as an assumption): "intent access" means
    # launching a sensitive system action through an intent action string,
    # together with a Context/Activity.startActivity call.
    "IND_SENSITIVE_SETTINGS_ACTIONS": {
        "type": "intent_action",
        "values": [
            "android.settings.ACCESSIBILITY_SETTINGS",
            "android.settings.ACCESSIBILITY_DETAILS_SETTINGS",
            "android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS",
            "android.settings.ACTION_NOTIFICATION_LISTENER_DETAIL_SETTINGS",
            "android.settings.action.MANAGE_OVERLAY_PERMISSION",
            "android.app.action.ADD_DEVICE_ADMIN",
            "android.settings.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
            "android.settings.MANAGE_APP_ALL_FILES_ACCESS_PERMISSION",
            "android.settings.MANAGE_ALL_FILES_ACCESS_PERMISSION",
            "android.settings.USAGE_ACCESS_SETTINGS",
            "android.settings.APPLICATION_DETAILS_SETTINGS",
            "android.settings.MANAGE_UNKNOWN_APP_SOURCES",
            "android.intent.action.INSTALL_PACKAGE",
            "android.intent.action.UNINSTALL_PACKAGE",
        ],
    },
    # USSD/MMI forwarding codes (*21* etc.).
    "IND_USSD_FORWARDING": {
        "type": "uri_scheme",
        "values": ["tel:*21*", "tel:*61*", "tel:*62*", "tel:*67*", "tel:*002*"],
    },
}

# ---------------------------------------------------------------------------
# Intent destinations
# ---------------------------------------------------------------------------
#: action -> (label, destination scope).  ``scope`` is one of ``system_capability``
#: (camera, dialer, messaging, browser), ``system_settings`` (a settings or
#: installer screen) or ``external_app`` (a named package).  Unknown actions
#: are reported with their raw value and the ``unknown`` scope.
#: The fixed intent-type vocabulary, in report order.  ``internal`` (targets the
#: app itself), ``unresolved`` (the Intent could not be followed) and
#: ``launch_other_app`` / ``other_implicit`` are structural: they have no table
#: row, they are decided by the resolved destination.
INTENT_TYPE_NAMES: list[str] = [
    "launch_other_app",
    "camera",
    "dialer_call",
    "messaging",
    "browser_url",
    "maps_geo",
    "contacts_picker",
    "media_picker",
    "share",
    "market_install",
    "system_settings",
    "device_admin",
    "overlay_permission",
    "accessibility_settings",
    "notification_listener_settings",
    "battery_optimization",
    "other_implicit",
    "internal",
    "unresolved",
]

#: action -> (label, destination scope, intent type).  ``scope`` is one of
#: ``system_capability`` (camera, dialer, messaging, browser), ``system_settings``
#: (a settings or installer screen) or ``external_app`` (a named package).
#: Unknown actions are reported with their raw value and the ``unknown`` scope.
INTENT_ACTIONS: dict[str, tuple[str, str, str]] = {
    "android.settings.ACCESSIBILITY_SETTINGS": (
        "System settings: accessibility",
        "system_settings",
        "accessibility_settings",
    ),
    "android.settings.ACCESSIBILITY_DETAILS_SETTINGS": (
        "System settings: accessibility details",
        "system_settings",
        "accessibility_settings",
    ),
    "android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS": (
        "System settings: notification access",
        "system_settings",
        "notification_listener_settings",
    ),
    "android.settings.ACTION_NOTIFICATION_LISTENER_DETAIL_SETTINGS": (
        "System settings: notification access details",
        "system_settings",
        "notification_listener_settings",
    ),
    "android.settings.action.MANAGE_OVERLAY_PERMISSION": (
        "System settings: display over other apps",
        "system_settings",
        "overlay_permission",
    ),
    "android.app.action.ADD_DEVICE_ADMIN": (
        "System settings: device admin",
        "system_settings",
        "device_admin",
    ),
    "android.settings.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": (
        "System settings: battery optimisation",
        "system_settings",
        "battery_optimization",
    ),
    "android.settings.MANAGE_APP_ALL_FILES_ACCESS_PERMISSION": (
        "System settings: all files access",
        "system_settings",
        "system_settings",
    ),
    "android.settings.MANAGE_ALL_FILES_ACCESS_PERMISSION": (
        "System settings: all files access",
        "system_settings",
        "system_settings",
    ),
    "android.settings.USAGE_ACCESS_SETTINGS": (
        "System settings: usage access",
        "system_settings",
        "system_settings",
    ),
    "android.settings.APPLICATION_DETAILS_SETTINGS": (
        "System settings: app details",
        "system_settings",
        "system_settings",
    ),
    "android.settings.MANAGE_UNKNOWN_APP_SOURCES": (
        "System settings: install unknown apps",
        "system_settings",
        "system_settings",
    ),
    "android.intent.action.INSTALL_PACKAGE": ("Installer", "system_settings", "market_install"),
    "android.intent.action.UNINSTALL_PACKAGE": ("Uninstaller", "system_settings", "system_settings"),
    "android.media.action.IMAGE_CAPTURE": (
        "Camera app (image capture)",
        "system_capability",
        "camera",
    ),
    "android.media.action.VIDEO_CAPTURE": (
        "Camera app (video capture)",
        "system_capability",
        "camera",
    ),
    "android.media.action.STILL_IMAGE_CAMERA": ("Camera app", "system_capability", "camera"),
    "android.intent.action.DIAL": ("Dialer", "system_capability", "dialer_call"),
    "android.intent.action.CALL": ("Dialer", "system_capability", "dialer_call"),
    "android.intent.action.SENDTO": ("Messaging", "system_capability", "messaging"),
    "android.intent.action.SEND": ("Share sheet", "system_capability", "share"),
    "android.intent.action.SEND_MULTIPLE": ("Share sheet", "system_capability", "share"),
    "android.intent.action.PICK": ("System picker", "system_capability", "contacts_picker"),
    "android.intent.action.GET_CONTENT": ("System picker", "system_capability", "media_picker"),
    "android.intent.action.OPEN_DOCUMENT": ("System picker", "system_capability", "media_picker"),
}

#: action prefix -> (label, scope, intent type), for actions the table misses.
INTENT_ACTION_PREFIXES: list[tuple[str, str, str, str]] = [
    ("android.settings.", "System settings", "system_settings", "system_settings"),
]

#: Uri data prefix -> (label, scope, intent type).  A ``VIEW`` intent is a
#: browser only when its data is an http(s) Uri, and a messaging intent only for
#: sms/smsto/mailto.
INTENT_DATA_RULES: list[tuple[str, str, str, str]] = [
    ("https://", "Browser", "system_capability", "browser_url"),
    ("http://", "Browser", "system_capability", "browser_url"),
    ("tel:", "Dialer", "system_capability", "dialer_call"),
    ("smsto:", "Messaging", "system_capability", "messaging"),
    ("sms:", "Messaging", "system_capability", "messaging"),
    ("mms:", "Messaging", "system_capability", "messaging"),
    ("mailto:", "Messaging", "system_capability", "messaging"),
    ("market://", "Play Store", "system_capability", "market_install"),
    ("geo:", "Maps", "system_capability", "maps_geo"),
    ("content://com.android.contacts", "Contacts", "system_capability", "contacts_picker"),
    ("content://media", "Media picker", "system_capability", "media_picker"),
]

#: package -> display name.  Unknown packages are still reported with their raw
#: package name; this table only gives a nicer label.
INTENT_PACKAGES: dict[str, str] = {
    "com.whatsapp": "WhatsApp",
    "com.whatsapp.w4b": "WhatsApp Business",
    "com.google.android.gm": "Gmail",
    "org.telegram.messenger": "Telegram",
    "com.android.chrome": "Chrome",
    "com.google.android.apps.maps": "Google Maps",
    "com.android.vending": "Play Store",
    "com.google.android.youtube": "YouTube",
    "com.facebook.katana": "Facebook",
    "com.instagram.android": "Instagram",
    "com.android.settings": "Settings",
    "com.google.android.dialer": "Phone",
    "com.google.android.apps.messaging": "Messages",
    "com.android.camera": "Camera",
    "com.google.android.apps.photos": "Photos",
    "com.microsoft.office.outlook": "Outlook",
}

#: Framework string constants a compiled app reads with ``sget-object``.
INTENT_CONSTANTS: dict[str, str] = {
    "Landroid/content/Intent;->ACTION_VIEW:Ljava/lang/String;": "android.intent.action.VIEW",
    "Landroid/content/Intent;->ACTION_SEND:Ljava/lang/String;": "android.intent.action.SEND",
    "Landroid/content/Intent;->ACTION_SENDTO:Ljava/lang/String;": "android.intent.action.SENDTO",
    "Landroid/content/Intent;->ACTION_DIAL:Ljava/lang/String;": "android.intent.action.DIAL",
    "Landroid/content/Intent;->ACTION_CALL:Ljava/lang/String;": "android.intent.action.CALL",
    "Landroid/content/Intent;->ACTION_PICK:Ljava/lang/String;": "android.intent.action.PICK",
    "Landroid/content/Intent;->ACTION_MAIN:Ljava/lang/String;": "android.intent.action.MAIN",
    "Landroid/content/Intent;->ACTION_CHOOSER:Ljava/lang/String;": "android.intent.action.CHOOSER",
    "Landroid/content/Intent;->ACTION_GET_CONTENT:Ljava/lang/String;": "android.intent.action.GET_CONTENT",
    "Landroid/provider/MediaStore;->ACTION_IMAGE_CAPTURE:Ljava/lang/String;": "android.media.action.IMAGE_CAPTURE",
    "Landroid/provider/MediaStore;->ACTION_VIDEO_CAPTURE:Ljava/lang/String;": "android.media.action.VIDEO_CAPTURE",
    "Landroid/provider/MediaStore;->ACTION_STILL_IMAGE_CAMERA:Ljava/lang/String;": "android.media.action.STILL_IMAGE_CAMERA",
    "Landroid/provider/Settings;->ACTION_ACCESSIBILITY_SETTINGS:Ljava/lang/String;": "android.settings.ACCESSIBILITY_SETTINGS",
    "Landroid/provider/Settings;->ACTION_SETTINGS:Ljava/lang/String;": "android.settings.SETTINGS",
    "Landroid/provider/Settings;->ACTION_MANAGE_OVERLAY_PERMISSION:Ljava/lang/String;": "android.settings.action.MANAGE_OVERLAY_PERMISSION",
    "Landroid/provider/Settings;->ACTION_USAGE_ACCESS_SETTINGS:Ljava/lang/String;": "android.settings.USAGE_ACCESS_SETTINGS",
    "Landroid/provider/Settings;->ACTION_MANAGE_UNKNOWN_APP_SOURCES:Ljava/lang/String;": "android.settings.MANAGE_UNKNOWN_APP_SOURCES",
    "Landroid/provider/Settings;->ACTION_APPLICATION_DETAILS_SETTINGS:Ljava/lang/String;": "android.settings.APPLICATION_DETAILS_SETTINGS",
    "Landroid/provider/Settings;->ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS:Ljava/lang/String;": "android.settings.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
    "Landroid/provider/Settings;->ACTION_NOTIFICATION_LISTENER_SETTINGS:Ljava/lang/String;": "android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS",
}

# ---------------------------------------------------------------------------
# Features
# ---------------------------------------------------------------------------
PERM = "android.permission."


def evidence_permission(*names: str, strength: str = "corroborating") -> dict[str, Any]:
    return {"kind": "permission", "any_of": [PERM + name if "." not in name else name for name in names], "strength": strength}


def evidence_component(
    component_type: str,
    *,
    action: str = "",
    permission: str = "",
    strength: str = "required",
) -> dict[str, Any]:
    entry: dict[str, Any] = {"kind": "component", "component_type": component_type, "strength": strength}
    if action:
        entry["intent_filter_action"] = action
    if permission:
        entry["permission"] = permission
    return entry


def technique(
    technique_id: str,
    name: str,
    severity: str,
    *,
    primary: tuple[str, ...] = (),
    supporting: tuple[str, ...] = (),
    indicators: tuple[dict[str, Any], ...] = (),
    rule: dict[str, Any],
    manifest: tuple[dict[str, Any], ...] = (),
    layer: str = "api",
    field_roles: dict[str, str] | None = None,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "technique_id": technique_id,
        "technique_name": name,
        "severity": severity,
        "apis": {
            "primary": list(primary),
            "supporting": list(supporting),
            "contextual": [],
            "generic": [],
        },
        "evidence_rule": rule,
    }
    if indicators:
        data["indicators"] = list(indicators)
    if manifest:
        data["manifest_evidence"] = list(manifest)
    if layer != "api":
        data["detection_layer"] = layer
    if field_roles:
        # API key -> what the getter exposes ("sender", "body", ...).  The
        # build step replaces the keys with API ids; the engine uses this only
        # for the report's "Fields read" summary, never for a status.
        data["field_roles"] = dict(field_roles)
    return data


def provider_clause(resource: str, operations: list[str], *, min: int = 1) -> dict[str, Any]:
    return {
        "src": "provider_access",
        "resource": resource,
        "operations": operations,
        "min": min,
        "resolution": ["resolved", "partial"],
    }


SMS_RECEIVED = "android.provider.Telephony.SMS_RECEIVED"
BOOT_COMPLETED = "android.intent.action.BOOT_COMPLETED"

FEATURES: list[dict[str, Any]] = [
    {
        "feature_id": "F01",
        "feature_name": "Read incoming SMS",
        "category": "sms",
        "severity": "high",
        "techniques": [
            technique(
                "F01_T01",
                "Receive incoming SMS (broadcast)",
                "high",
                primary=("sms.createFromPdu", "sms.getMessagesFromIntent"),
                indicators=(
                    {"type": "intent_action", "value": SMS_RECEIVED, "strength": "strong"},
                ),
                rule={
                    "any_of": [
                        {"src": "apis.primary", "min": 1},
                        {"src": "indicators", "types": ["intent_action"], "min": 1},
                    ]
                },
                manifest=(
                    evidence_permission("RECEIVE_SMS", "READ_SMS"),
                    evidence_component("receiver", action=SMS_RECEIVED, strength="corroborating"),
                ),
            ),
            technique(
                "F01_T02",
                "Extract incoming SMS content (sender / body / time)",
                "high",
                primary=("sms.createFromPdu", "sms.getMessagesFromIntent"),
                supporting=(
                    "sms.getMessageBody",
                    "sms.getDisplayMessageBody",
                    "sms.getOriginatingAddress",
                    "sms.getDisplayOriginatingAddress",
                    "sms.getEmailBody",
                    "sms.getEmailFrom",
                    "sms.getTimestampMillis",
                    "sms.getPdu",
                    "sms.getUserData",
                    "sms.getServiceCenterAddress",
                ),
                # A message-obtaining API and a content getter, both app-origin,
                # in the SAME method: that is the actual content read.  A getter
                # alone is generic (the object can come from any path) and is
                # capped at context_required.
                rule={
                    "all_of": [
                        {
                            "src": "api_pair_same_method",
                            "obtain": "primary",
                            "read": "supporting",
                            "min": 1,
                        }
                    ]
                },
                field_roles={
                    "sms.getOriginatingAddress": "sender",
                    "sms.getDisplayOriginatingAddress": "sender",
                    "sms.getEmailFrom": "sender",
                    "sms.getMessageBody": "body",
                    "sms.getDisplayMessageBody": "body",
                    "sms.getEmailBody": "body",
                    "sms.getUserData": "body",
                    "sms.getTimestampMillis": "timestamp",
                    "sms.getPdu": "raw PDU",
                    "sms.getServiceCenterAddress": "service centre",
                },
            ),
        ],
    },
    {
        "feature_id": "F02",
        "feature_name": "Sending SMS",
        "category": "sms",
        "severity": "high",
        "techniques": [
            technique(
                "F02_T01",
                "Send SMS with SmsManager",
                "high",
                primary=(
                    "sms.sendTextMessage",
                    "sms.sendMultipartTextMessage",
                    "sms.sendDataMessage",
                    "sms.sendTextMessageWithoutPersisting",
                ),
                rule={"all_of": [{"src": "apis.primary", "min": 1}]},
                manifest=(evidence_permission("SEND_SMS", strength="required"),),
            ),
            technique(
                "F02_T02",
                "Compose an SMS intent",
                "medium",
                rule={
                    "all_of": [
                        {"src": "indicator_set", "id": "IND_SMS_COMPOSE_URI", "min": 1},
                        {"src": "indicator_set", "id": "IND_ACTION_SENDTO", "min": 1},
                    ]
                },
            ),
        ],
    },
    {
        "feature_id": "F03",
        "feature_name": "SIM state",
        "category": "telephony",
        "severity": "low",
        "techniques": [
            technique(
                "F03_T01",
                "Read SIM state",
                "low",
                primary=("telephony.getSimState", "telephony.hasIccCard"),
                indicators=(
                    {
                        "type": "intent_action",
                        "value": "android.intent.action.SIM_STATE_CHANGED",
                        "strength": "strong",
                    },
                ),
                rule={
                    "any_of": [
                        {"src": "apis.primary", "min": 1},
                        {"src": "indicators", "types": ["intent_action"], "min": 1},
                    ]
                },
            )
        ],
    },
    {
        "feature_id": "F04",
        "feature_name": "Network operator",
        "category": "telephony",
        "severity": "low",
        "techniques": [
            technique(
                "F04_T01",
                "Read network operator name/code",
                "low",
                primary=(
                    "telephony.getNetworkOperator",
                    "telephony.getNetworkOperatorName",
                    "telephony.serviceState.operatorNumeric",
                    "telephony.serviceState.operatorAlphaLong",
                ),
                rule={"all_of": [{"src": "apis.primary", "min": 1}]},
                manifest=(evidence_permission("READ_PHONE_STATE"),),
            )
        ],
    },
    {
        "feature_id": "F05",
        "feature_name": "SIM operator",
        "category": "telephony",
        "severity": "low",
        "techniques": [
            technique(
                "F05_T01",
                "Read SIM operator name/code",
                "low",
                primary=(
                    "telephony.getSimOperator",
                    "telephony.getSimOperatorName",
                    "subscription.carrierName",
                    "subscription.mcc",
                    "subscription.mnc",
                ),
                rule={"all_of": [{"src": "apis.primary", "min": 1}]},
            )
        ],
    },
    {
        "feature_id": "F06",
        "feature_name": "Phone number",
        "category": "telephony",
        "severity": "medium",
        "techniques": [
            technique(
                "F06_T01",
                "Read the device phone number",
                "medium",
                primary=(
                    "telephony.getLine1Number",
                    "subscription.number",
                    "subscriptionManager.phoneNumber",
                    "telecom.getLine1Number",
                ),
                rule={"all_of": [{"src": "apis.primary", "min": 1}]},
                manifest=(evidence_permission("READ_PHONE_STATE", "READ_PHONE_NUMBERS"),),
            )
        ],
    },
    {
        "feature_id": "F07",
        "feature_name": "Device identifiers (IMEI/MEID)",
        "category": "identifiers",
        "severity": "medium",
        "techniques": [
            technique(
                "F07_T01",
                "Read IMEI/MEID/device id",
                "medium",
                primary=("telephony.getImei", "telephony.getDeviceId", "telephony.getMeid"),
                rule={"all_of": [{"src": "apis.primary", "min": 1}]},
                manifest=(evidence_permission("READ_PHONE_STATE"),),
            )
        ],
    },
    {
        "feature_id": "F08",
        "feature_name": "SIM identifier (ICCID)",
        "category": "identifiers",
        "severity": "medium",
        "techniques": [
            technique(
                "F08_T01",
                "Read the SIM serial number (ICCID)",
                "medium",
                primary=("telephony.getSimSerialNumber", "subscription.iccId"),
                rule={"all_of": [{"src": "apis.primary", "min": 1}]},
            )
        ],
    },
    {
        "feature_id": "F09",
        "feature_name": "Notification listener",
        "category": "notification",
        "severity": "high",
        "techniques": [
            technique(
                "F09_T01",
                "Declared notification listener service",
                "high",
                primary=(
                    "notification.getActiveNotifications",
                    "notification.onNotificationPosted",
                    "notification.onNotificationRemoved",
                ),
                rule={
                    "all_of": [
                        {"src": "manifest.components", "min": 1},
                        {"src": "apis.primary", "min": 1},
                    ]
                },
                manifest=(
                    evidence_component(
                        "service",
                        permission="android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
                    ),
                ),
            ),
            technique(
                "F09_T02",
                "Extract notification content",
                "high",
                primary=(
                    "statusbar.getNotification",
                    "statusbar.getPackageName",
                    "notification.extras",
                ),
                rule={
                    "all_of": [
                        {"src": "apis.primary", "min": 1},
                        {"src": "technique", "ids": ["F09_T01"], "min": 1},
                    ]
                },
            ),
        ],
    },
    {
        "feature_id": "F10",
        "feature_name": "Intent access to sensitive settings",
        "category": "intent",
        "severity": "medium",
        "techniques": [
            # F10 rests on the *destination* of an intent that reaches a sink,
            # never on a startActivity call or a settings string alone.
            technique(
                "F10_T01",
                "Launch a sensitive system settings action",
                "medium",
                # Listed for id stability and corroboration only: the rule below
                # decides the status, so a bare startActivity call is never
                # evidence (see ASSUMPTIONS, intent destinations).
                supporting=("context.startActivity", "activity.startActivity"),
                rule={
                    "all_of": [
                        {
                            "src": "intent_destination",
                            "indicator_set": "IND_SENSITIVE_SETTINGS_ACTIONS",
                            "min": 1,
                        }
                    ]
                },
            ),
            technique(
                "F10_T02",
                "Start another app or component by package/class",
                "medium",
                rule={
                    "all_of": [
                        {
                            "src": "intent_destination",
                            "scope": "external_app",
                            "explicitness": "explicit",
                            "min": 1,
                        }
                    ]
                },
            ),
            technique(
                "F10_T03",
                "Invoke a system capability through an implicit intent",
                "medium",
                rule={
                    "all_of": [
                        {"src": "intent_destination", "scope": "system_capability", "min": 1}
                    ]
                },
            ),
        ],
    },
    {
        "feature_id": "F11",
        "feature_name": "Call control",
        "category": "call",
        "severity": "high",
        "techniques": [
            technique(
                "F11_T01",
                "Place a phone call",
                "high",
                primary=("telecom.placeCall",),
                indicators=(
                    {"type": "intent_action", "value": "android.intent.action.CALL", "strength": "strong"},
                    {"type": "intent_action", "value": "android.intent.action.DIAL", "strength": "weak"},
                    {"type": "uri_scheme", "value": "tel:", "strength": "weak"},
                ),
                rule={
                    "any_of": [
                        {"src": "apis.primary", "min": 1},
                        {"src": "indicators", "types": ["intent_action"], "min": 1},
                    ]
                },
                manifest=(evidence_permission("CALL_PHONE"),),
            ),
            technique(
                "F11_T02",
                "Send a USSD request",
                "high",
                primary=("telephony.sendUssdRequest",),
                rule={"all_of": [{"src": "apis.primary", "min": 1}]},
                manifest=(evidence_permission("CALL_PHONE"),),
            ),
            technique(
                "F11_T03",
                "Configure call forwarding with a USSD code",
                "high",
                indicators=(
                    {"type": "uri_scheme", "value": "tel:*21*", "strength": "strong"},
                ),
                rule={
                    # The code can arrive as a string (the old path) or as the
                    # data of an Intent that really reaches a start call.  Both
                    # need the call permission (manifest clause below).
                    "any_of": [
                        {"src": "indicator_set", "id": "IND_USSD_FORWARDING", "min": 1},
                        {
                            "src": "intent_destination",
                            "scope": "system_capability",
                            "intent_type": "dialer_call",
                            "ussd_forwarding": True,
                            "min": 1,
                        },
                    ],
                    "all_of": [{"src": "manifest.permissions", "min": 1}],
                },
                manifest=(evidence_permission("CALL_PHONE", strength="required"),),
            ),
            technique(
                "F11_T04",
                "Answer or end calls",
                "high",
                primary=(
                    "telecom.acceptRingingCall",
                    "telecom.endCall",
                    "call.answer",
                    "call.disconnect",
                    "call.reject",
                    "incall.onCallAdded",
                ),
                rule={"all_of": [{"src": "apis.primary", "min": 1}]},
                manifest=(evidence_permission("ANSWER_PHONE_CALLS"),),
            ),
        ],
    },
    {
        "feature_id": "F12",
        "feature_name": "Foreground persistence",
        "category": "persistence",
        "severity": "medium",
        "composite_rule": {
            "detected_when": {
                "all_of": [
                    {"techniques": ["F12_T01"]},
                    {"techniques": ["F12_T02"]},
                ]
            }
        },
        "techniques": [
            technique(
                "F12_T01",
                "Start automatically at boot",
                "medium",
                rule={
                    "all_of": [
                        {"src": "manifest.permissions", "min": 1},
                        {"src": "manifest.components", "min": 1},
                    ]
                },
                manifest=(
                    evidence_permission("RECEIVE_BOOT_COMPLETED", strength="required"),
                    evidence_component("receiver", action=BOOT_COMPLETED),
                ),
                layer="manifest_only",
            ),
            technique(
                "F12_T02",
                "Run a foreground service",
                "medium",
                primary=(
                    "service.startForeground",
                    "context.startForegroundService",
                    "activity.startForegroundService",
                ),
                rule={
                    "all_of": [
                        {"src": "apis.primary", "min": 1},
                        {"src": "manifest.components", "min": 1},
                    ]
                },
                manifest=(
                    evidence_component("service"),
                    evidence_permission("FOREGROUND_SERVICE"),
                ),
            ),
        ],
    },
    {
        "feature_id": "F13",
        "feature_name": "Contacts Access",
        "category": "provider",
        "severity": "high",
        "techniques": [
            technique(
                "F13_T01",
                "Read contacts through a content provider",
                "high",
                rule={"all_of": [provider_clause("contacts", ["read", "open"])]},
                manifest=(evidence_permission("READ_CONTACTS"),),
                layer="provider",
            ),
            technique(
                "F13_T02",
                "Modify contacts through a content provider",
                "high",
                rule={"all_of": [provider_clause("contacts", ["write", "delete"])]},
                manifest=(evidence_permission("WRITE_CONTACTS"),),
                layer="provider",
            ),
        ],
    },
    {
        "feature_id": "F14",
        "feature_name": "Call log provider access",
        "category": "provider",
        "severity": "high",
        "techniques": [
            technique(
                "F14_T01",
                "Read the call log through a content provider",
                "high",
                rule={"all_of": [provider_clause("call_log", ["read", "open"])]},
                manifest=(evidence_permission("READ_CALL_LOG"),),
                layer="provider",
            ),
            technique(
                "F14_T02",
                "Modify the call log through a content provider",
                "high",
                rule={"all_of": [provider_clause("call_log", ["write", "delete"])]},
                manifest=(evidence_permission("WRITE_CALL_LOG"),),
                layer="provider",
            ),
        ],
    },
    {
        "feature_id": "F15",
        "feature_name": "SMS database access",
        "category": "provider",
        "severity": "high",
        "techniques": [
            technique(
                "F15_T01",
                "Read the SMS/MMS database through a content provider",
                "high",
                rule={"all_of": [provider_clause("sms", ["read", "open"])]},
                manifest=(evidence_permission("READ_SMS"),),
                layer="provider",
            ),
            technique(
                "F15_T02",
                "Modify the SMS/MMS database through a content provider",
                "high",
                rule={"all_of": [provider_clause("sms", ["write", "delete"])]},
                manifest=(evidence_permission("WRITE_SMS"),),
                layer="provider",
            ),
            technique(
                "F15_T03",
                "Observe SMS/MMS database changes",
                "medium",
                rule={"all_of": [provider_clause("sms", ["observe"])]},
                layer="provider",
            ),
        ],
    },
]

DEFAULTS: dict[str, Any] = {
    "evidence_policy": {
        "allow_generic_only_detection": False,
        "report_scope": "matched_technique_only",
        "library_policy": {
            "denylist_prefixes": [
                "Landroidx/",
                "Lcom/google/android/gms/",
                "Lcom/google/android/material/",
                "Lcom/google/firebase/",
                "Lcom/google/gson/",
                "Lkotlin/",
                "Lkotlinx/",
                "Lokhttp3/",
                "Lcom/squareup/",
                "Lcom/facebook/",
                "Lio/reactivex/",
                "Lorg/apache/",
            ]
        },
    }
}


# ---------------------------------------------------------------------------
# Assembly and consistency checks
# ---------------------------------------------------------------------------
def _api_id(index: int) -> str:
    return f"API{index:06d}"


def build() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, int]]:
    keys = [key for key, _ in API_SPECS]
    duplicates = {key for key in keys if keys.count(key) > 1}
    if duplicates:
        raise SystemExit(f"duplicate API keys: {sorted(duplicates)}")
    api_ids = {key: _api_id(index + 1) for index, key in enumerate(sorted(keys))}

    sink_keys = [key for key, _ in SINK_SPECS]
    sink_dupes = {key for key in sink_keys if sink_keys.count(key) > 1}
    if sink_dupes:
        raise SystemExit(f"duplicate sink keys: {sorted(sink_dupes)}")
    sink_ids = {key: f"SINK{index + 1:04d}" for index, key in enumerate(sorted(sink_keys))}

    intent_keys = [key for key, _ in INTENT_SINK_SPECS]
    intent_dupes = {key for key in intent_keys if intent_keys.count(key) > 1}
    if intent_dupes:
        raise SystemExit(f"duplicate intent sink keys: {sorted(intent_dupes)}")
    intent_sink_ids = {
        key: f"ISINK{index + 1:04d}" for index, key in enumerate(sorted(intent_keys))
    }

    used: set[str] = set()
    used_sets: set[str] = set()
    for feature in FEATURES:
        for item in feature["techniques"]:
            for tier in TIERS:
                if tier == "generic" and item["apis"]["generic"]:
                    raise SystemExit(
                        f"{item['technique_id']} lists generic-tier APIs; the registry "
                        "must never decide on generic evidence"
                    )
            for tier in ("primary", "supporting"):
                for key in item["apis"][tier]:
                    if key not in api_ids:
                        raise SystemExit(
                            f"{item['technique_id']} references unknown API key {key!r}"
                        )
                    used.add(key)
                item["apis"][tier] = [api_ids[key] for key in item["apis"][tier]]
            roles = item.get("field_roles") or {}
            if roles:
                for key in roles:
                    if key not in api_ids:
                        raise SystemExit(
                            f"{item['technique_id']} field_roles references unknown API key {key!r}"
                        )
                item["field_roles"] = {api_ids[key]: role for key, role in roles.items()}
            rule = item["evidence_rule"]
            for group in ("all_of", "any_of", "apis_corroboration"):
                for clause in rule.get(group) or []:
                    if clause.get("src") != "technique" and clause.get("ids"):
                        raise SystemExit(
                            f"{item['technique_id']} names api id(s) {clause['ids']} in a "
                            f"{clause.get('src')!r} clause; v3 rules reference tiers, not ids"
                        )
                    if clause.get("src") == "indicator_set":
                        used_sets.add(str(clause.get("id")))
                        if clause["id"] not in INDICATOR_SETS:
                            raise SystemExit(
                                f"{item['technique_id']} references unknown indicator set "
                                f"{clause['id']}"
                            )
                    if clause.get("src") == "intent_destination" and clause.get(
                        "indicator_set"
                    ):
                        used_sets.add(str(clause["indicator_set"]))
                        if clause["indicator_set"] not in INDICATOR_SETS:
                            raise SystemExit(
                                f"{item['technique_id']} references unknown indicator set "
                                f"{clause['indicator_set']}"
                            )
                    if clause.get("src") == "provider_access":
                        _check_provider_clause(item["technique_id"], clause)
                reachable = any(
                    clause.get("src") in ("apis.primary", "apis.supporting", "indicators",
                                          "indicator_set", "provider_access", "intent_destination",
                                          "manifest.permissions",
                                          "manifest.components", "api_pair_same_method")
                    for clause in (rule.get("all_of") or []) + (rule.get("any_of") or [])
                ) or item.get("detection_layer") == "manifest_only"
                if not reachable:
                    raise SystemExit(
                        f"{item['technique_id']} has no clause that can reach detected from a "
                        "primary/supporting API, an indicator or provider access"
                    )
    unused = set(api_ids) - used
    if unused:
        raise SystemExit(f"unused API keys: {sorted(unused)}")
    if set(INDICATOR_SETS) - used_sets:
        raise SystemExit(f"unused indicator sets: {sorted(set(INDICATOR_SETS) - used_sets)}")

    _check_sinks_used()
    _check_intent_sinks_used()
    _check_intent_types()

    for class_descriptor, field_name, authority in URI_FIELDS:
        if authority not in AUTHORITIES:
            raise SystemExit(f"URI field {class_descriptor}->{field_name} names authority {authority}")
        if AUTHORITIES[authority] not in URI_RESOURCES and AUTHORITIES[authority] != "other":
            raise SystemExit(f"URI field names unknown resource for authority {authority}")

    api_signatures = []
    for key in sorted(keys):
        spec = dict(API_SPECS[[k for k, _ in API_SPECS].index(key)][1])
        api_signatures.append({"api_id": api_ids[key], **spec})

    sinks = []
    for key in sorted(sink_keys):
        spec = dict(SINK_SPECS[[k for k, _ in SINK_SPECS].index(key)][1])
        sinks.append({"sink_id": sink_ids[key], **spec})

    intent_sinks = []
    for key in sorted(intent_keys):
        spec = dict(INTENT_SINK_SPECS[[k for k, _ in INTENT_SINK_SPECS].index(key)][1])
        intent_sinks.append({"sink_id": intent_sink_ids[key], **spec})

    api_registry = {
        "catalog_version": "3.0.0",
        "description": (
            "Small v3 API registry: distinctive APIs for the API-based features plus "
            "content-provider sinks and the URI resource tables used by the "
            "provider_access rule type. Generated by tools/build_registries_v3.py."
        ),
        "api_signatures": api_signatures,
        "provider_sinks": sinks,
        "intent_sinks": intent_sinks,
        "uri_resources": {
            "resources": URI_RESOURCES,
            "authorities": dict(sorted(AUTHORITIES.items())),
            "fields": [
                {
                    "class_descriptor": class_descriptor,
                    "field_name": field_name,
                    "authority": authority,
                }
                for class_descriptor, field_name, authority in URI_FIELDS
            ],
            "default_resource": "other",
        },
        "expected_counts": {
            "apis": len(api_signatures),
            "provider_sinks": len(sinks),
            "intent_sinks": len(intent_sinks),
            "uri_fields": len(URI_FIELDS),
        },
    }

    techniques = [item for feature in FEATURES for item in feature["techniques"]]
    feature_registry = {
        "catalog_version": "3.0.0",
        "description": (
            "Small v3 feature registry: one technique per capability, a handful of "
            "distinctive APIs each, provider access by URI resource. Generated by "
            "tools/build_registries_v3.py."
        ),
        "features": FEATURES,
        "indicator_sets": INDICATOR_SETS,
        "shared_primitives": {},
        "defaults": DEFAULTS,
        "expected_counts": {
            "apis": len(api_signatures),
            "features": len(FEATURES),
            "techniques": len(techniques),
            "indicator_sets": len(INDICATOR_SETS),
            "primitives": 0,
        },
    }
    intent_destinations = {
        "catalog_version": "1.0.0",
        "description": (
            "Intent destination table: action, data and package names, with the "
            "reporting scope used by the F10 intent techniques. Generated by "
            "tools/build_registries_v3.py."
        ),
        "intent_types": list(INTENT_TYPE_NAMES),
        "actions": {
            action: {"label": label, "scope": scope, "type": intent_type}
            for action, (label, scope, intent_type) in sorted(INTENT_ACTIONS.items())
        },
        "action_prefixes": [
            {"prefix": prefix, "label": label, "scope": scope, "type": intent_type}
            for prefix, label, scope, intent_type in INTENT_ACTION_PREFIXES
        ],
        "data_rules": [
            {"prefix": prefix, "label": label, "scope": scope, "type": intent_type}
            for prefix, label, scope, intent_type in INTENT_DATA_RULES
        ],
        "packages": dict(sorted(INTENT_PACKAGES.items())),
        "constants": dict(sorted(INTENT_CONSTANTS.items())),
        "expected_counts": {
            "intent_types": len(INTENT_TYPE_NAMES),
            "actions": len(INTENT_ACTIONS),
            "packages": len(INTENT_PACKAGES),
            "constants": len(INTENT_CONSTANTS),
        },
    }
    counts = {
        "apis": len(api_signatures),
        "provider_sinks": len(sinks),
        "intent_sinks": len(intent_sinks),
        "uri_resources": len(URI_RESOURCES),
        "uri_fields": len(URI_FIELDS),
        "features": len(FEATURES),
        "techniques": len(techniques),
        "indicator_sets": len(INDICATOR_SETS),
    }
    return api_registry, feature_registry, intent_destinations, counts


def _check_provider_clause(technique_id: str, clause: dict[str, Any]) -> None:
    resource = str(clause.get("resource") or "")
    if resource not in URI_RESOURCES:
        raise SystemExit(f"{technique_id} provider clause names unknown resource {resource!r}")
    operations = [str(value) for value in clause.get("operations") or []]
    if not operations:
        raise SystemExit(f"{technique_id} provider clause has no operations")
    for operation in operations:
        if operation not in OPERATIONS:
            raise SystemExit(f"{technique_id} provider clause has unknown operation {operation!r}")
    allowed = {"resolved", "partial"}
    for value in clause.get("resolution") or []:
        if value not in allowed:
            raise SystemExit(f"{technique_id} provider clause has unknown resolution {value!r}")


def _check_intent_sinks_used() -> None:
    """Intent sinks are consumed by the intent_destination clauses."""
    scopes = {
        str(clause.get("scope") or "")
        for feature in FEATURES
        for item in feature["techniques"]
        for key in ("all_of", "any_of")
        for clause in item["evidence_rule"].get(key) or []
        if clause.get("src") == "intent_destination"
    }
    settings = {
        str(clause.get("indicator_set") or "")
        for feature in FEATURES
        for item in feature["techniques"]
        for key in ("all_of", "any_of")
        for clause in item["evidence_rule"].get(key) or []
        if clause.get("src") == "intent_destination"
    }
    if "system_capability" not in scopes or "external_app" not in scopes:
        raise SystemExit("no F10 technique consumes external_app or system_capability")
    if "IND_SENSITIVE_SETTINGS_ACTIONS" not in settings:
        raise SystemExit("no F10 technique consumes INTENT_ACTIONS through the settings set")
    # The settings set must be fully described by the destination table, so a
    # detected F10_T01 always has a label to print.
    for action in INDICATOR_SETS["IND_SENSITIVE_SETTINGS_ACTIONS"]["values"]:
        if action not in INTENT_ACTIONS:
            raise SystemExit(
                f"sensitive settings action {action!r} has no destination label"
            )
    for key, spec in INTENT_SINK_SPECS:
        if spec["kind"] not in ("activity", "service", "broadcast"):
            raise SystemExit(f"intent sink {key!r} has unknown kind {spec['kind']!r}")
        if spec["intent_arg"]["index"] < 0:
            raise SystemExit(f"intent sink {key!r} has a negative intent_arg index")


def _check_intent_types() -> None:
    """Every declared type is known, and every table row names a known type."""
    known = set(INTENT_TYPE_NAMES)
    if len(known) != len(INTENT_TYPE_NAMES):
        raise SystemExit("INTENT_TYPE_NAMES has duplicates")
    structural = {"launch_other_app", "other_implicit", "internal", "unresolved"}
    if not structural <= known:
        raise SystemExit(f"INTENT_TYPE_NAMES misses {sorted(structural - known)}")
    for action, (_label, _scope, intent_type) in INTENT_ACTIONS.items():
        if intent_type not in known:
            raise SystemExit(f"intent action {action!r} has unknown type {intent_type!r}")
    for prefix, _label, _scope, intent_type in INTENT_ACTION_PREFIXES:
        if intent_type not in known:
            raise SystemExit(f"intent action prefix {prefix!r} has unknown type {intent_type!r}")
    for prefix, _label, _scope, intent_type in INTENT_DATA_RULES:
        if intent_type not in known:
            raise SystemExit(f"intent data rule {prefix!r} has unknown type {intent_type!r}")
    for feature in FEATURES:
        for item in feature["techniques"]:
            for key in ("all_of", "any_of"):
                for clause in item["evidence_rule"].get(key) or []:
                    value = clause.get("intent_type")
                    if not value:
                        continue
                    wanted = value if isinstance(value, list) else [value]
                    for name in wanted:
                        if str(name) not in known:
                            raise SystemExit(
                                f"{item['technique_id']} intent clause names unknown "
                                f"intent type {name!r}"
                            )


def _check_sinks_used() -> None:
    """Every sink's operation must feed at least one provider technique."""
    covered: set[str] = set()
    for feature in FEATURES:
        for item in feature["techniques"]:
            for clause in item["evidence_rule"].get("all_of") or []:
                if clause.get("src") == "provider_access":
                    covered.update(str(value) for value in clause.get("operations") or [])
    for key, spec in SINK_SPECS:
        if spec["operation"] not in covered:
            raise SystemExit(
                f"provider sink {key!r} has operation {spec['operation']!r}, which no "
                "provider technique consumes (unused sink)"
            )
    # Every resource must be reachable from a technique.
    resources = set(URI_RESOURCES)
    used = {
        str(clause.get("resource"))
        for feature in FEATURES
        for item in feature["techniques"]
        for clause in item["evidence_rule"].get("all_of") or []
        if clause.get("src") == "provider_access"
    }
    if resources - used:
        raise SystemExit(f"unused URI resources: {sorted(resources - used)}")


def _dump(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify the JSON is current")
    args = parser.parse_args(argv)
    api_registry, feature_registry, destinations, counts = build()
    api_text = _dump(api_registry)
    feature_text = _dump(feature_registry)
    destinations_text = _dump(destinations)
    if (
        api_text != _dump(json.loads(api_text))
        or feature_text != _dump(json.loads(feature_text))
        or destinations_text != _dump(json.loads(destinations_text))
    ):
        # Guarantees the on-disk form is reproducible from this script.
        raise SystemExit("internal error: generated JSON is not round-trip stable")

    outputs = [
        (ROOT_REGISTRIES / API_NAME, api_text),
        (ROOT_REGISTRIES / FEATURE_NAME, feature_text),
        (ROOT_REGISTRIES / DESTINATIONS_NAME, destinations_text),
        (PACKAGE / API_NAME, api_text),
        (PACKAGE / FEATURE_NAME, feature_text),
        (PACKAGE / DESTINATIONS_NAME, destinations_text),
    ]
    if args.check:
        stale = [
            str(path.relative_to(ROOT))
            for path, text in outputs
            if not path.is_file() or path.read_text(encoding="utf-8") != text
        ]
        if stale:
            print("stale generated registries: " + ", ".join(stale), file=sys.stderr)
            return 1
        print("registries are current: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
        return 0
    for path, text in outputs[:3]:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    for path, _ in outputs[3:]:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes((ROOT_REGISTRIES / path.name).read_bytes())
    print("wrote " + ", ".join(str(path.relative_to(ROOT)) for path, _ in outputs))
    print("counts: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
