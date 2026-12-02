"""App role hints derived from the manifest (context for benign components)."""
from __future__ import annotations

from .manifest import ManifestInfo

DEFAULT_SMS_ACTIONS = frozenset(
    {
        "android.provider.Telephony.SMS_DELIVER",
        "android.provider.Telephony.WAP_PUSH_DELIVER",
        "android.intent.action.RESPOND_VIA_MESSAGE",
        "android.telephony.action.CARRIER_MESSAGING_SERVICE",
    }
)
DIALER_ACTIONS = frozenset(
    {
        "android.intent.action.DIAL",
        "android.intent.action.CALL",
        "android.telecom.InCallService",
    }
)
ROLE_HINT_NOTE = (
    "Capabilities such as notification listening, key listeners, overlays and "
    "file access are expected for this kind of app. Detected means the "
    "capability is present in code, not that it is malicious."
)


def app_role_hints(manifest: ManifestInfo) -> list[str]:
    """Return the app roles the manifest declares, in a stable order."""
    if not manifest.available:
        return []
    categories = {
        category
        for component in manifest.components
        for category in component.get("categories") or []
    }
    actions = {
        action
        for component in manifest.components
        for action in component.get("actions") or []
    }
    hints: list[str] = []
    if "android.intent.category.HOME" in categories:
        hints.append("home_launcher")
    if manifest.input_methods:
        hints.append("input_method")
    if manifest.shared_user_id == "android.uid.system":
        hints.append("system_app")
    if manifest.accessibility_services:
        hints.append("accessibility_helper")
    if actions & DEFAULT_SMS_ACTIONS:
        hints.append("sms_app")
    if actions & DIALER_ACTIONS:
        hints.append("dialer")
    return hints
