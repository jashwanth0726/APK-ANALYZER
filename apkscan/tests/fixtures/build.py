"""Build synthetic, benign APK fixtures in a temp directory."""
from __future__ import annotations

import io
import os
import zipfile
import zlib
from pathlib import Path

from dexgen import ACC_CONSTRUCTOR, ACC_PUBLIC, ACC_STATIC, DexBuilder

SMS_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.smsfixture"
    android:versionCode="1"
    android:versionName="1.0">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
  <uses-permission android:name="android.permission.SEND_SMS"/>
  <uses-permission android:name="android.permission.RECEIVE_SMS"/>
  <application android:label="Fixture">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
    <receiver android:name=".SmsReceiver" android:exported="true">
      <intent-filter>
        <action android:name="android.provider.Telephony.SMS_RECEIVED"/>
      </intent-filter>
    </receiver>
  </application>
</manifest>
"""

BENIGN_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.benign" android:versionCode="2" android:versionName="2.0">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <application android:label="Benign">
    <activity android:name=".MainActivity">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
  </application>
</manifest>
"""


def sms_dex() -> bytes:
    builder = DexBuilder("SmsReceiver.java")
    receiver = builder.add_class(
        "Lcom/example/smsfixture/SmsReceiver;", "Landroid/content/BroadcastReceiver;"
    )
    receiver.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    receiver.add_method(
        "onReceive",
        "(Landroid/content/Context;Landroid/content/Intent;)V",
        ACC_PUBLIC,
        [
            # API000084: primary evidence for F05_T02.
            ("invoke-static", [1], "Landroid/provider/Telephony$Sms$Intents;->getMessagesFromIntent(Landroid/content/Intent;)[Landroid/telephony/SmsMessage;"),
            ("const-string", 3, "android.provider.Telephony.SMS_RECEIVED"),
            # API000089 (via /range, six registers): primary for F20_T01.
            ("invoke-virtual/range", [0, 1, 1, 1, 1, 1], "Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Landroid/app/PendingIntent;Landroid/app/PendingIntent;)V"),
            ("return-void",),
        ],
    )
    activity = builder.add_class(
        "Lcom/example/smsfixture/MainActivity;", "Landroid/app/Activity;"
    )
    activity.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    activity.add_method(
        "onCreate",
        "(Landroid/os/Bundle;)V",
        ACC_PUBLIC,
        [
            ("const-string", 1, "hello from a fixture"),
            ("invoke-static", [1], "Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I"),
            ("return-void",),
        ],
    )
    return builder.build()


def multidex_second() -> bytes:
    builder = DexBuilder("Helper.java")
    helper = builder.add_class("Lcom/example/smsfixture/Helper;")
    helper.add_method(
        "value",
        "()Ljava/lang/String;",
        ACC_PUBLIC | ACC_STATIC,
        [("const-string", 0, "helper"), ("return-void",)],
    )
    return builder.build()


def benign_dex() -> bytes:
    builder = DexBuilder("MainActivity.java")
    activity = builder.add_class("Lcom/example/benign/MainActivity;", "Landroid/app/Activity;")
    activity.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    activity.add_method(
        "onCreate",
        "(Landroid/os/Bundle;)V",
        ACC_PUBLIC,
        [
            ("const-string", 1, "welcome"),
            ("invoke-static", [1], "Ljava/lang/System;->log(Ljava/lang/String;)V"),
            ("const/16", 2, 42),
            ("return-void",),
        ],
    )
    return builder.build()


OBFUSCATED_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.real" android:versionCode="3" android:versionName="3.1">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
  <uses-permission android:name="android.permission.SEND_SMS"/>
  <application android:label="Obfuscated">
    <activity android:name="com.rockliffe.Main">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
    <service android:name="com.rockliffe.Sync"/>
  </application>
</manifest>
"""


def obfuscated_dex() -> bytes:
    """All code in single-letter packages unrelated to the manifest package."""
    builder = DexBuilder("a.java")
    payload = builder.add_class("Lq/a;")
    payload.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    payload.add_method(
        "run",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [
            ("const-string", 1, "obfuscated payload"),
            # API000089: primary evidence for F20_T01.
            ("invoke-virtual/range", [0, 1, 1, 1, 1, 1], "Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Landroid/app/PendingIntent;Landroid/app/PendingIntent;)V"),
            ("return-void",),
        ],
    )
    helper = builder.add_class("Lbc/a;")
    helper.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    helper.add_method(
        "log",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [
            ("const-string", 0, "hello"),
            ("invoke-static", [0], "Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I"),
            ("return-void",),
        ],
    )
    # The manifest declares com.rockliffe.Main as its launcher, so this class is
    # app code even though it is not under the manifest package.
    activity = builder.add_class("Lcom/rockliffe/Main;", "Landroid/app/Activity;")
    activity.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    activity.add_method(
        "onCreate",
        "(Landroid/os/Bundle;)V",
        ACC_PUBLIC,
        [
            ("invoke-virtual/range", [0, 1, 1, 1, 1, 1], "Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Landroid/app/PendingIntent;Landroid/app/PendingIntent;)V"),
            ("return-void",),
        ],
    )
    return builder.build()


def obfuscated_apk(tmp: Path) -> Path:
    return _write_apk(
        tmp / "obfuscated.apk", OBFUSCATED_MANIFEST, {"classes.dex": obfuscated_dex()}
    )


def surrogate_dex() -> bytes:
    """A class whose string pool holds an unpaired UTF-16 surrogate."""
    builder = DexBuilder("z.java")
    klass = builder.add_class("Lz/a;")
    klass.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    klass.add_method(
        "run",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [
            # Lone high surrogate: Python keeps it, UTF-8 cannot encode it.
            ("const-string", 1, "\ud800payload"),
            ("invoke-static", [1], "Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I"),
            ("invoke-virtual/range", [0, 1, 1, 1, 1, 1], "Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Landroid/app/PendingIntent;Landroid/app/PendingIntent;)V"),
            ("return-void",),
        ],
    )
    return builder.build()


def surrogate_apk(tmp: Path) -> Path:
    return _write_apk(
        tmp / "surrogate.apk", SMS_MANIFEST, {"classes.dex": surrogate_dex()}
    )


def _write_apk(
    path: Path,
    manifest: str,
    dex_files: dict[str, bytes],
    fake_encrypt: bool = False,
    extra_files: dict[str, bytes] | None = None,
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in dex_files.items():
            info = zipfile.ZipInfo(name)
            info.compress_type = zipfile.ZIP_DEFLATED
            if fake_encrypt:
                info.flag_bits |= 0x1
            archive.writestr(info, data)
        info = zipfile.ZipInfo("AndroidManifest.xml")
        archive.writestr(info, manifest.encode("utf-8"))
        archive.writestr("assets/notes.txt", "plain text asset")
        for name, data in (extra_files or {}).items():
            archive.writestr(name, data)
    if fake_encrypt:
        # zipfile regenerates flag_bits on write, so set bit 0 in both the local
        # headers and the central directory afterwards.
        payload = bytearray(path.read_bytes())
        for marker, field_offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            cursor = 0
            while True:
                index = payload.find(marker, cursor)
                if index < 0:
                    break
                payload[index + field_offset] |= 0x1
                cursor = index + 4
        path.write_bytes(payload)
    return path


def sms_apk(tmp: Path, fake_encrypt: bool = False) -> Path:
    return _write_apk(
        tmp / "sms.apk", SMS_MANIFEST, {"classes.dex": sms_dex()}, fake_encrypt
    )


def multidex_apk(tmp: Path) -> Path:
    return _write_apk(
        tmp / "multidex.apk",
        SMS_MANIFEST,
        {"classes.dex": sms_dex(), "classes2.dex": multidex_second()},
    )


def benign_apk(tmp: Path) -> Path:
    return _write_apk(tmp / "benign.apk", BENIGN_MANIFEST, {"classes.dex": benign_dex()})


def encrypted_flag_apk(tmp: Path) -> Path:
    return _write_apk(
        tmp / "encrypted-flag.apk", BENIGN_MANIFEST, {"classes.dex": benign_dex()}, fake_encrypt=True
    )


# ---------------------------------------------------------------------------
# Packed-sample fixture (regression for the second review round).
# ---------------------------------------------------------------------------

PACKED_PACKAGE = "com.vrhcgvyct.htvgedetl"

PACKED_PERMISSIONS = [
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.READ_PHONE_STATE",
    "android.permission.CALL_PHONE",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.INTERNET",
    "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.WAKE_LOCK",
    "android.permission.RECEIVE_BOOT_COMPLETED",
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.VIBRATE",
    "android.permission.FOREGROUND_SERVICE",
    "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
    "android.permission.WRITE_SMS",
    "android.permission.RECEIVE_MMS",
    "android.permission.RECEIVE_WAP_PUSH",
    "android.permission.PACKAGE_USAGE_STATS",
    "android.permission.DISABLE_KEYGUARD",
    "android.permission.USE_FULL_SCREEN_INTENT",
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
]

PACKED_COMPONENTS = [f".Decoy{i}" for i in range(20)] + [
    ".AccessibilitySvc",
    ".FgSvc",
    ".DecoySvc0",
    ".DecoySvc1",
    ".DecoySvc2",
    ".SmsDeliver",
    ".PhoneState",
    ".Boot",
    ".Foreign",
    ".DecoyRcv",
    ".DecoyProv0",
    ".DecoyProv1",
    ".DecoyProv2",
    ".DecoyProv3",
]

PACKED_XML_CONFIG = """<?xml version="1.0" encoding="utf-8"?>
<accessibility-service xmlns:android="http://schemas.android.com/apk/res/android"
    android:accessibilityEventTypes="typeViewTextChanged|typeAllMask"
    android:accessibilityFeedbackType="feedbackGeneric"
    android:accessibilityFlags="0x13"
    android:canRetrieveWindowContent="true"
    android:canPerformGestures="true"
    android:canTakeScreenshot="true"
    android:canRequestFilterKeyEvents="true"
    android:notificationTimeout="100"
    android:packageNames="com.vrhcgvyct.htvgedetl"
    android:settingsActivity=".SettingsActivity"/>
"""


def packed_manifest(include_storage: bool = False) -> str:
    permissions = list(PACKED_PERMISSIONS)
    if include_storage:
        permissions += [
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
        ]
    permission_lines = "\n".join(
        f'  <uses-permission android:name="{name}"/>' for name in permissions
    )
    decoys = "\n".join(
        f'    <activity android:name="{name}" android:exported="false"/>'
        for name in PACKED_COMPONENTS[:20]
    )
    receivers = """
    <receiver android:name=".SmsDeliver" android:exported="true">
      <intent-filter>
        <action android:name="android.provider.Telephony.SMS_DELIVER"/>
      </intent-filter>
    </receiver>
    <receiver android:name=".PhoneState" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.PHONE_STATE"/>
        <action android:name="android.intent.action.NEW_OUTGOING_CALL"/>
      </intent-filter>
    </receiver>
    <receiver android:name=".Boot" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.BOOT_COMPLETED"/>
      </intent-filter>
    </receiver>
    <receiver android:name=".Foreign" android:exported="true">
      <intent-filter>
        <action android:name="com.othercompany.push.PING"/>
      </intent-filter>
    </receiver>
    <receiver android:name=".DecoyRcv" android:exported="false"/>
"""
    services = """
    <service android:name=".AccessibilitySvc"
        android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE"
        android:exported="true">
      <intent-filter>
        <action android:name="android.accessibilityservice.AccessibilityService"/>
      </intent-filter>
      <meta-data android:name="android.accessibilityservice"
          android:resource="@7F120000"/>
    </service>
    <service android:name=".FgSvc" android:foregroundServiceType="0x20" android:exported="false"/>
    <service android:name=".DecoySvc0" android:exported="false"/>
    <service android:name=".DecoySvc1" android:exported="false"/>
    <service android:name=".DecoySvc2" android:exported="false"/>
"""
    providers = "\n".join(
        f'    <provider android:name="{name}" android:authorities="{PACKED_PACKAGE}.{name[1:].lower()}" android:exported="false"/>'
        for name in PACKED_COMPONENTS[-4:]
    )
    return f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="{PACKED_PACKAGE}"
    android:versionCode="7"
    android:versionName="7.0">
  <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34"/>
{permission_lines}
  <application android:usesCleartextTraffic="true" android:label="System Update">
{decoys}
{services}{receivers}{providers}
  </application>
</manifest>
"""


def packed_dex() -> bytes:
    """Junk-named loader class with file enumeration APIs and loader APIs."""
    builder = DexBuilder("a.java")
    klass = builder.add_class("Lw666w0yx/a;")
    klass.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    klass.add_method(
        "run",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [
            ("const-string", 1, "/sdcard/"),
            # F08 contextual APIs: four distinct ids.
            ("invoke-virtual", [1], "Ljava/io/File;->list()[Ljava/lang/String;"),
            ("invoke-virtual", [1], "Ljava/io/File;->listFiles()[Ljava/io/File;"),
            ("invoke-virtual", [1], "Ljava/io/File;->exists()Z"),
            ("invoke-virtual", [1], "Ljava/io/File;->getAbsolutePath()Ljava/lang/String;"),
            # Loader APIs: Cipher + DexClassLoader + PathClassLoader (3 distinct).
            ("invoke-static", [1], "Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;"),
            ("invoke-direct", [0, 1, 1, 1, 1], "Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V"),
            ("invoke-direct", [0, 1, 1], "Ldalvik/system/PathClassLoader;-><init>(Ljava/lang/String;Ljava/lang/ClassLoader;)V"),
            ("return-void",),
        ],
    )
    helper = builder.add_class("Lw666w0yx/b;")
    helper.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    return builder.build()


def packed_nested_dex() -> bytes:
    builder = DexBuilder("payload.java")
    klass = builder.add_class("Lx/n;")
    klass.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    klass.add_method(
        "run",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [
            ("invoke-virtual/range", [0, 1, 1, 1, 1, 1], "Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Landroid/app/PendingIntent;Landroid/app/PendingIntent;)V"),
            ("return-void",),
        ],
    )
    return builder.build()


def packed_components_dex() -> bytes:
    """A synthetic unpacked payload that contains every declared component."""
    builder = DexBuilder("real.java")
    for name in PACKED_COMPONENTS:
        descriptor = "L" + name.lstrip(".").replace(".", "/") + ";"
        if not descriptor.startswith("Lcom/"):
            descriptor = "L" + PACKED_PACKAGE.replace(".", "/") + "/" + descriptor[1:]
        klass = builder.add_class(descriptor)
        constructor = [
            ("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"),
        ]
        if name == ".Decoy0":
            # The declared component's constructor reaches run(), so the SMS
            # hit stays reachable instead of becoming dead code.
            constructor.append(("invoke-static", [0], f"{descriptor}->run()V"))
        constructor.append(("return-void",))
        klass.add_method(
            "<init>",
            "()V",
            ACC_PUBLIC | ACC_CONSTRUCTOR,
            constructor,
        )
        if name == ".Decoy0":
            klass.add_method(
                "run",
                "()V",
                ACC_PUBLIC | ACC_STATIC,
                [
                    ("invoke-virtual/range", [0, 1, 1, 1, 1, 1], "Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Landroid/app/PendingIntent;Landroid/app/PendingIntent;)V"),
                    ("return-void",),
                ],
            )
    return builder.build()


def zip_bytes(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def zlib_stored(data: bytes) -> bytes:
    """A zlib stream that uses stored (uncompressed) blocks."""
    compressor = zlib.compressobj(level=0)
    return compressor.compress(data) + compressor.flush()


def packed_sample(tmp: Path, include_storage: bool = False) -> Path:
    payload_zip = zip_bytes(
        {
            "classes2.dex": packed_nested_dex(),
            # Invalid and near-random: simulates an encrypted DEX payload.
            "classes.dex": os.urandom(4096),
        }
    )
    bomb_zip = zip_bytes({"blob.bin": b"\x00" * (2 * 1024 * 1024)})
    return _write_apk(
        tmp / ("packed-storage.apk" if include_storage else "packed.apk"),
        packed_manifest(include_storage=include_storage),
        {"classes.dex": packed_dex()},
        fake_encrypt=True,
        extra_files={
            "assets/payload.zip": payload_zip,
            "assets/bomb.zip": bomb_zip,
            "res/xml/serviceconfig.xml": PACKED_XML_CONFIG.encode("utf-8"),
        },
    )


# ---------------------------------------------------------------------------
# Third review round: indicator-only, launcher, foreign action and shared uid.
# ---------------------------------------------------------------------------

HOME_LAUNCHER_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.launcher" android:versionCode="1" android:versionName="1.0">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
  <uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED"/>
  <application android:label="Home">
    <activity android:name=".LauncherActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.HOME"/>
      </intent-filter>
    </activity>
    <receiver android:name=".Boot" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.BOOT_COMPLETED"/>
      </intent-filter>
    </receiver>
  </application>
</manifest>
"""

LIBRARY_ACTION_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.work" android:versionCode="1" android:versionName="1.0">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
  <application android:label="Work">
    <receiver android:name="androidx.work.impl.diagnostics.DiagnosticsReceiver" android:exported="true">
      <intent-filter>
        <action android:name="androidx.work.diagnostics.REQUEST_DIAGNOSTICS"/>
      </intent-filter>
    </receiver>
    <receiver android:name="com.evil.R" android:exported="true">
      <intent-filter>
        <action android:name="com.other.START"/>
      </intent-filter>
    </receiver>
  </application>
</manifest>
"""


def shared_uid_manifest(shared_uid: str) -> str:
    return f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.shared"
    android:sharedUserId="{shared_uid}"
    android:versionCode="1"
    android:versionName="1.0">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
  <application android:label="Shared">
    <activity android:name=".MainActivity"/>
  </application>
</manifest>
"""


def indicator_only_dex() -> bytes:
    """One strong indicator string and no confirming API call."""
    builder = DexBuilder("Compose.java")
    klass = builder.add_class("Lcom/example/indicator/Compose;")
    klass.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    klass.add_method(
        "compose",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [
            ("const-string", 0, "android.intent.action.SENDTO"),
            ("return-void",),
        ],
    )
    return builder.build()


def simple_class_dex(descriptor: str) -> bytes:
    builder = DexBuilder("Simple.java")
    klass = builder.add_class(descriptor)
    klass.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    return builder.build()


def home_launcher_apk(tmp: Path) -> Path:
    return _write_apk(
        tmp / "home-launcher.apk",
        HOME_LAUNCHER_MANIFEST,
        {"classes.dex": simple_class_dex("Lcom/example/launcher/LauncherActivity;")},
    )


def library_action_apk(tmp: Path) -> Path:
    return _write_apk(
        tmp / "library-action.apk",
        LIBRARY_ACTION_MANIFEST,
        {"classes.dex": simple_class_dex("Lcom/evil/R;")},
    )


def shared_uid_apk(tmp: Path, privileged: bool = True) -> Path:
    shared_uid = "android.uid.system" if privileged else "com.example.shared"
    return _write_apk(
        tmp / ("shared-uid.apk" if privileged else "shared-uid-unprivileged.apk"),
        shared_uid_manifest(shared_uid),
        {"classes.dex": simple_class_dex("Lcom/example/shared/MainActivity;")},
    )


def indicator_only_apk(tmp: Path) -> Path:
    return _write_apk(
        tmp / "indicator-only.apk",
        BENIGN_MANIFEST,
        {"classes.dex": indicator_only_dex()},
    )


# ---------------------------------------------------------------------------
# Fourth review round: renamed libraries, native shell, encrypted payloads.
# ---------------------------------------------------------------------------

RENAMED_PACKAGE = "R9ec6339AX.Re49eaf5AX.Rb76c0a5AX.Ra420a12AX"

RENAMED_PERMISSIONS = [
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.RECORD_AUDIO",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.REQUEST_DELETE_PACKAGES",
]


def renamed_manifest() -> str:
    """A sample-shaped manifest: 99 components, 5 permissions, two categories."""
    permission_lines = "\n".join(
        f'  <uses-permission android:name="{name}"/>' for name in RENAMED_PERMISSIONS
    )
    components = [
        """    <activity android:name=".Main" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
        <category android:name="android.intent.category.LEANBACK_LAUNCHER"/>
      </intent-filter>
    </activity>"""
    ]
    for index in range(98):
        tag = "service" if index % 2 else "receiver"
        components.append(
            f'    <{tag} android:name=".Cmp{index}" android:exported="false"/>'
        )
    return f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="{RENAMED_PACKAGE}"
    android:versionCode="9"
    android:versionName="9.0">
  <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34"/>
{permission_lines}
  <application android:label="System Service">
{chr(10).join(components)}
  </application>
</manifest>
"""


#: AndroidX sub-packages re-rooted under one obfuscated first segment.
RENAMED_ANDROIDX_LAYOUT = {
    "media3/exoplayer": 12,
    "media3/common": 6,
    "glance/appwidget": 6,
    "datastore/preferences": 6,
    "fragment/app": 6,
    "mediarouter/media": 6,
    "credentials/playservices": 6,
    "window/layout": 6,
    "emoji2/text": 6,
    "room/support": 6,
}


def renamed_androidx_dex() -> bytes:
    """66 classes under ``Ltlydtdl/`` that mirror androidx's package layout."""
    builder = DexBuilder("Renamed.java")
    for path, count in RENAMED_ANDROIDX_LAYOUT.items():
        for index in range(count):
            klass = builder.add_class(f"Ltlydtdl/{path}/K{index};")
            klass.add_method(
                "<init>",
                "()V",
                ACC_PUBLIC | ACC_CONSTRUCTOR,
                [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
            )
    return builder.build()


def minimal_elf(
    exports: tuple[str, ...] = (),
    imports: tuple[str, ...] = ("dlopen", "mmap"),
) -> bytes:
    """Build a tiny 64-bit x86_64 ELF with a dynamic symbol table.

    Only the section table and ``.dynsym``/``.dynstr`` are real; the file is
    never loaded or executed, it just exercises the pure-Python parser.
    """
    import struct

    names: list[bytes] = [b""]
    symbols: list[tuple[int, int, int]] = []  # (name_offset, info, shndx)
    seen: set[str] = set()

    def add(name: str, shndx: int) -> None:
        if name in seen:
            return
        seen.add(name)
        encoded = name.encode("ascii")
        offset = sum(len(value) for value in names)
        names.append(encoded + b"\x00")
        symbols.append((offset, 0x12, shndx))

    for name in exports:
        add(name, 1)
    for name in imports:
        add(name, 0)
    dynstr = b"".join(names)
    dynsym = b"\x00" * 24 + b"".join(
        struct.pack("<IBBHQQ", offset, info, 0, shndx, 0, 0)
        for offset, info, shndx in symbols
    )
    shstrtab = b"\x00.dynstr\x00.dynsym\x00.shstrtab\x00"

    def align(value: int, boundary: int = 8) -> int:
        return (value + boundary - 1) // boundary * boundary

    dynstr_off = 64
    dynsym_off = align(dynstr_off + len(dynstr))
    shstr_off = align(dynsym_off + len(dynsym))
    shoff = align(shstr_off + len(shstrtab))

    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # ELFCLASS64
    header[5] = 1  # little endian
    header[6] = 1  # EV_CURRENT
    struct.pack_into("<HHI", header, 16, 3, 62, 1)  # ET_DYN, EM_X86_64, version
    struct.pack_into("<Q", header, 0x28, shoff)
    struct.pack_into("<HHHHHH", header, 0x34, 64, 56, 0, 64, 4, 3)

    def section(name_off: int, sh_type: int, offset: int, size: int, link: int, entsize: int, align_: int) -> bytes:
        return struct.pack(
            "<IIQQQQIIQQ", name_off, sh_type, 0, 0, offset, size, link, 0, align_, entsize
        )

    sections = b"".join(
        [
            b"\x00" * 64,
            section(1, 3, dynstr_off, len(dynstr), 0, 0, 1),
            section(9, 11, dynsym_off, len(dynsym), 1, 24, 8),
            section(17, 3, shstr_off, len(shstrtab), 0, 0, 1),
        ]
    )
    payload = bytearray()
    payload.extend(header)
    payload.extend(b"\x00" * (dynstr_off - len(payload)))
    payload.extend(dynstr)
    payload.extend(b"\x00" * (dynsym_off - len(payload)))
    payload.extend(dynsym)
    payload.extend(b"\x00" * (shstr_off - len(payload)))
    payload.extend(shstrtab)
    payload.extend(b"\x00" * (shoff - len(payload)))
    payload.extend(sections)
    return bytes(payload)


SHELL_EXPORTS = (
    "JNI_OnLoad",
    "Java_np_protect_assets_Shell2Application_i",
    "Java_np_protect_assets_p_a_doHook",
    "Java_np_protect_assets_p_a_doUnhook",
    "lsplant_hook",
)

SHELL_IMPORTS = ("dlopen", "mmap", "mprotect", "__android_log_print")


# ---------------------------------------------------------------------------
# Fifth review round: dropper sample (renamed libs, decryptor, installer).
# ---------------------------------------------------------------------------

DROPPER_PACKAGE = RENAMED_PACKAGE
DROPPER_ASSET = "assets/rpaaTzm.vex"
DROPPER_KEY = "0123456789abcdef"
DROPPER_CIPHER = "AES/ECB/PKCS5PADDING"
DROPPER_RECEIVER = "LR9ec6339AX/Re49eaf5AX/Rb76c0a5AX/Ra420a12AX/R6158429AX;"


def dropper_manifest() -> str:
    """Storage permissions (corroborating) + install permission + launcher."""
    return f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="{DROPPER_PACKAGE}"
    android:versionCode="5"
    android:versionName="5.0">
  <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34"/>
  <uses-permission android:name="android.permission.READ_EXTERNAL_STORAGE"/>
  <uses-permission android:name="android.permission.WRITE_EXTERNAL_STORAGE"/>
  <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES"/>
  <application android:label="System Update">
    <activity android:name=".Main" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
    <receiver android:name=".R6158429AX" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.BOOT_COMPLETED"/>
      </intent-filter>
    </receiver>
  </application>
</manifest>
"""


def dropper_dex() -> bytes:
    """The sample's shape: renamed lib, decryptor, installer, receiver, loader."""
    builder = DexBuilder("Dropper.java")
    # A renamed androidx root with credential-looking strings inside it.
    for path, count in RENAMED_ANDROIDX_LAYOUT.items():
        for index in range(count):
            klass = builder.add_class(f"Ltlydtdl/{path}/K{index};")
            klass.add_method(
                "<init>",
                "()V",
                ACC_PUBLIC | ACC_CONSTRUCTOR,
                [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
            )
    credentials = builder.add_class("Ltlydtdl/credentials/PasswordCredential;")
    credentials.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    credentials.add_method(
        "collect",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [
            ("const-string", 0, "password"),
            ("const-string", 0, "otp"),
            ("const-string", 0, "xposed"),
            ("const-string", 0, ".so"),
            ("const-string", 0, ".enc"),
            ("return-void",),
        ],
    )

    installer = builder.add_class("LR9554ed3AX;")
    installer.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    installer.add_method(
        "install",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [
            ("const-string", 1, DROPPER_ASSET),
            (
                "invoke-virtual",
                [0, 1],
                "Landroid/content/pm/PackageInstaller;->createSession(Landroid/content/pm/PackageInstaller$SessionParams;)I",
            ),
            (
                "invoke-virtual",
                [0, 1],
                "Landroid/content/pm/PackageInstaller;->openSession(I)Landroid/content/pm/PackageInstaller$Session;",
            ),
            (
                "invoke-virtual",
                [0, 1],
                "Landroid/content/pm/PackageInstaller$Session;->openWrite(Ljava/lang/String;JJ)Ljava/io/OutputStream;",
            ),
            (
                "invoke-virtual",
                [0, 1],
                "Landroid/content/pm/PackageInstaller$Session;->commit(Landroid/content/IntentSender;)V",
            ),
            ("return-void",),
        ],
    )

    decryptor = builder.add_class("LR4d236d9AX/R08de05aAX/R9a46f36AX;")
    decryptor.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    decryptor.add_method(
        "decrypt",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [
            ("const-string", 1, DROPPER_CIPHER),
            (
                "invoke-static",
                [1],
                "Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;",
            ),
            ("const-string", 2, DROPPER_KEY),
            (
                "invoke-direct",
                [0, 2, 1],
                "Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V",
            ),
            ("const-string", 3, DROPPER_ASSET),
            (
                "invoke-virtual",
                [3],
                "Landroid/content/res/AssetManager;->open(Ljava/lang/String;)Ljava/io/InputStream;",
            ),
            ("invoke-virtual", [1], "Ljavax/crypto/Cipher;->doFinal([B)[B"),
            (
                "invoke-static",
                [1],
                "Ljava/io/File;->createTempFile(Ljava/lang/String;Ljava/lang/String;)Ljava/io/File;",
            ),
            (
                "invoke-direct",
                [0, 1],
                "Ljava/io/FileWriter;-><init>(Ljava/io/File;)V",
            ),
            ("return-void",),
        ],
    )

    receiver = builder.add_class(DROPPER_RECEIVER, "Landroid/content/BroadcastReceiver;")
    receiver.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    receiver.add_method(
        "onReceive",
        "(Landroid/content/Context;Landroid/content/Intent;)V",
        ACC_PUBLIC,
        [
            # Substrings that must NOT match otp/xposed/.so/.enc.
            ("const-string", 2, "hotpink"),
            ("const-string", 2, "NotProvisionedException"),
            ("const-string", 2, "exposeDummySeekMap"),
            ("const-string", 2, ".software"),
            ("const-string", 2, ".ENCODINGS"),
            ("const/4", 0, 2),
            ("const-string", 1, "LR6158429AX;"),
            (
                "invoke-virtual",
                [0, 1, 0],
                "Landroid/content/pm/PackageManager;->setComponentEnabledSetting(Landroid/content/ComponentName;II)V",
            ),
            # Generic-tier API evidence: composition calls with no indicator.
            ("invoke-direct", [0, 1], "Landroid/content/Intent;-><init>()V"),
            (
                "invoke-virtual",
                [0, 1],
                "Landroid/content/Intent;->setData(Landroid/net/Uri;)Landroid/content/Intent;",
            ),
            (
                "invoke-virtual",
                [0, 1, 2],
                "Landroid/content/Intent;->putExtra(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;",
            ),
            (
                "invoke-virtual",
                [0, 1],
                "Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;",
            ),
            ("return-void",),
        ],
    )

    loader = builder.add_class("Lzload/aa;")
    loader.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    loader.add_method(
        "scan",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [
            ("const-string", 1, "/sdcard/"),
            ("invoke-virtual", [1], "Ljava/io/File;->list()[Ljava/lang/String;"),
            ("invoke-virtual", [1], "Ljava/io/File;->listFiles()[Ljava/io/File;"),
            ("invoke-virtual", [1], "Ljava/io/File;->exists()Z"),
            ("invoke-virtual", [1], "Ljava/io/File;->mkdirs()Z"),
            ("invoke-virtual", [1], "Ljava/io/File;->delete()Z"),
            ("invoke-virtual", [1], "Ljava/io/File;->renameTo(Ljava/io/File;)Z"),
            (
                "invoke-static",
                [1],
                "Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;",
            ),
            (
                "invoke-direct",
                [0, 1, 1, 1, 1],
                "Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V",
            ),
            (
                "invoke-direct",
                [0, 1, 1],
                "Ldalvik/system/PathClassLoader;-><init>(Ljava/lang/String;Ljava/lang/ClassLoader;)V",
            ),
            ("return-void",),
        ],
    )
    # Declared launcher: the entry point that reaches the installer, decryptor
    # and loader methods, so reachability does not classify them as dead code.
    main = builder.add_class(
        "L" + DROPPER_PACKAGE.replace(".", "/") + "/Main;",
        "Landroid/app/Activity;",
    )
    main.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    main.add_method(
        "onCreate",
        "(Landroid/os/Bundle;)V",
        ACC_PUBLIC,
        [
            ("invoke-static", [0], "LR9554ed3AX;->install()V"),
            (
                "invoke-static",
                [0],
                "LR4d236d9AX/R08de05aAX/R9a46f36AX;->decrypt()V",
            ),
            ("invoke-static", [0], "Lzload/aa;->scan()V"),
            ("return-void",),
        ],
    )
    return builder.build()


def dropper_apk(tmp: Path, payload: bytes | None = None) -> Path:
    """Sample-shaped dropper APK; ``payload`` becomes ``assets/rpaaTzm.vex``."""
    return _write_apk(
        tmp / "dropper.apk",
        dropper_manifest(),
        {"classes.dex": dropper_dex()},
        extra_files={DROPPER_ASSET: payload if payload is not None else os.urandom(1024 * 1024)},
    )


def library_only_apk(tmp: Path) -> Path:
    """Generic SMS-composition hits that come only from ``Landroidx/`` code."""
    builder = DexBuilder("Lib.java")
    klass = builder.add_class("Landroidx/test/Compose;")
    klass.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    klass.add_method(
        "compose",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [
            ("invoke-direct", [0, 1], "Landroid/content/Intent;-><init>()V"),
            (
                "invoke-virtual",
                [0, 1],
                "Landroid/content/Intent;->setData(Landroid/net/Uri;)Landroid/content/Intent;",
            ),
            ("return-void",),
        ],
    )
    dex = builder.build()
    return _write_apk(tmp / "library-only.apk", BENIGN_MANIFEST, {"classes.dex": dex})


def plain_cipher_apk(tmp: Path) -> Path:
    """A class that only calls ``Cipher.getInstance``: no read/write chain."""
    builder = DexBuilder("Plain.java")
    klass = builder.add_class("Lcom/example/benign/Plain;")
    klass.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )
    klass.add_method(
        "load",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [
            ("const-string", 1, DROPPER_CIPHER),
            (
                "invoke-static",
                [1],
                "Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;",
            ),
            ("return-void",),
        ],
    )
    return _write_apk(
        tmp / "plain-cipher.apk", BENIGN_MANIFEST, {"classes.dex": builder.build()}
    )


def renamed_packed_sample(tmp: Path) -> Path:
    """Reproduce the packed-sample facts: renamed libs, shell, encrypted blobs."""
    shell = minimal_elf(exports=SHELL_EXPORTS, imports=SHELL_IMPORTS)
    # The zlib stream inflates to a valid but benign DEX: the point of the
    # fixture is that it is followed, not that the payload behaves.
    inflated = zlib.compress(simple_class_dex("Lx/n;"))
    return _write_apk(
        tmp / "renamed-packed.apk",
        renamed_manifest(),
        {"classes.dex": renamed_androidx_dex()},
        extra_files={
            "assets/rpaaTzm.vex": os.urandom(1024 * 1024),
            "assets/lssicfr/kgmkcxouvvsrwq": inflated,
            "assets/pt": os.urandom(320 * 1024),
            "assets/kasperhuesos/x86/a.so": shell,
            "assets/kasperhuesos/x86/b.so": shell,
        },
    )
