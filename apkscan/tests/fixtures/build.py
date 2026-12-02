"""Build synthetic, benign APK fixtures in a temp directory."""
from __future__ import annotations

import zipfile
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


def _write_apk(path: Path, manifest: str, dex_files: dict[str, bytes], fake_encrypt: bool = False) -> Path:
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
