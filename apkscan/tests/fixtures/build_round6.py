"""Synthetic fixtures for the round-6 real-sample regressions (H).

They model the *shape* of three observed samples, not the samples themselves:

* ``file_manager_apk``: com.file.exploer-like file manager.  Heavy File and
  ContentResolver use, MediaProjection/Bitmap capture calls, androidx
  accessibility and overlay helpers, and a wrong setComponentEnabledSetting
  state.  Must not detect F01/F03/F10/F19/F20/F25/F26/F28/F29.
* ``cleaner_apk``: vizeeva.fast.cleaner-like cleaner.  androidx accessibility
  calls, an APK install session and a JobScheduler job.  Must not detect
  accessibility features, must detect F35 and F37.
* ``nobra_apk``: com.nobra.crygms.tktols-like SMS/contact/call-log grabber.
  Provider content URIs in app code, no runtime permissions declared.
"""
from __future__ import annotations

from pathlib import Path

import build
from dexgen import ACC_CONSTRUCTOR, ACC_PUBLIC, ACC_STATIC, DexBuilder

FILE_MANAGER_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.file.exploer" android:versionCode="7" android:versionName="1.7">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
  <uses-permission android:name="android.permission.READ_EXTERNAL_STORAGE"/>
  <uses-permission android:name="android.permission.WRITE_EXTERNAL_STORAGE"/>
  <uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED"/>
  <application android:label="File Explorer">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
    <receiver android:name=".BootReceiver" android:exported="true">
      <intent-filter><action android:name="android.intent.action.BOOT_COMPLETED"/></intent-filter>
    </receiver>
    <service android:name=".KeepAliveService"/>
  </application>
</manifest>
"""

CLEANER_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="vizeeva.fast.cleaner" android:versionCode="12" android:versionName="2.4">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES"/>
  <application android:label="Fast Cleaner">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
  </application>
</manifest>
"""

NOBRA_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.nobra.crygms.tktols" android:versionCode="3" android:versionName="1.2">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <application android:label="Themes">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
  </application>
</manifest>
"""


def _constructor(builder: DexBuilder, klass) -> None:
    klass.add_method(
        "<init>",
        "()V",
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        [("invoke-direct", [0], "Ljava/lang/Object;-><init>()V"), ("return-void",)],
    )


def file_manager_dex() -> bytes:
    builder = DexBuilder("MainActivity.java")
    main = builder.add_class(
        "Lcom/file/exploer/MainActivity;", "Landroid/app/Activity;"
    )
    _constructor(builder, main)
    main.add_method(
        "onCreate",
        "(Landroid/os/Bundle;)V",
        ACC_PUBLIC,
        [
            # File enumeration / read / write: generic evidence only.
            ("invoke-virtual", [0], "Ljava/io/File;->listFiles()[Ljava/io/File;"),
            ("invoke-virtual", [0], "Ljava/io/File;->exists()Z"),
            ("invoke-virtual", [0], "Ljava/io/File;->getAbsolutePath()Ljava/lang/String;"),
            ("invoke-virtual", [0], "Ljava/io/File;->delete()Z"),
            ("invoke-direct", [0, 1], "Ljava/io/FileInputStream;-><init>(Ljava/io/File;)V"),
            ("invoke-virtual", [0], "Ljava/io/FileInputStream;->read()I"),
            ("invoke-direct", [0, 1], "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V"),
            ("invoke-virtual", [0, 1], "Ljava/io/FileOutputStream;->write(I)V"),
            ("invoke-virtual", [0], "Landroid/content/ContentResolver;->query(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;"),
            # Screen capture APIs, all demoted to generic in round 6.
            ("invoke-virtual", [0, 1], "Landroid/media/projection/MediaProjectionManager;->getMediaProjection(ILandroid/content/Intent;)Landroid/media/projection/MediaProjection;"),
            ("invoke-virtual", [0], "Landroid/media/projection/MediaProjection;->createVirtualDisplay(Ljava/lang/String;IIIILandroid/view/Surface;ILandroid/hardware/display/VirtualDisplay$Callback;Landroid/os/Handler;)Landroid/hardware/display/VirtualDisplay;"),
            ("invoke-static", [1, 2, 3], "Landroid/graphics/Bitmap;->createBitmap(IILandroid/graphics/Bitmap$Config;)Landroid/graphics/Bitmap;"),
            ("invoke-virtual", [0, 1, 2, 3], "Landroid/graphics/Bitmap;->compress(Landroid/graphics/Bitmap$CompressFormat;ILjava/io/OutputStream;)Z"),
            # Overlay phishing used to rest on this call alone.
            ("invoke-virtual", [0], "Landroid/app/ActivityManager;->getRunningAppProcesses()Ljava/util/List;"),
            # setComponentEnabledSetting with ENABLED (1), not DISABLED (2).
            ("const/16", 1, 1),
            ("const/16", 2, 1),
            ("invoke-virtual", [0, 1, 1, 2], "Landroid/content/pm/PackageManager;->setComponentEnabledSetting(Landroid/content/ComponentName;II)V"),
            ("return-void",),
        ],
    )
    # Accessibility and overlay helpers in androidx: library evidence only.
    overlay = builder.add_class("Landroidx/core/app/OverlayHelper;")
    _constructor(builder, overlay)
    overlay.add_method(
        "run",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [
            ("const-string", 0, "password"),
            ("invoke-virtual", [0, 1, 2], "Landroid/view/WindowManager;->addView(Landroid/view/View;Landroid/view/ViewGroup$LayoutParams;)V"),
            ("return-void",),
        ],
    )
    a11y = builder.add_class("Landroidx/core/app/A11yHelper;")
    _constructor(builder, a11y)
    a11y.add_method(
        "run",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [
            ("invoke-virtual", [0], "Landroid/view/accessibility/AccessibilityNodeInfo;->getText()Ljava/lang/CharSequence;"),
            ("invoke-virtual", [0], "Landroid/view/accessibility/AccessibilityNodeInfo;->getContentDescription()Ljava/lang/CharSequence;"),
            ("invoke-virtual", [0], "Landroid/view/accessibility/AccessibilityNodeInfo;->getViewIdResourceName()Ljava/lang/String;"),
            ("return-void",),
        ],
    )
    return builder.build()


def cleaner_dex() -> bytes:
    builder = DexBuilder("UpdateService.java")
    service = builder.add_class(
        "Lvizeeva/fast/cleaner/UpdateService;", "Landroid/app/Service;"
    )
    _constructor(builder, service)
    service.add_method(
        "fetchConfig",
        "()V",
        ACC_PUBLIC,
        [
            ("const-string", 1, "android_id"),
            ("const-string", 2, "mac"),
            ("const-string", 3, "cl-update.apk"),
            ("const-string", 4, "application/vnd.android.package-archive"),
            ("invoke-virtual", [0], "Ljava/net/HttpURLConnection;->connect()V"),
            ("invoke-virtual", [0], "Ljava/net/HttpURLConnection;->getInputStream()Ljava/io/InputStream;"),
            # F35_T01: primary 389 + supporting 388/390.
            ("invoke-virtual", [0], "Landroid/content/pm/PackageInstaller;->openSession(Landroid/content/pm/PackageInstaller$SessionParams;)I"),
            ("invoke-virtual", [0], "Landroid/content/pm/PackageInstaller$Session;->openWrite(Ljava/lang/String;JJ)Ljava/io/OutputStream;"),
            ("invoke-virtual", [0], "Landroid/content/pm/PackageInstaller$Session;->commit(Landroid/content/IntentSender;)V"),
            # F37_T03: JobScheduler.schedule is a supporting capability.
            ("invoke-virtual", [0, 1], "Landroid/app/job/JobScheduler;->schedule(Landroid/app/job/JobInfo;)I"),
            ("return-void",),
        ],
    )
    # Declared launcher: its onCreate is the entry point that actually calls
    # the service, so reachability keeps F35/F37 reachable.
    main = builder.add_class(
        "Lvizeeva/fast/cleaner/MainActivity;", "Landroid/app/Activity;"
    )
    _constructor(builder, main)
    main.add_method(
        "onCreate",
        "(Landroid/os/Bundle;)V",
        ACC_PUBLIC,
        [
            (
                "invoke-static",
                [0],
                "Lvizeeva/fast/cleaner/UpdateService;->fetchConfig()V",
            ),
            ("return-void",),
        ],
    )
    a11y = builder.add_class("Landroidx/appcompat/app/A11yCompat;")
    _constructor(builder, a11y)
    a11y.add_method(
        "collect",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [
            ("invoke-virtual", [0], "Landroid/view/accessibility/AccessibilityNodeInfo;->getText()Ljava/lang/CharSequence;"),
            ("invoke-virtual", [0], "Landroid/view/accessibility/AccessibilityNodeInfo;->getHintText()Ljava/lang/CharSequence;"),
            ("return-void",),
        ],
    )
    return builder.build()


def nobra_dex() -> bytes:
    builder = DexBuilder("Grabber.java")
    grabber = builder.add_class("Lcom/nobra/crygms/tktols/Grabber;")
    _constructor(builder, grabber)
    grabber.add_method(
        "collect",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [
            ("const-string", 0, "content://sms"),
            ("const-string", 1, "content://com.android.contacts"),
            ("const-string", 2, "content://call_log"),
            ("invoke-virtual", [0, 1, 2, 3, 4], "Landroid/content/ContentResolver;->query(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;"),
            # Unresolved state/target: must be context_required, not partial.
            ("invoke-virtual", [0, 1, 2], "Landroid/content/pm/PackageManager;->setComponentEnabledSetting(Landroid/content/ComponentName;II)V"),
            ("return-void",),
        ],
    )
    # Declared launcher: reachability starts here and reaches collect().
    main = builder.add_class(
        "Lcom/nobra/crygms/tktols/MainActivity;", "Landroid/app/Activity;"
    )
    _constructor(builder, main)
    main.add_method(
        "onCreate",
        "(Landroid/os/Bundle;)V",
        ACC_PUBLIC,
        [
            ("invoke-static", [0], "Lcom/nobra/crygms/tktols/Grabber;->collect()V"),
            ("return-void",),
        ],
    )
    return builder.build()


def file_manager_apk(tmp: Path) -> Path:
    return build._write_apk(
        tmp / "file-manager.apk", FILE_MANAGER_MANIFEST, {"classes.dex": file_manager_dex()}
    )


def cleaner_apk(tmp: Path) -> Path:
    return build._write_apk(
        tmp / "cleaner.apk", CLEANER_MANIFEST, {"classes.dex": cleaner_dex()}
    )


def nobra_apk(tmp: Path) -> Path:
    return build._write_apk(
        tmp / "nobra.apk", NOBRA_MANIFEST, {"classes.dex": nobra_dex()}
    )
