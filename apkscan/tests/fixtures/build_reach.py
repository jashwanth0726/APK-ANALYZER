"""Synthetic fixture for the phase-3.5 reachability behaviour.

Origins for the *same* SMS-send call in one APK:

* ``MainActivity.onCreate`` -> ``LibWrapper.go`` (library, recognised by its
  declared gson method signatures) -> ``Worker.reachable`` : the app entry
  reaches an app method *through* a library wrapper, so the technique is
  detected and the path records the intent frame (the first app frame that
  hands control to library code);
* ``Worker.dead`` : app-origin but nothing calls it, so it is dead code and
  must never raise a status;
* ``La/b;`` : obfuscated root that extends ``AppCompatActivity``, so structural
  evidence makes it library code and it stays library evidence;
* ``Lq/z;`` : a manifest-declared *library* service (recognised by its declared
  gson method signatures and kept out of the component-package trust) whose
  ``onCreate`` sends the SMS.  It is reachable only from a library entry point,
  so it is ``library_driven`` evidence that can never raise a status.

``dead_only_apk`` keeps only the unreachable classes so that disabling
reachability demonstrably changes a status; ``library_only_apk`` keeps only the
library component.
"""
from __future__ import annotations

from pathlib import Path

import build
from dexgen import ACC_CONSTRUCTOR, ACC_PUBLIC, ACC_STATIC, DexBuilder

SMS_SEND = (
    "Landroid/telephony/SmsManager;->sendTextMessage("
    "Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;"
    "Landroid/app/PendingIntent;Landroid/app/PendingIntent;)V"
)

#: Two gson signatures: LIBRARY_METHOD_SIGNATURE_MIN distinct matches make a
#: class library code without looking at its package name.
GSON_SIGNATURES = (
    ("toJson", "(Ljava/lang/Object;)Ljava/lang/String;"),
    ("fromJson", "(Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;"),
)

REACH_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.reach" android:versionCode="1" android:versionName="1.0">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
  <uses-permission android:name="android.permission.SEND_SMS"/>
  <application android:label="Reach">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
    <service android:name="q.z" android:exported="false"/>
  </application>
</manifest>
"""

#: The dead-only DEX does not contain the library service, so this manifest
#: must not declare it: a declared-but-absent component would (correctly) make
#: reachability incomplete and turn dead code into unknown.
DEAD_ONLY_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.reach" android:versionCode="1" android:versionName="1.0">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
  <uses-permission android:name="android.permission.SEND_SMS"/>
  <application android:label="Reach">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
  </application>
</manifest>
"""

LIBRARY_ONLY_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.reach" android:versionCode="1" android:versionName="1.0">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
  <uses-permission android:name="android.permission.SEND_SMS"/>
  <application android:label="Reach">
    <service android:name="q.z" android:exported="false"/>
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


def _library_signatures(klass) -> None:
    for name, proto in GSON_SIGNATURES:
        klass.add_method(name, proto, ACC_PUBLIC, [("return-void",)])


def _app_classes(builder: DexBuilder, *, call_through_wrapper: bool) -> None:
    main = builder.add_class(
        "Lcom/example/reach/MainActivity;", "Landroid/app/Activity;"
    )
    _constructor(builder, main)
    if call_through_wrapper:
        # App entry -> library wrapper -> app worker -> SMS.
        main.add_method(
            "onCreate",
            "(Landroid/os/Bundle;)V",
            ACC_PUBLIC,
            [
                ("invoke-static", [0], "Lcom/lib/LibWrapper;->go()V"),
                ("return-void",),
            ],
        )
    else:
        main.add_method(
            "onCreate",
            "(Landroid/os/Bundle;)V",
            ACC_PUBLIC,
            [("const-string", 1, "nothing happens here"), ("return-void",)],
        )
    worker = builder.add_class("Lcom/example/reach/Worker;")
    _constructor(builder, worker)
    worker.add_method(
        "reachable",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [("invoke-virtual/range", [0, 1, 1, 1, 1, 1], SMS_SEND), ("return-void",)],
    )
    worker.add_method(
        "dead",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [("invoke-virtual/range", [0, 1, 1, 1, 1, 1], SMS_SEND), ("return-void",)],
    )


def _library_classes(builder: DexBuilder) -> None:
    # Library wrapper: library by its declared method signatures, called by the
    # app entry point.  It calls back into the app's Worker.
    wrapper = builder.add_class("Lcom/lib/LibWrapper;")
    _constructor(builder, wrapper)
    _library_signatures(wrapper)
    wrapper.add_method(
        "go",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [
            (
                "invoke-static",
                [0],
                "Lcom/example/reach/Worker;->reachable()V",
            ),
            ("return-void",),
        ],
    )
    # Obfuscated root with structural library evidence.
    library = builder.add_class(
        "La/b;", "Landroidx/appcompat/app/AppCompatActivity;"
    )
    _constructor(builder, library)
    library.add_method(
        "run",
        "()V",
        ACC_PUBLIC,
        [("invoke-virtual/range", [0, 1, 1, 1, 1, 1], SMS_SEND), ("return-void",)],
    )


def _library_service(builder: DexBuilder) -> None:
    service = builder.add_class("Lq/z;", "Landroid/app/Service;")
    _constructor(builder, service)
    # Two gson signatures: library by method evidence, even though the manifest
    # declares this class as a component.
    _library_signatures(service)
    service.add_method(
        "onCreate",
        "()V",
        ACC_PUBLIC,
        [("invoke-virtual/range", [0, 1, 1, 1, 1, 1], SMS_SEND), ("return-void",)],
    )


def reach_dex() -> bytes:
    builder = DexBuilder("MainActivity.java")
    _app_classes(builder, call_through_wrapper=True)
    _library_classes(builder)
    _library_service(builder)
    return builder.build()


def dead_only_dex() -> bytes:
    builder = DexBuilder("MainActivity.java")
    _app_classes(builder, call_through_wrapper=False)
    _library_classes(builder)
    return builder.build()


def library_only_dex() -> bytes:
    builder = DexBuilder("MainActivity.java")
    _library_service(builder)
    return builder.build()


def reach_apk(tmp: Path) -> Path:
    return build._write_apk(
        tmp / "reach.apk", REACH_MANIFEST, {"classes.dex": reach_dex()}
    )


def dead_only_apk(tmp: Path) -> Path:
    return build._write_apk(
        tmp / "reach-dead.apk",
        DEAD_ONLY_MANIFEST,
        {"classes.dex": dead_only_dex()},
    )


def library_only_apk(tmp: Path) -> Path:
    return build._write_apk(
        tmp / "reach-library.apk",
        LIBRARY_ONLY_MANIFEST,
        {"classes.dex": library_only_dex()},
    )
