"""Fixtures for the opt-in call graph and dynamic-loading detection.

Four cases call the *same* sensitive API (``SmsManager.sendTextMessage``):

1. ``Worker.reachable`` -- an app method called from ``MainActivity.onCreate``
   (app manifest component): ``app_reachable`` and detected;
2. ``Worker.dead`` -- an app method nothing calls: ``unreachable`` (dead code);
3. ``Lq/z;`` -- a manifest-declared *library* service (gson method signatures)
   reachable only from its own library entry: ``library_driven``;
4. ``LBg;`` -- a ``Thread`` subclass whose ``run`` is started with
   ``Thread.start()`` from the app entry: ``app_reachable``.

``loader_apk`` adds a ``DexClassLoader`` call with a constant path and a
manifest component that is missing from the DEX, which makes reachability
incomplete; ``encrypted_loader_apk`` also carries a high-entropy payload.
``library_loader_apk`` keeps the loader call inside a library class only.
``links_apk`` adds an inner class (``Foo$1``) so report links must encode ``$``.
"""
from __future__ import annotations

import os
from pathlib import Path

import build
from dexgen import ACC_CONSTRUCTOR, ACC_PUBLIC, ACC_STATIC, DexBuilder

SMS_SEND = (
    "Landroid/telephony/SmsManager;->sendTextMessage("
    "Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;"
    "Landroid/app/PendingIntent;Landroid/app/PendingIntent;)V"
)

DEX_LOADER_INIT = (
    "Ldalvik/system/DexClassLoader;-><init>("
    "Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;"
    "Ljava/lang/ClassLoader;)V"
)

GSON_SIGNATURES = (
    ("toJson", "(Ljava/lang/Object;)Ljava/lang/String;"),
    ("fromJson", "(Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;"),
)

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.cg" android:versionCode="1" android:versionName="1.0">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
  <uses-permission android:name="android.permission.SEND_SMS"/>
  <application android:label="CG">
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

#: Declares a component the DEX does not contain: reachability cannot prove
#: that nothing loads it, so "unreachable" must degrade to "unknown".
LOADER_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.cg" android:versionCode="1" android:versionName="1.0">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
  <uses-permission android:name="android.permission.SEND_SMS"/>
  <application android:label="CG">
    <activity android:name=".MainActivity" android:exported="true"/>
    <service android:name=".MissingService" android:exported="false"/>
  </application>
</manifest>
"""

LIBRARY_LOADER_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.cg" android:versionCode="1" android:versionName="1.0">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
  <application android:label="CG">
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


def _sms(klass, name: str = "run") -> None:
    klass.add_method(
        name,
        "()V",
        ACC_PUBLIC,
        [("invoke-virtual/range", [0, 1, 1, 1, 1, 1], SMS_SEND), ("return-void",)],
    )


def four_case_dex() -> bytes:
    builder = DexBuilder("MainActivity.java")
    main = builder.add_class("Lcom/example/cg/MainActivity;", "Landroid/app/Activity;")
    _constructor(builder, main)
    main.add_method(
        "onCreate",
        "(Landroid/os/Bundle;)V",
        ACC_PUBLIC,
        [
            (
                "invoke-static",
                [0],
                "Lcom/example/cg/Worker;->reachable()V",
            ),
            ("new-instance", 0, "Lcom/example/cg/Bg;"),
            ("invoke-virtual", [0], "Ljava/lang/Thread;->start()V"),
            ("return-void",),
        ],
    )
    worker = builder.add_class("Lcom/example/cg/Worker;")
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
    background = builder.add_class(
        "Lcom/example/cg/Bg;", "Ljava/lang/Thread;"
    )
    _constructor(builder, background)
    _sms(background, "run")

    # Manifest-declared library service: library by its method signatures.
    service = builder.add_class("Lq/z;", "Landroid/app/Service;")
    _constructor(builder, service)
    for name, proto in GSON_SIGNATURES:
        service.add_method(name, proto, ACC_PUBLIC, [("return-void",)])
    _sms(service, "onCreate")
    return builder.build()


def loader_dex(*, include_inner: bool = False, reflection: bool = False) -> bytes:
    builder = DexBuilder("MainActivity.java")
    main = builder.add_class("Lcom/example/cg/MainActivity;", "Landroid/app/Activity;")
    _constructor(builder, main)
    code: list[tuple] = [
        ("new-instance", 0, "Ldalvik/system/DexClassLoader;"),
        ("const-string", 1, "/data/user/0/com.example.cg/code_cache/payload.dex"),
        ("invoke-direct", [0, 1, 1, 1, 1], DEX_LOADER_INIT),
    ]
    if reflection:
        # v5 is never assigned a string: the loaded class name is unresolved.
        code.append(
            (
                "invoke-static",
                [5],
                "Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;",
            )
        )
    code.append(("return-void",))
    main.add_method("onCreate", "(Landroid/os/Bundle;)V", ACC_PUBLIC, code)
    worker = builder.add_class("Lcom/example/cg/Worker;")
    _constructor(builder, worker)
    worker.add_method(
        "dead",
        "()V",
        ACC_PUBLIC | ACC_STATIC,
        [("invoke-virtual/range", [0, 1, 1, 1, 1, 1], SMS_SEND), ("return-void",)],
    )
    if include_inner:
        inner = builder.add_class("Lcom/example/cg/Foo$1;")
        _constructor(builder, inner)
        inner.add_method(
            "run",
            "()V",
            ACC_PUBLIC,
            [("invoke-virtual/range", [0, 1, 1, 1, 1, 1], SMS_SEND), ("return-void",)],
        )
    return builder.build()


def library_loader_dex() -> bytes:
    builder = DexBuilder("LibraryService.java")
    service = builder.add_class("Lq/z;", "Landroid/app/Service;")
    _constructor(builder, service)
    for name, proto in GSON_SIGNATURES:
        service.add_method(name, proto, ACC_PUBLIC, [("return-void",)])
    service.add_method(
        "onCreate",
        "()V",
        ACC_PUBLIC,
        [
            ("new-instance", 0, "Ldalvik/system/DexClassLoader;"),
            ("const-string", 1, "/data/data/q.z/files/plugin.dex"),
            ("invoke-direct", [0, 1, 1, 1, 1], DEX_LOADER_INIT),
            ("return-void",),
        ],
    )
    return builder.build()


def four_case_apk(tmp: Path) -> Path:
    return build._write_apk(
        tmp / "callgraph.apk", MANIFEST, {"classes.dex": four_case_dex()}
    )


def loader_apk(
    tmp: Path,
    *,
    encrypted: bool = False,
    inner: bool = False,
    reflection: bool = False,
) -> Path:
    extra = {}
    if encrypted:
        extra["assets/blob.bin"] = os.urandom(300 * 1024)
    name = "loader-encrypted.apk" if encrypted else "loader.apk"
    return build._write_apk(
        tmp / name,
        LOADER_MANIFEST,
        {"classes.dex": loader_dex(include_inner=inner, reflection=reflection)},
        extra_files=extra,
    )


def library_loader_apk(tmp: Path) -> Path:
    return build._write_apk(
        tmp / "library-loader.apk",
        LIBRARY_LOADER_MANIFEST,
        {"classes.dex": library_loader_dex()},
    )


def links_apk(tmp: Path) -> Path:
    return build._write_apk(
        tmp / "links.apk",
        LOADER_MANIFEST,
        {"classes.dex": loader_dex(include_inner=True)},
    )


def many_dynamic_dex(*, reflection: int = 12, native: int = 12) -> bytes:
    """More dynamic call sites than the HTML display limit."""
    builder = DexBuilder("MainActivity.java")
    main = builder.add_class("Lcom/example/cg/MainActivity;", "Landroid/app/Activity;")
    _constructor(builder, main)
    code: list[tuple] = [
        ("new-instance", 0, "Ldalvik/system/DexClassLoader;"),
        ("const-string", 1, "/data/user/0/com.example.cg/code_cache/payload.dex"),
        ("invoke-direct", [0, 1, 1, 1, 1], DEX_LOADER_INIT),
        ("return-void",),
    ]
    main.add_method("onCreate", "(Landroid/os/Bundle;)V", ACC_PUBLIC, code)
    for index in range(reflection):
        main.add_method(
            f"reflect{index:02d}",
            "()V",
            ACC_PUBLIC | ACC_STATIC,
            [
                (
                    "invoke-static",
                    [5],
                    "Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;",
                ),
                ("return-void",),
            ],
        )
    for index in range(native):
        main.add_method(
            f"native{index:02d}",
            "()V",
            ACC_PUBLIC | ACC_STATIC,
            [
                ("const-string", 1, f"packed{index:02d}"),
                (
                    "invoke-static",
                    [1],
                    "Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V",
                ),
                ("return-void",),
            ],
        )
    return builder.build()


def many_dynamic_apk(tmp: Path) -> Path:
    return build._write_apk(
        tmp / "many-dynamic.apk",
        LOADER_MANIFEST,
        {"classes.dex": many_dynamic_dex()},
    )


def multidex_apk(tmp: Path) -> Path:
    """A second DEX with its own loader site, so multidex paths are linked."""
    builder = DexBuilder("Secondary.java")
    secondary = builder.add_class("Lcom/example/cg/Secondary;", "Landroid/app/Activity;")
    _constructor(builder, secondary)
    secondary.add_method(
        "onCreate",
        "(Landroid/os/Bundle;)V",
        ACC_PUBLIC,
        [
            ("new-instance", 0, "Ldalvik/system/DexClassLoader;"),
            ("const-string", 1, "/data/user/0/com.example.cg/files/second.dex"),
            ("invoke-direct", [0, 1, 1, 1, 1], DEX_LOADER_INIT),
            ("return-void",),
        ],
    )
    return build._write_apk(
        tmp / "multidex.apk",
        LOADER_MANIFEST,
        {
            "classes.dex": loader_dex(include_inner=True),
            "classes2.dex": builder.build(),
        },
    )
