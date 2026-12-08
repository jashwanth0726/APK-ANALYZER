"""Phase 6b: dropper, decryptor and installer-chain locator (report only).

The instruction trace itself is collected in ``p2_disasm.trace`` while the
disassembler walks the classes; this module groups that trace per class and
looks for the sample's own *shape*:

* a class that opens an asset or file, initialises a cipher (or XORs bytes)
  and writes the result somewhere -- the classic decrypt-to-temp-file step;
* ``PackageInstaller`` session -> open -> write -> commit, which installs
  another APK without a user-driven package installer UI;
* ``setComponentEnabledSetting`` on the app's own components.

Nothing here changes a technique status and no code is ever executed.  A
constant key is kept in memory for the opt-in decryptor only; the report gets
its *length* and ``constant_string`` provenance, never its value.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from ..config import Config
from ..logging_util import get_logger
from ..models import Location
from ..p1_extract.extract import Extracted
from ..p2_disasm.trace import BehaviorTracer, TraceEvent
from ..p5_manifest.manifest import ManifestInfo

log = get_logger(__name__)

_MAX_FINDINGS = 32

_LAUNCHER_CATEGORIES = (
    "android.intent.category.LAUNCHER",
    "android.intent.category.HOME",
    "android.intent.category.LEANBACK_LAUNCHER",
    "android.intent.category.CAR_LAUNCHER",
)

_INSTALLER_STEPS = ("createSession", "openSession", "openWrite", "commit", "abandon")

_COMPONENT_STATE_NAMES = {
    0: "COMPONENT_ENABLED_STATE_DEFAULT",
    1: "COMPONENT_ENABLED_STATE_ENABLED",
    2: "COMPONENT_ENABLED_STATE_DISABLED",
    3: "COMPONENT_ENABLED_STATE_DISABLED_USER",
    4: "COMPONENT_ENABLED_STATE_DISABLED_UNTIL_USED",
}


@dataclass
class PayloadDecryption:
    """One decrypt-and-write chain.  ``key``/``iv`` are never serialised."""

    class_name: str
    method: str
    algorithm: str
    key_source: str
    key_length: int
    asset: str
    smali_file: str
    line: int
    dex_source: str = "base"
    key: bytes | None = field(default=None, repr=False, compare=False)
    iv: bytes | None = field(default=None, repr=False, compare=False)

    def to_json(self) -> dict[str, Any]:
        return {
            "class": self.class_name,
            "method": self.method,
            "algorithm": self.algorithm,
            "key_source": self.key_source,
            "key_length": self.key_length,
            "asset": self.asset,
            "smali_file": self.smali_file,
            "line": self.line,
            "dex_source": self.dex_source,
        }


@dataclass
class InstallerSession:
    class_name: str
    method: str
    steps: list[str]
    permission_declared: bool
    smali_file: str
    line: int
    dex_source: str = "base"

    def to_json(self) -> dict[str, Any]:
        return {
            "class": self.class_name,
            "method": self.method,
            "steps": self.steps,
            "permission_declared": self.permission_declared,
            "smali_file": self.smali_file,
            "line": self.line,
            "dex_source": self.dex_source,
        }


@dataclass
class ComponentToggle:
    class_name: str
    method: str
    state: int | None
    state_name: str
    target: str
    target_launcher: bool
    smali_file: str
    line: int
    dex_source: str = "base"

    def to_json(self) -> dict[str, Any]:
        return {
            "class": self.class_name,
            "method": self.method,
            "state": self.state,
            "state_name": self.state_name,
            "target": self.target,
            "target_launcher": self.target_launcher,
            "smali_file": self.smali_file,
            "line": self.line,
            "dex_source": self.dex_source,
        }


@dataclass
class BehaviorResult:
    payload_decryption: list[PayloadDecryption] = field(default_factory=list)
    installer_session: list[InstallerSession] = field(default_factory=list)
    component_toggle: list[ComponentToggle] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not (
            self.payload_decryption or self.installer_session or self.component_toggle
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "payload_decryption": [item.to_json() for item in self.payload_decryption],
            "installer_session": [item.to_json() for item in self.installer_session],
            "component_toggle": [item.to_json() for item in self.component_toggle],
        }


def launcher_names(manifest: ManifestInfo | None) -> set[str]:
    """Simple and fully qualified names of the declared launcher activities."""
    names: set[str] = set()
    if manifest is None or not manifest.available:
        return names
    for component in manifest.components:
        if component.get("type") not in ("activity", "activity-alias"):
            continue
        actions = component.get("actions") or []
        categories = component.get("categories") or []
        if "android.intent.action.MAIN" not in actions:
            continue
        if not any(category in categories for category in _LAUNCHER_CATEGORIES):
            continue
        name = str(component.get("name") or "")
        if not name:
            continue
        names.add(name)
        names.add(name.rsplit(".", 1)[-1])
        names.add("L" + name.replace(".", "/") + ";")
    return names


def _resolve_asset(strings: Iterable[str], asset_paths: list[str]) -> str:
    for value in strings:
        cleaned = value.strip().lstrip("/")
        if not cleaned:
            continue
        for path in asset_paths:
            if cleaned == path or cleaned == path.rsplit("/", 1)[-1]:
                return path
            if path.endswith("/" + cleaned):
                return path
    return ""


def _constant_key(strings: Iterable[str]) -> bytes | None:
    for value in reversed(list(strings)):
        encoded = value.encode("utf-8", "replace")
        if len(encoded) in (16, 24, 32) and value.isprintable():
            return encoded
    return None


def _strings_for(events: list[TraceEvent], method: str | None = None) -> list[str]:
    return [
        str(event.detail.get("value") or "")
        for event in events
        if event.kind == "string"
        and (method is None or event.method == method)
        and event.detail.get("value")
    ]


def analyze_behaviors(
    tracer: BehaviorTracer,
    extracted: Extracted,
    manifest: ManifestInfo | None,
    config: Config,
) -> BehaviorResult:
    """Group the trace per class and locate the dropper-shaped chains."""
    result = BehaviorResult()
    asset_paths = [
        str(asset.get("path") or "") for asset in extracted.assets if asset.get("path")
    ]
    launchers = launcher_names(manifest)
    launcher_descriptors = {
        "L" + name.replace(".", "/") + ";" for name in launchers
    }
    permissions = set(manifest.permissions) if manifest is not None else set()
    install_permission = any(
        value in permissions
        for value in (
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "android.permission.INSTALL_PACKAGES",
        )
    )
    by_class: dict[str, list[TraceEvent]] = defaultdict(list)
    for event in tracer.events:
        by_class[event.class_name].append(event)

    for class_name, events in sorted(by_class.items()):
        strings = [
            str(event.detail.get("value") or "")
            for event in events
            if event.kind == "string" and event.detail.get("value")
        ]
        ciphers = [event for event in events if event.kind == "cipher"]
        xor_events = [event for event in events if event.kind == "xor"]
        reads = [event for event in events if event.kind in ("asset_open", "file_read")]
        writes = [event for event in events if event.kind == "file_write"]
        key_material = [event for event in events if event.kind == "key_material"]

        if (
            (ciphers or xor_events)
            and reads
            and writes
            and len(result.payload_decryption) < _MAX_FINDINGS
        ):
            anchor = (ciphers or xor_events)[0]
            method_strings = _strings_for(events, anchor.method) or strings
            algorithm = (
                str(ciphers[0].detail.get("algorithm") or "") if ciphers else "XOR"
            )
            key = _constant_key(method_strings)
            if key is not None:
                key_source = "constant_string"
            elif key_material:
                key_source = "derived"
            else:
                key_source = "unknown"
            iv = None
            if key is not None and "CBC" in algorithm.upper():
                for value in reversed(method_strings):
                    encoded = value.encode("utf-8", "replace")
                    if len(encoded) == 16 and value.isprintable() and encoded != key:
                        iv = encoded
                        break
            result.payload_decryption.append(
                PayloadDecryption(
                    class_name=class_name,
                    method=anchor.method,
                    algorithm=algorithm,
                    key_source=key_source,
                    key_length=len(key) if key else 0,
                    asset=_resolve_asset(method_strings + strings, asset_paths),
                    smali_file=anchor.smali_file,
                    line=anchor.line,
                    dex_source=anchor.source,
                    key=key,
                    iv=iv,
                )
            )

        installer_events = [event for event in events if event.kind == "installer"]
        steps = {str(event.detail.get("step") or "") for event in installer_events}
        if (
            "createSession" in steps
            and "commit" in steps
            and len(result.installer_session) < _MAX_FINDINGS
        ):
            ordered = [
                step for step in _INSTALLER_STEPS if step in steps and step != "abandon"
            ]
            anchor = installer_events[0]
            result.installer_session.append(
                InstallerSession(
                    class_name=class_name,
                    method=anchor.method,
                    steps=ordered,
                    permission_declared=install_permission,
                    smali_file=anchor.smali_file,
                    line=anchor.line,
                    dex_source=anchor.source,
                )
            )

        for event in events:
            if event.kind != "component_enable":
                continue
            if len(result.component_toggle) >= _MAX_FINDINGS:
                break
            state = event.detail.get("state")
            state_value = state if isinstance(state, int) else None
            target = str(event.detail.get("target") or "")
            result.component_toggle.append(
                ComponentToggle(
                    class_name=class_name,
                    method=event.method,
                    state=state_value,
                    state_name=_COMPONENT_STATE_NAMES.get(state_value or -1, "unknown"),
                    target=target,
                    target_launcher=bool(target and target in launchers)
                    or class_name in launcher_descriptors,
                    smali_file=event.smali_file,
                    line=event.line,
                    dex_source=event.source,
                )
            )
    log.debug(
        "behavior trace: %d events, %d decrypt chain(s), %d installer chain(s), %d toggle(s)",
        len(tracer.events),
        len(result.payload_decryption),
        len(result.installer_session),
        len(result.component_toggle),
    )
    return result


def dropper_verdict(
    behaviors: BehaviorResult,
    completeness: str,
    extracted: Extracted,
) -> str:
    """``likely_dropper`` only with a dropper chain *and* a visible gap.

    A complete analysis whose code installs an APK is still interesting, but it
    is not a dropper *verdict*: the tool needs either an encrypted payload or an
    incomplete picture to say the visible app is a stager (FIX 6.4).
    """
    has_chain = bool(behaviors.installer_session or behaviors.payload_decryption)
    encrypted = any(
        finding.code == "encrypted_payload" for finding in extracted.findings
    )
    return (
        "likely_dropper"
        if has_chain and (completeness != "complete" or encrypted)
        else "none"
    )


def behavior_location(event: TraceEvent) -> Location:
    """Convenience for tests and future report anchoring."""
    return Location(
        dex="",
        class_name=event.class_name,
        method=event.method,
        smali_file=event.smali_file,
        line=event.line,
    )


def smali_path(disasm_dir: Path, smali_file: str) -> Path:
    return disasm_dir / smali_file
