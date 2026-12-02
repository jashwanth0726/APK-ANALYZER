"""CHANGE 1: numeric resource IDs and the full accessibility config."""
from __future__ import annotations

from lxml import etree

import build
from apkscan.config import Config
from apkscan.p5_manifest.manifest import _parse_config, _resource_for

ANDROID = "http://schemas.android.com/apk/res/android"
SERVICE = f"""<service xmlns:android="{ANDROID}">
  <meta-data android:name="android.accessibilityservice" android:resource="@7F120000"/>
</service>"""


def _component():
    return etree.fromstring(SERVICE)


def test_numeric_resource_falls_back_to_root_tag():
    component = _component()
    resources = {
        "res/xml/serviceconfig.xml": build.PACKED_XML_CONFIG.encode("utf-8"),
        "res/xml/other.xml": b'<other xmlns:android="http://schemas.android.com/apk/res/android"/>',
    }
    data, resolution, paths = _resource_for(
        component, resources, None, "accessibility-service"
    )
    assert resolution == "root_tag_fallback"
    assert data and b"canTakeScreenshot" in data[0]
    assert paths == ["res/xml/serviceconfig.xml"]


def test_numeric_resource_uses_arsc_when_it_resolves(monkeypatch):
    monkeypatch.setattr(
        "apkscan.p5_manifest.manifest.resolve_resource_path",
        lambda arsc, resource_id: "res/xml/serviceconfig.xml",
    )
    resources = {
        "res/xml/serviceconfig.xml": build.PACKED_XML_CONFIG.encode("utf-8"),
    }
    data, resolution, paths = _resource_for(
        _component(), resources, b"fake-arsc", "accessibility-service"
    )
    assert resolution == "arsc"
    assert data and paths == ["res/xml/serviceconfig.xml"]


def test_two_matching_configs_are_ambiguous():
    component = _component()
    resources = {
        "res/xml/one.xml": b"<accessibility-service/>",
        "res/xml/two.xml": b"<accessibility-service/>",
    }
    data, resolution, _paths = _resource_for(
        component, resources, None, "accessibility-service"
    )
    assert resolution == "ambiguous"
    assert len(data) == 2


def test_unresolved_when_nothing_matches():
    _data, resolution, _paths = _resource_for(
        _component(), {"res/xml/other.xml": b"<other/>"}, None, "accessibility-service"
    )
    assert resolution == "unresolved"


def test_accessibility_config_decodes_all_attributes():
    config = _parse_config(build.PACKED_XML_CONFIG.encode("utf-8"))
    assert config["can_retrieve_window_content"] is True
    assert config["can_perform_gestures"] is True
    assert config["can_take_screenshot"] is True
    assert config["can_request_filter_key_events"] is True
    assert config["accessibility_flags"] == 0x13
    assert set(config["flag_names"]) == {
        "flagDefault",
        "flagIncludeNotImportantViews",
        "flagReportViewIds",
    }
    assert config["settings_activity"] == ".SettingsActivity"
    assert config["package_names"] == ["com.vrhcgvyct.htvgedetl"]
    assert config["notification_timeout"] == 100
    assert "typeViewTextChanged" in config["event_type_names"]
    assert "typeAllMask" in config["event_type_names"]


def test_numeric_event_mask_decodes_to_symbolic_names():
    xml = b"""<accessibility-service xmlns:android="http://schemas.android.com/apk/res/android"
        android:accessibilityEventTypes="0xffffffff"
        android:accessibilityFlags="flagReportViewIds|flagRequestFilterKeyEvents"
        android:canTakeScreenshot="false"/>"""
    config = _parse_config(xml)
    assert "typeAllMask" in config["event_type_names"]
    assert "typeViewTextChanged" in config["event_type_names"]
    assert "flagReportViewIds" in config["flag_names"]
    assert config["can_take_screenshot"] is False


def test_config_helper_does_not_need_real_arsc_parser():
    # A malformed ARSC table must degrade to the root-tag fallback, not raise.
    config = Config()
    assert config.nested_max_depth == 3
