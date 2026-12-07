from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
sys.path.insert(0, str(FIXTURES))
MINIMAL_REGISTRY = FIXTURES / "minimal_registry"
os.environ.setdefault("APKSCAN_REGISTRY_DIR", str(MINIMAL_REGISTRY))


@pytest.fixture(scope="session")
def registry_dir() -> Path:
    return MINIMAL_REGISTRY


@pytest.fixture(scope="session")
def registries(registry_dir):
    from apkscan.registry.loader import load_registries

    return load_registries(registry_dir)


@pytest.fixture()
def renamed_packed_apk(tmp_path):
    """The round-4 sample-shaped APK (renamed libs, shell, encrypted blobs)."""
    import build

    return build.renamed_packed_sample(tmp_path)


@pytest.fixture()
def tmp_apks(tmp_path):
    import build

    return {
        "sms": build.sms_apk(tmp_path),
        "benign": build.benign_apk(tmp_path),
        "multidex": build.multidex_apk(tmp_path),
        "encrypted": build.encrypted_flag_apk(tmp_path),
        "obfuscated": build.obfuscated_apk(tmp_path),
        "surrogate": build.surrogate_apk(tmp_path),
        "packed": build.packed_sample(tmp_path),
        "packed_storage": build.packed_sample(tmp_path, include_storage=True),
        "home_launcher": build.home_launcher_apk(tmp_path),
        "library_action": build.library_action_apk(tmp_path),
        "shared_uid": build.shared_uid_apk(tmp_path),
        "shared_uid_unprivileged": build.shared_uid_apk(tmp_path, privileged=False),
        "indicator_only": build.indicator_only_apk(tmp_path),
    }


def run_cli(*arguments: str):
    from click.testing import CliRunner

    from apkscan.cli import main

    return CliRunner().invoke(main, list(arguments))


def sample_dir(outdir: Path) -> Path:
    directories = [path for path in outdir.iterdir() if path.is_dir()]
    assert len(directories) == 1
    return directories[0]
