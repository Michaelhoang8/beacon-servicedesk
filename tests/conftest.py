"""Shared fixtures. AD tests need a reachable Samba AD DC (scripts/dev-dc.sh locally, a service in CI):
AD_HOST / AD_PORT / AD_BIND_PASSWORD select it; they skip when it isn't there."""

import os
import uuid

import pytest

from beacon.directory import ADConfig, Directory, DirectoryError


@pytest.fixture(scope="session")
def ad():
    cfg = ADConfig.from_env()
    if not cfg.bind_password:
        pytest.skip("AD_BIND_PASSWORD not set")
    d = Directory(cfg)
    if not d.ping():
        pytest.skip(f"no domain controller at {cfg.host}:{cfg.port}")
    from beacon.seed import seed_directory

    seed_directory(d, log=lambda *_: None)
    return d


@pytest.fixture
def tag():
    """Short unique suffix so parallel or repeated runs never collide in AD."""
    return uuid.uuid4().hex[:5]


@pytest.fixture
def cleanup(ad):
    made: list[str] = []
    yield made
    for sam in made:
        try:
            ad.delete_user(sam)
        except DirectoryError:
            pass


@pytest.fixture
def database_url(tmp_path):
    return os.environ.get("TEST_DATABASE_URL") or f"sqlite:///{tmp_path / 'beacon.db'}"
