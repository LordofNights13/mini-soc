from pathlib import Path

import pytest

from tests.helpers import make_event

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture
def samples_dir() -> Path:
    return REPO_ROOT / "samples"


@pytest.fixture
def rules_dir() -> Path:
    return REPO_ROOT / "rules"


@pytest.fixture
def event_factory():
    return make_event
