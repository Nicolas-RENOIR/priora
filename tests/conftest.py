from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
OPENVAS = FIXTURES / "openvas"


@pytest.fixture
def openvas_dir() -> Path:
    return OPENVAS


@pytest.fixture(autouse=True)
def _offline(monkeypatch, tmp_path):
    """Les tests ne touchent jamais le réseau ni le cache de l'utilisateur."""
    monkeypatch.setenv("PRIORA_OFFLINE", "1")
    monkeypatch.setenv("PRIORA_CACHE_DIR", str(tmp_path / "cache"))
