"""Shared pytest fixtures for bmw-ai-bridge test suite."""

from __future__ import annotations

from pathlib import Path

import pytest

from bmw_ai_bridge.config import BridgeConfig, load_config
from tests._helpers import _create_verified_backup, _sample_f48_fa_xml

__all__ = ["cfg", "_create_verified_backup", "_sample_f48_fa_xml"]


@pytest.fixture(scope="function")
def cfg(tmp_path: Path) -> BridgeConfig:
    """Isolated BridgeConfig with data_dir & bus mutex/state redirected to tmp_path so tests NEVER pollute live host state."""
    c = load_config()
    c.paths.data_dir = tmp_path / "bridge_data"
    c.safety.bus_mutex_name = f"Local\\BmwAiBridge_Pytest_{tmp_path.name}"
    c.safety.bus_state_file = str(tmp_path / "bridge_data" / "bus_state.json")
    c.ensure_data_dirs()
    return c
