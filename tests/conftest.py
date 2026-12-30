"""Shared pytest fixtures for bmw-ai-bridge test suite."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from bmw_ai_bridge.config import BridgeConfig, load_config
from tests._helpers import _create_verified_backup, _sample_f48_fa_xml, agree_for_fake_workers, psdz_runs_in_fake_workers

__all__ = ["cfg", "_create_verified_backup", "_sample_f48_fa_xml"]


_REAL_SUBPROCESS_RUN = subprocess.run
_BMW_WORKER_IMAGES = {"bmwistabridge.exe", "testautomation.exe", "java.exe", "javaw.exe", "e-sys.exe"}


@pytest.fixture
def tmp_path(request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Per-test directory whose NAME is unique per pytest process.

    Tests derive Win32 mutex/event names from `tmp_path.name`; kernel objects are shared by the whole logon session,
    so two pytest processes running the same test would otherwise latch each other's bus.
    """
    name = re.sub(r"\W", "_", request.node.name)[:24]
    return tmp_path_factory.mktemp(f"{name}_{os.getpid()}_", numbered=True)


@pytest.fixture(autouse=True)
def _ignore_host_bmw_processes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Latch tests must not see BMW worker processes of another pytest run or of an open MCP client on this PC."""
    if sys.platform != "win32":
        return
    import bmw_ai_bridge.arbiter as arbiter_pkg

    import bmw_ai_bridge.arbiter.bus_arbiter as bus_arbiter_mod

    def _detection_is_faked() -> bool:
        # A test that fakes the process listing is testing the detection itself: give it the real function.
        return arbiter_pkg.subprocess is not subprocess or subprocess.run is not _REAL_SUBPROCESS_RUN

    for attr in ("_has_live_process_by_name", "_has_orphaned_process_by_name"):
        real = getattr(arbiter_pkg, attr)

        def _filtered(image_name: str, *args: object, _real=real, **kwargs: object) -> bool | None:
            if not _detection_is_faked() and Path(image_name or "").name.lower() in _BMW_WORKER_IMAGES:
                return False
            return _real(image_name, *args, **kwargs)

        monkeypatch.setattr(arbiter_pkg, attr, _filtered)

    real_java = arbiter_pkg._has_live_esys_java_process

    def _java(*args: object, **kwargs: object) -> bool | None:
        return real_java(*args, **kwargs) if _detection_is_faked() else False

    monkeypatch.setattr(arbiter_pkg, "_has_live_esys_java_process", _java)

    real_external = bus_arbiter_mod.detect_external_bus_state

    def _external(*args: object, **kwargs: object) -> dict[str, object]:
        if _detection_is_faked() or arbiter_pkg._has_live_esys_java_process is not _java:
            return real_external(*args, **kwargs)
        return {"state": "clear", "processes": [], "error": ""}

    monkeypatch.setattr(bus_arbiter_mod, "detect_external_bus_state", _external)


@pytest.fixture(autouse=True)
def _fake_workers_speak_the_contract(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    if not getattr(request.module, "TESTS_THE_HANDSHAKE", False):
        from bmw_ai_bridge.clients import _worker_ipc
        from bmw_ai_bridge.clients.esys_java_client import EsysJavaWorkerClient

        monkeypatch.setattr(_worker_ipc, "negotiate_worker", agree_for_fake_workers(_worker_ipc.negotiate_worker))
        monkeypatch.setattr(EsysJavaWorkerClient, "_start_psdz", psdz_runs_in_fake_workers(EsysJavaWorkerClient._start_psdz))
        # A dry run in a tool test must not start the real PSdZ on this PC just to have it warm.
        monkeypatch.setattr(EsysJavaWorkerClient, "prepare_live_use", lambda _self: {})


@pytest.fixture(scope="function")
def cfg(tmp_path: Path) -> BridgeConfig:
    """Isolated BridgeConfig with data_dir & bus mutex/state redirected to tmp_path so tests NEVER pollute live host state."""
    c = load_config()
    c.paths.data_dir = tmp_path / "bridge_data"
    c.safety.bus_mutex_name = f"Local\\BmwAiBridge_Pytest_{tmp_path.name}"
    c.safety.bus_state_file = str(tmp_path / "bridge_data" / "bus_state.json")
    c.ensure_data_dirs()
    return c
