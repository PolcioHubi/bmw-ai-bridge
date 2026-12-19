"""Platform-portability invariants for doctor.py (issue #11).

Import-light on purpose: touches only `doctor`, never `bmw_ai_bridge.server`, so it runs on Linux,
macOS and Windows alike. That portability is the whole point of #11 -- `doctor.py`'s module-scope
`import winreg` previously made the entire suite uncollectable off Windows, so none of the
platform-neutral two thirds of this codebase was exercised anywhere.

The non-Windows simulation runs in a subprocess with a meta-path finder that refuses `winreg`, rather
than patching `sys.modules` in-process. Two reasons: reloading `doctor` would leak module state into
whatever test runs next, and a subprocess makes these tests meaningful on the maintainer's Windows
box too -- where `winreg` imports fine and an in-process check would assert nothing.
"""

from __future__ import annotations

import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

DOCTOR_PY = SRC / "bmw_ai_bridge" / "doctor.py"

# A meta-path finder that makes `import winreg` raise, so the guard is exercised on every platform.
_BLOCK_WINREG = """
import sys
class _NoWinreg:
    def find_module(self, name, path=None):
        return self.find_spec(name, path)
    def find_spec(self, name, path=None, target=None):
        if name == "winreg":
            raise ModuleNotFoundError("No module named 'winreg'", name="winreg")
        return None
sys.meta_path.insert(0, _NoWinreg())
sys.modules.pop("winreg", None)
sys.path.insert(0, {src!r})
"""


def _run_without_winreg(body: str) -> subprocess.CompletedProcess[str]:
    script = _BLOCK_WINREG.format(src=str(SRC)) + textwrap.dedent(body)
    return subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=120,
    )


# --------------------------------------------------------------------------------------------------
# #11: doctor.py must import on a host with no winreg.
# --------------------------------------------------------------------------------------------------


def test_doctor_has_no_module_scope_winreg_import() -> None:
    """The single line that made 0 of 79 tests collectable off Windows. clients/ista_client.py
    already imports winreg lazily inside the four functions that need it; doctor.py was the only
    module importing it at module scope, and nothing in it needs winreg at import time."""
    for lineno, line in enumerate(DOCTOR_PY.read_text(encoding="utf-8").splitlines(), start=1):
        if line.rstrip() == "import winreg":
            pytest.fail(
                f"doctor.py:{lineno} imports winreg at module scope again; this makes "
                "bmw_ai_bridge.server unimportable on any non-Windows host (#11)"
            )


def test_doctor_imports_without_winreg() -> None:
    """Guards the import itself, which is what actually blocked collection."""
    proc = _run_without_winreg(
        """
        import bmw_ai_bridge.doctor as d
        assert d.winreg is None, f"expected winreg to be None, got {d.winreg!r}"
        print("IMPORT_OK")
        """
    )
    assert proc.returncode == 0, f"doctor.py failed to import without winreg:\n{proc.stderr}"
    assert "IMPORT_OK" in proc.stdout, proc.stdout


def test_registry_reads_degrade_to_none_without_winreg() -> None:
    """_read_reg_value already returns None for an absent key, so returning None for an absent
    registry is the same contract its callers already handle -- no call site needs a guard."""
    proc = _run_without_winreg(
        """
        import bmw_ai_bridge.doctor as d
        assert d._read_reg_value(d._HKLM, r"SOFTWARE\\BMWGroup\\ISPI\\ISTA", "InstallLocation") is None
        assert d._HKLM == 0 and d._HKCU == 0, (d._HKLM, d._HKCU)
        print("READ_OK")
        """
    )
    assert proc.returncode == 0, f"registry read raised instead of degrading:\n{proc.stderr}"
    assert "READ_OK" in proc.stdout, proc.stdout


@pytest.mark.parametrize("kwarg", ["enable_ista_programming=True", "interface_mode='DCAN'"])
def test_registry_writes_fail_loudly_without_winreg(kwarg: str) -> None:
    """Reading degrades silently; writing must not. Silently not writing a registry key the operator
    asked for would be worse than refusing, and before the fix these raised AttributeError on a None
    module ('NoneType' object has no attribute 'HKEY_LOCAL_MACHINE')."""
    proc = _run_without_winreg(
        f"""
        import bmw_ai_bridge.doctor as d
        from bmw_ai_bridge.config import BridgeConfig, PathsConfig, WorkersConfig
        from pathlib import Path
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = BridgeConfig(
                paths=PathsConfig(
                    esys_home=tmp, psdz_home=tmp, ista_home=tmp, ediabas_bin=tmp, ediabas_ecu=tmp,
                    ista_sqlitedbs=tmp, ista_testmodules=tmp, java_home=tmp, data_dir=tmp,
                ),
                workers=WorkersConfig(ista_dotnet_exe=tmp / "w.exe", esys_java_classes=tmp),
            )
            res = d.run_setup(cfg, {kwarg})
            assert isinstance(res, dict), type(res)
            assert res.get("ok") is False, res
            assert "winreg" in str(res.get("error", "")), res
        print("WRITE_REFUSED")
        """
    )
    assert proc.returncode == 0, f"run_setup({kwarg}) raised instead of refusing:\n{proc.stderr}"
    assert "WRITE_REFUSED" in proc.stdout, proc.stdout
