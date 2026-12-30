"""Self-contained regression tests for E-Sys 24.04.00 and ISTA+ 4.39.20 (x86/x64) compatibility.

Covers:
1. E-Sys 24.04.00 batch & property capability checks (`clients/esys/client.py`, `properties.py`,
   `constants.py`, `tal_filter.py`).
2. ISTA+ 4.39.20 Standalone (x86) PE architecture detection, doctor checks, registry/config
   fallbacks, TA read-only classification, native OBD32 D-CAN routing, and process arbiter
   (`doctor.py`, `clients/ista/client.py`, `mcp_helpers/ta_classifier.py`, `arbiter/processes.py`).

Uses strictly synthetic tmp_path fixtures and mocks (zero live BMW files, zero subprocess spawns).
"""

from __future__ import annotations

import json
import sqlite3
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.append(str(SRC))

import bmw_ai_bridge.clients.ista.client as _ista_client_mod  # noqa: E402
import bmw_ai_bridge.doctor as _doctor_mod  # noqa: E402
from bmw_ai_bridge.arbiter.processes import _EXTERNAL_BMW_PROCS  # noqa: E402
from bmw_ai_bridge.clients.esys.client import EsysClient, _parse_class_utf8_constants  # noqa: E402
from bmw_ai_bridge.clients.esys.constants import (  # noqa: E402
    ALLOWED_BATCH_COMMANDS,
    ESYS_BATCH_CATALOG,
    HIGH_RISK_BATCH_COMMANDS,
    NO_CONNECTION_FLAG_COMMANDS,
    READ_ONLY_BATCH_COMMANDS,
    SECURITY_LIFECYCLE_BATCH_COMMANDS,
)
from bmw_ai_bridge.clients.esys.tal_filter import build_tal_filter_xml  # noqa: E402
from bmw_ai_bridge.clients.ista.client import IstaDotNetClient  # noqa: E402
from bmw_ai_bridge.config import (  # noqa: E402
    BridgeConfig,
    PathsConfig,
    SafetyConfig,
    UiConfig,
    VehicleConfig,
    WorkersConfig,
)
from bmw_ai_bridge.doctor import _REQUIRED_JAVA_WORKER_CLASSES, _read_pe_arch, run_doctor  # noqa: E402
from bmw_ai_bridge.mcp_helpers.ta_classifier import classify_test_automation_config  # noqa: E402
from bmw_ai_bridge.worker_contract import CONTRACT_MARKER  # noqa: E402
from tests._helpers import CURRENT_CONTRACT_MARK  # noqa: E402

VIN_SYNTH = "WBA5R1C07LFH12345"
IP_SYNTH = "169.254.1.10"


# ---------------------------------------------------------------------------
# Synthetic binary / archive helpers
# ---------------------------------------------------------------------------


def _make_jvm_class_bytes(
    utf8_constants: Sequence[str] = (),
    *,
    major: int = 52,
    extra_entries: bytes = b"",
    extra_slot_count: int = 0,
) -> bytes:
    """Builds a minimal valid JVM .class file with CONSTANT_Utf8 entries."""
    pool = bytearray()
    for text in utf8_constants:
        raw = text.encode("utf-8")
        pool.append(1)  # CONSTANT_Utf8
        pool.extend(struct.pack(">H", len(raw)))
        pool.extend(raw)
    pool.extend(extra_entries)
    cp_count = 1 + len(utf8_constants) + extra_slot_count
    header = b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, major, cp_count)
    tail = b"\x00\x21\x00\x00\x00\x00\x00\x00" + b"\x00\x00\x00\x00\x00\x00"
    return header + bytes(pool) + tail


def _write_pe_binary(path: Path, machine: int, *, size: int = 512, pe_offset: int = 0x80) -> Path:
    """Writes a minimal valid PE executable/DLL with the requested COFF machine value."""
    buf = bytearray(max(size, pe_offset + 8))
    buf[0:2] = b"MZ"
    buf[60:64] = pe_offset.to_bytes(4, "little")
    buf[pe_offset : pe_offset + 4] = b"PE\x00\x00"
    buf[pe_offset + 4 : pe_offset + 6] = machine.to_bytes(2, "little")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(buf))
    return path


def _make_bridge_config(tmp_path: Path, *, ista_worker_exe: Path | None = None) -> BridgeConfig:
    esys_home = tmp_path / "E-Sys"
    psdz_home = tmp_path / "PSdZ"
    ista_home = tmp_path / "Rheingold"
    java_home = tmp_path / "jdk"
    data_dir = tmp_path / "data"
    workers_dir = tmp_path / "workers"
    worker_exe = ista_worker_exe or (workers_dir / "BmwIstaBridge.exe")
    java_classes = workers_dir / "java_classes"

    for d in (
        esys_home / "lib" / "PsdZ",
        psdz_home / "psdzdata" / "mainseries" / "F056" / "F056_24_07_530_V_004_000_001",
        psdz_home / "psdzdata" / "kiswb" / "F056",
        psdz_home / "psdzdata" / "swe" / "cafd",
        psdz_home / "psdzdata" / "swe" / "swfl",
        ista_home / "TesterGUI" / "bin" / "Release",
        ista_home / "Ediabas" / "BIN",
        ista_home / "Ediabas" / "ECU",
        ista_home / "SQLiteDBs",
        ista_home / "Testmodule",
        java_home / "bin",
        data_dir / "exports",
        data_dir / "audit",
        data_dir / "backups",
        java_classes,
    ):
        d.mkdir(parents=True, exist_ok=True)

    return BridgeConfig(
        paths=PathsConfig(
            esys_home=esys_home,
            psdz_home=psdz_home,
            ista_home=ista_home,
            ediabas_bin=ista_home / "Ediabas" / "BIN",
            ediabas_ecu=ista_home / "Ediabas" / "ECU",
            ista_sqlitedbs=ista_home / "SQLiteDBs",
            ista_testmodules=ista_home / "Testmodule",
            java_home=java_home,
            data_dir=data_dir,
        ),
        workers=WorkersConfig(
            ista_dotnet_exe=worker_exe,
            esys_java_classes=java_classes,
        ),
        vehicle=VehicleConfig(),
        safety=SafetyConfig(bus_state_file=str(data_dir / "bus_state.json")),
        ui=UiConfig(),
    )


def _write_esys_core_jar(
    esys_home: Path,
    *,
    impl_version: str,
    batch_actions: Sequence[str],
    batch_parameters: Sequence[str],
    batch_properties: Sequence[str],
    connection_props: Sequence[str] = (),
) -> Path:
    jar_path = esys_home / "lib" / "esysCore.jar"
    jar_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(jar_path, "w") as zf:
        zf.writestr(
            "META-INF/MANIFEST.MF",
            f"Manifest-Version: 1.0\r\nImplementation-Version: {impl_version}\r\n",
        )
        zf.writestr(
            "com/bmw/esys/domain/batch/BatchAction.class",
            _make_jvm_class_bytes(batch_actions),
        )
        zf.writestr(
            "com/bmw/esys/domain/batch/BatchParameters.class",
            _make_jvm_class_bytes(batch_parameters),
        )
        zf.writestr(
            "com/bmw/esys/domain/batch/BatchProperties.class",
            _make_jvm_class_bytes(batch_properties),
        )
        if connection_props:
            zf.writestr(
                "com/bmw/esys/domain/batch/config/ConnectionPropertiesReader.class",
                _make_jvm_class_bytes(connection_props),
            )
    return jar_path


def _setup_esys_2404_client(tmp_path: Path) -> EsysClient:
    cfg = _make_bridge_config(tmp_path)
    cfg.paths.esys_bat.write_text("@echo off\r\n", encoding="ascii")
    actions_2404 = (
        "version",
        "readfa",
        "readsvt",
        "readVcmVcp",
        "addTLSCertificate",
        "service29Csr",
        "talcalculation",
        "talexecution",
        "check",
    )
    params_2404 = (*actions_2404, "?")
    props_2404 = (
        "PROJECT",
        "VEHICLEINFO",
        "CONNECTION",
        "URL",
        "GATEWAY_VIN",
        "SVT_IST",
        "SVT_SOLL",
        "GENERATED_TAL",
        "TAL",
        "FA",
        "TAL_TYPE",
    )
    _write_esys_core_jar(
        cfg.paths.esys_home,
        impl_version="24.04.00",
        batch_actions=actions_2404,
        batch_parameters=params_2404,
        batch_properties=props_2404,
        connection_props=("CONNECTION_WITH_AUTHENTICATION",),
    )
    return EsysClient(cfg)


def _write_sqlite_table_db(path: Path, table_name: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path))
    try:
        con.execute(f"CREATE TABLE {table_name} (id INTEGER PRIMARY KEY, val TEXT)")
        con.commit()
    finally:
        con.close()


def _populate_synthetic_ista_439_layout(
    tmp_path: Path,
    *,
    worker_arch: str,
    programming_enabled: str = "true",
    include_data_swi: bool = True,
) -> BridgeConfig:
    """Creates a complete synthetic ISTA+ 4.39.20 Standalone (x86) tree on disk."""
    worker_machine = 0x014C if worker_arch == "x86" else 0x8664
    worker_exe = tmp_path / "workers" / worker_arch / "BmwIstaBridge.exe"
    _write_pe_binary(worker_exe, worker_machine)
    worker_exe.write_bytes(worker_exe.read_bytes() + CURRENT_CONTRACT_MARK)

    cfg = _make_bridge_config(tmp_path, ista_worker_exe=worker_exe)

    # E-Sys & PSdZData minimal valid files
    cfg.paths.esys_bat.write_text("@echo off\r\n", encoding="ascii")
    with zipfile.ZipFile(cfg.paths.esys_home / "lib" / "PsdZ" / "psdz-api.jar", "w") as zf:
        zf.writestr("com/bmw/psdz/Dummy.class", _make_jvm_class_bytes(("Dummy",), major=52))
    (cfg.paths.psdzdata_dir / "swe" / "cafd" / "cafd_00000001.caf.001_001_001").write_bytes(b"x")
    (cfg.paths.psdzdata_dir / "swe" / "swfl" / "swfl_00000001.bin.001_001_001").write_bytes(b"x")

    # Java worker classes
    for cls_name in _REQUIRED_JAVA_WORKER_CLASSES:
        (cfg.workers.esys_java_classes / cls_name).write_bytes(_make_jvm_class_bytes((cls_name, CONTRACT_MARKER), major=52))

    # ISTA+ 4.39.20 x86 binaries (SQLiteConnector only — NO RheingoldConWoyDataConnector.dll!)
    rel = cfg.paths.ista_release_bin
    _write_pe_binary(rel / "ISTAGUI.exe", 0x014C)
    _write_pe_binary(rel / "RheingoldDatabaseSQLiteConnector.dll", 0x014C)
    _write_pe_binary(rel / "IstaOperation.exe", 0x014C)
    _write_pe_binary(rel / "TestAutomation.exe", 0x014C)
    _write_pe_binary(rel / "x86" / "SQLite.Interop.dll", 0x014C)

    (rel / "ISTAGUI.exe.config").write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<configuration>\n"
        "  <appSettings>\n"
        f'    <add key="BMW.Rheingold.Programming.Enabled" value="{programming_enabled}" />\n'
        '    <add key="BMW.Rheingold.Programming.PsdzDataPath" value="..\\..\\..\\PSdZ\\data_swi" />\n'
        "  </appSettings>\n"
        "</configuration>\n",
        encoding="utf-8",
    )
    if include_data_swi:
        cfg.paths.ista_data_swi.mkdir(parents=True, exist_ok=True)

    # SQLiteDBs (encrypted DiagDocDb + plain xmlvalueprimitive/streamdataprimitive)
    encrypted_sample = bytes((i * 37 + 13) & 0xFF for i in range(4096))
    (cfg.paths.ista_sqlitedbs / "DiagDocDb.sqlite").write_bytes(encrypted_sample)
    _write_sqlite_table_db(cfg.paths.ista_sqlitedbs / "xmlvalueprimitive_ENGB.sqlite", "xmlvalueprimitive")
    _write_sqlite_table_db(cfg.paths.ista_sqlitedbs / "xmlvalueprimitive_OTHER.sqlite", "xmlvalueprimitive")
    _write_sqlite_table_db(cfg.paths.ista_sqlitedbs / "streamdataprimitive_OTHER.sqlite", "streamdataprimitive")

    # EDIABAS 7.3.0 x86 layout: broken 24 KB api64.dll stub (NO ebas64.dll, NO API64.EXE) + valid 32-bit stack + OBD32.dll
    ebin = cfg.paths.ediabas_bin
    (ebin / "api64.dll").write_bytes(b"\x00" * 24576)
    _write_pe_binary(ebin / "api32.dll", 0x014C)
    _write_pe_binary(ebin / "ebas32.dll", 0x014C)
    _write_pe_binary(ebin / "OBD32.dll", 0x014C)
    (ebin / "OBD.INI").write_text("[OBD]\nPort=Com1\n", encoding="ascii")

    # >100 SGBD .prg files + 1 testmodule .dll
    for i in range(105):
        (cfg.paths.ediabas_ecu / f"ecu_{i:03d}.prg").write_bytes(b"PRG")
    (cfg.paths.ista_testmodules / "ABL_DUMMY.dll").write_bytes(b"MZ")

    return cfg


def _patch_doctor_host_probes(
    monkeypatch: pytest.MonkeyPatch,
    *,
    reg_values: dict[tuple[str, str], str | None] | None = None,
    pe_file_version: str | None = "4.39.20.24455",
) -> None:
    """Keeps run_doctor() 100% offline, fast, and OS-independent (Windows & Linux CI)."""
    monkeypatch.delenv("ISPIDATA", raising=False)
    monkeypatch.setattr(
        _doctor_mod,
        "_run_version",
        lambda cmd: '"17.0.10"' if "java" in str(cmd[0]).lower() else "8.0.100",
    )
    monkeypatch.setattr(
        _doctor_mod,
        "check_enet_routing_conflict",
        lambda routes=None: {"checked": True, "conflict": False, "routes_count": 0},
    )
    monkeypatch.setattr(_doctor_mod, "_read_pe_file_version", lambda path: pe_file_version)
    reg_map = reg_values or {}
    monkeypatch.setattr(
        _doctor_mod,
        "_read_reg_value",
        lambda _root, subkey, name: reg_map.get((subkey, name)),
    )


def _check_by_name(doctor_result: dict[str, Any], name: str) -> dict[str, Any]:
    for item in doctor_result["checks"]:
        if item["name"] == name:
            return item
    raise KeyError(f"Doctor check {name!r} not found")


# ===========================================================================
# 1. E-Sys 24.04.00 batch & property capability checks
# ===========================================================================


class TestEsys2404Capabilities:
    def test_parse_class_utf8_constants_handles_valid_double_slot_and_invalid(self) -> None:
        # Include a CONSTANT_Long (tag=5, 8 bytes, occupies 2 slots) before a UTF-8 entry
        long_entry = bytes([5]) + b"\x00" * 8
        utf8_raw = b"afterLong"
        after_entry = bytes([1]) + struct.pack(">H", len(utf8_raw)) + utf8_raw
        cls_bytes = _make_jvm_class_bytes(
            ("readfa",),
            extra_entries=long_entry + after_entry,
            extra_slot_count=3,  # Long consumes 2 slots + 1 for afterLong
        )
        parsed = _parse_class_utf8_constants(cls_bytes)
        assert parsed == {"readfa", "afterLong"}

        # Invalid magic / truncated / stub bytes -> None
        assert _parse_class_utf8_constants(b"not a class") is None
        assert _parse_class_utf8_constants(b"\xca\xfe\xba\xbe\x00\x00\x00\x34") is None
        assert _parse_class_utf8_constants(b"\xca\xfe\xba\xbe\x00\x00\x00\x01\x00\x02\x01\x00\x01a") is None

        # Trailing CONSTANT_Long (tag=5) or CONSTANT_Double (tag=6) at final slot (idx == cp_count - 1) -> None
        for tag in (5, 6):
            trailing_two_slot = _make_jvm_class_bytes(
                ("readfa",),
                extra_entries=bytes([tag]) + b"\x00" * 8,
                extra_slot_count=1,  # only 1 slot left, but Long/Double needs 2
            )
            assert _parse_class_utf8_constants(trailing_two_slot) is None

    def test_esys_2404_supports_batch_action_and_version(self, tmp_path: Path) -> None:
        client = _setup_esys_2404_client(tmp_path)
        assert client.installed_esys_version() == "24.04.00"

        for supported in ("-readfa", "-readVcmVcp", "-addTLSCertificate", "-service29Csr", "-?"):
            assert client.supports_batch_action(supported) is True, f"Expected {supported} supported on 24.04.00"

        for unsupported in (
            "-properties",
            "-readSvtReference",
            "-readIpsecBitmask",
            "-readVcmVpc",
            "-h",
        ):
            assert client.supports_batch_action(unsupported) is False, f"Expected {unsupported} unsupported on 24.04.00"

        assert client.supports_batch_action("") is False

    def test_run_batch_blocks_unsupported_flag_before_spawning_esys_bat(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client = _setup_esys_2404_client(tmp_path)
        popen_called = False
        guard_called = False

        def _forbid_popen(*_args: Any, **_kwargs: Any) -> Any:
            nonlocal popen_called
            popen_called = True
            raise AssertionError("subprocess.Popen must not be spawned for unsupported E-Sys batch flags")

        def _forbid_guard(*_args: Any, **_kwargs: Any) -> None:
            nonlocal guard_called
            guard_called = True
            raise AssertionError("_pre_live_guard must not run for unsupported E-Sys batch flags")

        monkeypatch.setattr(subprocess, "Popen", _forbid_popen)
        client._pre_live_guard = _forbid_guard

        for flag in ("-properties", "-readSvtReference", "-readIpsecBitmask", "-readVcmVpc"):
            res = client.run_batch([flag], dry_run=False)
            assert res["ok"] is False
            assert res["error_code"] == "ERR_UNSUPPORTED_ESYS_VERSION"
            assert res["unsupported_action"] == flag
            assert res["installed_esys_version"] == "24.04.00"
            assert "24.04.00" in res["error"]

        # Also check -server prefix form
        srv_res = client.run_batch(["-server", "-readSvtReference"], use_server=True, dry_run=False)
        assert srv_res["ok"] is False
        assert srv_res["error_code"] == "ERR_UNSUPPORTED_ESYS_VERSION"
        assert srv_res["unsupported_action"] == "-readSvtReference"

        assert popen_called is False
        assert guard_called is False

    def test_esys_2510_removed_2404_flags_report_legacy_hint(self, tmp_path: Path) -> None:
        cfg = _make_bridge_config(tmp_path)
        cfg.paths.esys_bat.write_text("@echo off\r\n", encoding="ascii")
        actions_2510 = ("version", "readfa", "properties", "readSvtReference", "readIpsecBitmask")
        _write_esys_core_jar(
            cfg.paths.esys_home,
            impl_version="25.10.03",
            batch_actions=actions_2510,
            batch_parameters=actions_2510,
            batch_properties=("PROJECT", "VEHICLEINFO", "ENFORCE_UDS_FLASH", "SEPARATE_RESET_FROM_CODING"),
        )
        client = EsysClient(cfg)
        assert client.supports_batch_action("-properties") is True
        assert client.supports_batch_action("-properties -list") is True
        assert client.supports_batch_action("-readfa -out dir") is True
        assert client.supports_batch_action("-server -properties -list") is True
        assert client.supports_batch_action("-server -addTLSCertificate -out dir") is False
        assert client.supports_batch_action("-addTLSCertificate") is False
        assert client.supports_batch_action("-service29Csr") is False
        res = client.run_batch(["-addTLSCertificate"], dry_run=False)
        assert res["ok"] is False
        assert res["error_code"] == "ERR_UNSUPPORTED_ESYS_VERSION"
        assert "removed in E-Sys 25.10+" in res["error"]

    def test_esys_2404_supports_batch_property_and_tal_calc_config_guards(self, tmp_path: Path) -> None:
        client = _setup_esys_2404_client(tmp_path)

        for supported in ("PROJECT", "VEHICLEINFO", "CONNECTION", "SVT_IST", "TAL", "FA", "CONNECTION_WITH_AUTHENTICATION"):
            assert client.supports_batch_property(supported) is True

        for unsupported in (
            "ENFORCE_UDS_FLASH",
            "SEPARATE_RESET_FROM_CODING",
            "APPLY_APPROVED_BIP_REF",
            "SMART_VEHICLE_FINDER",
            "FILTER_PREPROCESSING_ONLY",
            "ENABLE_EXPECTED_SGBMID_CHECK_SMAC",
        ):
            assert client.supports_batch_property(unsupported) is False

        svt_ist = tmp_path / "svt_ist.xml"
        svt_soll = tmp_path / "svt_soll.xml"
        tal_out = tmp_path / "tal.xml"
        fa_xml = tmp_path / "fa.xml"

        # Default False/off succeeds silently on E-Sys 24.04.00
        prop_file = client.write_tal_calculation_config(
            svt_ist_path=svt_ist,
            svt_soll_path=svt_soll,
            generated_tal_path=tal_out,
            include_connection=False,
            project="F056",
            vehicle_info="F056",
        )
        content = prop_file.read_text(encoding="ascii")
        assert "ENFORCE_UDS_FLASH" not in content
        assert "SEPARATE_RESET_FROM_CODING" not in content
        assert "APPLY_APPROVED_BIP_REF" not in content

        # Explicitly requesting unsupported True properties raises actionable ValueError
        for kw, prop_name in (
            ({"enforce_uds_flash": True}, "ENFORCE_UDS_FLASH"),
            ({"separate_reset_from_coding": True}, "SEPARATE_RESET_FROM_CODING"),
            ({"apply_approved_bip_ref": True}, "APPLY_APPROVED_BIP_REF"),
            ({"smart_vehicle_finder": True, "include_connection": True, "enet_ip": IP_SYNTH}, "SMART_VEHICLE_FINDER"),
        ):
            with pytest.raises(ValueError, match=f"{prop_name}.*24\\.04\\.00"):
                client.write_tal_calculation_config(
                    svt_ist_path=svt_ist,
                    svt_soll_path=svt_soll,
                    generated_tal_path=tal_out,
                    include_connection=bool(kw.get("include_connection", False)),
                    project="F056",
                    vehicle_info="F056",
                    **{k: v for k, v in kw.items() if k != "include_connection"},
                )

        # Also verify TAL execution property guards on 24.04.00
        exec_default = client.write_tal_execution_config(
            tal_path=tal_out,
            fa_path=fa_xml,
            include_connection=False,
            project="F056",
            vehicle_info="F056",
        )
        assert "SEPARATE_RESET_FROM_CODING" not in exec_default.read_text(encoding="ascii")

        for kw, prop_name in (
            ({"separate_reset_from_coding": True}, "SEPARATE_RESET_FROM_CODING"),
            ({"filter_preprocessing_only": True}, "FILTER_PREPROCESSING_ONLY"),
            ({"enable_expected_sgbmid_check_smac": True}, "ENABLE_EXPECTED_SGBMID_CHECK_SMAC"),
        ):
            with pytest.raises(ValueError, match=f"{prop_name}.*24\\.04\\.00"):
                client.write_tal_execution_config(
                    tal_path=tal_out,
                    fa_path=fa_xml,
                    include_connection=False,
                    project="F056",
                    vehicle_info="F056",
                    **kw,
                )

    def test_missing_or_stub_jar_fails_open_cleanly(self, tmp_path: Path) -> None:
        # Case A: No esysCore.jar at all
        cfg_no_jar = _make_bridge_config(tmp_path / "no_jar")
        cfg_no_jar.paths.esys_bat.write_text("@echo off\r\n", encoding="ascii")
        client = EsysClient(cfg_no_jar)
        assert client.installed_esys_version() == ""
        assert client.supports_batch_action("-readSvtReference") is True
        assert client.supports_batch_action("-readVcmVpc") is True
        assert client.supports_batch_property("ENFORCE_UDS_FLASH") is True
        assert client.supports_batch_property("APPLY_APPROVED_BIP_REF") is True

        prop_path = client.write_tal_calculation_config(
            svt_ist_path=tmp_path / "ist.xml",
            svt_soll_path=tmp_path / "soll.xml",
            generated_tal_path=tmp_path / "tal.xml",
            enforce_uds_flash=True,
            separate_reset_from_coding=True,
            apply_approved_bip_ref=True,
            include_connection=False,
            project="F056",
        )
        txt = prop_path.read_text(encoding="ascii")
        assert "ENFORCE_UDS_FLASH = on" in txt
        assert "SEPARATE_RESET_FROM_CODING = on" in txt
        assert "APPLY_APPROVED_BIP_REF = on" in txt

        # Case B: Synthetic stub esysCore.jar containing non-JVM placeholder bytes
        cfg_stub = _make_bridge_config(tmp_path / "stub_jar")
        with zipfile.ZipFile(cfg_stub.paths.esys_home / "lib" / "esysCore.jar", "w") as zf:
            zf.writestr("com/bmw/esys/domain/batch/BatchAction.class", b"STUB_BYTES")
            zf.writestr("com/bmw/esys/domain/batch/BatchParameters.class", b"STUB_BYTES")
            zf.writestr("com/bmw/esys/domain/batch/BatchProperties.class", b"STUB_BYTES")
        stub_client = EsysClient(cfg_stub)
        assert stub_client.supports_batch_action("-properties") is True
        assert stub_client.supports_batch_property("ENFORCE_UDS_FLASH") is True

        # Case C: No esysCore.jar, but doc/batch_instructions.html exists -> fallback parses documented flags
        cfg_html = _make_bridge_config(tmp_path / "html_fallback")
        html_path = cfg_html.paths.esys_home / "doc" / "batch_instructions.html"
        html_path.parent.mkdir(parents=True, exist_ok=True)
        html_path.write_text("<html><body><code>-readfa</code> <code>-readVcmVcp</code></body></html>", encoding="utf-8")
        html_client = EsysClient(cfg_html)
        assert html_client.supports_batch_action("-readfa") is True
        assert html_client.supports_batch_action("-readVcmVcp") is True
        assert html_client.supports_batch_action("-readSvtReference") is False
        assert html_client.supports_batch_property("ENFORCE_UDS_FLASH") is True

    def test_encrypted_or_corrupt_esys_core_jar_fails_open(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Case A: Encrypted entry in esysCore.jar raises RuntimeError inside ZipFile.read() -> fail open
        cfg_enc = _make_bridge_config(tmp_path / "encrypted_jar")
        jar_path = _write_esys_core_jar(
            cfg_enc.paths.esys_home,
            impl_version="25.10.03",
            batch_actions=("readfa",),
            batch_parameters=("readfa",),
            batch_properties=("PROJECT",),
        )
        raw = bytearray(jar_path.read_bytes())
        # Set bit 0 (encrypted) in every local file header (PK\x03\x04, +6) and central dir header (PK\x01\x02, +8)
        idx = 0
        while True:
            pos = raw.find(b"PK\x03\x04", idx)
            if pos == -1:
                break
            raw[pos + 6] |= 0x01
            idx = pos + 4
        idx = 0
        while True:
            pos = raw.find(b"PK\x01\x02", idx)
            if pos == -1:
                break
            raw[pos + 8] |= 0x01
            idx = pos + 4
        jar_path.write_bytes(bytes(raw))

        # Sanity-check that zipfile.ZipFile.read() genuinely raises RuntimeError on this encrypted jar
        with zipfile.ZipFile(jar_path, "r") as zf, pytest.raises(RuntimeError, match="encrypted"):
            zf.read("com/bmw/esys/domain/batch/BatchAction.class")

        enc_client = EsysClient(cfg_enc)
        assert enc_client.supports_batch_action("-properties -list") is True
        assert enc_client.supports_batch_property("ENFORCE_UDS_FLASH") is True

        # Case B: EOFError and zipfile.LargeZipFile while reading esysCore.jar -> fail open
        for exc_cls in (EOFError, zipfile.LargeZipFile):
            cfg_err = _make_bridge_config(tmp_path / f"err_{exc_cls.__name__}")
            _write_esys_core_jar(
                cfg_err.paths.esys_home,
                impl_version="25.10.03",
                batch_actions=("readfa",),
                batch_parameters=("readfa",),
                batch_properties=("PROJECT",),
            )

            def _raise_on_read(self: zipfile.ZipFile, _name: Any, _pwd: Any = None, _exc: type[Exception] = exc_cls) -> bytes:
                raise _exc("synthetic zip failure")

            monkeypatch.setattr(zipfile.ZipFile, "read", _raise_on_read)
            err_client = EsysClient(cfg_err)
            assert err_client.supports_batch_action("-readSvtReference") is True
            assert err_client.supports_batch_property("ENFORCE_UDS_FLASH") is True

    def test_constants_classify_2404_cert_flags_as_security_lifecycle(self) -> None:
        ro_lower = {c.lower() for c in READ_ONLY_BATCH_COMMANDS}
        no_conn_lower = {c.lower() for c in NO_CONNECTION_FLAG_COMMANDS}
        cert_catalog = set(ESYS_BATCH_CATALOG["cert_secoc_ipsec"])

        for flag in ("-addTLSCertificate", "-service29Csr"):
            low = flag.lower()
            assert low in SECURITY_LIFECYCLE_BATCH_COMMANDS
            assert low in HIGH_RISK_BATCH_COMMANDS
            assert low not in ro_lower
            assert flag not in READ_ONLY_BATCH_COMMANDS
            assert low in ALLOWED_BATCH_COMMANDS
            assert low in no_conn_lower
            assert flag in cert_catalog

    def test_tal_filter_error_message_references_2310_to_2404(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match=r"23\.10–24\.04"):
            build_tal_filter_xml(
                allow_sfa_deploy=True,
                include_sfa_deploy=False,
                out_path=tmp_path / "bad_filter.xml",
            )

        ok_xml = build_tal_filter_xml(
            allow_sfa_deploy=False,
            include_sfa_deploy=False,
            out_path=tmp_path / "ok_filter.xml",
        )
        root = ET.parse(ok_xml).getroot()
        all_ecu = root.find("allEcu")
        assert all_ecu is not None
        tags = {child.tag for child in all_ecu}
        assert "sfaDeploy" not in tags
        assert "swDeploy" in tags


# ===========================================================================
# 2. ISTA+ 4.39.20 Standalone (x86) & bitness checks
# ===========================================================================


class TestIsta439StandaloneAndBitness:
    def test_read_pe_arch_synthetic_pe32_pe64_and_invalid(self, tmp_path: Path) -> None:
        pe32 = _write_pe_binary(tmp_path / "app_x86.exe", 0x014C)
        pe64 = _write_pe_binary(tmp_path / "app_x64.exe", 0x8664)
        pe_arm64 = _write_pe_binary(tmp_path / "app_arm64.exe", 0xAA64)
        truncated = tmp_path / "truncated.exe"
        truncated.write_bytes(b"MZ" + b"\x00" * 10)
        non_pe = tmp_path / "plain.txt"
        non_pe.write_bytes(b"NOT_A_PE_HEADER" * 40)
        bad_sig = tmp_path / "bad_sig.exe"
        buf = bytearray(512)
        buf[0:2] = b"MZ"
        buf[60:64] = (0x80).to_bytes(4, "little")
        buf[0x80:0x84] = b"NE\x00\x00"
        bad_sig.write_bytes(bytes(buf))

        assert _read_pe_arch(pe32) == "x86"
        assert _read_pe_arch(pe64) == "x64"
        assert _read_pe_arch(pe_arm64) is None
        assert _read_pe_arch(truncated) is None
        assert _read_pe_arch(non_pe) is None
        assert _read_pe_arch(bad_sig) is None
        assert _read_pe_arch(tmp_path / "missing.exe") is None

    def test_doctor_x64_worker_against_x86_ista439_fails_never_false_green(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _populate_synthetic_ista_439_layout(tmp_path, worker_arch="x64")
        _patch_doctor_host_probes(monkeypatch)

        report = run_doctor(cfg)
        assert report["healthy"] is False

        ediabas = _check_by_name(report, "ediabas_and_testmodules")
        assert ediabas["ok"] is False
        assert ediabas["severity"] == "error"
        assert ediabas["detail"]["api64_broken_730_stub"] is True
        assert ediabas["detail"]["api32_exists"] is True
        assert ediabas["detail"]["ebas32_exists"] is True
        assert "x86" in ediabas["detail"]["error"]

        workers = _check_by_name(report, "compiled_workers")
        assert workers["ok"] is False
        assert workers["severity"] == "error"
        assert workers["detail"]["bitness_compatible"] is False
        assert workers["detail"]["ista_dotnet_arch"] == "x64"
        assert workers["detail"]["istagui_arch"] == "x86"
        assert workers["detail"]["sqlite_interop_matches_worker"] is False
        assert "-p:PlatformTarget=x86 -p:OutputPath=bin\\Release\\x86\\" in workers["detail"]["error"]

        dcan = _check_by_name(report, "ediabaslib_dcan")
        assert dcan["ok"] is False
        assert dcan["detail"]["dcan_backend"] == "none"

    def test_doctor_x86_worker_against_x64_ista_suggests_plain_release_build(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _populate_synthetic_ista_439_layout(tmp_path, worker_arch="x86")
        # Flip ISTA binaries & SQLite.Interop to x64 (simulating x86 worker pointed at 64-bit ISTA 4.62+)
        rel = cfg.paths.ista_release_bin
        _write_pe_binary(rel / "ISTAGUI.exe", 0x8664)
        (rel / "x86" / "SQLite.Interop.dll").unlink()
        _write_pe_binary(rel / "x64" / "SQLite.Interop.dll", 0x8664)
        _patch_doctor_host_probes(monkeypatch, pe_file_version="4.62.11.0")

        report = run_doctor(cfg)
        assert report["healthy"] is False
        workers = _check_by_name(report, "compiled_workers")
        assert workers["ok"] is False
        assert workers["severity"] == "error"
        assert workers["detail"]["bitness_compatible"] is False
        assert "dotnet build -c Release" in workers["detail"]["error"]
        assert "-p:OutputPath=bin\\Release\\x64\\" not in workers["detail"]["error"]

    def test_doctor_x86_worker_against_x86_ista439_passes_all_core_checks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _populate_synthetic_ista_439_layout(tmp_path, worker_arch="x86")
        _patch_doctor_host_probes(monkeypatch)

        report = run_doctor(cfg)
        assert report["healthy"] is True

        install = _check_by_name(report, "ista_installation")
        assert install["ok"] is True
        assert install["detail"]["sqlite_connector_exists"] is True
        assert install["detail"]["conwoy_dll_exists"] is False
        assert install["detail"]["data_connector_exists"] is True
        assert install["detail"]["istagui_arch"] == "x86"
        assert install["detail"]["worker_arch"] == "x86"
        assert install["detail"]["worker_arch_matches_ista"] is True
        assert install["detail"]["sqlite_interop_arches"] == ["x86"]
        assert install["detail"]["sqlite_interop_matches_worker"] is True

        ediabas = _check_by_name(report, "ediabas_and_testmodules")
        assert ediabas["ok"] is True
        assert ediabas["detail"]["ediabas_arch"] == "x86"
        assert ediabas["detail"]["api64_broken_730_stub"] is True
        assert ediabas["detail"]["obd32_exists"] is True

        dcan = _check_by_name(report, "ediabaslib_dcan")
        assert dcan["ok"] is True
        assert dcan["detail"]["dcan_backend"] == "native_obd32"
        assert dcan["detail"]["native_obd32_exists"] is True

        workers = _check_by_name(report, "compiled_workers")
        assert workers["ok"] is True
        assert workers["detail"]["bitness_compatible"] is True
        assert workers["detail"]["ista_dotnet_arch"] == "x86"
        assert workers["detail"]["sqlite_interop_matches_worker"] is True

    def test_doctor_istagui_config_fallback_when_registry_absent_or_mismatched(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _populate_synthetic_ista_439_layout(tmp_path, worker_arch="x86", programming_enabled="true")

        # Scenario 1: HKLM registry completely absent (standalone portable extract)
        _patch_doctor_host_probes(monkeypatch, reg_values={}, pe_file_version="4.39.20.24455")
        rep_absent = run_doctor(cfg)
        reg_absent = _check_by_name(rep_absent, "ista_registry_and_env")
        assert reg_absent["detail"]["ProgrammingEnabled"] == "true"
        assert reg_absent["detail"]["ProgrammingSource"] == "istagui_config"
        assert reg_absent["detail"]["ProductVersion"] == "4.39.20.24455"
        assert reg_absent["detail"]["VersionSource"] == "pe_file_version"
        assert reg_absent["detail"]["PsdzDataPath"] == r"..\..\..\PSdZ\data_swi"
        assert reg_absent["severity"] == "warning"

        # Scenario 2: HKLM registry points to a different ISTA install (e.g. 4.62 elsewhere)
        other_ista = tmp_path / "OtherISTA462"
        other_ista.mkdir(exist_ok=True)
        _patch_doctor_host_probes(
            monkeypatch,
            reg_values={
                (r"SOFTWARE\BMWGroup\ISPI\ISTA", "InstallLocation"): str(other_ista),
                (r"SOFTWARE\BMWGroup\ISPI\ISTA", "ProductVersion"): "4.62.11.0",
                (r"SOFTWARE\BMWGroup\ISPI\Rheingold", "BMW.Rheingold.Programming.Enabled"): "false",
                (r"SOFTWARE\BMWGroup\ISPI\Rheingold", "BMW.Rheingold.Programming.PsdzDataPath"): r"..\..\..\PSdZ\data",
            },
            pe_file_version="4.39.20.24455",
        )
        rep_mismatch = run_doctor(cfg)
        reg_mismatch = _check_by_name(rep_mismatch, "ista_registry_and_env")
        assert reg_mismatch["detail"]["InstallLocationMatchesConfig"] is False
        assert reg_mismatch["detail"]["ProgrammingEnabled"] == "true"
        assert reg_mismatch["detail"]["ProgrammingSource"] == "istagui_config"
        assert reg_mismatch["detail"]["ProductVersion"] == "4.39.20.24455"
        assert reg_mismatch["detail"]["VersionSource"] == "pe_file_version"

    def test_doctor_standalone_diagnosis_only_without_data_swi_stays_healthy_with_warning(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Diagnosis-only Standalone ISTA 4.39.20: ISTAGUI.exe.config has Programming.Enabled=true,
        # no HKLM registry keys, and optional SDP (PSdZ\data_swi) is not installed.
        cfg = _populate_synthetic_ista_439_layout(
            tmp_path / "diag_only",
            worker_arch="x86",
            programming_enabled="true",
            include_data_swi=False,
        )
        _patch_doctor_host_probes(monkeypatch, reg_values={}, pe_file_version="4.39.20.24455")

        rep = run_doctor(cfg)
        assert rep["healthy"] is True
        reg = _check_by_name(rep, "ista_registry_and_env")
        assert reg["ok"] is False
        assert reg["severity"] == "warning"
        assert reg["detail"]["ProgrammingEnabled"] == "true"
        assert reg["detail"]["ProgrammingSource"] == "istagui_config"
        assert reg["detail"]["data_swi_exists"] is False

        # Contrast: when Programming.Enabled=true comes from matching HKLM registry and data_swi is missing -> hard error
        _patch_doctor_host_probes(
            monkeypatch,
            reg_values={
                (r"SOFTWARE\BMWGroup\ISPI\ISTA", "InstallLocation"): str(cfg.paths.ista_home),
                (r"SOFTWARE\BMWGroup\ISPI\ISTA", "ProductVersion"): "4.39.20.24455",
                (r"SOFTWARE\BMWGroup\ISPI\Rheingold", "BMW.Rheingold.Programming.Enabled"): "true",
                (r"SOFTWARE\BMWGroup\ISPI\Rheingold", "BMW.Rheingold.Programming.PsdzDataPath"): r"..\..\..\PSdZ\data_swi",
            },
            pe_file_version="4.39.20.24455",
        )
        rep_reg = run_doctor(cfg)
        assert rep_reg["healthy"] is False
        reg_err = _check_by_name(rep_reg, "ista_registry_and_env")
        assert reg_err["ok"] is False
        assert reg_err["severity"] == "error"
        assert reg_err["detail"]["ProgrammingSource"] == "registry"

    def test_doctor_x86_ediabaslib_without_ebas32_is_valid(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _populate_synthetic_ista_439_layout(tmp_path / "x86_elib", worker_arch="x86")
        (cfg.paths.ediabas_bin / "ebas32.dll").unlink()
        _write_pe_binary(cfg.paths.ediabas_bin / "EdiabasLib.dll", 0x014C)
        _patch_doctor_host_probes(monkeypatch)

        rep = run_doctor(cfg)
        assert rep["healthy"] is True
        ediabas = _check_by_name(rep, "ediabas_and_testmodules")
        assert ediabas["ok"] is True
        assert ediabas["detail"]["api32_exists"] is True
        assert ediabas["detail"]["ebas32_exists"] is False
        assert ediabas["detail"]["ediabas_arch"] == "x86"

    def test_ta_classifier_allows_generate_vehicle_report_action_as_read_only(self, tmp_path: Path) -> None:
        ta_cfg = tmp_path / "ta_439_report.json"
        ta_cfg.write_text(
            json.dumps(
                {
                    "VIN": VIN_SYNTH,
                    "Actions": [
                        {"ActionType": "VehicleIdentificationAndTestAction"},
                        {"ActionType": "FinalizeTestAction"},
                        {"ActionType": "GenerateVehicleReportAction"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        risk, contains_measure, actions = classify_test_automation_config(ta_cfg)
        assert risk == "read"
        assert contains_measure is False
        assert actions == [
            "VehicleIdentificationAndTestAction",
            "FinalizeTestAction",
            "GenerateVehicleReportAction",
        ]

        # Also verify $type form
        ta_typed = tmp_path / "ta_439_typed.json"
        ta_typed.write_text(
            json.dumps(
                {
                    "Actions": [
                        {
                            "$type": "BMW.Rheingold.TestAutomation.Actions.GenerateVehicleReportAction, TestAutomationCore"
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        risk_t, measure_t, _ = classify_test_automation_config(ta_typed)
        assert risk_t == "read"
        assert measure_t is False

        # Unknown actions still fail closed to flash
        ta_unknown = tmp_path / "ta_unknown.json"
        ta_unknown.write_text(
            json.dumps({"Actions": [{"ActionType": "UnknownDangerousAction"}]}),
            encoding="utf-8",
        )
        risk_u, measure_u, _ = classify_test_automation_config(ta_unknown)
        assert risk_u == "flash"
        assert measure_u is True

    def test_ista_client_dcan_info_native_obd32_routing_on_x86_vs_x64(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(_ista_client_mod, "list_com_ports", lambda probe_open=False: [])

        # x86 worker + native OBD32.dll (ISTA 4.39.20 Standalone)
        cfg_x86 = _populate_synthetic_ista_439_layout(tmp_path / "x86_case", worker_arch="x86")
        client_x86 = IstaDotNetClient(cfg_x86)
        info_x86 = client_x86.dcan_info()
        assert info_x86["dcan_available"] is True
        assert info_x86["native_obd32_available"] is True
        assert info_x86["ediabas_lib_available"] is False
        assert info_x86["dcan_backend"] == "native_obd32"
        assert info_x86["obd_ini_exists"] is True
        # Must route directly to primary x86 worker (NOT isolated EdiabasLib worker)
        assert client_x86._should_use_dcan_worker("ediabas_init", {"interface": "STD:OBD"}) is False
        assert client_x86._should_use_dcan_worker("ediabas_init", {"interface": "DCAN"}) is False

        # x64 worker without EdiabasLib: OBD32.dll cannot be used in-process by x64 worker
        cfg_x64 = _populate_synthetic_ista_439_layout(tmp_path / "x64_case", worker_arch="x64")
        client_x64 = IstaDotNetClient(cfg_x64)
        info_x64 = client_x64.dcan_info()
        assert info_x64["native_obd32_available"] is False
        assert info_x64["ediabas_lib_available"] is False
        assert info_x64["dcan_available"] is False
        assert info_x64["dcan_backend"] == "none"

        # x64 worker WITH EdiabasLib\api64.dll still routes D-CAN to the isolated EdiabasLib worker
        elib_dir = cfg_x64.paths.ista_home / "EdiabasLib"
        elib_dir.mkdir(parents=True, exist_ok=True)
        _write_pe_binary(elib_dir / "api64.dll", 0x8664)
        info_x64_elib = client_x64.dcan_info()
        assert info_x64_elib["ediabas_lib_available"] is True
        assert info_x64_elib["dcan_available"] is True
        assert info_x64_elib["dcan_backend"] == "ediabaslib"
        assert client_x64._should_use_dcan_worker("ediabas_init", {"interface": "STD:OBD"}) is True

    def test_arbiter_external_bmw_procs_includes_psdz_service_host(self) -> None:
        assert "PsdzServiceHost.exe" in _EXTERNAL_BMW_PROCS


class TestLiveSimulationBugfixes:
    def test_installed_esys_version_falls_back_to_pom_properties_and_psdz_api_manifest(
        self, tmp_path: Path
    ) -> None:
        # Case 1: E-Sys 26.10.01 style — esysCore.jar MANIFEST.MF lacks Implementation-Version,
        # version lives in META-INF/maven/com.bmw.esys/esysCore/pom.properties.
        cfg_pom = _make_bridge_config(tmp_path / "work_pom")
        with zipfile.ZipFile(cfg_pom.paths.esys_home / "lib" / "esysCore.jar", "w") as zf:
            zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nBuild-Jdk: 17.0.16\n")
            zf.writestr(
                "META-INF/maven/com.bmw.esys/esysCore/pom.properties",
                "groupId=com.bmw.esys\nartifactId=esysCore\nversion=26.10.01\n",
            )
        assert EsysClient(cfg_pom).installed_esys_version() == "26.10.01"

        # Case 2: Both MANIFEST.MF and pom.properties absent in esysCore.jar — fall back to psdz-api.jar MANIFEST.MF
        cfg_api = _make_bridge_config(tmp_path / "work_api")
        with zipfile.ZipFile(cfg_api.paths.esys_home / "lib" / "esysCore.jar", "w") as zf:
            zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        with zipfile.ZipFile(cfg_api.paths.esys_home / "lib" / "PsdZ" / "psdz-api.jar", "w") as zf:
            zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nImplementation-Version: 26.10.01\n")
        assert EsysClient(cfg_api).installed_esys_version() == "26.10.01"

    def test_tal_configs_omit_unsupported_off_properties_on_esys_2310_2404(self, tmp_path: Path) -> None:
        cfg = _make_bridge_config(tmp_path / "work_props")
        _write_esys_core_jar(
            cfg.paths.esys_home,
            impl_version="24.04.00",
            batch_actions=("readfa", "talcalculation", "talexecution"),
            batch_parameters=("readfa", "talcalculation", "talexecution"),
            batch_properties=("PROJECT", "VEHICLEINFO", "CONNECTION", "SVT_IST", "SVT_SOLL", "TAL", "FA"),
        )
        cli = EsysClient(cfg)

        calc_prop = cli.write_tal_calculation_config(
            svt_ist_path=tmp_path / "svt_ist.xml",
            svt_soll_path=tmp_path / "svt_soll.xml",
            generated_tal_path=tmp_path / "tal.xml",
            include_connection=False,
        )
        calc_txt = calc_prop.read_text(encoding="utf-8")
        assert "ENFORCE_UDS_FLASH" not in calc_txt
        assert "SEPARATE_RESET_FROM_CODING" not in calc_txt

        exec_prop = cli.write_tal_execution_config(
            tal_path=tmp_path / "tal.xml",
            fa_path=tmp_path / "fa.xml",
            include_connection=False,
        )
        exec_txt = exec_prop.read_text(encoding="utf-8")
        assert "SEPARATE_RESET_FROM_CODING" not in exec_txt

    def test_esys_read_vcm_batch_honors_dry_run_true(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from bmw_ai_bridge.server import create_server

        cfg = _make_bridge_config(tmp_path / "work_vcm")
        cfg.paths.esys_bat.write_text("@echo off\n", encoding="utf-8")
        mcp = create_server(cfg)
        read_vcm_fn = mcp._tool_manager._tools["esys_read_vcm"].fn

        popen_called = False

        def _forbid_popen(*_a: Any, **_kw: Any) -> Any:
            nonlocal popen_called
            popen_called = True
            raise AssertionError("subprocess.Popen must NOT be invoked when dry_run=True")

        monkeypatch.setattr("bmw_ai_bridge.clients.esys.client.subprocess.Popen", _forbid_popen)
        res = json.loads(read_vcm_fn(mode="batch", vcm_target="FA", vin=VIN_SYNTH, enet_ip="169.254.1.1", dry_run=True))
        assert res["ok"] is True
        assert res["dry_run"] is True
        assert popen_called is False


class TestEsys2206Compat:
    def test_esys_2206_version_and_capability_gating(self, tmp_path: Path) -> None:
        cfg = _make_bridge_config(tmp_path / "work_2206")
        _write_esys_core_jar(
            cfg.paths.esys_home,
            impl_version="22.06",
            batch_actions=(
                "talcalculation",
                "talexecution",
                "readVcmMaster",
                "readncd",
                "readStatusProxy",
            ),
            batch_parameters=(
                "talcalculation",
                "talexecution",
                "readVcmMaster",
                "readncd",
                "readStatusProxy",
            ),
            batch_properties=("PROJECT", "VEHICLEINFO", "CONNECTION", "SVT_IST", "SVT_SOLL", "TAL", "FA"),
        )
        cli = EsysClient(cfg)
        assert cli.installed_esys_version() == "22.06"
        for supported in ("-talcalculation", "-talexecution", "-readVcmMaster", "-readncd", "-readStatusProxy"):
            assert cli.supports_batch_action(supported) is True, f"Expected {supported} supported on 22.06"
        for gated in ("-updateSvt", "-readCrl", "-readMACsecStatus", "-listSweVersions", "-readEcuUid", "-generateSvtTarget"):
            assert cli.supports_batch_action(gated) is False, f"Expected {gated} gated on 22.06"

        calc_txt = cli.write_tal_calculation_config(
            svt_ist_path=tmp_path / "svt_ist.xml",
            svt_soll_path=tmp_path / "svt_soll.xml",
            generated_tal_path=tmp_path / "tal.xml",
            include_connection=False,
        ).read_text(encoding="utf-8")
        assert "ENFORCE_UDS_FLASH" not in calc_txt
        assert "SEPARATE_RESET_FROM_CODING" not in calc_txt

    def test_java_worker_sources_have_no_hard_esys23_or_gson286_compile_deps(self) -> None:
        java_dir = Path(__file__).resolve().parents[1] / "workers" / "esys-java"
        java_files = sorted(java_dir.glob("*.java"))
        assert len(java_files) >= 10
        forbidden_tokens = (
            "import com.bmw.psdz.api.SecureDiagnostics;",
            "import com.bmw.psdz.api.data.certificate.SecOcStateCto;",
            "import com.bmw.psdz.api.data.certificate.SecOcStateResultCto;",
            "import com.bmw.psdz.api.data.certificate.IpSecStateResultCto;",
            "import com.bmw.psdz.api.data.certificate.MACsecEcuStateResultCto;",
            "import com.bmw.psdz.api.data.certificate.AclEcuStateResultCto;",
            "import com.bmw.psdz.api.data.certificate.BasicSecurityFeaturesResultCto;",
            "import com.bmw.psdz.api.data.certificate.SecureTokenImportStatusCto;",
            "import com.bmw.psdz.api.data.to.ProgrammingTokensResultCto;",
            "JsonParser.parseString(",
            "line.getSmacTransferStart()",
            "line.getSmacTransferStatus()",
        )
        for jf in java_files:
            src = jf.read_text(encoding="utf-8")
            for tok in forbidden_tokens:
                assert tok not in src, f"{jf.name} has E-Sys 22.06-incompatible hard reference: {tok}"
