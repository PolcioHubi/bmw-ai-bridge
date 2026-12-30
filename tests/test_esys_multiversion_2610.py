"""Fast multi-version E-Sys 23.10 / 25.10 / 26.10.01 parity, safety guard, and compatibility test suite.

Covers all features, safety guards, and cross-version fixes across:
- clients/esys/constants.py
- clients/esys/tal_filter.py & clients/esys/client.py
- clients/esys/properties.py
- tools/esys_security_tools.py
- tools/esys_vcm_tal_tools.py
- tools/esys_coding_flash_tools.py
- doctor.py
- clients/esys_java_client.py

Uses strictly synthetic fixtures / fakes (zero Java/C#/PowerShell process spawns; runs in <5s).
"""

from __future__ import annotations

import json
import subprocess
import sys
import types
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.append(str(SRC))

import bmw_ai_bridge.arbiter as _arb_mod  # noqa: E402
import bmw_ai_bridge.doctor as _doctor_mod  # noqa: E402
from bmw_ai_bridge.clients.esys.client import EsysClient  # noqa: E402
from bmw_ai_bridge.clients.esys.constants import (  # noqa: E402
    ALLOWED_BATCH_COMMANDS,
    ESYS_BATCH_CATALOG,
    NO_CONNECTION_FLAG_COMMANDS,
    OFFLINE_LOCAL_BATCH_COMMANDS,
    READ_ONLY_BATCH_COMMANDS,
    SAFE_AUX_PARAM_FLAGS,
    SECURITY_LIFECYCLE_BATCH_COMMANDS,
)
from bmw_ai_bridge.clients.esys.tal_filter import build_tal_filter_xml  # noqa: E402
from bmw_ai_bridge.clients.esys_java_client import EsysJavaWorkerClient  # noqa: E402
from bmw_ai_bridge.config import (  # noqa: E402
    BridgeConfig,
    PathsConfig,
    SafetyConfig,
    UiConfig,
    WorkersConfig,
)
from bmw_ai_bridge.doctor import _REQUIRED_JAVA_WORKER_CLASSES, _inspect_psdz_api_class_major, run_doctor  # noqa: E402
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator  # noqa: E402
from bmw_ai_bridge.safety import SafetyGate, sha256_file  # noqa: E402
from bmw_ai_bridge.server import create_server  # noqa: E402
from tests._helpers import CURRENT_CONTRACT_MARK  # noqa: E402

VIN_SYNTH = "WBA5R1C07LFH12345"
IP_SYNTH = "169.254.1.10"

_ALL_15_NEW_2610_FLAGS = (
    "-listPdxSweVersions",
    "-h",
    "-readVcmVpc",
    "-readEcusCertificateCRL",
    "-readEcusCA",
    "-readEcuUIDs",
    "-readMACsecStatus",
    "-readEcuMode",
    "-ncd2Fwl",
    "-pdxEdit",
    "-writeEcuCertificateCRL",
    "-deleteEcusCertificateCRL",
    "-resetEcu",
    "-writeSecureTokenToOBDFirewall",
    "-generateSvtFromSwlCockpit",
)


def _make_valid_class_bytes(major: int) -> bytes:
    """Minimal JVM .class header accepted by both _parse_valid_java_class_major and _inspect_psdz_api_class_major."""
    return (
        b"\xca\xfe\xba\xbe"  # magic
        + b"\x00\x00"  # minor
        + major.to_bytes(2, "big")  # major
        + b"\x00\x01"  # constant_pool_count = 1 (0 entries)
        + b"\x00\x21\x00\x00\x00\x00\x00\x00"  # access_flags, this, super, interfaces_count
        + b"\x00\x00\x00\x00\x00\x00"  # fields, methods, attributes counts
    )


def _write_valid_pe_exe(path: Path) -> None:
    """Minimal 512-byte stub with valid DOS 'MZ' + PE\\0\\0 header."""
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    buf[60:64] = (0x80).to_bytes(4, "little")
    buf[0x80:0x84] = b"PE\x00\x00"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(buf))


def _write_synthetic_esys_install(
    esys_home: Path,
    *,
    version_tag: str,
    psdz_api_class_major: int | None = None,
    use_doc_xsd: bool = False,
) -> Path:
    """Creates a lightweight synthetic E-Sys 23.10 / 25.10 / 26.10.01 directory tree with fake JARs."""
    (esys_home / "lib" / "PsdZ").mkdir(parents=True, exist_ok=True)
    (esys_home / "lib" / "environment").mkdir(parents=True, exist_ok=True)
    (esys_home / "E-Sys.bat").write_text("@echo off\r\n", encoding="ascii")

    has_sfa = version_tag in ("25.10", "26.10")
    has_vpc = version_tag == "26.10"
    major = psdz_api_class_major if psdz_api_class_major is not None else (61 if version_tag == "26.10" else 52)

    xsd_body = (
        b"<xs:schema><xs:element name='cdDeploy'/><xs:element name='sfaDeploy'/></xs:schema>"
        if has_sfa
        else b"<xs:schema><xs:element name='cdDeploy'/></xs:schema>"
    )
    if use_doc_xsd:
        doc_xsd = esys_home / "doc" / "xsd" / "psdz" / "talfilter.xsd"
        doc_xsd.parent.mkdir(parents=True, exist_ok=True)
        doc_xsd.write_bytes(xsd_body)

    psdz_jar = esys_home / "lib" / "PsdZ" / "psdz-api.jar"
    with zipfile.ZipFile(psdz_jar, "w") as zf:
        zf.writestr("com/bmw/psdz/api/Dummy.class", _make_valid_class_bytes(major))
        if not use_doc_xsd:
            zf.writestr("xsd/psdz/talfilter.xsd", xsd_body)

    core_jar = esys_home / "lib" / "esysCore.jar"
    batch_action_blob = (
        b"\xca\xfe\xba\xbeVCM_READ_VPC\x00-readVcmVpc\x00"
        if has_vpc
        else b"\xca\xfe\xba\xbeVCM_READ_VCP\x00-readVcmVcp\x00"
    )
    with zipfile.ZipFile(core_jar, "w") as zf:
        zf.writestr("com/bmw/esys/domain/batch/BatchAction.class", batch_action_blob)
        zf.writestr("com/bmw/esys/domain/batch/BatchParameters.class", batch_action_blob)

    return esys_home


def _make_stub_cfg(tmp_path: Path, *, esys_version: str = "26.10") -> BridgeConfig:
    stub = tmp_path / "stub"
    for sub in ("esys", "psdz", "ista", "ediabas_bin", "ediabas_ecu", "sqlitedbs", "testmodules", "java", "classes"):
        (stub / sub).mkdir(parents=True, exist_ok=True)
    _write_synthetic_esys_install(stub / "esys", version_tag=esys_version)
    _write_valid_pe_exe(stub / "BmwIstaBridge.exe")
    cfg = BridgeConfig(
        paths=PathsConfig(
            esys_home=stub / "esys",
            psdz_home=stub / "psdz",
            ista_home=stub / "ista",
            ediabas_bin=stub / "ediabas_bin",
            ediabas_ecu=stub / "ediabas_ecu",
            ista_sqlitedbs=stub / "sqlitedbs",
            ista_testmodules=stub / "testmodules",
            java_home=stub / "java",
            data_dir=tmp_path / "data",
        ),
        workers=WorkersConfig(
            ista_dotnet_exe=stub / "BmwIstaBridge.exe",
            esys_java_classes=stub / "classes",
        ),
        safety=SafetyConfig(
            bus_state_file=str(tmp_path / "bus_state.json"),
            bus_mutex_name=f"Local\\BmwEsys2610Test_{tmp_path.name}",
            require_measured_telemetry_for_live_writes=True,
            require_golden_backup=True,
        ),
        ui=UiConfig(language="en"),
    )
    cfg.ensure_data_dirs()
    return cfg


def _make_server_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    esys_version: str = "26.10",
) -> tuple[ExecutionOrchestrator, dict[str, Any], dict[str, Path]]:
    cfg = _make_stub_cfg(tmp_path, esys_version=esys_version)
    bdir = cfg.paths.backups_dir / VIN_SYNTH / "20261219_120000"
    bdir.mkdir(parents=True, exist_ok=True)
    fa_file = bdir / "FA.xml"
    svt_file = bdir / "SVT_ist.xml"
    ncd_file = bdir / "000017bc_000017be.caf.000_000_001.ncd"

    fa_file.write_text(
        f'<?xml version="1.0"?><faList><fa><header vinLong="{VIN_SYNTH}"/>'
        '<standardFA series="G020" typeKey="5F31" timeCriteria="0720"><saCodes><saCode>249</saCode></saCodes></standardFA>'
        "</fa></faList>",
        encoding="utf-8",
    )
    svt_file.write_text(
        f'<?xml version="1.0"?><svt><vin>{VIN_SYNTH}</vin>'
        '<ecu diagAddress="40" baseVariant="BDC_BODY2">'
        "<standardSVK>"
        "<partIdentification><processClass>BTLD</processClass><id>000017BC</id><mainVersion>0</mainVersion><subVersion>0</subVersion><patchVersion>1</patchVersion></partIdentification>"
        "<partIdentification><processClass>CAFD</processClass><id>000017BE</id><mainVersion>0</mainVersion><subVersion>0</subVersion><patchVersion>1</patchVersion></partIdentification>"
        "</standardSVK>"
        "</ecu></svt>",
        encoding="utf-8",
    )
    ncd_file.write_bytes(b"\x01\x02\x03\x04")

    manifest_obj: dict[str, Any] = {
        "ok": True,
        "vin": VIN_SYNTH,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "has_fa": True,
        "has_svt": True,
        "ncd_count": 1,
        "files": {
            "fa_xml": str(fa_file),
            "svt_ist_xml": str(svt_file),
            "ncd_40_000017be": str(ncd_file),
        },
        "sha256": {
            "fa_xml": sha256_file(fa_file),
            "svt_ist_xml": sha256_file(svt_file),
            "ncd_40_000017be": sha256_file(ncd_file),
        },
    }
    SafetyGate(cfg).sign_backup_manifest(manifest_obj)
    (bdir / "golden_manifest.json").write_text(json.dumps(manifest_obj), encoding="utf-8")

    tal_file = tmp_path / "TAL_test.xml"
    tal_file.write_text(
        '<?xml version="1.0"?><tal><talLine diagAddress="40"><cdDeploy/></talLine></tal>',
        encoding="utf-8",
    )

    orch = ExecutionOrchestrator(cfg)
    tools = create_server(cfg=cfg, orchestrator=orch)._tool_manager._tools
    monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
    monkeypatch.setattr(_arb_mod, "_has_live_process_by_name", lambda _img: False)
    monkeypatch.setattr(_arb_mod, "_is_pid_alive", lambda *_a, **_kw: False)
    orch.arbiter.record_vehicle_context(
        vin=VIN_SYNTH,
        interface="ENET",
        target_ip=IP_SYNTH,
        voltage_v=13.8,
        rpm=0.0,
        vehicle_speed_kmh=0.0,
        gear_position="P",
        telemetry_source="live_ediabas",
    )
    return orch, tools, {
        "fa": fa_file,
        "svt": svt_file,
        "ncd": ncd_file,
        "tal": tal_file,
    }


# ==================================================================================================
# 1. constants.py — 26.10.01 CLI catalog & exact safety sets
# ==================================================================================================


def test_constants_all_15_new_2610_flags_in_catalog_and_allowlist() -> None:
    catalog_entries = {tok for cmds in ESYS_BATCH_CATALOG.values() for tok in cmds}
    for flag in _ALL_15_NEW_2610_FLAGS:
        assert flag in catalog_entries, f"Missing 26.10 flag {flag} in ESYS_BATCH_CATALOG"
        assert flag.lower() in ALLOWED_BATCH_COMMANDS, f"Missing 26.10 flag {flag} in ALLOWED_BATCH_COMMANDS"
    # Back-compat 23.10/25.10 VCM VCP command remains in catalog
    assert "-readVcmVcp" in catalog_entries


def test_constants_exact_safety_sets_for_2610_flags() -> None:
    ro_lower = {c.lower() for c in READ_ONLY_BATCH_COMMANDS}
    offline_lower = {c.lower() for c in OFFLINE_LOCAL_BATCH_COMMANDS}
    sec_lower = {c.lower() for c in SECURITY_LIFECYCLE_BATCH_COMMANDS}
    no_conn_lower = {c.lower() for c in NO_CONNECTION_FLAG_COMMANDS}

    expected_ro = {
        "-listPdxSweVersions",
        "-h",
        "-readVcmVpc",
        "-readEcusCertificateCRL",
        "-readEcusCA",
        "-readEcuUIDs",
        "-readMACsecStatus",
        "-readEcuMode",
    }
    for flag in expected_ro:
        assert flag in READ_ONLY_BATCH_COMMANDS, f"{flag} must be in READ_ONLY_BATCH_COMMANDS"
        assert flag.lower() not in sec_lower, f"Read-only {flag} must not be in SECURITY_LIFECYCLE_BATCH_COMMANDS"

    for offline_writer in ("-ncd2Fwl", "-pdxEdit"):
        assert offline_writer.lower() in offline_lower
        assert offline_writer.lower() in no_conn_lower
        assert offline_writer not in READ_ONLY_BATCH_COMMANDS
        assert offline_writer.lower() not in ro_lower

    expected_sec = {
        "-writeEcuCertificateCRL",
        "-deleteEcusCertificateCRL",
        "-resetEcu",
        "-writeSecureTokenToOBDFirewall",
    }
    for flag in expected_sec:
        assert flag.lower() in sec_lower, f"{flag} must be in SECURITY_LIFECYCLE_BATCH_COMMANDS"
        assert flag not in READ_ONLY_BATCH_COMMANDS
        assert flag.lower() not in ro_lower

    assert "-generateSvtFromSwlCockpit" not in READ_ONLY_BATCH_COMMANDS
    assert "-generatesvtfromswlcockpit" not in ro_lower

    for aux in ("-filter", "-processclass", "-usage"):
        assert aux in SAFE_AUX_PARAM_FLAGS
    for unsafe_aux in ("-config", "-talfilter"):
        assert unsafe_aux not in SAFE_AUX_PARAM_FLAGS


# ==================================================================================================
# 2. tal_filter.py & EsysClient — sfaDeploy & -readVcmVpc version probing
# ==================================================================================================


def test_tal_filter_include_sfa_deploy_false_omits_tag_and_rejects_allow() -> None:
    # Cannot write to disk without a path; verify both paths via tmpdir in next test and ValueError directly
    with pytest.raises(ValueError, match="sfaDeploy"):
        build_tal_filter_xml(
            allow_sfa_deploy=True,
            include_sfa_deploy=False,
            out_path=Path("unused_talfilter.xml"),
        )


def test_tal_filter_include_sfa_deploy_true_vs_false_xml(tmp_path: Path) -> None:
    out_23 = build_tal_filter_xml(
        include_ecus_hex=["0x40"],
        exclude_ecus_hex=["0x12"],
        include_sfa_deploy=False,
        out_path=tmp_path / "filter_23.xml",
    )
    root_23 = ET.parse(out_23).getroot()
    assert not any(el.tag == "sfaDeploy" for el in root_23.iter())

    out_26 = build_tal_filter_xml(
        include_ecus_hex=["0x40"],
        allow_sfa_deploy=True,
        include_sfa_deploy=True,
        out_path=tmp_path / "filter_26.xml",
    )
    root_26 = ET.parse(out_26).getroot()
    sfa_nodes = [el for el in root_26.iter("sfaDeploy")]
    assert len(sfa_nodes) == 2  # allEcu + ecuFilter(0x40)
    assert sfa_nodes[0].attrib["action"] == "mustNotBeTreated"
    assert sfa_nodes[1].attrib["action"] == "allowedToBeTreated"


@pytest.mark.parametrize(
    ("version_tag", "expected_sfa", "expected_vpc", "use_doc_xsd"),
    [
        ("23.10", False, False, False),
        ("23.10", False, False, True),
        ("25.10", True, False, False),
        ("26.10", True, True, False),
        ("26.10", True, True, True),
    ],
)
def test_esys_client_synthetic_jar_capability_probes(
    tmp_path: Path,
    version_tag: str,
    expected_sfa: bool,
    expected_vpc: bool,
    use_doc_xsd: bool,
) -> None:
    cfg = _make_stub_cfg(tmp_path, esys_version=version_tag)
    # Re-create esys_home cleanly with the requested xsd source (doc/ vs psdz-api.jar)
    esys_alt = tmp_path / f"esys_{version_tag}_{int(use_doc_xsd)}"
    _write_synthetic_esys_install(esys_alt, version_tag=version_tag, use_doc_xsd=use_doc_xsd)
    cfg.paths.esys_home = esys_alt

    client = EsysClient(cfg)
    assert client.supports_sfa_deploy_filter() is expected_sfa
    assert client.supports_read_vcm_vpc() is expected_vpc

    # Default EsysClient.build_tal_filter_xml honors supports_sfa_deploy_filter()
    xml_path = client.build_tal_filter_xml(include_ecus_hex=["0x40"], coding_only=True)
    has_sfa_el = any(el.tag == "sfaDeploy" for el in ET.parse(xml_path).getroot().iter())
    assert has_sfa_el is expected_sfa


# ==================================================================================================
# 3. properties.py — 26.10 optional properties emitted ONLY when explicitly enabled/set
# ==================================================================================================


def test_properties_2610_keys_omitted_by_default_and_emitted_when_set(tmp_path: Path) -> None:
    cfg = _make_stub_cfg(tmp_path, esys_version="26.10")
    client = EsysClient(cfg)

    # Connection properties: SMART_VEHICLE_FINDER omitted by default
    default_conn_lines = client.connection_properties_lines(project="G020", vehicle_info="G020", enet_ip=IP_SYNTH)
    assert not any("SMART_VEHICLE_FINDER" in ln for ln in default_conn_lines)

    on_conn_lines = client.connection_properties_lines(
        project="G020", vehicle_info="G020", enet_ip=IP_SYNTH, smart_vehicle_finder=True
    )
    assert "SMART_VEHICLE_FINDER = on" in on_conn_lines

    off_conn_lines = client.connection_properties_lines(
        project="G020", vehicle_info="G020", enet_ip=IP_SYNTH, smart_vehicle_finder=False
    )
    assert "SMART_VEHICLE_FINDER = off" in off_conn_lines

    # TAL calculation config: APPLY_APPROVED_BIP_REF & SMART_VEHICLE_FINDER omitted by default
    svt_ist = tmp_path / "svt_ist.xml"
    svt_soll = tmp_path / "svt_soll.xml"
    gen_tal = tmp_path / "tal_out.xml"
    fa_p = tmp_path / "fa.xml"
    for p in (svt_ist, svt_soll, fa_p):
        p.write_text("<x/>", encoding="utf-8")

    tc_default = client.write_tal_calculation_config(
        svt_ist_path=svt_ist,
        svt_soll_path=svt_soll,
        generated_tal_path=gen_tal,
        project="G020",
        vehicle_info="G020",
        enet_ip=IP_SYNTH,
    ).read_text(encoding="ascii")
    assert "APPLY_APPROVED_BIP_REF" not in tc_default
    assert "SMART_VEHICLE_FINDER" not in tc_default

    tc_enabled = client.write_tal_calculation_config(
        svt_ist_path=svt_ist,
        svt_soll_path=svt_soll,
        generated_tal_path=gen_tal,
        apply_approved_bip_ref=True,
        smart_vehicle_finder=True,
        project="G020",
        vehicle_info="G020",
        enet_ip=IP_SYNTH,
    ).read_text(encoding="ascii")
    assert "APPLY_APPROVED_BIP_REF = on" in tc_enabled
    assert "SMART_VEHICLE_FINDER = on" in tc_enabled

    # TAL execution config: FILTER_PREPROCESSING_ONLY, ENABLE_EXPECTED_SGBMID_CHECK_SMAC, SMART_VEHICLE_FINDER
    te_default = client.write_tal_execution_config(
        tal_path=gen_tal,
        fa_path=fa_p,
        project="G020",
        vehicle_info="G020",
        enet_ip=IP_SYNTH,
    ).read_text(encoding="ascii")
    assert "FILTER_PREPROCESSING_ONLY" not in te_default
    assert "ENABLE_EXPECTED_SGBMID_CHECK_SMAC" not in te_default
    assert "SMART_VEHICLE_FINDER" not in te_default

    te_on = client.write_tal_execution_config(
        tal_path=gen_tal,
        fa_path=fa_p,
        filter_preprocessing_only=True,
        enable_expected_sgbmid_check_smac=True,
        smart_vehicle_finder=False,
        project="G020",
        vehicle_info="G020",
        enet_ip=IP_SYNTH,
    ).read_text(encoding="ascii")
    assert "FILTER_PREPROCESSING_ONLY = on" in te_on
    assert "ENABLE_EXPECTED_SGBMID_CHECK_SMAC = on" in te_on
    assert "SMART_VEHICLE_FINDER = off" in te_on

    te_smac_off = client.write_tal_execution_config(
        tal_path=gen_tal,
        fa_path=fa_p,
        enable_expected_sgbmid_check_smac=False,
        project="G020",
        vehicle_info="G020",
        enet_ip=IP_SYNTH,
    ).read_text(encoding="ascii")
    assert "FILTER_PREPROCESSING_ONLY" not in te_smac_off
    assert "ENABLE_EXPECTED_SGBMID_CHECK_SMAC = off" in te_smac_off


# ==================================================================================================
# 4. esys_security_tools.py — CRL, OBD firewall token, pdx_edit, ncd_to_fwl_batch, -properties -usage,
#    cert_crl / ncd_qual sections, read_kds_data
# ==================================================================================================


def test_security_tools_write_ecu_crl_validation_and_dme_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _orch, tools, _files = _make_server_env(tmp_path, monkeypatch)
    sec_fn = tools["esys_secure_diagnostics"].fn

    crl_file = tmp_path / "ecu.crl"
    crl_file.write_bytes(b"MOCK-CRL-BYTES")
    missing_crl = tmp_path / "does_not_exist.crl"

    # Missing -diagaddress -> ERR_INVALID_INPUT
    r_no_diag = json.loads(
        sec_fn(
            action="lifecycle",
            operation="write_ecu_crl",
            extra_args=["-crl", str(crl_file)],
            vin=VIN_SYNTH,
            enet_ip=IP_SYNTH,
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=True,
        )
    )
    assert r_no_diag["ok"] is False
    assert r_no_diag["error_code"] == "ERR_INVALID_INPUT"

    # Missing -crl -> ERR_INVALID_INPUT
    r_no_crl = json.loads(
        sec_fn(
            action="lifecycle",
            operation="write_ecu_crl",
            extra_args=["-diagaddress", "0x40"],
            vin=VIN_SYNTH,
            enet_ip=IP_SYNTH,
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=True,
        )
    )
    assert r_no_crl["ok"] is False
    assert r_no_crl["error_code"] == "ERR_INVALID_INPUT"

    # Non-existent -crl file -> ERR_FILE_NOT_FOUND
    r_missing_crl = json.loads(
        sec_fn(
            action="lifecycle",
            operation="write_ecu_crl",
            extra_args=["-diagaddress", "0x40", "-crl", str(missing_crl)],
            vin=VIN_SYNTH,
            enet_ip=IP_SYNTH,
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=True,
        )
    )
    assert r_missing_crl["ok"] is False
    assert r_missing_crl["error_code"] == "ERR_FILE_NOT_FOUND"

    # DME 0x12 and 0x13 blocked unless allow_dme_flash=True
    for dme_addr in ("0x12", "0x13"):
        r_dme_blocked = json.loads(
            sec_fn(
                action="lifecycle",
                operation="write_ecu_crl",
                extra_args=["-diagaddress", dme_addr, "-crl", str(crl_file)],
                vin=VIN_SYNTH,
                enet_ip=IP_SYNTH,
                allow_dme_flash=False,
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=True,
            )
        )
        assert r_dme_blocked["preflight"]["passed"] is False
        assert any("DME" in b or dme_addr.lower() in b.lower() for b in r_dme_blocked["preflight"]["blockers"])

        r_dme_allowed = json.loads(
            sec_fn(
                action="lifecycle",
                operation="write_ecu_crl",
                extra_args=["-diagaddress", dme_addr, "-crl", str(crl_file)],
                vin=VIN_SYNTH,
                enet_ip=IP_SYNTH,
                allow_dme_flash=True,
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=True,
            )
        )
        assert r_dme_allowed["preflight"]["passed"] is True
        assert r_dme_allowed["ok"] is True

    # Non-DME ECU 0x40 passes preflight without allow_dme_flash=True
    r_non_dme = json.loads(
        sec_fn(
            action="lifecycle",
            operation="write_ecu_crl",
            extra_args=["-diagaddress", "0x40", "-crl", str(crl_file)],
            vin=VIN_SYNTH,
            enet_ip=IP_SYNTH,
            allow_dme_flash=False,
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=True,
        )
    )
    assert r_non_dme["preflight"]["passed"] is True
    assert r_non_dme["ok"] is True


def test_security_tools_write_obd_firewall_token_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _orch, tools, _files = _make_server_env(tmp_path, monkeypatch)
    sec_fn = tools["esys_secure_diagnostics"].fn

    tok_file = tmp_path / "obd_firewall.tok"
    tok_file.write_bytes(b"TOKEN-DATA")
    missing_tok = tmp_path / "missing.tok"

    # Rejects -tokenset
    r_tokenset = json.loads(
        sec_fn(
            action="lifecycle",
            operation="write_obd_firewall_token",
            extra_args=["-tokenset", str(tok_file)],
            vin=VIN_SYNTH,
            enet_ip=IP_SYNTH,
            allow_dme_flash=True,
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=True,
        )
    )
    assert r_tokenset["ok"] is False
    assert r_tokenset["error_code"] == "ERR_INVALID_INPUT"
    assert "-tokenset" in r_tokenset["error"]

    # Rejects missing -token flag
    r_no_token = json.loads(
        sec_fn(
            action="lifecycle",
            operation="write_obd_firewall_token",
            extra_args=[],
            vin=VIN_SYNTH,
            enet_ip=IP_SYNTH,
            allow_dme_flash=True,
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=True,
        )
    )
    assert r_no_token["ok"] is False
    assert r_no_token["error_code"] == "ERR_INVALID_INPUT"

    # Rejects non-existent -token file
    r_missing = json.loads(
        sec_fn(
            action="lifecycle",
            operation="write_obd_firewall_token",
            extra_args=["-token", str(missing_tok)],
            vin=VIN_SYNTH,
            enet_ip=IP_SYNTH,
            allow_dme_flash=True,
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=True,
        )
    )
    assert r_missing["ok"] is False
    assert r_missing["error_code"] == "ERR_FILE_NOT_FOUND"

    # Accepts existing -token file on dry_run
    r_ok = json.loads(
        sec_fn(
            action="lifecycle",
            operation="write_obd_firewall_token",
            extra_args=["-token", str(tok_file)],
            vin=VIN_SYNTH,
            enet_ip=IP_SYNTH,
            allow_dme_flash=True,
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=True,
        )
    )
    assert r_ok["ok"] is True
    assert r_ok["preflight"]["passed"] is True
    assert "-writeSecureTokenToOBDFirewall" in r_ok["command"]


def test_security_tools_pdx_edit_and_ncd_to_fwl_batch_and_properties_usage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, tools, files = _make_server_env(tmp_path, monkeypatch)
    adv_fn = tools["esys_ecu_advanced"].fn
    exports_dir = orch.cfg.paths.exports_dir

    src_pdx = exports_dir / "source_container.pdx"
    src_pdx.write_bytes(b"PK\x03\x04MOCKPDX")
    cfg_xml = tmp_path / "pdx_edit_cfg.xml"
    cfg_xml.write_text("<pdxEditConfig/>", encoding="utf-8")

    # pdx_edit fail-closed: missing -out -> ERR_SAFETY_BLOCKED
    r_no_out = json.loads(
        adv_fn(batch_command="pdx_edit", extra_args=[str(src_pdx), "-config", str(cfg_xml)], dry_run=True)
    )
    assert r_no_out["ok"] is False
    assert r_no_out["error_code"] == "ERR_SAFETY_BLOCKED"

    # pdx_edit fail-closed: -out outside exports_dir -> ERR_INVALID_INPUT
    outside_pdx = tmp_path / "outside.pdx"
    r_outside = json.loads(
        adv_fn(
            batch_command="pdx_edit",
            extra_args=[str(src_pdx), "-config", str(cfg_xml), "-out", str(outside_pdx)],
            dry_run=True,
        )
    )
    assert r_outside["ok"] is False
    assert r_outside["error_code"] == "ERR_INVALID_INPUT"

    # pdx_edit fail-closed: -out identical to source PDX -> ERR_SAFETY_BLOCKED
    r_same = json.loads(
        adv_fn(
            batch_command="pdx_edit",
            extra_args=[str(src_pdx), "-config", str(cfg_xml), "-out", str(src_pdx)],
            dry_run=True,
        )
    )
    assert r_same["ok"] is False
    assert r_same["error_code"] == "ERR_SAFETY_BLOCKED"

    # pdx_edit valid: explicit -out inside exports_dir & distinct from source PDX
    out_pdx = exports_dir / "edited_container.pdx"
    r_pdx_ok = json.loads(
        adv_fn(
            batch_command="pdx_edit",
            extra_args=[str(src_pdx), "-config", str(cfg_xml), "-out", str(out_pdx)],
            dry_run=True,
        )
    )
    assert r_pdx_ok["ok"] is True
    assert "-pdxEdit" in r_pdx_ok["command"]
    assert r_pdx_ok["out_file"] == str(out_pdx)

    # ncd_to_fwl_batch: rejects -out outside exports_dir
    r_ncd_outside = json.loads(
        adv_fn(
            batch_command="ncd_to_fwl_batch",
            extra_args=[str(files["ncd"]), "-out", str(tmp_path / "outside_fwl_dir")],
            dry_run=True,
        )
    )
    assert r_ncd_outside["ok"] is False
    assert r_ncd_outside["error_code"] == "ERR_INVALID_INPUT"

    # ncd_to_fwl_batch: accepts -out inside exports_dir
    in_exports_fwl = exports_dir / "fwl_out_dir"
    r_ncd_ok = json.loads(
        adv_fn(
            batch_command="ncd_to_fwl_batch",
            extra_args=[str(files["ncd"]), "-out", str(in_exports_fwl)],
            dry_run=True,
        )
    )
    assert r_ncd_ok["ok"] is True
    assert "-ncd2Fwl" in r_ncd_ok["command"]
    assert r_ncd_ok["out_dir"] == str(in_exports_fwl)

    # -properties -usage recognized as read-only (no SafetyGate preflight wrapper)
    r_prop_usage = json.loads(
        adv_fn(batch_command="-properties", extra_args=["-usage"], dry_run=True)
    )
    assert r_prop_usage["ok"] is True
    assert "preflight" not in r_prop_usage
    assert "-properties" in r_prop_usage["command"]
    assert "-usage" in r_prop_usage["command"]


def test_security_tools_cert_crl_ncd_qual_sections_and_read_kds_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, tools, _files = _make_server_env(tmp_path, monkeypatch)
    sec_fn = tools["esys_secure_diagnostics"].fn

    # list_operations exposes cert_crl & ncd_qual
    ops = json.loads(sec_fn(action="list_operations"))
    assert ops["ok"] is True
    assert "cert_crl" in ops["live_status_sections"]
    assert "ncd_qual" in ops["live_status_sections"]

    # action="status" accepts cert_crl and ncd_qual and rejects unknown section
    r_secs = json.loads(
        sec_fn(
            action="status",
            sections=["cert_crl", "ncd_qual"],
            perform_auth_service29=False,
            vin=VIN_SYNTH,
            enet_ip=IP_SYNTH,
            dry_run=True,
        )
    )
    assert r_secs["ok"] is True
    assert r_secs["params"]["sections"] == ["cert_crl", "ncd_qual"]

    r_bad_sec = json.loads(
        sec_fn(
            action="status",
            sections=["cert_crl", "bogus_section"],
            perform_auth_service29=False,
            vin=VIN_SYNTH,
            enet_ip=IP_SYNTH,
            dry_run=True,
        )
    )
    assert r_bad_sec["ok"] is False
    assert r_bad_sec["error_code"] == "ERR_INVALID_INPUT"

    # kds_check forwards read_kds_data to Java live_kds_check
    java_calls: list[tuple[str, dict[str, Any]]] = []

    def _fake_java_call(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
        java_calls.append((cmd, dict(params or {})))
        return {"ok": True, "cmd": cmd, "kds_data": {"kds_data_variant": "SP25"}}

    monkeypatch.setattr(orch.esys_java, "call", _fake_java_call)

    r_kds_default = json.loads(
        sec_fn(action="kds_check", vin=VIN_SYNTH, enet_ip=IP_SYNTH, dry_run=False)
    )
    assert r_kds_default["ok"] is True
    assert java_calls[-1][0] == "live_kds_check"
    assert "read_kds_data" not in java_calls[-1][1]

    r_kds_with_data = json.loads(
        sec_fn(action="kds_check", read_kds_data=True, vin=VIN_SYNTH, enet_ip=IP_SYNTH, dry_run=False)
    )
    assert r_kds_with_data["ok"] is True
    assert java_calls[-1][0] == "live_kds_check"
    assert java_calls[-1][1]["read_kds_data"] is True


# ==================================================================================================
# 5. esys_vcm_tal_tools.py — VCP/VPC batch rename, PSdZ include_vpc, DISCOVER smart_vehicle_finder,
#    programming_protection rsu_test_mode
# ==================================================================================================


@pytest.mark.parametrize("vcm_target", ["VCP", "VPC"])
def test_vcm_batch_dispatches_readVcmVpc_on_2610_and_readVcmVcp_on_older(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, vcm_target: str
) -> None:
    orch, tools, _files = _make_server_env(tmp_path, monkeypatch, esys_version="26.10")
    read_vcm_fn = tools["esys_read_vcm"].fn

    dispatched: list[list[str]] = []

    def _fake_run_batch(args: list[str], **_kw: Any) -> dict[str, Any]:
        dispatched.append(list(args))
        return {"ok": True, "exit_code": 0, "args": list(args)}

    monkeypatch.setattr(orch.esys_cli, "run_batch", _fake_run_batch)

    # 26.10 (supports_read_vcm_vpc == True): -readVcmVpc with NO -out
    monkeypatch.setattr(orch.esys_cli, "supports_read_vcm_vpc", lambda: True)
    r_26 = json.loads(read_vcm_fn(mode="batch", vcm_target=vcm_target, vin=VIN_SYNTH, enet_ip=IP_SYNTH))
    assert r_26["ok"] is True
    assert dispatched[-1][0] == "-readVcmVpc"
    assert "-out" not in dispatched[-1]

    # 23.10 / 24.04 / 25.10 (supports_read_vcm_vpc == False): -readVcmVcp with NO -out
    monkeypatch.setattr(orch.esys_cli, "supports_read_vcm_vpc", lambda: False)
    r_old = json.loads(read_vcm_fn(mode="batch", vcm_target=vcm_target, vin=VIN_SYNTH, enet_ip=IP_SYNTH))
    assert r_old["ok"] is True
    assert dispatched[-1][0] == "-readVcmVcp"
    assert "-out" not in dispatched[-1]


def test_vcm_psdz_vpc_discover_and_programming_protection_forwarding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, tools, files = _make_server_env(tmp_path, monkeypatch, esys_version="26.10")
    read_vcm_fn = tools["esys_read_vcm"].fn
    svt_tal_fn = tools["esys_svt_tal_calculate"].fn

    java_calls: list[tuple[str, dict[str, Any] | None]] = []

    def _fake_java_call(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
        java_calls.append((cmd, dict(params) if params is not None else None))
        sections = {"fa": {"series": "G020"}, "vpc": {"supported": True, "vpc_version": 1, "vpc_crc_hex": "AB"}}
        return {"ok": True, "cmd": cmd, **(sections if cmd == "live_read_vcm" else {})}

    monkeypatch.setattr(orch.esys_java, "call", _fake_java_call)

    # PSdZ VPC sets include_vpc=True; FA omits include_vpc
    r_vpc = json.loads(read_vcm_fn(mode="java_psdz", vcm_target="VPC", vin=VIN_SYNTH, enet_ip=IP_SYNTH))
    assert r_vpc["ok"] is True
    assert java_calls[-1][0] == "live_read_vcm"
    assert java_calls[-1][1] is not None and java_calls[-1][1]["include_vpc"] is True

    r_fa = json.loads(read_vcm_fn(mode="java_psdz", vcm_target="FA", vin=VIN_SYNTH, enet_ip=IP_SYNTH))
    assert r_fa["ok"] is True
    assert java_calls[-1][0] == "live_read_vcm"
    assert java_calls[-1][1] is not None and "include_vpc" not in java_calls[-1][1]

    # DISCOVER forwards smart_vehicle_finder when set and omits when None
    r_disc_none = json.loads(read_vcm_fn(mode="java_psdz", vcm_target="DISCOVER"))
    assert r_disc_none["ok"] is True
    assert java_calls[-1] == ("live_discover_vehicles", None)

    r_disc_true = json.loads(read_vcm_fn(mode="java_psdz", vcm_target="DISCOVER", smart_vehicle_finder=True))
    assert r_disc_true["ok"] is True
    assert java_calls[-1] == ("live_discover_vehicles", {"smart_vehicle_finder": True})

    r_disc_false = json.loads(read_vcm_fn(mode="java_psdz", vcm_target="DISCOVER", smart_vehicle_finder=False))
    assert r_disc_false["ok"] is True
    assert java_calls[-1] == ("live_discover_vehicles", {"smart_vehicle_finder": False})

    # svt_action="programming_protection" forwards rsu_test_mode
    r_pp_true = json.loads(
        svt_tal_fn(
            svt_action="programming_protection",
            tal_xml_path=str(files["tal"]),
            svt_ist_xml_path=str(files["svt"]),
            rsu_test_mode=True,
        )
    )
    assert r_pp_true["ok"] is True
    assert java_calls[-1] == (
        "programming_protection",
        {"tal_file": str(files["tal"]), "svt_file": str(files["svt"]), "rsu_test_mode": True},
    )

    r_pp_false = json.loads(
        svt_tal_fn(
            svt_action="programming_protection",
            tal_xml_path=str(files["tal"]),
            svt_ist_xml_path=str(files["svt"]),
            rsu_test_mode=False,
        )
    )
    assert r_pp_false["ok"] is True
    assert java_calls[-1][1] is not None and java_calls[-1][1]["rsu_test_mode"] is False

    # use_batch_talcalc forwards apply_approved_bip_ref and honors 23.10 supports_sfa_deploy_filter()=False
    monkeypatch.setattr(orch.esys_cli, "supports_sfa_deploy_filter", lambda: False)
    r_tc = json.loads(
        svt_tal_fn(
            fa_xml_path=str(files["fa"]),
            svt_ist_xml_path=str(files["svt"]),
            svt_soll_xml_path=str(files["svt"]),
            include_ecus_hex=["0x40"],
            use_batch_talcalc=True,
            apply_approved_bip_ref=True,
            vin=VIN_SYNTH,
            enet_ip=IP_SYNTH,
            dry_run=True,
        )
    )
    assert r_tc["ok"] is True
    assert "APPLY_APPROVED_BIP_REF = on" in Path(r_tc["tal_calculation_config"]).read_text(encoding="ascii")
    assert not any(el.tag == "sfaDeploy" for el in ET.parse(r_tc["tal_filter_xml"]).getroot().iter())


# ==================================================================================================
# 6. esys_coding_flash_tools.py — plan_hash drift on new TAL flags & 23.10 sfaDeploy omission
# ==================================================================================================


def test_tal_execute_plan_hash_changes_on_2610_flags_and_omits_sfa_on_2310(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, tools, files = _make_server_env(tmp_path, monkeypatch, esys_version="26.10")
    tal_exec_fn = tools["esys_tal_execute"].fn

    base_kwargs: dict[str, Any] = {
        "vin": VIN_SYNTH,
        "fa_xml_path": str(files["fa"]),
        "svt_soll_xml_path": str(files["svt"]),
        "tal_xml_path": str(files["tal"]),
        "include_ecus_hex": ["0x40"],
        "enet_ip": IP_SYNTH,
        "confirm_vehicle_stationary_pn_brake": True,
        "dry_run": True,
    }

    r_base = json.loads(tal_exec_fn(**base_kwargs))
    assert r_base["ok"] is True
    hash_base = r_base["preflight"]["plan_hash"]
    assert hash_base

    # Toggling filter_preprocessing_only changes plan_hash and writes FILTER_PREPROCESSING_ONLY = on
    r_fpo = json.loads(tal_exec_fn(**base_kwargs, filter_preprocessing_only=True))
    assert r_fpo["ok"] is True
    hash_fpo = r_fpo["preflight"]["plan_hash"]
    assert hash_fpo != hash_base
    assert "FILTER_PREPROCESSING_ONLY = on" in Path(r_fpo["tal_exec_config"]).read_text(encoding="ascii")

    # Toggling enable_expected_sgbmid_check_smac changes plan_hash (None vs True vs False)
    r_smac_on = json.loads(tal_exec_fn(**base_kwargs, enable_expected_sgbmid_check_smac=True))
    r_smac_off = json.loads(tal_exec_fn(**base_kwargs, enable_expected_sgbmid_check_smac=False))
    assert r_smac_on["ok"] is True
    assert r_smac_off["ok"] is True
    hash_smac_on = r_smac_on["preflight"]["plan_hash"]
    hash_smac_off = r_smac_off["preflight"]["plan_hash"]
    assert len({hash_base, hash_fpo, hash_smac_on, hash_smac_off}) == 4
    assert "ENABLE_EXPECTED_SGBMID_CHECK_SMAC = on" in Path(r_smac_on["tal_exec_config"]).read_text(encoding="ascii")
    assert "ENABLE_EXPECTED_SGBMID_CHECK_SMAC = off" in Path(r_smac_off["tal_exec_config"]).read_text(encoding="ascii")

    # 26.10 generates <sfaDeploy> in TAL filter XML
    root_26 = ET.parse(r_base["tal_filter_xml"]).getroot()
    assert any(el.tag == "sfaDeploy" for el in root_26.iter())

    # 23.10 (supports_sfa_deploy_filter() == False) omits <sfaDeploy> from generated TAL filter XML
    monkeypatch.setattr(orch.esys_cli, "supports_sfa_deploy_filter", lambda: False)
    r_23 = json.loads(tal_exec_fn(**base_kwargs))
    assert r_23["ok"] is True
    root_23 = ET.parse(r_23["tal_filter_xml"]).getroot()
    assert not any(el.tag == "sfaDeploy" for el in root_23.iter())


# ==================================================================================================
# 7. doctor.py — psdz-api.jar class major 61 (Java 17) compatibility check against Java 11 vs Java 17
# ==================================================================================================


def test_doctor_psdz_api_class_major_61_fails_java_11_and_passes_java_17(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_stub_cfg(tmp_path, esys_version="26.10")
    assert _inspect_psdz_api_class_major(cfg.paths.esys_home) == 61

    # Create valid compiled worker .class files (bytecode major 55 = Java 11)
    for cls_name in _REQUIRED_JAVA_WORKER_CLASSES:
        (cfg.workers.esys_java_classes / cls_name).write_bytes(_make_valid_class_bytes(55) + CURRENT_CONTRACT_MARK)
    exe = cfg.workers.ista_dotnet_exe
    exe.write_bytes(exe.read_bytes() + CURRENT_CONTRACT_MARK)
    # Create dummy java.exe so java_home_exists is deterministic
    java_bin = cfg.paths.java_home / "bin" / ("java.exe" if sys.platform == "win32" else "java")
    java_bin.parent.mkdir(parents=True, exist_ok=True)
    java_bin.write_bytes(b"stub")

    # Avoid slow PowerShell route probe
    monkeypatch.setattr(_doctor_mod, "check_enet_routing_conflict", lambda: {"checked": True, "conflict": False})

    # (a) Java 11 paired with psdz-api.jar class major 61 -> toolchains & esys_java_runtime_compatible FAIL
    def _run_ver_java11(cmd: list[str]) -> str | None:
        if cmd and "dotnet" in str(cmd[0]).lower():
            return "8.0.400"
        return 'openjdk version "11.0.22" 2024-01-16'

    monkeypatch.setattr(_doctor_mod, "_run_version", _run_ver_java11)
    rep_11 = run_doctor(cfg)
    checks_11 = {c["name"]: c for c in rep_11["checks"]}

    assert checks_11["toolchains"]["ok"] is False
    assert checks_11["toolchains"]["detail"]["java_major"] == 11
    assert checks_11["toolchains"]["detail"]["psdz_api_class_major"] == 61
    assert checks_11["toolchains"]["detail"]["esys_min_java_major"] == 17
    assert checks_11["toolchains"]["detail"]["java_version_compatible"] is False
    assert "Java 17+" in checks_11["toolchains"]["detail"]["error"]

    assert checks_11["compiled_workers"]["ok"] is False
    assert checks_11["compiled_workers"]["detail"]["esys_java_built"] is True
    assert checks_11["compiled_workers"]["detail"]["esys_java_runtime_compatible"] is False
    assert checks_11["compiled_workers"]["detail"]["psdz_api_class_major"] == 61
    assert checks_11["compiled_workers"]["detail"]["esys_min_java_major"] == 17

    # (b) Java 17 paired with psdz-api.jar class major 61 -> toolchains & esys_java_runtime_compatible PASS
    def _run_ver_java17(cmd: list[str]) -> str | None:
        if cmd and "dotnet" in str(cmd[0]).lower():
            return "8.0.400"
        return 'openjdk version "17.0.12" 2024-07-16'

    monkeypatch.setattr(_doctor_mod, "_run_version", _run_ver_java17)
    rep_17 = run_doctor(cfg)
    checks_17 = {c["name"]: c for c in rep_17["checks"]}

    assert checks_17["toolchains"]["ok"] is True
    assert checks_17["toolchains"]["detail"]["java_major"] == 17
    assert checks_17["toolchains"]["detail"]["java_version_compatible"] is True
    assert "error" not in checks_17["toolchains"]["detail"]

    assert checks_17["compiled_workers"]["ok"] is True
    assert checks_17["compiled_workers"]["detail"]["esys_java_runtime_compatible"] is True

    # (c) Verify _inspect_psdz_api_class_major on 23.10/25.10 (major 52) & missing JAR (None)
    esys_25 = _write_synthetic_esys_install(tmp_path / "esys_25", version_tag="25.10")
    assert _inspect_psdz_api_class_major(esys_25) == 52
    assert _inspect_psdz_api_class_major(tmp_path / "nonexistent_esys") is None


# ==================================================================================================
# 8. esys_java_client.py — classpath includes lib/txCheck/* & launch cmd includes --add-opens
# ==================================================================================================


def test_esys_java_client_classpath_txcheck_and_add_opens_launch_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_stub_cfg(tmp_path, esys_version="26.10")
    (cfg.paths.esys_home / "lib" / "txCheck").mkdir(parents=True, exist_ok=True)
    (cfg.workers.esys_java_classes / "EsysPsdzWorker.class").write_bytes(_make_valid_class_bytes(55))
    fake_java = cfg.paths.java_home / "bin" / "java.exe"
    fake_java.parent.mkdir(parents=True, exist_ok=True)
    fake_java.write_bytes(b"stub")

    client = EsysJavaWorkerClient(cfg)
    cp = client._classpath()
    expected_txcheck = str(cfg.paths.esys_home / "lib" / "txCheck" / "*")
    assert expected_txcheck in cp.split(";")

    captured_cmd: list[str] = []

    class _FakeProc:
        pid = 99123

        def __init__(self) -> None:
            self.stdin = types.SimpleNamespace(write=lambda _s: None, flush=lambda: None, close=lambda: None)
            self.stdout = iter(())

        def poll(self) -> int | None:
            return None

        def wait(self, timeout: float | None = None) -> int:
            return 0

    def _fake_popen(cmd: list[str], **_kw: Any) -> _FakeProc:
        captured_cmd.extend(cmd)
        return _FakeProc()

    monkeypatch.setattr(subprocess, "Popen", _fake_popen)
    try:
        client._ensure_started()
    finally:
        # Clean up handles without invoking taskkill/terminate on our fake proc
        client._proc = None
        client._cleanup_handles(kill_if_alive=False)

    assert "--add-opens=java.base/java.lang=ALL-UNNAMED" in captured_cmd
    cp_idx = captured_cmd.index("-cp")
    assert expected_txcheck in captured_cmd[cp_idx + 1].split(";")


# ==================================================================================================
# 9. Regression tests for #141 (2 P1 + 3 P2) and #140 (doctor.py zlib.error & psdz-api*.jar)
# ==================================================================================================


def _install_no_unc_fs_probe_spy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fails immediately if Path.exists() / Path.is_file() / Path.is_dir() ever probes a UNC path."""
    orig_exists = Path.exists
    orig_is_file = Path.is_file
    orig_is_dir = Path.is_dir

    def _guard(fn: Any) -> Any:
        def _wrapped(self: Path, *a: Any, **kw: Any) -> bool:
            raw = str(self)
            if raw.startswith(("\\\\", "//")):
                raise AssertionError(f"Outbound SMB probe attempted on UNC path: {raw!r}")
            return bool(fn(self, *a, **kw))

        return _wrapped

    monkeypatch.setattr(Path, "exists", _guard(orig_exists))
    monkeypatch.setattr(Path, "is_file", _guard(orig_is_file))
    monkeypatch.setattr(Path, "is_dir", _guard(orig_is_dir))


def test_offline_2610_handlers_reject_unc_ads_and_rewrite_relative_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, tools, _files = _make_server_env(tmp_path, monkeypatch)
    adv_fn = tools["esys_ecu_advanced"].fn
    exports_dir = orch.cfg.paths.exports_dir
    env_dir = orch.cfg.paths.esys_home / "lib" / "environment"
    env_dir.mkdir(parents=True, exist_ok=True)

    rel_pdx = env_dir / "rel_container.pdx"
    rel_pdx.write_bytes(b"PK\x03\x04PDX")
    rel_wl = env_dir / "wl.txt"
    rel_wl.write_text("SWFL\n", encoding="utf-8")
    rel_bl = env_dir / "bl.txt"
    rel_bl.write_text("BTLD\n", encoding="utf-8")
    rel_ncd = env_dir / "rel_coding.ncd"
    rel_ncd.write_bytes(b"\x01\x02\x03\x04")
    rel_cfg = env_dir / "rel_pdx_cfg.xml"
    rel_cfg.write_text("<pdxEditConfig/>", encoding="utf-8")

    _install_no_unc_fs_probe_spy(monkeypatch)

    # list_pdx_swe_versions: rejects UNC & ADS on PDX, -whitelist, -blacklist
    for bad_args in (
        [r"\\192.0.2.1\share\evil.pdx"],
        [f"{rel_pdx}:hidden"],
        [str(rel_pdx), "-whitelist", r"\\192.0.2.1\share\wl.txt"],
        [str(rel_pdx), "-blacklist", f"{rel_bl}:stream"],
    ):
        r_bad = json.loads(adv_fn(batch_command="list_pdx_swe_versions", extra_args=bad_args, dry_run=True))
        assert r_bad["ok"] is False
        assert r_bad["error_code"] == "ERR_INVALID_INPUT"

    # list_pdx_swe_versions: rewrites relative PDX / -whitelist / -blacklist to resolved absolute paths
    r_swe_rel = json.loads(
        adv_fn(
            batch_command="list_pdx_swe_versions",
            extra_args=["rel_container.pdx", "-whitelist", "wl.txt", "-blacklist", "bl.txt"],
            dry_run=True,
        )
    )
    assert r_swe_rel["ok"] is True
    assert str(rel_pdx.resolve()) in r_swe_rel["command"]
    assert str(rel_wl.resolve()) in r_swe_rel["command"]
    assert str(rel_bl.resolve()) in r_swe_rel["command"]
    assert "rel_container.pdx" not in r_swe_rel["command"]
    assert "wl.txt" not in r_swe_rel["command"]
    assert "bl.txt" not in r_swe_rel["command"]

    # ncd_to_fwl_batch: rejects UNC & ADS; rewrites relative NCD to absolute path
    for bad_ncd in (r"\\192.0.2.1\share\evil.ncd", f"{rel_ncd}:ads"):
        r_bad_n = json.loads(adv_fn(batch_command="ncd_to_fwl_batch", extra_args=[bad_ncd], dry_run=True))
        assert r_bad_n["ok"] is False
        assert r_bad_n["error_code"] == "ERR_INVALID_INPUT"

    r_ncd_rel = json.loads(adv_fn(batch_command="ncd_to_fwl_batch", extra_args=["rel_coding.ncd"], dry_run=True))
    assert r_ncd_rel["ok"] is True
    assert str(rel_ncd.resolve()) in r_ncd_rel["command"]
    assert "rel_coding.ncd" not in r_ncd_rel["command"]

    # pdx_edit: rejects UNC & ADS on source & -config; rewrites relative source & -config to absolute paths
    out_pdx = exports_dir / "edited_rel.pdx"
    for bad_pe in (
        [r"\\192.0.2.1\share\evil.pdx", "-config", str(rel_cfg), "-out", str(out_pdx)],
        [f"{rel_pdx}:ads", "-config", str(rel_cfg), "-out", str(out_pdx)],
        [str(rel_pdx), "-config", r"\\192.0.2.1\share\cfg.xml", "-out", str(out_pdx)],
        [str(rel_pdx), "-config", f"{rel_cfg}:ads", "-out", str(out_pdx)],
    ):
        r_bad_pe = json.loads(adv_fn(batch_command="pdx_edit", extra_args=bad_pe, dry_run=True))
        assert r_bad_pe["ok"] is False
        assert r_bad_pe["error_code"] == "ERR_INVALID_INPUT"

    r_pe_rel = json.loads(
        adv_fn(
            batch_command="pdx_edit",
            extra_args=["rel_container.pdx", "-config", "rel_pdx_cfg.xml", "-out", str(out_pdx)],
            dry_run=True,
        )
    )
    assert r_pe_rel["ok"] is True
    assert str(rel_pdx.resolve()) in r_pe_rel["command"]
    assert str(rel_cfg.resolve()) in r_pe_rel["command"]
    assert "rel_container.pdx" not in r_pe_rel["command"]
    assert "rel_pdx_cfg.xml" not in r_pe_rel["command"]


def test_pdx_edit_out_rejects_directories_and_nested_extracted_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, tools, _files = _make_server_env(tmp_path, monkeypatch)
    adv_fn = tools["esys_ecu_advanced"].fn
    exports_dir = orch.cfg.paths.exports_dir

    src_outside = tmp_path / "src_outside.pdx"
    src_outside.write_bytes(b"PK\x03\x04PDX")
    cfg_xml = tmp_path / "pdx_cfg.xml"
    cfg_xml.write_text("<pdxEditConfig/>", encoding="utf-8")

    # (a) -out pointing to exports_dir itself -> rejected
    r_exports_root = json.loads(
        adv_fn(
            batch_command="pdx_edit",
            extra_args=[str(src_outside), "-config", str(cfg_xml), "-out", str(exports_dir)],
            dry_run=True,
        )
    )
    assert r_exports_root["ok"] is False
    assert r_exports_root["error_code"] == "ERR_INVALID_INPUT"

    # (b) -out pointing to an existing subdirectory inside exports_dir -> rejected
    existing_sub = exports_dir / "existing_dir"
    existing_sub.mkdir(parents=True, exist_ok=True)
    r_existing_dir = json.loads(
        adv_fn(
            batch_command="pdx_edit",
            extra_args=[str(src_outside), "-config", str(cfg_xml), "-out", str(existing_sub)],
            dry_run=True,
        )
    )
    assert r_existing_dir["ok"] is False
    assert r_existing_dir["error_code"] == "ERR_INVALID_INPUT"

    # (c) -out pointing to src.parent -> ERR_SAFETY_BLOCKED
    sub_src_dir = exports_dir / "src_holder"
    sub_src_dir.mkdir(parents=True, exist_ok=True)
    src_inside = sub_src_dir / "inner.pdx"
    src_inside.write_bytes(b"PK\x03\x04PDX")
    r_src_parent = json.loads(
        adv_fn(
            batch_command="pdx_edit",
            extra_args=[str(src_inside), "-config", str(cfg_xml), "-out", str(sub_src_dir)],
            dry_run=True,
        )
    )
    assert r_src_parent["ok"] is False
    assert r_src_parent["error_code"] == "ERR_SAFETY_BLOCKED"

    # (d) -loadExtractedPDX on extracted source dir: reject -out nested inside source dir, equal to source dir, or parent
    extracted_dir = exports_dir / "extracted_pdx"
    extracted_dir.mkdir(parents=True, exist_ok=True)
    for bad_out in (
        extracted_dir / "nested.pdx",
        extracted_dir / "deep" / "nested.pdx",
        extracted_dir,
        exports_dir,
    ):
        r_nested = json.loads(
            adv_fn(
                batch_command="pdx_edit",
                extra_args=[str(extracted_dir), "-loadExtractedPDX", "-config", str(cfg_xml), "-out", str(bad_out)],
                dry_run=True,
            )
        )
        assert r_nested["ok"] is False
        assert r_nested["error_code"] == "ERR_SAFETY_BLOCKED"

    # Valid sibling output file succeeds
    sibling_out = exports_dir / "repacked_ok.pdx"
    r_ok = json.loads(
        adv_fn(
            batch_command="pdx_edit",
            extra_args=[str(extracted_dir), "-loadExtractedPDX", "-config", str(cfg_xml), "-out", str(sibling_out)],
            dry_run=True,
        )
    )
    assert r_ok["ok"] is True
    assert r_ok["out_file"] == str(sibling_out.resolve())


def test_ncd_to_fwl_batch_rejects_duplicate_and_existing_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, tools, files = _make_server_env(tmp_path, monkeypatch)
    adv_fn = tools["esys_ecu_advanced"].fn
    exports_dir = orch.cfg.paths.exports_dir

    # Duplicate -out rejected
    r_dup = json.loads(
        adv_fn(
            batch_command="ncd_to_fwl_batch",
            extra_args=[str(files["ncd"]), "-out", str(exports_dir / "d1"), "-out", str(exports_dir / "d2")],
            dry_run=True,
        )
    )
    assert r_dup["ok"] is False
    assert r_dup["error_code"] == "ERR_INVALID_INPUT"

    # Existing file at -out rejected on both dry_run=True and dry_run=False (never crashes with FileExistsError)
    existing_file = exports_dir / "already_a_file.txt"
    existing_file.write_text("occupied", encoding="utf-8")
    for is_dry in (True, False):
        r_file = json.loads(
            adv_fn(
                batch_command="ncd_to_fwl_batch",
                extra_args=[str(files["ncd"]), "-out", str(existing_file)],
                dry_run=is_dry,
            )
        )
        assert r_file["ok"] is False
        assert r_file["error_code"] == "ERR_INVALID_INPUT"

    # Existing directory at -out (including exports_dir itself) rejected
    existing_dir = exports_dir / "already_a_dir"
    existing_dir.mkdir(parents=True, exist_ok=True)
    for bad_dir in (existing_dir, exports_dir):
        r_dir = json.loads(
            adv_fn(
                batch_command="ncd_to_fwl_batch",
                extra_args=[str(files["ncd"]), "-out", str(bad_dir)],
                dry_run=True,
            )
        )
        assert r_dir["ok"] is False
        assert r_dir["error_code"] == "ERR_INVALID_INPUT"


def test_unc_precheck_before_is_file_in_programming_protection_and_security_lifecycle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _orch, tools, files = _make_server_env(tmp_path, monkeypatch)
    svt_tal_fn = tools["esys_svt_tal_calculate"].fn
    sec_fn = tools["esys_secure_diagnostics"].fn

    _install_no_unc_fs_probe_spy(monkeypatch)

    # programming_protection rejects UNC TAL & UNC SVT before any Path.is_file() probe
    r_pp_tal = json.loads(
        svt_tal_fn(
            svt_action="programming_protection",
            tal_xml_path=r"\\192.0.2.1\share\tal.xml",
            svt_ist_xml_path=str(files["svt"]),
        )
    )
    assert r_pp_tal["ok"] is False
    assert r_pp_tal["error_code"] == "ERR_INVALID_INPUT"

    r_pp_svt = json.loads(
        svt_tal_fn(
            svt_action="programming_protection",
            tal_xml_path=str(files["tal"]),
            svt_ist_xml_path=r"\\192.0.2.1\share\svt.xml",
        )
    )
    assert r_pp_svt["ok"] is False
    assert r_pp_svt["error_code"] == "ERR_INVALID_INPUT"

    # write_ecu_crl (-crl) & write_obd_firewall_token (-token) reject UNC before any Path.exists()/is_file() probe
    r_crl_unc = json.loads(
        sec_fn(
            action="lifecycle",
            operation="write_ecu_crl",
            extra_args=["-diagaddress", "0x40", "-crl", r"\\192.0.2.1\share\ecu.crl"],
            vin=VIN_SYNTH,
            enet_ip=IP_SYNTH,
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=True,
        )
    )
    assert r_crl_unc["ok"] is False
    assert r_crl_unc["error_code"] == "ERR_INVALID_INPUT"

    r_tok_unc = json.loads(
        sec_fn(
            action="lifecycle",
            operation="write_obd_firewall_token",
            extra_args=["-token", r"\\192.0.2.1\share\fw.tok"],
            vin=VIN_SYNTH,
            enet_ip=IP_SYNTH,
            allow_dme_flash=True,
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=True,
        )
    )
    assert r_tok_unc["ok"] is False
    assert r_tok_unc["error_code"] == "ERR_INVALID_INPUT"


def test_pdx_edit_offline_exempt_from_bus_latch_and_server_or_extra_flag_gated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, tools, _files = _make_server_env(tmp_path, monkeypatch)
    adv_fn = tools["esys_ecu_advanced"].fn
    exports_dir = orch.cfg.paths.exports_dir

    src_pdx = tmp_path / "src_offline.pdx"
    src_pdx.write_bytes(b"PK\x03\x04PDX")
    cfg_xml = tmp_path / "cfg_offline.xml"
    cfg_xml.write_text("<pdxEditConfig/>", encoding="utf-8")
    out_pdx = exports_dir / "offline_edited.pdx"

    # Latch vehicle bus fail-closed so any live vehicle command raises ERR_BUS_CONFLICT
    orch.arbiter.mark_unresolved_operation(
        operation="simulated_flash",
        owner="esys",
        process_name="E-Sys.exe",
        vin=VIN_SYNTH,
        error_code="ERR_EXECUTION_STATE_UNKNOWN",
        reason="Active vehicle bus latch for offline exemption test",
    )

    inner_calls: list[tuple[list[str], bool | None]] = []

    def _fake_inner(
        args: list[str],
        *,
        is_live_batch: bool | None = None,
        **_kw: Any,
    ) -> dict[str, Any]:
        inner_calls.append((list(args), is_live_batch))
        return {"ok": True, "exit_code": 0, "command": list(args)}

    monkeypatch.setattr(orch.esys_cli, "_run_batch_inner", _fake_inner)

    # (a) Offline pdx_edit(use_server=False, dry_run=False) succeeds under active vehicle bus latch
    r_offline = json.loads(
        adv_fn(
            batch_command="pdx_edit",
            extra_args=[str(src_pdx), "-config", str(cfg_xml), "-out", str(out_pdx), "-uncompressedPDX"],
            use_server=False,
            dry_run=False,
        )
    )
    assert r_offline["ok"] is True
    assert inner_calls[-1][1] is False

    # (b) Direct run_batch(mutating=None) for offline -pdxEdit is also classified is_live_batch=False
    r_direct = orch.esys_cli.run_batch(
        ["-pdxEdit", str(src_pdx), "-config", str(cfg_xml), "-out", str(out_pdx), "-saveExtractedPDXFolder"],
        use_server=False,
        dry_run=False,
    )
    assert r_direct["ok"] is True
    assert inner_calls[-1][1] is False

    # (c) pdx_edit(use_server=True, dry_run=False) IS blocked by the vehicle bus latch
    r_server = json.loads(
        adv_fn(
            batch_command="pdx_edit",
            extra_args=[str(src_pdx), "-config", str(cfg_xml), "-out", str(out_pdx)],
            use_server=True,
            dry_run=False,
        )
    )
    assert r_server["ok"] is False
    assert r_server["error_code"] in ("ERR_BUS_CONFLICT", "ERR_EXECUTION_STATE_UNKNOWN")

    # (d) Offline -pdxEdit with non-allowlisted secondary flag (e.g. -connection) is NOT exempt (triggers _pre_live_guard)
    with pytest.raises(RuntimeError):
        orch.esys_cli.run_batch(
            ["-pdxEdit", str(src_pdx), "-config", str(cfg_xml), "-out", str(out_pdx), "-connection", "c.properties"],
            use_server=False,
            dry_run=False,
            mutating=False,
        )


def test_doctor_inspect_psdz_api_handles_corrupt_deflate_zlib_error_and_versioned_jar(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _corrupt_deflate_jar(jar_path: Path, entries: list[tuple[str, bytes, bool]]) -> None:
        """Writes a ZIP where entries marked corrupt=True have valid ZIP headers but corrupted deflate streams."""
        jar_path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(jar_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name, payload, _corrupt in entries:
                zf.writestr(name, payload)
        raw = bytearray(jar_path.read_bytes())
        with zipfile.ZipFile(jar_path, "r") as zf:
            infos = {zi.filename: zi for zi in zf.infolist()}
        for name, _payload, corrupt in entries:
            if not corrupt:
                continue
            zi = infos[name]
            hdr = zi.header_offset
            fname_len = int.from_bytes(raw[hdr + 26 : hdr + 28], "little")
            extra_len = int.from_bytes(raw[hdr + 28 : hdr + 30], "little")
            data_start = hdr + 30 + fname_len + extra_len
            for idx in range(data_start, min(data_start + max(zi.compress_size, 4), len(raw))):
                raw[idx] ^= 0xFF
        jar_path.write_bytes(bytes(raw))

    # (a) Corrupt-only deflate psdz-api.jar returns None cleanly (never crashes run_doctor with zlib.error)
    cfg = _make_stub_cfg(tmp_path, esys_version="26.10")
    corrupt_jar = cfg.paths.esys_home / "lib" / "PsdZ" / "psdz-api.jar"
    _corrupt_deflate_jar(corrupt_jar, [("com/bmw/psdz/api/Bad.class", _make_valid_class_bytes(61) * 4, True)])
    assert _inspect_psdz_api_class_major(cfg.paths.esys_home) is None

    monkeypatch.setattr(_doctor_mod, "check_enet_routing_conflict", lambda: {"checked": True, "conflict": False})
    monkeypatch.setattr(_doctor_mod, "_run_version", lambda cmd: "8.0.400" if cmd and "dotnet" in str(cmd[0]).lower() else 'openjdk version "17.0.12" 2024-07-16')
    rep = run_doctor(cfg)
    assert isinstance(rep, dict) and "checks" in rep

    # (b) Versioned psdz-api-5.08.jar fallback skips corrupt deflate entry and reads subsequent valid major-61 class
    alt_esys = tmp_path / "esys_versioned_jar"
    versioned_jar = alt_esys / "lib" / "PsdZ" / "psdz-api-5.08.jar"
    _corrupt_deflate_jar(
        versioned_jar,
        [
            ("com/bmw/psdz/api/A_Corrupt.class", _make_valid_class_bytes(61) * 4, True),
            ("com/bmw/psdz/api/Z_Valid.class", _make_valid_class_bytes(61), False),
        ],
    )
    assert _inspect_psdz_api_class_major(alt_esys) == 61
