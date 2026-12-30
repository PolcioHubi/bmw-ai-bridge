"""Companion regression suite for swarm audit fixes across core Python and native C#/Java workers.

Covers verified P0/P1/P2 fixes from core-backend (#17, #22) and workers-native (#19).
Native C# and Java worker tests gracefully skip when compiled binaries or PSdZData are absent so
Linux/macOS CI and clean source-only checkouts remain portable.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import sys
import types
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.append(str(SRC))

import bmw_ai_bridge.arbiter as _arb_mod  # noqa: E402
from bmw_ai_bridge.arbiter import VehicleBusArbiter  # noqa: E402
from bmw_ai_bridge.bmw_dictionaries import describe_svt_xml, edit_svt_xml  # noqa: E402
from bmw_ai_bridge.clients.esys_java_client import EsysJavaWorkerClient  # noqa: E402
from bmw_ai_bridge.clients.ista_client import IstaDotNetClient  # noqa: E402
from bmw_ai_bridge.clients.ista_kb import _extract_torques_from_xml  # noqa: E402
from bmw_ai_bridge.config import (  # noqa: E402
    BridgeConfig,
    PathsConfig,
    SafetyConfig,
    UiConfig,
    WorkersConfig,
    load_config,
)
from bmw_ai_bridge.opencafdmap import OpenCafdMapStore  # noqa: E402
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator  # noqa: E402
from bmw_ai_bridge.safety import SafetyGate, sha256_file  # noqa: E402
from bmw_ai_bridge.server import (  # noqa: E402
    _extract_engine_rpm,
    _validate_properties_target_binding,
    create_server,
)
from tests._helpers import write_generated_tal

VIN_SYNTH = "WBA5R1C07LFH12345"
IP_SYNTH = "169.254.1.10"


def _make_stub_cfg(tmp_path: Path) -> BridgeConfig:
    stub = tmp_path / "stub"
    for sub in ("esys", "psdz", "ista", "ediabas_bin", "ediabas_ecu", "sqlitedbs", "testmodules", "java", "classes"):
        (stub / sub).mkdir(parents=True, exist_ok=True)
    (stub / "BmwIstaBridge.exe").touch()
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
            bus_mutex_name=f"Local\\BmwSwarmReg_{tmp_path.name}",
            require_measured_telemetry_for_live_writes=True,
            require_golden_backup=True,
        ),
        ui=UiConfig(language="pl"),
    )
    cfg.ensure_data_dirs()
    return cfg


def _make_server_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[ExecutionOrchestrator, dict[str, Any], dict[str, Path]]:
    cfg = _make_stub_cfg(tmp_path)
    bdir = cfg.paths.backups_dir / VIN_SYNTH / "20261219_120000"
    bdir.mkdir(parents=True, exist_ok=True)
    fa_file = bdir / "FA.xml"
    svt_file = bdir / "SVT_ist.xml"
    ncd_good = bdir / "000017bc_000017be.caf.000_000_001.ncd"
    ncd_bad = tmp_path / "000017bc_00009999.caf.000_000_001.ncd"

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
    ncd_good.write_bytes(b"\x01\x02\x03\x04")
    ncd_bad.write_bytes(b"\x09\x08\x07\x06")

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
            "ncd_40_000017be": str(ncd_good),
        },
        "sha256": {
            "fa_xml": sha256_file(fa_file),
            "svt_ist_xml": sha256_file(svt_file),
            "ncd_40_000017be": sha256_file(ncd_good),
        },
    }
    SafetyGate(cfg).sign_backup_manifest(manifest_obj)
    (bdir / "golden_manifest.json").write_text(json.dumps(manifest_obj), encoding="utf-8")

    tal_file = tmp_path / "tal_swarm.xml"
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
        "ncd_good": ncd_good,
        "ncd_bad": ncd_bad,
        "tal": tal_file,
    }


# ==================================================================================================
# 1. Core Python regressions (#17 & #22)
# ==================================================================================================


def test_ista_client_release_enet_session_latches_surviving_worker_and_honors_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """release_enet_session() must latch UNKNOWN if worker survives cleanup and must abort if _pre_live_guard raises."""
    cfg = _make_stub_cfg(tmp_path)
    client = IstaDotNetClient(cfg)

    class _StubbornProc:
        pid = 42424

        def __init__(self) -> None:
            self.stdin = types.SimpleNamespace(write=lambda _s: None, flush=lambda: None)

        def poll(self) -> int | None:
            return None

        def wait(self, timeout: float | None = None) -> int:
            raise TimeoutError("still alive")

    # (a) Surviving worker after cleanup -> latch ERR_EXECUTION_STATE_UNKNOWN and return False
    unresolved_hits: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    client._on_unresolved_hook = lambda cmd, p, res: unresolved_hits.append((cmd, p, res))
    client._proc = _StubbornProc()  # type: ignore[assignment]
    monkeypatch.setattr(client, "_cleanup_handles", lambda kill_if_alive=True, dcan=False: None)

    assert client.release_enet_session() is False
    assert len(unresolved_hits) == 1
    cmd, _params, res = unresolved_hits[0]
    assert cmd == "shutdown"
    assert res.get("error_code") == "ERR_EXECUTION_STATE_UNKNOWN"
    assert res.get("process_left_running") is True
    assert res.get("pid") == 42424

    # (b) _pre_live_guard raising -> returns False WITHOUT calling _cleanup_handles or killing
    cleanup_called: list[bool] = []
    monkeypatch.setattr(client, "_cleanup_handles", lambda kill_if_alive=True, dcan=False: cleanup_called.append(True))

    def _deny(_cmd: str, _params: dict[str, Any]) -> None:
        raise RuntimeError("bus latched")

    client._pre_live_guard = _deny
    client._proc = _StubbornProc()  # type: ignore[assignment]
    assert client.release_enet_session() is False
    assert cleanup_called == []


def test_arbiter_clear_unresolved_detects_phase2_corruption_toctou(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If bus_state.json turns corrupt between Phase 1 (clean) and Phase 2 commit, refuse with ERR_BUS_STATE_CORRUPT."""
    state_file = tmp_path / "bus_state_toctou.json"
    arb = VehicleBusArbiter(mutex_name=f"Local\\BmwToctou_{tmp_path.name}", state_file=state_file)
    monkeypatch.setattr(arb, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
    monkeypatch.setattr(_arb_mod, "_has_live_process_by_name", lambda _img: False)

    arb.mark_unresolved_operation(
        operation="toctou_op",
        owner="ediabas",
        process_name="BmwIstaBridge.exe",
        pid=98765,
        vin=VIN_SYNTH,
        error_code="ERR_EXECUTION_STATE_UNKNOWN",
        reason="initial timeout",
    )

    corrupted_once = {"done": False}

    def _corrupt_during_phase1(*_a: Any, **_kw: Any) -> bool:
        if not corrupted_once["done"]:
            corrupted_once["done"] = True
            state_file.write_text("{corrupt_between_phase1_and_phase2", encoding="utf-8")
        return False

    monkeypatch.setattr(_arb_mod, "_is_pid_alive", _corrupt_during_phase1)
    res = arb.clear_unresolved_operation(operator_verified_ecu_state=True)
    assert res["ok"] is False, res
    assert res["error_code"] == "ERR_BUS_STATE_CORRUPT", res


def test_edit_svt_xml_integer_addresses_bool_and_namespaced_diag_attrs(tmp_path: Path) -> None:
    """Integer ECU addresses must preserve hex identity (0x12 != 0x18), handle 0x00, reject bool, and parse ns/case attrs."""
    svt_in = tmp_path / "svt_ns.xml"
    svt_in.write_text(
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<svt:svt xmlns:svt="http://bmw.com/svt" vinLong="{VIN_SYNTH}">'
        f'  <svt:ecu svt:BaseVariant="JBBF"><svt:diagnosticAddress svt:PhysicalOffset="0"/></svt:ecu>'
        f'  <svt:ecu svt:BaseVariant="DME_BAC2"><svt:diagnosticAddress svt:PhysicalOffset="18"/></svt:ecu>'
        f'  <svt:ecu svt:BaseVariant="EGS_8HP"><svt:diagnosticAddress svt:PhysicalOffsetAsHex="18"/></svt:ecu>'
        f'  <svt:ecu svt:BaseVariant="BDC_BODY2"><svt:diagnosticAddress svt:PhysicalOffsetAsHex="40"/></svt:ecu>'
        f"</svt:svt>",
        encoding="utf-8",
    )
    desc = describe_svt_xml(svt_in)
    assert desc["ok"] is True
    by_hex = {e["diag_hex"].lower(): e["base_variant"] for e in desc["ecus"]}
    assert by_hex["0x12"] == "DME_BAC2", by_hex
    assert by_hex["0x18"] == "EGS_8HP", by_hex
    assert by_hex["0x00"] == "JBBF", by_hex

    # [0x12] (int 18) must remove 0x12 (DME) and KEEP 0x18 (EGS)!
    out_dme = tmp_path / "svt_no_dme.xml"
    edit_svt_xml(svt_in, out_dme, remove_ecus_hex=[0x12])  # type: ignore[list-item]
    ecus_dme = {e["diag_hex"].lower() for e in describe_svt_xml(out_dme)["ecus"]}
    assert "0x12" not in ecus_dme and "0x18" in ecus_dme, ecus_dme

    # [0x00] must remove 0x00 (not be dropped by falsy `a or ""`)
    out_zero = tmp_path / "svt_no_zero.xml"
    edit_svt_xml(svt_in, out_zero, remove_ecus_hex=[0x00])  # type: ignore[list-item]
    ecus_zero = {e["diag_hex"].lower() for e in describe_svt_xml(out_zero)["ecus"]}
    assert "0x00" not in ecus_zero and "0x12" in ecus_zero, ecus_zero

    # [False] must raise ValueError
    with pytest.raises(ValueError, match="bool|Invalid ECU"):
        edit_svt_xml(svt_in, tmp_path / "svt_bool.xml", remove_ecus_hex=[False])  # type: ignore[list-item]


def test_opencafdmap_cross_bucket_taint_strict_mask_and_enriched_resolve(tmp_path: Path) -> None:
    """Tests cross-bucket unverified parent->child taint, strict mask validation, and enriched caf_structure enforcement."""
    ocm_root = tmp_path / "ocm"
    ver_dir = ocm_root / "names" / "versioned"
    ver_dir.mkdir(parents=True)
    # Parent function in names/versioned/*.tsv marked [unverified] for versions="062-"
    (ver_dir / "comm_ver.tsv").write_text(
        "000017BE\t3020\t1\t1\t00000001b\t\tHYPOTHESIS_FN\t[unverified] guess\t062-\n",
        encoding="utf-8",
    )
    # Child value in names/*.tsv omitting [unverified] with overlapping version spec
    (ocm_root / "names" / "comm.tsv").write_text(
        "000017BE\t3020\t1\t1\t00000001b\t01\tHYPOTHESIS_OPT_ON\tchild value\t062_010_112\n",
        encoding="utf-8",
    )

    store = OpenCafdMapStore(ocm_root)
    tbl = store.get_table("000017BE")
    assert tbl is not None
    vhit = tbl.resolve_value("3020", "", 1, 1, "00000001b", "01", caf_version=(62, 10, 112))
    assert vhit is not None
    assert vhit.name == "HYPOTHESIS_OPT_ON"
    assert vhit.verified is False, f"Child value must inherit verified=False across community buckets: {vhit}"

    # (b) save_custom_names rejects malformed masks and conflicting mask/mask_bin
    for bad_mask in ("INVALID_MASK", "0b"):
        with pytest.raises(ValueError, match="mask"):
            store.save_custom_names(
                "000017BE",
                [{"did_hex": "3020", "start": 2, "end": 2, "mask": bad_mask, "name": "BAD_MASK_FN", "comment": "test"}],
            )
    with pytest.raises(ValueError, match="conflicting|invalid"):
        store.save_custom_names(
            "000017BE",
            [{
                "did_hex": "3020",
                "start": 2,
                "end": 2,
                "mask": "0x01",
                "mask_bin": "00000010b",
                "name": "CONFLICT_MASK_FN",
                "comment": "test",
            }],
        )

    # (c) resolve_symbolic_patches(..., allow_unverified=False) must reject already-enriched unverified entries
    caf_struct: dict[str, Any] = {
        "ok": True,
        "caf_id": "cafd_000017be.caf.062_010_112",
        "datagroups": [{
            "did_hex": "0x3020",
            "name": ".",
            "functions": [{
                "index": 0,
                "name": ".",
                "start": 1,
                "end": 1,
                "mask": "00000001b",
                "mask_bin": "00000001b",
                "options": [{"name": ".", "value_hex": "01"}],
            }],
        }],
    }
    store.enrich_caf_payload("cafd_000017be.caf.062_010_112", caf_struct)
    assert caf_struct["datagroups"][0]["functions"][0]["name"] == "HYPOTHESIS_FN"
    assert caf_struct["datagroups"][0]["functions"][0]["name_verified"] is False

    resolved, _notes, errs = store.resolve_symbolic_patches(
        "cafd_000017be.caf.062_010_112",
        [{"function_name": "HYPOTHESIS_FN", "option_name": "HYPOTHESIS_OPT_ON"}],
        caf_struct,
        allow_unverified=False,
    )
    assert errs, f"Expected unverified rejection on already-enriched caf_structure, got resolved={resolved}"


def test_server_secondary_batch_flags_and_diagaddress_dme_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """esys_ecu_advanced & esys_secure_diagnostics must block secondary batch flags and fail closed to DME on bad/dangling -diagaddress."""
    orch, tools, _files = _make_server_env(tmp_path, monkeypatch)
    try:
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **kw: {"ok": True, "dry_run": True})

        # (a) Secondary primary/server flags blocked in extra_args
        for bad_flag in ("-anflash", "-server", "-closeconnection"):
            r_adv = json.loads(tools["esys_ecu_advanced"].fn(
                batch_command="-deleteSecureToken",
                extra_args=["-diagaddress", "0x40", bad_flag],
                vin=VIN_SYNTH,
                interface="ENET",
                enet_ip=IP_SYNTH,
                project="S15A",
                vehicle_info="S15A",
                allow_dme_flash=False,
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=True,
            ))
            assert r_adv["ok"] is False and r_adv["error_code"] == "ERR_SAFETY_BLOCKED", (bad_flag, r_adv)

            r_sec = json.loads(tools["esys_secure_diagnostics"].fn(
                action="lifecycle",
                operation="delete_secure_token",
                extra_args=["-diagaddress", "0x40", bad_flag],
                vin=VIN_SYNTH,
                interface="ENET",
                enet_ip=IP_SYNTH,
                project="S15A",
                vehicle_info="S15A",
                allow_dme_flash=False,
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=True,
            ))
            assert r_sec["ok"] is False and r_sec["error_code"] == "ERR_SAFETY_BLOCKED", (bad_flag, r_sec)

        # (b) Unparseable ("0x40,ALL") and dangling (["-diagaddress", "0x40", "-diagaddress"]) fail closed to DME 0x12/0x13
        for bad_diag_args in (["-diagaddress", "0x40,ALL"], ["-diagaddress", "0x40", "-diagaddress"]):
            r_adv_d = json.loads(tools["esys_ecu_advanced"].fn(
                batch_command="-deleteSecureToken",
                extra_args=bad_diag_args,
                vin=VIN_SYNTH,
                interface="ENET",
                enet_ip=IP_SYNTH,
                project="S15A",
                vehicle_info="S15A",
                allow_dme_flash=False,
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=True,
            ))
            assert r_adv_d["ok"] is False and r_adv_d.get("blocked_by_safety") is True, (bad_diag_args, r_adv_d)

            r_sec_d = json.loads(tools["esys_secure_diagnostics"].fn(
                action="lifecycle",
                operation="delete_secure_token",
                extra_args=bad_diag_args,
                vin=VIN_SYNTH,
                interface="ENET",
                enet_ip=IP_SYNTH,
                project="S15A",
                vehicle_info="S15A",
                allow_dme_flash=False,
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=True,
            ))
            assert r_sec_d["ok"] is False and r_sec_d.get("blocked_by_safety") is True, (bad_diag_args, r_sec_d)
    finally:
        orch.close()


def test_server_properties_target_binding_case_connection_and_explicit_port(tmp_path: Path) -> None:
    """_validate_properties_target_binding enforces exact uppercase keys, CONNECTION consistency, and explicit IP port."""
    for name, body in (
        ("lower_url.properties", f"url = tcp://{IP_SYNTH}:6801\n"),
        ("lower_vin.properties", f"gateway_vin = {VIN_SYNTH}\n"),
        ("lower_conn.properties", f"connection = gateway_url\nURL = tcp://{IP_SYNTH}:6801\n"),
        ("conn_vin_decoy_url.properties", f"CONNECTION = vin\nURL = tcp://{IP_SYNTH}:6801\n"),
    ):
        p = tmp_path / name
        p.write_text(body, encoding="utf-8")
        err = _validate_properties_target_binding(
            [str(p)],
            expected_vin=VIN_SYNTH,
            expected_ip=IP_SYNTH,
            expected_port=6801,
            require_bound_target=True,
        )
        assert err is not None, f"{name} must be rejected when require_bound_target=True"

    # Explicit port in expected_ip ("169.254.1.10:13400") takes precedence over default/expected_port=6801
    p_doip = tmp_path / "doip_ok.properties"
    p_doip.write_text(f"CONNECTION = gateway_url\nURL = tcp://{IP_SYNTH}:13400\n", encoding="utf-8")
    assert _validate_properties_target_binding(
        [str(p_doip)],
        expected_vin=VIN_SYNTH,
        expected_ip=f"{IP_SYNTH}:13400",
        expected_port=6801,
        require_bound_target=True,
    ) is None

    p_wrong_port = tmp_path / "doip_wrong_port.properties"
    p_wrong_port.write_text(f"CONNECTION = gateway_url\nURL = tcp://{IP_SYNTH}:6801\n", encoding="utf-8")
    err_port = _validate_properties_target_binding(
        [str(p_wrong_port)],
        expected_vin=VIN_SYNTH,
        expected_ip=f"{IP_SYNTH}:13400",
        expected_port=6801,
        require_bound_target=True,
    )
    assert err_port is not None and "13400" in err_port, err_port


def test_server_extract_engine_rpm_negative_sentinel_fails_closed() -> None:
    """Negative RPM fault sentinels (-1, -32768) must never be masked as 0.0 RPM."""
    assert _extract_engine_rpm({
        "ok": True,
        "sets": [{"STAT_MOTORDREHZAHL_WERT": -1.0, "STAT_DREHZAHL_WERT": 0.0}],
    }) is None
    assert _extract_engine_rpm({"ok": True, "sets": [{"STAT_MOTORDREHZAHL_WERT": -32768.0}]}) is None
    assert _extract_engine_rpm({"ok": True, "sets": [{"STAT_MOTORDREHZAHL_WERT": 0.0}]}) == 0.0


def test_server_coding_live_and_tal_live_revalidate_snapshotted_ncds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_coding_live and _tal_live must re-validate snapshotted NCDs against snapshotted SVT before running E-Sys."""
    orch, tools, files = _make_server_env(tmp_path, monkeypatch)
    try:
        esys_live_calls: list[list[str]] = []
        monkeypatch.setattr(
            orch.esys_cli,
            "run_batch",
            lambda args, **kw: (
                esys_live_calls.append(list(args)) if not kw.get("dry_run") and not write_generated_tal(args) else None
            ) or {"ok": True},
        )
        monkeypatch.setattr(orch.esys_java, "call", lambda cmd, p=None, **kw: {"ok": True, "valid": True})

        # 1. esys_coding_execute: dry-run registers plan with ncd_good; swap snapshot list before live_fn runs
        dry_c = json.loads(tools["esys_coding_execute"].fn(
            ecu_diag_hex="0x40",
            fa_xml_path=str(files["fa"]),
            svt_xml_path=str(files["svt"]),
            ncd_paths=[str(files["ncd_good"])],
            coding_type="fdl",
            vin=VIN_SYNTH,
            interface="ENET",
            enet_ip=IP_SYNTH,
            project="S15A",
            vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=True,
        ))
        assert dry_c["ok"] is True and dry_c.get("plan_hash"), dry_c

        orig_exec = orch.execute_guarded

        def _inject_bad_ncd_snapshot(spec: Any, *, dry_run: bool, dry_run_fn: Any, live_fn: Any, **kw: Any) -> dict[str, Any]:
            def _wrapped_live(ctx: Any, plan_hash: str, grant: Any) -> dict[str, Any]:
                grant.verified_snapshot_lists["ncds"] = [str(files["ncd_bad"])]
                return live_fn(ctx, plan_hash, grant)

            return orig_exec(spec, dry_run=dry_run, dry_run_fn=dry_run_fn, live_fn=_wrapped_live, **kw)

        monkeypatch.setattr(orch, "execute_guarded", _inject_bad_ncd_snapshot)
        live_c = json.loads(tools["esys_coding_execute"].fn(
            ecu_diag_hex="0x40",
            fa_xml_path=str(files["fa"]),
            svt_xml_path=str(files["svt"]),
            ncd_paths=[str(files["ncd_good"])],
            coding_type="fdl",
            vin=VIN_SYNTH,
            interface="ENET",
            enet_ip=IP_SYNTH,
            project="S15A",
            vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True,
            confirm_plan_hash=dry_c["plan_hash"],
            dry_run=False,
        ))
        assert live_c["ok"] is False and live_c.get("blocked_by_safety") is True, live_c
        assert live_c["error_code"] in ("ERR_NCD_ECU_MISMATCH", "ERR_INVALID_NCD"), live_c
        assert esys_live_calls == []

        # 2. esys_tal_execute (coding_type="ncd")
        monkeypatch.setattr(orch, "execute_guarded", orig_exec)
        dry_t = json.loads(tools["esys_tal_execute"].fn(
            tal_xml_path=str(files["tal"]),
            fa_xml_path=str(files["fa"]),
            svt_soll_xml_path=str(files["svt"]),
            ncd_paths=[str(files["ncd_good"])],
            coding_type="ncd",
            include_ecus_hex=["0x40"],
            vin=VIN_SYNTH,
            interface="ENET",
            enet_ip=IP_SYNTH,
            project="S15A",
            vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=True,
        ))
        assert dry_t["ok"] is True and dry_t.get("plan_hash"), dry_t

        monkeypatch.setattr(orch, "execute_guarded", _inject_bad_ncd_snapshot)
        live_t = json.loads(tools["esys_tal_execute"].fn(
            tal_xml_path=str(files["tal"]),
            fa_xml_path=str(files["fa"]),
            svt_soll_xml_path=str(files["svt"]),
            ncd_paths=[str(files["ncd_good"])],
            coding_type="ncd",
            include_ecus_hex=["0x40"],
            vin=VIN_SYNTH,
            interface="ENET",
            enet_ip=IP_SYNTH,
            project="S15A",
            vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True,
            confirm_plan_hash=dry_t["plan_hash"],
            dry_run=False,
        ))
        assert live_t["ok"] is False and live_t.get("blocked_by_safety") is True, live_t
        assert live_t["error_code"] in ("ERR_NCD_ECU_MISMATCH", "ERR_INVALID_NCD"), live_t
        assert esys_live_calls == []
    finally:
        orch.close()


def test_server_invalid_svt_action_returns_invalid_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, tools, _files = _make_server_env(tmp_path, monkeypatch)
    try:
        res = json.loads(tools["esys_svt_tal_calculate"].fn(svt_action="delete"))
        assert res["ok"] is False and res["error_code"] == "ERR_INVALID_INPUT", res
    finally:
        orch.close()


def test_ista_kb_format_b_torque_continuation_validity_and_full_validity_field() -> None:
    """Format B continuation rows must compare untruncated >200-char validities and retain `_full_validity` (#261)."""
    long_prefix = ", ".join(f"F{i:02d}" for i in range(1, 55))  # >200 chars
    val_a = f"{long_prefix}, G20_A"
    val_b = f"{long_prefix}, G20_B"
    assert len(val_a) > 200 and val_a[:200] == val_b[:200]

    xml_doc = (
        "<TIGHTENINGTORQUES><TABLE><TBODY>"
        f"<ROW><ADDRESS>1AZ</ADDRESS><RELATION>1AZ Wheel hub bolt</RELATION><SCREW>M14x1.5</SCREW>"
        f"<OPERATINGSTEP>Stage 1</OPERATINGSTEP><TORQUE><P>100 Nm</P></TORQUE><VALIDITIES>{val_a}</VALIDITIES></ROW>"
        f"<ROW><ADDRESS>1AZ</ADDRESS><RELATION></RELATION><SCREW></SCREW>"
        f"<OPERATINGSTEP>Stage 2</OPERATINGSTEP><TORQUE><P>90 deg</P></TORQUE><VALIDITIES>{val_a}</VALIDITIES></ROW>"
        f"<ROW><ADDRESS>1AZ</ADDRESS><RELATION></RELATION><SCREW></SCREW>"
        f"<OPERATINGSTEP>Alt stage</OPERATINGSTEP><TORQUE><P>140 Nm</P></TORQUE><VALIDITIES>{val_b}</VALIDITIES></ROW>"
        "</TBODY></TABLE></TIGHTENINGTORQUES>"
    )
    entries = _extract_torques_from_xml(
        xml_doc,
        doc_id="D_TQ_B",
        doc_title="Hub",
        query_tokens=["wheel"],
        model_tokens=[],
    )
    assert len(entries) == 2, entries
    assert len(entries[0]["torque_values"]) == 2
    assert any("90 deg" in tv for tv in entries[0]["torque_values"])
    assert entries[0]["_full_validity"] == val_a
    assert entries[1]["_full_validity"] == val_b


# ==================================================================================================
# 2. Native C# & Java worker regressions (#19 — portable via pytest.skip when binaries absent)
# ==================================================================================================


def _load_native_cfg(tmp_path: Path) -> BridgeConfig:
    cfg = copy.deepcopy(load_config())
    env_exe = os.environ.get("BMW_TEST_ISTA_DOTNET_EXE", "").strip()
    if env_exe:
        cfg.workers.ista_dotnet_exe = Path(env_exe)
    env_java = os.environ.get("BMW_TEST_ESYS_JAVA_CLASSES", "").strip()
    if env_java:
        cfg.workers.esys_java_classes = Path(env_java)
    cfg.paths.data_dir = tmp_path / "native_data"
    cfg.safety.bus_state_file = str(tmp_path / "native_bus.json")
    cfg.safety.bus_mutex_name = f"Local\\BmwNativeReg_{tmp_path.name}"
    cfg.ensure_data_dirs()
    return cfg


def test_csharp_worker_ta_shadow_keys_dups_vehiclesavepath_and_path_hygiene(tmp_path: Path) -> None:
    """C# WorkerSafetyGuard & IstaOperationBridge regressions from #19."""
    cfg = _load_native_cfg(tmp_path)
    if os.name != "nt" or not cfg.workers.ista_dotnet_exe.is_file():
        pytest.skip(f"C# worker binary not present: {cfg.workers.ista_dotnet_exe}")

    ta_exe = cfg.paths.ista_home / "TesterGUI" / "bin" / "Release" / "TestAutomation.exe"
    if not ta_exe.is_file():
        fake_ista = tmp_path / "fake_ista"
        fake_rel = fake_ista / "TesterGUI" / "bin" / "Release"
        fake_rel.mkdir(parents=True, exist_ok=True)
        (fake_rel / "TestAutomation.exe").write_bytes(b"MZ")
        cfg.paths.ista_home = fake_ista

    client = IstaDotNetClient(cfg)
    try:
        safe_res_dir = str(cfg.paths.exports_dir / "safe_ta_res")
        # 1. Shadow whitespace-padded key in Parameters.Configuration[] (dry_run=False)
        cfg_shadow_arr = cfg.paths.exports_dir / "ta_shadow_arr.json"
        cfg_shadow_arr.write_text(
            json.dumps({
                "TestAutomationResult": safe_res_dir,
                "GlobalActions": [{
                    "Name": "ConfigurationChangeAction",
                    "Parameters": {
                        "Configuration": [{
                            "Key": "BMW.Rheingold.Programming.Enabled",
                            "Value": "true",
                            " Key": "OPAPI.UseNetworkVehicleConnections",
                        }],
                    },
                }],
            }),
            encoding="utf-8",
        )
        r1 = client.call("ista_test_automation", {"config_json_path": str(cfg_shadow_arr), "dry_run": False}, timeout_s=15.0)
        assert r1.get("ok") is False and r1.get("blocked_by_worker_guard") is True, r1

        # 2. Shadow whitespace-padded key directly in Parameters (dry_run=False)
        cfg_shadow_direct = cfg.paths.exports_dir / "ta_shadow_direct.json"
        cfg_shadow_direct.write_text(
            json.dumps({
                "TestAutomationResult": safe_res_dir,
                "GlobalActions": [{
                    "Name": "ConfigurationChangeAction",
                    "Parameters": {
                        "Key": "BMW.Rheingold.Programming.Enabled",
                        "Value": "true",
                        " Key": "OPAPI.UseNetworkVehicleConnections",
                    },
                }],
            }),
            encoding="utf-8",
        )
        r2 = client.call("ista_test_automation", {"config_json_path": str(cfg_shadow_direct), "dry_run": False}, timeout_s=15.0)
        assert r2.get("ok") is False and r2.get("blocked_by_worker_guard") is True, r2

        # 3. DefaultDirectoryForSavingFiles shadowed by " Value" (blocked in BOTH dry_run=True and dry_run=False)
        cfg_shadow_dir = cfg.paths.exports_dir / "ta_shadow_dir.json"
        cfg_shadow_dir.write_text(
            json.dumps({
                "TestAutomationResult": safe_res_dir,
                "GlobalActions": [{
                    "Name": "ConfigurationChangeAction",
                    "Parameters": {
                        "Configuration": [{
                            "Key": "BMW.Rheingold.ISTAGUI.DefaultDirectoryForSavingFiles",
                            "Value": r"C:\Windows\System32",
                            " Value": safe_res_dir,
                        }],
                    },
                }],
            }),
            encoding="utf-8",
        )
        for dry_flag in (True, False):
            r3 = client.call("ista_test_automation", {"config_json_path": str(cfg_shadow_dir), "dry_run": dry_flag}, timeout_s=15.0)
            assert r3.get("ok") is False, (dry_flag, r3)
            assert (
                r3.get("blocked_by_safety") is True
                or r3.get("error_code") in ("ERR_SAFETY_BLOCKED", "ERR_WORKER_SAFETY_BLOCKED")
            ), (dry_flag, r3)

        # 4. Duplicate "Configuration" JSON keys (blocked in BOTH dry_run=True and dry_run=False)
        cfg_dup_key = cfg.paths.exports_dir / "ta_dup_cfg_key.json"
        cfg_dup_key.write_text(
            '{"TestAutomationResult": ' + json.dumps(safe_res_dir) + ', '
            '"GlobalActions": [{"Name": "ConfigurationChangeAction", "Parameters": {'
            '"Configuration": [{"Key": "OPAPI.UseNetworkVehicleConnections", "Value": "true"}], '
            '"Configuration": [{"Key": "OPAPI.UseNetworkVehicleConnections", "Value": "false"}]'
            "}}]}",
            encoding="utf-8",
        )
        for dry_flag in (True, False):
            r4 = client.call("ista_test_automation", {"config_json_path": str(cfg_dup_key), "dry_run": dry_flag}, timeout_s=15.0)
            assert r4.get("ok") is False, (dry_flag, r4)
            assert (
                r4.get("blocked_by_safety") is True
                or r4.get("error_code") in ("ERR_SAFETY_BLOCKED", "ERR_WORKER_SAFETY_BLOCKED")
            ), (dry_flag, r4)

        # 5. VehicleRequestAction VehicleSavePath outside allowed write roots (dry_run=True & dry_run=False)
        cfg_vsp = cfg.paths.exports_dir / "ta_vehiclesavepath.json"
        cfg_vsp.write_text(
            json.dumps({
                "TestAutomationResult": safe_res_dir,
                "GlobalActions": [{
                    "Name": "VehicleRequestAction",
                    "Parameters": {
                        "VehicleRequestParameters": {
                            "VehicleSavePath": r"C:\Windows\System32\evil_save",
                        },
                    },
                }],
            }),
            encoding="utf-8",
        )
        for dry_flag in (True, False):
            r5 = client.call("ista_test_automation", {"config_json_path": str(cfg_vsp), "dry_run": dry_flag}, timeout_s=15.0)
            assert r5.get("ok") is False, (dry_flag, r5)
            assert (
                r5.get("blocked_by_safety") is True
                or r5.get("error_code") in ("ERR_SAFETY_BLOCKED", "ERR_WORKER_SAFETY_BLOCKED")
            ), (dry_flag, r5)

        # 6. ista_build_ta_config rejects Windows reserved device names NUL.json / CON.json
        for dev_name in ("NUL.json", "CON.json"):
            r_dev = client.call(
                "ista_build_ta_config",
                {
                    "workflow": "vin_ident_and_test",
                    "vin": VIN_SYNTH,
                    "enet_ip": IP_SYNTH,
                    "interface": "ENET",
                    "out_config_path": str(cfg.paths.exports_dir / dev_name),
                    "result_dir": safe_res_dir,
                },
                timeout_s=15.0,
            )
            assert r_dev.get("ok") is False, (dev_name, r_dev)
            err_dev = str(r_dev.get("error") or "").lower()
            assert "unsafe path" in err_dev or "reserved" in err_dev, (dev_name, r_dev)

        # 7. ista_parse_ta_result rejects leading newline control character
        res_dir_real = cfg.paths.exports_dir / "ta_res_nl"
        res_dir_real.mkdir(parents=True, exist_ok=True)
        r_nl = client.call("ista_parse_ta_result", {"result_dir": f"\n{res_dir_real}"}, timeout_s=15.0)
        assert r_nl.get("ok") is False, r_nl
    finally:
        client.close()


def test_java_worker_strict_optbool_auth29_vin_and_patch_fdl_mask_hex(tmp_path: Path) -> None:
    """Java EsysPsdzWorker strict optBool, Auth29 VIN enforcement, and patch_fdl mask_hex/value_hex regressions (#19)."""
    cfg = _load_native_cfg(tmp_path)
    esys_lib = cfg.paths.esys_home / "lib"
    cls_file = cfg.workers.esys_java_classes / "EsysPsdzWorker.class"
    if not cls_file.is_file() or not (esys_lib / "PsdZ" / "psdz-core.jar").is_file() or not shutil.which("java"):
        pytest.skip(f"Java worker class or E-Sys PSdZ jars not present ({cls_file})")

    cold_start_s = 120.0  # argument checks are under test, not PSdZ start-up speed on a busy PC
    client = EsysJavaWorkerClient(cfg)
    try:
        # 1. live_secure_diagnostics: perform_auth_service29=1 (no vin) must require VIN (not silently false!)
        r_int_bool = client.call(
            "live_secure_diagnostics",
            {"perform_auth_service29": 1, "uri": f"tcp://{IP_SYNTH}:6801"},
            timeout_s=cold_start_s,
        )
        assert r_int_bool.get("ok") is False
        assert "vin" in str(r_int_bool.get("error") or "").lower(), r_int_bool

        # 2. live_secure_diagnostics: invalid boolean string fails loudly
        r_bad_bool = client.call(
            "live_secure_diagnostics",
            {"perform_auth_service29": "not_a_bool", "vin": VIN_SYNTH, "uri": f"tcp://{IP_SYNTH}:6801"},
            timeout_s=cold_start_s,
        )
        assert r_bad_bool.get("ok") is False
        assert "boolean" in str(r_bad_bool.get("error") or "").lower(), r_bad_bool

        # 3. live_read_vcm: perform_auth_service29=True (no vin) & unlock_gateway=1 (placeholder "0"*17) require real VIN
        r_vcm_novin = client.call(
            "live_read_vcm",
            {"perform_auth_service29": True, "uri": f"tcp://{IP_SYNTH}:6801"},
            timeout_s=cold_start_s,
        )
        assert r_vcm_novin.get("ok") is False
        assert "vin" in str(r_vcm_novin.get("error") or "").lower(), r_vcm_novin

        r_vcm_zero = client.call(
            "live_read_vcm",
            {"unlock_gateway": 1, "vin": "0" * 17, "uri": f"tcp://{IP_SYNTH}:6801"},
            timeout_s=cold_start_s,
        )
        assert r_vcm_zero.get("ok") is False
        assert "vin" in str(r_vcm_zero.get("error") or "").lower(), r_vcm_zero

        # 4. patch_fdl: empty "mask": "" must NOT drop "mask_hex", and "value_hex": "10x2" must fail as invalid hex
        cafd_dir = cfg.paths.psdzdata_dir / "swe" / "cafd"
        caf_hits = sorted(cafd_dir.glob("cafd_000017be.caf.*")) if cafd_dir.is_dir() else []
        if not caf_hits:
            pytest.skip(f"PSdZData cafd_000017be.caf.* not present under {cafd_dir}")

        caf_name = caf_hits[0].name
        fa_xml = tmp_path / "fa_fdl_swarm.xml"
        fa_xml.write_text(
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<faList xmlns:ns2="http://bmw.com/2005/psdz.data.fa"><id>1</id><ns2:fa>'
            f'<ns2:header createdBy="swarm" vinLong="{VIN_SYNTH}"/>'
            '<ns2:standardFA colourCode="0300" faVersion="3" fabricCode="KCSW" series="F048" timeCriteria="0316" typeKey="HT33">'
            "<ns2:eCodes/><ns2:saCodes><ns2:saCode>205</ns2:saCode><ns2:saCode>249</ns2:saCode></ns2:saCodes>"
            "</ns2:standardFA></ns2:fa></faList>",
            encoding="utf-8",
        )
        insp = client.call("inspect_caf", {"target": caf_name, "did_filter": "3000"}, timeout_s=45.0)
        assert insp.get("ok") is True, insp
        target_fn: dict[str, Any] | None = None
        for dg in insp.get("datagroups") or []:
            for fn in dg.get("functions") or []:
                m_str = str(fn.get("mask_bin") or fn.get("mask") or "").strip().lower().rstrip("b")
                if fn.get("start") is not None and m_str and m_str != "10000000":
                    target_fn = {"did_hex": dg.get("did_hex") or "0x3000", **fn}
                    break
            if target_fn:
                break
        if target_fn is None:
            pytest.skip(f"No suitable non-0x80 function found in {caf_name} 0x3000")

        r_mask_empty = client.call(
            "patch_fdl",
            {
                "caf": caf_name,
                "fa_file": str(fa_xml),
                "patches": [{
                    "did_hex": target_fn["did_hex"],
                    "start": target_fn["start"],
                    "end": target_fn.get("end", target_fn["start"]),
                    "mask": "",
                    "mask_hex": "0x80",
                    "value_hex": "01",
                }],
            },
            timeout_s=45.0,
        )
        assert r_mask_empty.get("ok") is False
        err_mask_empty = str(r_mask_empty.get("error") or "").lower()
        assert "not found" in err_mask_empty or "selector contradiction" in err_mask_empty, r_mask_empty

        r_bad_hex = client.call(
            "patch_fdl",
            {
                "caf": caf_name,
                "fa_file": str(fa_xml),
                "patches": [{
                    "did_hex": target_fn["did_hex"],
                    "function_index": target_fn.get("index", 0),
                    "value_hex": "10x2",
                }],
            },
            timeout_s=45.0,
        )
        assert r_bad_hex.get("ok") is False
        assert "hex" in str(r_bad_hex.get("error") or "").lower(), r_bad_hex
    finally:
        client.close()
