"""Wave 2A offline regression tests for audit findings A01, A02, A03, A04, A13, and A14."""

from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

import bmw_ai_bridge.arbiter as _arb_mod
import bmw_ai_bridge.arbiter.bus_arbiter as _arb_core
from bmw_ai_bridge.config import BridgeConfig, load_config
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.safety import SafetyGate, sha256_file
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.server_helpers.ncd_staging import (
    _stage_ncd_files_for_esys,
    _validate_ncd_files_for_ecu,
)

VIN_A = "WBA5R1C07LFH12345"
VIN_B = "WBXHT3C30G5E48324"
IP_A = "169.254.1.10"


def _make_s0_ncd(cafd8_hex: str, main: int, sub: int, patch: int, payload: bytes = b"DATA") -> bytes:
    """Builds a minimal Coding 1 Motorola-S S0 record embedding exact (cafd8, main, sub, patch)."""
    cafd_bytes = bytes.fromhex(cafd8_hex)
    ver_bytes = bytes([main, sub, patch])
    s0_payload = cafd_bytes + ver_bytes  # 7 bytes
    byte_count = 2 + len(s0_payload) + 1  # addr(2) + data(7) + checksum(1) = 10 (0x0A)
    body = f"S0{byte_count:02X}0000{s0_payload.hex().upper()}00\n"
    return body.encode("ascii") + b"S20430000001FA\n" + payload + b"\nS9030000FC\n"


def _make_svt_xml(
    ecus: list[tuple[str, str, list[tuple[str, int, int, int]]]],
    *,
    vin: str = VIN_A,
    namespace: str = "",
    prefix: str = "",
) -> str:
    """Builds a valid SVT XML with explicit ECUs, BTLDs, and versioned CAFDs (optionally namespaced)."""
    ns_attr = f' xmlns="{namespace}"' if (namespace and not prefix) else (f' xmlns:{prefix}="{namespace}"' if namespace else "")
    p = f"{prefix}:" if (namespace and prefix) else ""
    ecu_blocks: list[str] = []
    for ecu_hex, btld8, cafds in ecus:
        parts: list[str] = []
        if btld8:
            parts.append(
                f"<{p}partIdentification><{p}processClass>BTLD</{p}processClass>"
                f"<{p}id>{btld8.upper()}</{p}id>"
                f"<{p}mainVersion>1</{p}mainVersion><{p}subVersion>0</{p}subVersion><{p}patchVersion>0</{p}patchVersion>"
                f"</{p}partIdentification>"
            )
        for cid, ma, su, pa in cafds:
            parts.append(
                f"<{p}partIdentification><{p}processClass>CAFD</{p}processClass>"
                f"<{p}id>{cid.upper()}</{p}id>"
                f"<{p}mainVersion>{ma}</{p}mainVersion><{p}subVersion>{su}</{p}subVersion><{p}patchVersion>{pa}</{p}patchVersion>"
                f"</{p}partIdentification>"
            )
        ecu_blocks.append(
            f"<{p}ecu><{p}standardECU><{p}diagAddress>{ecu_hex}</{p}diagAddress>"
            f"<{p}standardSVK>{''.join(parts)}</{p}standardSVK></{p}standardECU></{p}ecu>"
        )
    return (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f"<{p}svt{ns_attr}><{p}vin>{vin}</{p}vin><{p}ecuList>{''.join(ecu_blocks)}</{p}ecuList></{p}svt>"
    )


def _create_signed_backup(
    cfg: BridgeConfig,
    *,
    vin: str,
    fa_xml_text: str,
    svt_xml_text: str,
    ncd_entries: list[tuple[str, str, bytes]],
    tag: str = "bkp1",
) -> Path:
    """Creates a fresh HMAC-signed Golden Backup with exact SHA-256 entries."""
    bdir = cfg.paths.backups_dir / vin / tag
    (bdir / "ncds").mkdir(parents=True, exist_ok=True)
    b_fa = bdir / "FA.xml"
    b_svt = bdir / "SVT_ist.xml"
    b_fa.write_text(fa_xml_text, encoding="utf-8")
    b_svt.write_text(svt_xml_text, encoding="utf-8")
    files_map: dict[str, str] = {"fa_xml": str(b_fa), "svt_ist_xml": str(b_svt)}
    sha_map: dict[str, str] = {"fa_xml": sha256_file(b_fa), "svt_ist_xml": sha256_file(b_svt)}
    for key_name, fname, data in ncd_entries:
        p_ncd = bdir / "ncds" / fname
        p_ncd.write_bytes(data)
        files_map[key_name] = str(p_ncd)
        sha_map[key_name] = sha256_file(p_ncd)
    manifest: dict[str, Any] = {
        "ok": True,
        "vin": vin,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "has_fa": True,
        "has_svt": True,
        "ncd_count": len(ncd_entries),
        "files": files_map,
        "sha256": sha_map,
    }
    SafetyGate(cfg).sign_backup_manifest(manifest)
    (bdir / "golden_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return bdir


def _setup_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    svt_ist_ecus: list[tuple[str, str, list[tuple[str, int, int, int]]]] | None = None,
    backup_ncds: list[tuple[str, str, bytes]] | None = None,
) -> tuple[ExecutionOrchestrator, dict[str, Any], dict[str, Path]]:
    cfg = copy.deepcopy(load_config())
    cfg.paths.data_dir = tmp_path / "w2_data"
    cfg.safety.bus_state_file = str(tmp_path / "w2_bus_state.json")
    cfg.safety.bus_mutex_name = f"Local\\BmwAiBridge_W2_{tmp_path.name}"
    cfg.safety.require_measured_telemetry_for_live_writes = True
    cfg.safety.require_golden_backup = True
    cfg.safety.telemetry_max_age_seconds = 10.0
    for d in (cfg.paths.data_dir, cfg.paths.exports_dir, cfg.paths.backups_dir, cfg.paths.audit_dir):
        d.mkdir(parents=True, exist_ok=True)

    fa_text = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<faList><fa><header vinLong="{VIN_A}"/>'
        f'<standardFA series="G020"><saCodes><saCode>249</saCode></saCodes></standardFA></fa></faList>'
    )
    ecus_ist = svt_ist_ecus if svt_ist_ecus is not None else [("40", "00002418", [("000017BE", 62, 10, 112)])]
    svt_ist_text = _make_svt_xml(ecus_ist, vin=VIN_A)
    bkp_ncd_list = (
        backup_ncds
        if backup_ncds is not None
        else [
            (
                "ncd_0x40_cafd_000017be.caf.062_010_112",
                "ECU_40_BDC_BODY_cafd_000017be.caf.062_010_112.ncd",
                _make_s0_ncd("000017be", 62, 10, 112, b"BACKUP_V1"),
            )
        ]
    )
    _create_signed_backup(
        cfg,
        vin=VIN_A,
        fa_xml_text=fa_text,
        svt_xml_text=svt_ist_text,
        ncd_entries=bkp_ncd_list,
    )

    work = tmp_path / "work"
    work.mkdir(parents=True, exist_ok=True)
    fa_file = work / "FA.xml"
    svt_ist_file = work / "SVT_ist.xml"
    fa_file.write_text(fa_text, encoding="utf-8")
    svt_ist_file.write_text(svt_ist_text, encoding="utf-8")

    orch = ExecutionOrchestrator(cfg)
    tools = create_server(orchestrator=orch)._tool_manager._tools
    monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
    monkeypatch.setattr(_arb_mod, "_has_live_process_by_name", lambda _img: False)
    monkeypatch.setattr(_arb_mod, "_is_pid_alive", lambda *_a, **_kw: False)
    return orch, tools, {"work": work, "fa": fa_file, "svt_ist": svt_ist_file}


def _write_generated_tal_if_calc(args: list[str], *, dry_run: bool, ecu: str = "40", vin: str = VIN_A) -> None:
    if dry_run or len(args) < 2 or args[0] != "-talcalculation":
        return
    tc_txt = Path(args[1]).read_text(encoding="ascii")
    for line in tc_txt.splitlines():
        if line.startswith("GENERATED_TAL = "):
            gen_p = Path(line.split("=", 1)[1].strip())
            gen_p.parent.mkdir(parents=True, exist_ok=True)
            gen_p.write_text(
                f'<tal vin="{vin}"><talLine diagAddress="{ecu}"><cdDeploy/></talLine></tal>',
                encoding="utf-8",
            )


def _record_fresh_telemetry(orch: ExecutionOrchestrator) -> None:
    orch.arbiter.record_vehicle_context(
        vin=VIN_A,
        interface="ENET",
        target_ip=IP_A,
        voltage_v=13.8,
        rpm=0.0,
        vehicle_speed_kmh=0.0,
        gear_position="P",
        telemetry_source="live_ediabas",
    )


def _extract_ncd_list_from_props(props_path: str | Path) -> list[str]:
    txt = Path(props_path).read_text(encoding="ascii")
    for line in txt.splitlines():
        if line.startswith("NCD_LIST = "):
            raw = line.split("=", 1)[1].strip()
            return [x.strip() for x in raw.split(";") if x.strip()]
    return []


# =============================================================================
# A01: Final telemetry freshness check right before sending any live mutation
# =============================================================================


class TestA01FinalTelemetryFreshness:
    def test_clock_shift_during_backup_verification_aborts_before_write(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        clock = [1000.0]
        monkeypatch.setattr(_arb_core.time, "monotonic", lambda: clock[0])

        orch, tools, files = _setup_env(tmp_path, monkeypatch)
        try:
            _record_fresh_telemetry(orch)
            orig_v_mono = orch.arbiter._last_vehicle["voltage_updated_mono"]
            ncd = files["work"] / "00002418_000017be.caf.062_010_112.ncd"
            ncd.write_bytes(_make_s0_ncd("000017be", 62, 10, 112, b"WRITTEN_A01"))

            live_writes: list[list[str]] = []

            def _fake_batch(args: list[str], **kw: Any) -> dict[str, Any]:
                if not kw.get("dry_run") and args and args[0] == "-talexecution":
                    live_writes.append(list(args))
                return {"ok": True, "exit_code": 0, "args": list(args)}

            monkeypatch.setattr(orch.esys_cli, "run_batch", _fake_batch)

            dry = json.loads(
                tools["esys_coding_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_xml_path=str(files["svt_ist"]),
                    ecu_diag_hex="0x40",
                    coding_type="ncd",
                    ncd_paths=[str(ncd)],
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    verify_after_write=False,
                    dry_run=True,
                )
            )
            assert dry["ok"] is True and dry.get("plan_hash"), dry

            # Advance virtual clock past 10s TTL DURING the in-lease backup verification (after preflight read telemetry,
            # right before plan consumption & live_fn dispatch)!
            orig_verify = orch.safety.verify_backup_dir
            in_lease_verify_hits = [0]

            def _slow_verify(bdir: Path, **kw: Any) -> dict[str, Any]:
                res_v = orig_verify(bdir, **kw)
                if orch.arbiter._lease is not None:
                    in_lease_verify_hits[0] += 1
                    # 1st in-lease call is find_latest_backup, 2nd is final verify_backup_dir inside evaluate_preflight
                    if in_lease_verify_hits[0] >= 2:
                        clock[0] += 25.0
                return res_v

            monkeypatch.setattr(orch.safety, "verify_backup_dir", _slow_verify)

            live = json.loads(
                tools["esys_coding_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_xml_path=str(files["svt_ist"]),
                    ecu_diag_hex="0x40",
                    coding_type="ncd",
                    ncd_paths=[str(ncd)],
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    verify_after_write=False,
                    confirm_plan_hash=dry["plan_hash"],
                    dry_run=False,
                )
            )
            assert live["ok"] is False and live.get("error_code") == "ERR_TELEMETRY_STALE", live
            assert live_writes == [], f"Executor must receive ZERO live writes after TTL expiry: {live_writes}"
            assert orch.arbiter.get_unresolved_operation() is None
            assert orch.arbiter._last_vehicle["voltage_updated_mono"] == orig_v_mono
        finally:
            orch.close()

    def test_clock_shift_during_tal_calculation_aborts_before_talexecution(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        clock = [2000.0]
        monkeypatch.setattr(_arb_core.time, "monotonic", lambda: clock[0])

        orch, tools, files = _setup_env(tmp_path, monkeypatch)
        try:
            _record_fresh_telemetry(orch)
            ncd = files["work"] / "00002418_000017be.caf.062_010_112.ncd"
            ncd.write_bytes(_make_s0_ncd("000017be", 62, 10, 112, b"WRITTEN_TALCALC"))

            live_calcs: list[list[str]] = []
            live_writes: list[list[str]] = []

            def _fake_batch(args: list[str], **kw: Any) -> dict[str, Any]:
                if not kw.get("dry_run") and args:
                    if args[0] == "-talcalculation":
                        live_calcs.append(list(args))
                        _write_generated_tal_if_calc(args, dry_run=False)
                        # Simulate slow -talcalculation exceeding telemetry TTL!
                        clock[0] += 30.0
                    elif args[0] == "-talexecution":
                        live_writes.append(list(args))
                return {"ok": True, "exit_code": 0, "args": list(args)}

            monkeypatch.setattr(orch.esys_cli, "run_batch", _fake_batch)

            dry = json.loads(
                tools["esys_coding_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_xml_path=str(files["svt_ist"]),
                    ecu_diag_hex="0x40",
                    coding_type="ncd",
                    ncd_paths=[str(ncd)],
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    verify_after_write=False,
                    dry_run=True,
                )
            )
            assert dry["ok"] is True and dry.get("plan_hash"), dry

            live = json.loads(
                tools["esys_coding_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_xml_path=str(files["svt_ist"]),
                    ecu_diag_hex="0x40",
                    coding_type="ncd",
                    ncd_paths=[str(ncd)],
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    verify_after_write=False,
                    confirm_plan_hash=dry["plan_hash"],
                    dry_run=False,
                )
            )
            assert len(live_calcs) == 1
            assert live["ok"] is False and live.get("error_code") == "ERR_TELEMETRY_STALE", live
            assert live_writes == [], f"-talexecution must NOT run after TTL expired during -talcalculation: {live_writes}"
            assert orch.arbiter.get_unresolved_operation() is None
        finally:
            orch.close()

    def test_clock_shift_with_prebuilt_tal_aborts_before_talexecution(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        clock = [3000.0]
        monkeypatch.setattr(_arb_core.time, "monotonic", lambda: clock[0])

        orch, tools, files = _setup_env(tmp_path, monkeypatch)
        try:
            _record_fresh_telemetry(orch)
            tal = files["work"] / "prebuilt.xml"
            tal.write_text('<?xml version="1.0"?><tal><talLine diagAddress="40"><swDeploy/></talLine></tal>', encoding="utf-8")

            live_writes: list[list[str]] = []

            def _fake_batch(args: list[str], **kw: Any) -> dict[str, Any]:
                if not kw.get("dry_run"):
                    live_writes.append(list(args))
                return {"ok": True, "exit_code": 0}

            monkeypatch.setattr(orch.esys_cli, "run_batch", _fake_batch)

            dry = json.loads(
                tools["esys_tal_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_soll_xml_path=str(files["svt_ist"]),
                    tal_xml_path=str(tal),
                    include_ecus_hex=["0x40"],
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert dry["ok"] is True and dry.get("plan_hash"), dry

            # Shift clock during write_tal_execution_config right before live -talexecution
            orig_write_cfg = orch.esys_cli.write_tal_execution_config

            def _slow_write_cfg(*a: Any, **kw: Any) -> Path:
                res_p = orig_write_cfg(*a, **kw)
                clock[0] += 20.0
                return res_p

            monkeypatch.setattr(orch.esys_cli, "write_tal_execution_config", _slow_write_cfg)

            live = json.loads(
                tools["esys_tal_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_soll_xml_path=str(files["svt_ist"]),
                    tal_xml_path=str(tal),
                    include_ecus_hex=["0x40"],
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    confirm_plan_hash=dry["plan_hash"],
                    dry_run=False,
                )
            )
            assert live["ok"] is False and live.get("error_code") == "ERR_TELEMETRY_STALE", live
            assert live_writes == [], live_writes
        finally:
            orch.close()


# =============================================================================
# A02: Positive parsed SVT CAFD match for NCD validation
# =============================================================================


class TestA02PositiveParsedSvtMatch:
    def test_minimal_svt_wrong_ecu_namespaced_and_malformed_svt(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ncd_ok = tmp_path / "00002418_000017be.caf.062_010_112.ncd"
        ncd_ok.write_bytes(_make_s0_ncd("000017be", 62, 10, 112))

        # 1. Minimal SVT without any SVK / CAFD elements -> MUST fail when require_svt_cafds=True
        svt_minimal = tmp_path / "svt_minimal.xml"
        svt_minimal.write_text(f'<?xml version="1.0"?><svt><vin>{VIN_A}</vin><ecu diagAddress="40"/></svt>', encoding="utf-8")
        err_min = _validate_ncd_files_for_ecu([str(ncd_ok)], "40", [svt_minimal], require_svt_cafds=True)
        assert err_min is not None and "no CAFD" in err_min, err_min

        # 2. Wrong ECU (SVT only contains 0x63, target is 0x40) -> MUST distinguish missing ECU
        svt_other_ecu = tmp_path / "svt_other_ecu.xml"
        svt_other_ecu.write_text(_make_svt_xml([("63", "00009999", [("000017BE", 62, 10, 112)])]), encoding="utf-8")
        err_other = _validate_ncd_files_for_ecu([str(ncd_ok)], "40", [svt_other_ecu], require_svt_cafds=True)
        assert err_other is not None and "NOT found" in err_other, err_other

        # 3. Malformed XML -> MUST distinguish parse error
        svt_broken = tmp_path / "svt_broken.xml"
        svt_broken.write_text("<svt><ecu diagAddress='40'><broken", encoding="utf-8")
        err_broken = _validate_ncd_files_for_ecu([str(ncd_ok)], "40", [svt_broken], require_svt_cafds=True)
        assert err_broken is not None and "parse" in err_broken.lower(), err_broken

        # 4. Namespaced SVT (default namespace AND prefixed namespace) -> positive match succeeds, wrong version fails
        svt_ns_default = tmp_path / "svt_ns_default.xml"
        svt_ns_default.write_text(
            _make_svt_xml(
                [("40", "00002418", [("000017BE", 62, 10, 112)])],
                namespace="http://bmw.com/2005/psdz.data.svt",
            ),
            encoding="utf-8",
        )
        assert _validate_ncd_files_for_ecu([str(ncd_ok)], "40", [svt_ns_default], require_svt_cafds=True) is None

        svt_ns_prefixed = tmp_path / "svt_ns_prefixed.xml"
        svt_ns_prefixed.write_text(
            _make_svt_xml(
                [("40", "00002418", [("000017BE", 62, 10, 112)])],
                namespace="http://bmw.com/2005/psdz.data.svt",
                prefix="psdz",
            ),
            encoding="utf-8",
        )
        assert _validate_ncd_files_for_ecu([str(ncd_ok)], "40", [svt_ns_prefixed], require_svt_cafds=True) is None

        ncd_wrong_ver = tmp_path / "00002418_000017be.caf.062_010_113.ncd"
        ncd_wrong_ver.write_bytes(_make_s0_ncd("000017be", 62, 10, 113))
        err_ns_ver = _validate_ncd_files_for_ecu([str(ncd_wrong_ver)], "40", [svt_ns_prefixed], require_svt_cafds=True)
        assert err_ns_ver is not None and "version" in err_ns_ver.lower(), err_ns_ver

        # 5. End-to-end: minimal SVT without SVK MUST NOT register a plan_hash in esys_coding_execute
        orch, tools, files = _setup_env(tmp_path / "e2e", monkeypatch)
        try:
            _record_fresh_telemetry(orch)
            monkeypatch.setattr(
                orch.esys_cli,
                "run_batch",
                lambda args, **kw: (
                    _write_generated_tal_if_calc(args, dry_run=bool(kw.get("dry_run", True)))
                    or {"ok": True, "exit_code": 0}
                ),
            )
            r_min_dry = json.loads(
                tools["esys_coding_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_xml_path=str(svt_minimal),
                    ecu_diag_hex="0x40",
                    coding_type="ncd",
                    ncd_paths=[str(ncd_ok)],
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    verify_after_write=False,
                    dry_run=True,
                )
            )
            assert r_min_dry["ok"] is False and not r_min_dry.get("plan_registered"), r_min_dry
            assert not r_min_dry.get("plan_hash"), r_min_dry
            assert "no cafd" in str(r_min_dry.get("error") or "").lower(), r_min_dry

            # Full namespaced SVT succeeds identically across dry-run (original) and live (verified snapshot)!
            r_ns_dry = json.loads(
                tools["esys_coding_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_xml_path=str(svt_ns_prefixed),
                    ecu_diag_hex="0x40",
                    coding_type="ncd",
                    ncd_paths=[str(ncd_ok)],
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    verify_after_write=False,
                    dry_run=True,
                )
            )
            assert r_ns_dry["ok"] is True and r_ns_dry.get("plan_hash"), r_ns_dry
            r_ns_live = json.loads(
                tools["esys_coding_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_xml_path=str(svt_ns_prefixed),
                    ecu_diag_hex="0x40",
                    coding_type="ncd",
                    ncd_paths=[str(ncd_ok)],
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    verify_after_write=False,
                    confirm_plan_hash=r_ns_dry["plan_hash"],
                    dry_run=False,
                )
            )
            assert r_ns_live["ok"] is True, r_ns_live
        finally:
            orch.close()


# =============================================================================
# A03: Separate IST (Golden Backup coverage) vs SOLL (target NCD input)
# =============================================================================


class TestA03SeparateIstBackupVsSollTarget:
    def test_fdl_and_vo_ist_v1_soll_v2_backup_and_input_separation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # IST has v1 (062_010_112), SOLL has v2 (062_010_113)
        orch, tools, files = _setup_env(
            tmp_path / "bkp_v1",
            monkeypatch,
            svt_ist_ecus=[("40", "00002418", [("000017BE", 62, 10, 112)])],
            backup_ncds=[
                (
                    "ncd_0x40_cafd_000017be.caf.062_010_112",
                    "ECU_40_BDC_BODY_cafd_000017be.caf.062_010_112.ncd",
                    _make_s0_ncd("000017be", 62, 10, 112, b"BKP_V1"),
                )
            ],
        )
        try:
            _record_fresh_telemetry(orch)
            monkeypatch.setattr(
                orch.esys_cli,
                "run_batch",
                lambda args, **kw: (
                    _write_generated_tal_if_calc(args, dry_run=bool(kw.get("dry_run", True)))
                    or {"ok": True, "exit_code": 0}
                ),
            )

            svt_soll_v2 = files["work"] / "SVT_soll_v2.xml"
            svt_soll_v2.write_text(
                _make_svt_xml([("40", "00002418", [("000017BE", 62, 10, 113)])]),
                encoding="utf-8",
            )
            ncd_v1 = files["work"] / "00002418_000017be.caf.062_010_112.ncd"
            ncd_v1.write_bytes(_make_s0_ncd("000017be", 62, 10, 112, b"IN_V1"))
            ncd_v2 = files["work"] / "00002418_000017be.caf.062_010_113.ncd"
            ncd_v2.write_bytes(_make_s0_ncd("000017be", 62, 10, 113, b"IN_V2"))
            ncd_patch_diff = files["work"] / "00002418_000017be.caf.062_010_114.ncd"
            ncd_patch_diff.write_bytes(_make_s0_ncd("000017be", 62, 10, 114, b"IN_V3"))

            # 1. Input v1 MUST be REJECTED when SVT_soll targets v2 (no IST+SOLL union!)
            r_old_input = json.loads(
                tools["esys_coding_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_xml_path=str(files["svt_ist"]),
                    svt_soll_xml_path=str(svt_soll_v2),
                    ecu_diag_hex="0x40",
                    coding_type="ncd",
                    ncd_paths=[str(ncd_v1)],
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    verify_after_write=False,
                    dry_run=True,
                )
            )
            assert r_old_input["ok"] is False and r_old_input.get("error_code") == "ERR_NCD_ECU_MISMATCH", r_old_input

            # 2. Patch-only mismatch (114 vs SOLL 113) MUST be REJECTED
            r_patch = json.loads(
                tools["esys_coding_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_xml_path=str(files["svt_ist"]),
                    svt_soll_xml_path=str(svt_soll_v2),
                    ecu_diag_hex="0x40",
                    coding_type="ncd",
                    ncd_paths=[str(ncd_patch_diff)],
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    verify_after_write=False,
                    dry_run=True,
                )
            )
            assert r_patch["ok"] is False and r_patch.get("error_code") == "ERR_NCD_ECU_MISMATCH", r_patch

            # 3. Backup v1 (matches IST) + Input v2 (matches SOLL) -> SUCCEEDS in dry-run AND live (does NOT demand backup of future v2!)
            r_ok_dry = json.loads(
                tools["esys_coding_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_xml_path=str(files["svt_ist"]),
                    svt_soll_xml_path=str(svt_soll_v2),
                    ecu_diag_hex="0x40",
                    coding_type="ncd",
                    ncd_paths=[str(ncd_v2)],
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    verify_after_write=False,
                    dry_run=True,
                )
            )
            assert r_ok_dry["ok"] is True and r_ok_dry.get("plan_hash"), r_ok_dry
            r_ok_live = json.loads(
                tools["esys_coding_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_xml_path=str(files["svt_ist"]),
                    svt_soll_xml_path=str(svt_soll_v2),
                    ecu_diag_hex="0x40",
                    coding_type="ncd",
                    ncd_paths=[str(ncd_v2)],
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    verify_after_write=False,
                    confirm_plan_hash=r_ok_dry["plan_hash"],
                    dry_run=False,
                )
            )
            assert r_ok_live["ok"] is True, r_ok_live

            # 4. CAFD ID supersession (IST has 000017BE v1, SOLL introduces new ID 00009999 v1):
            #    Backup of 000017BE v1 + Input 00009999 v1 SUCCEEDS; Input 000017BE v1 REJECTED!
            svt_soll_new_id = files["work"] / "SVT_soll_new_id.xml"
            svt_soll_new_id.write_text(
                _make_svt_xml([("40", "00002418", [("00009999", 1, 0, 1)])]),
                encoding="utf-8",
            )
            ncd_new_id = files["work"] / "00002418_00009999.caf.001_000_001.ncd"
            ncd_new_id.write_bytes(_make_s0_ncd("00009999", 1, 0, 1, b"NEW_ID"))
            r_sup_ok = json.loads(
                tools["esys_coding_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_xml_path=str(files["svt_ist"]),
                    svt_soll_xml_path=str(svt_soll_new_id),
                    ecu_diag_hex="0x40",
                    coding_type="ncd",
                    ncd_paths=[str(ncd_new_id)],
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    verify_after_write=False,
                    dry_run=True,
                )
            )
            assert r_sup_ok["ok"] is True, r_sup_ok
            r_sup_old = json.loads(
                tools["esys_coding_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_xml_path=str(files["svt_ist"]),
                    svt_soll_xml_path=str(svt_soll_new_id),
                    ecu_diag_hex="0x40",
                    coding_type="ncd",
                    ncd_paths=[str(ncd_v1)],
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    verify_after_write=False,
                    dry_run=True,
                )
            )
            assert r_sup_old["ok"] is False and r_sup_old.get("error_code") == "ERR_NCD_ECU_MISMATCH", r_sup_old
        finally:
            orch.close()

        # 5. Stale backup v0 (062_010_111) vs IST v1 (062_010_112) MUST block BOTH FDL AND VO coding (version preserved!)
        orch_v0, tools_v0, files_v0 = _setup_env(
            tmp_path / "bkp_v0",
            monkeypatch,
            svt_ist_ecus=[("40", "00002418", [("000017BE", 62, 10, 112)])],
            backup_ncds=[
                (
                    "ncd_0x40_cafd_000017be.caf.062_010_111",
                    "ECU_40_BDC_BODY_cafd_000017be.caf.062_010_111.ncd",
                    _make_s0_ncd("000017be", 62, 10, 111, b"BKP_V0"),
                )
            ],
        )
        try:
            _record_fresh_telemetry(orch_v0)
            monkeypatch.setattr(orch_v0.esys_cli, "run_batch", lambda args, **kw: {"ok": True, "exit_code": 0})
            svt_soll_v2_b = files_v0["work"] / "SVT_soll_v2.xml"
            svt_soll_v2_b.write_text(
                _make_svt_xml([("40", "00002418", [("000017BE", 62, 10, 113)])]),
                encoding="utf-8",
            )
            ncd_v2_b = files_v0["work"] / "00002418_000017be.caf.062_010_113.ncd"
            ncd_v2_b.write_bytes(_make_s0_ncd("000017be", 62, 10, 113, b"IN_V2"))

            r_fdl_v0 = json.loads(
                tools_v0["esys_coding_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files_v0["fa"]),
                    svt_xml_path=str(files_v0["svt_ist"]),
                    svt_soll_xml_path=str(svt_soll_v2_b),
                    ecu_diag_hex="0x40",
                    coding_type="ncd",
                    ncd_paths=[str(ncd_v2_b)],
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert r_fdl_v0["ok"] is False and r_fdl_v0.get("error_code") == "ERR_SAFETY_BLOCKED", r_fdl_v0

            r_vo_v0 = json.loads(
                tools_v0["esys_coding_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files_v0["fa"]),
                    svt_xml_path=str(files_v0["svt_ist"]),
                    svt_soll_xml_path=str(svt_soll_v2_b),
                    ecu_diag_hex="0x40",
                    coding_type="fa",
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert r_vo_v0["ok"] is False and r_vo_v0.get("error_code") == "ERR_SAFETY_BLOCKED", r_vo_v0
        finally:
            orch_v0.close()


# =============================================================================
# A04: Deterministic file -> allowed ECU -> full CAFD -> BTLD mapping
# =============================================================================


class TestA04DeterministicEcuBtldMapping:
    def test_excluded_first_ecu_reversed_xml_order_and_ambiguous_collision(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch, tools, files = _setup_env(tmp_path, monkeypatch)
        try:
            _record_fresh_telemetry(orch)
            monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **kw: {"ok": True, "exit_code": 0})

            ecu_40 = ("40", "00001111", [("000017BE", 62, 10, 112)])
            ecu_63 = ("63", "00002222", [("000017BE", 62, 10, 112)])
            svt_fwd = files["work"] / "SVT_fwd.xml"
            svt_rev = files["work"] / "SVT_rev.xml"
            svt_fwd.write_text(_make_svt_xml([ecu_40, ecu_63]), encoding="utf-8")
            svt_rev.write_text(_make_svt_xml([ecu_63, ecu_40]), encoding="utf-8")

            tal = files["work"] / "TAL_multi.xml"
            tal.write_text(
                '<?xml version="1.0"?><tal>'
                '<talLine diagAddress="40"><cdDeploy/></talLine>'
                '<talLine diagAddress="63"><cdDeploy/></talLine>'
                "</tal>",
                encoding="utf-8",
            )
            uncanon_ncd = files["work"] / "CAFD_000017BE_062_010_112.ncd"
            uncanon_ncd.write_bytes(_make_s0_ncd("000017be", 62, 10, 112, b"MULTI_ECU"))

            # 1. Exclude 0x40 -> ONLY 0x63 allowed -> MUST stage with 0x63's BTLD (00002222) in BOTH XML orders!
            staged_names: list[str] = []
            for svt_p in (svt_fwd, svt_rev):
                r_excl = json.loads(
                    tools["esys_tal_execute"].fn(
                        vin=VIN_A,
                        fa_xml_path=str(files["fa"]),
                        svt_soll_xml_path=str(svt_p),
                        tal_xml_path=str(tal),
                        exclude_ecus_hex=["0x40"],
                        coding_type="ncd",
                        ncd_paths=[str(uncanon_ncd)],
                        interface="ENET",
                        enet_ip=IP_A,
                        project="S15A",
                        vehicle_info="S15A",
                        confirm_vehicle_stationary_pn_brake=True,
                        dry_run=True,
                    )
                )
                assert r_excl["ok"] is True and r_excl.get("staged_ncd_files"), r_excl
                staged_names.append(r_excl["staged_ncd_files"][0]["canonical_name"])
            assert staged_names == [
                "00002222_000017be.caf.062_010_112.ncd",
                "00002222_000017be.caf.062_010_112.ncd",
            ], staged_names

            # 2. Both 0x40 & 0x63 allowed with uncanonical NCD -> MUST fail closed with ERR_AMBIGUOUS_NCD_ECU in BOTH XML orders!
            for svt_p in (svt_fwd, svt_rev):
                r_amb = json.loads(
                    tools["esys_tal_execute"].fn(
                        vin=VIN_A,
                        fa_xml_path=str(files["fa"]),
                        svt_soll_xml_path=str(svt_p),
                        tal_xml_path=str(tal),
                        coding_type="ncd",
                        ncd_paths=[str(uncanon_ncd)],
                        interface="ENET",
                        enet_ip=IP_A,
                        project="S15A",
                        vehicle_info="S15A",
                        confirm_vehicle_stationary_pn_brake=True,
                        dry_run=True,
                    )
                )
                assert r_amb["ok"] is False and r_amb.get("error_code") == "ERR_AMBIGUOUS_NCD_ECU", r_amb
                assert not r_amb.get("plan_hash"), r_amb

            # 3. Direct _stage_ncd_files_for_esys also detects ambiguity and respects allowed_ecus_hex deterministically
            _e1, stg1, _w1, err1 = _stage_ncd_files_for_esys(
                [str(uncanon_ncd)], "", [svt_fwd], stage_root=tmp_path / "stg1", allowed_ecus_hex=["63"]
            )
            assert err1 is None and stg1[0]["canonical_name"] == "00002222_000017be.caf.062_010_112.ncd"
            _e2, _stg2, _w2, err2 = _stage_ncd_files_for_esys(
                [str(uncanon_ncd)], "", [svt_fwd], stage_root=tmp_path / "stg2", allowed_ecus_hex=["40", "63"]
            )
            assert err2 is not None and "ERR_AMBIGUOUS_NCD_ECU" in err2, err2
        finally:
            orch.close()


# =============================================================================
# A13: Single resolved NCD base directory for preview, snapshot, and live
# =============================================================================


class TestA13SingleResolvedNcdBaseDir:
    def test_cwd_vs_path_ncd_collision_rejected_and_path_ncd_only_matches_hashes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch, tools, files = _setup_env(tmp_path, monkeypatch)
        try:
            _record_fresh_telemetry(orch)
            tal = files["work"] / "TAL_a13.xml"
            tal.write_text('<?xml version="1.0"?><tal><talLine diagAddress="40"><cdDeploy/></talLine></tal>', encoding="utf-8")

            cwd_dir = tmp_path / "dir_cwd"
            path_ncd_dir = tmp_path / "dir_path_ncd"
            cwd_dir.mkdir()
            path_ncd_dir.mkdir()
            bare_name = "00002418_000017be.caf.062_010_112.ncd"
            bytes_cwd = _make_s0_ncd("000017be", 62, 10, 112, b"BYTES_FROM_CWD_DIR")
            bytes_path = _make_s0_ncd("000017be", 62, 10, 112, b"BYTES_FROM_PATH_NCD_DIR")

            # 1. Collision: same bare filename in BOTH CWD and path_ncd with DIFFERENT bytes -> fail closed!
            (cwd_dir / bare_name).write_bytes(bytes_cwd)
            (path_ncd_dir / bare_name).write_bytes(bytes_path)
            monkeypatch.chdir(cwd_dir)

            r_col = json.loads(
                tools["esys_tal_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_soll_xml_path=str(files["svt_ist"]),
                    tal_xml_path=str(tal),
                    include_ecus_hex=["0x40"],
                    coding_type="ncd",
                    ncd_paths=[bare_name],
                    path_ncd=str(path_ncd_dir),
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert r_col["ok"] is False and r_col.get("error_code") == "ERR_AMBIGUOUS_NCD_PATH", r_col

            # Direct write_tal_execution_config also refuses colliding relative NCD_LIST entry
            with pytest.raises(ValueError, match="Ambiguous relative NCD_LIST"):
                orch.esys_cli.write_tal_execution_config(
                    tal_path=tal,
                    fa_path=files["fa"],
                    svt_path=files["svt_ist"],
                    vin=VIN_A,
                    coding_type="ncd",
                    ncd_list=[bare_name],
                    path_ncd=path_ncd_dir,
                    include_connection=False,
                )

            # 2. File existing ONLY in path_ncd_dir -> resolves cleanly in BOTH dry-run AND live with identical SHA-256!
            (cwd_dir / bare_name).unlink()
            observed_live_ncd_hashes: list[str] = []

            def _capture_batch(args: list[str], **kw: Any) -> dict[str, Any]:
                if not kw.get("dry_run") and len(args) >= 2 and args[0] == "-talexecution":
                    for item in _extract_ncd_list_from_props(args[1]):
                        observed_live_ncd_hashes.append(sha256_file(Path(item)))
                return {"ok": True, "exit_code": 0}

            monkeypatch.setattr(orch.esys_cli, "run_batch", _capture_batch)

            r_dry = json.loads(
                tools["esys_tal_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_soll_xml_path=str(files["svt_ist"]),
                    tal_xml_path=str(tal),
                    include_ecus_hex=["0x40"],
                    coding_type="ncd",
                    ncd_paths=[bare_name],
                    path_ncd=str(path_ncd_dir),
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert r_dry["ok"] is True and r_dry.get("plan_hash"), r_dry
            preview_ncds = _extract_ncd_list_from_props(r_dry["tal_exec_config"])
            assert len(preview_ncds) == 1
            preview_sha = sha256_file(Path(preview_ncds[0]))
            expected_sha = sha256_file(path_ncd_dir / bare_name)
            assert preview_sha == expected_sha

            r_live = json.loads(
                tools["esys_tal_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_soll_xml_path=str(files["svt_ist"]),
                    tal_xml_path=str(tal),
                    include_ecus_hex=["0x40"],
                    coding_type="ncd",
                    ncd_paths=[bare_name],
                    path_ncd=str(path_ncd_dir),
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    confirm_plan_hash=r_dry["plan_hash"],
                    dry_run=False,
                )
            )
            assert r_live["ok"] is True, r_live
            assert observed_live_ncd_hashes == [preview_sha], (observed_live_ncd_hashes, preview_sha)
        finally:
            orch.close()


# =============================================================================
# A14: Validate supplied TAL XML content in dry-run and on snapshot
# =============================================================================


class TestA14SuppliedTalXmlValidation:
    def test_broken_xml_conflicting_vin_empty_scope_and_valid_vinless_tal(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch, tools, files = _setup_env(tmp_path, monkeypatch)
        try:
            _record_fresh_telemetry(orch)
            live_writes: list[list[str]] = []

            def _fake_batch(args: list[str], **kw: Any) -> dict[str, Any]:
                if not kw.get("dry_run") and args and args[0] == "-talexecution":
                    live_writes.append(list(args))
                return {"ok": True, "exit_code": 0}

            monkeypatch.setattr(orch.esys_cli, "run_batch", _fake_batch)

            tal_broken = files["work"] / "tal_broken.xml"
            tal_broken.write_text("<tal><talLine diagAddress='40'><cdDeploy", encoding="utf-8")

            tal_foreign_vin = files["work"] / "tal_foreign_vin.xml"
            tal_foreign_vin.write_text(
                f'<?xml version="1.0"?><tal><vin>{VIN_B}</vin><talLine diagAddress="40"><cdDeploy/></talLine></tal>',
                encoding="utf-8",
            )

            tal_sw_only = files["work"] / "tal_sw_only.xml"
            tal_sw_only.write_text(
                '<?xml version="1.0"?><tal><talLine diagAddress="40"><swDeploy/></talLine></tal>',
                encoding="utf-8",
            )

            tal_other_ecu = files["work"] / "tal_other_ecu.xml"
            tal_other_ecu.write_text(
                '<?xml version="1.0"?><tal><talLine diagAddress="63"><cdDeploy/></talLine></tal>',
                encoding="utf-8",
            )

            tal_valid_vinless = files["work"] / "tal_valid_vinless.xml"
            tal_valid_vinless.write_text(
                '<?xml version="1.0"?><tal><talLine diagAddress="40"><cdDeploy/></talLine></tal>',
                encoding="utf-8",
            )

            # 1. esys_coding_execute with supplied TAL: broken XML, foreign VIN, swDeploy-only (no cdDeploy), wrong ECU -> all rejected!
            for tal_p, exp_code in (
                (tal_broken, "ERR_INVALID_TAL"),
                (tal_foreign_vin, "ERR_VIN_MISMATCH"),
                (tal_sw_only, "ERR_EMPTY_TAL_SCOPE"),
                (tal_other_ecu, "ERR_EMPTY_TAL_SCOPE"),
            ):
                r_cd = json.loads(
                    tools["esys_coding_execute"].fn(
                        vin=VIN_A,
                        fa_xml_path=str(files["fa"]),
                        svt_xml_path=str(files["svt_ist"]),
                        tal_xml_path=str(tal_p),
                        ecu_diag_hex="0x40",
                        coding_type="fa",
                        interface="ENET",
                        enet_ip=IP_A,
                        project="S15A",
                        vehicle_info="S15A",
                        confirm_vehicle_stationary_pn_brake=True,
                        verify_after_write=False,
                        dry_run=True,
                    )
                )
                assert r_cd["ok"] is False and r_cd.get("error_code") == exp_code, (tal_p.name, r_cd)
                assert not r_cd.get("plan_hash"), r_cd

            # 2. Valid TAL WITHOUT VIN passes both dry-run and live in esys_coding_execute!
            r_cd_ok = json.loads(
                tools["esys_coding_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_xml_path=str(files["svt_ist"]),
                    tal_xml_path=str(tal_valid_vinless),
                    ecu_diag_hex="0x40",
                    coding_type="fa",
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    verify_after_write=False,
                    dry_run=True,
                )
            )
            assert r_cd_ok["ok"] is True and r_cd_ok.get("plan_hash"), r_cd_ok
            assert r_cd_ok["tal_inspection"]["tal_vins"] == []
            assert r_cd_ok["tal_inspection"]["effective_ecus_hex"] == ["0x40"]

            r_cd_live = json.loads(
                tools["esys_coding_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_xml_path=str(files["svt_ist"]),
                    tal_xml_path=str(tal_valid_vinless),
                    ecu_diag_hex="0x40",
                    coding_type="fa",
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    verify_after_write=False,
                    confirm_plan_hash=r_cd_ok["plan_hash"],
                    dry_run=False,
                )
            )
            assert r_cd_live["ok"] is True and len(live_writes) == 1, r_cd_live

            # 3. esys_tal_execute: broken XML, foreign VIN, empty scope after category filter (allow_sw_deploy=False), wrong ECU
            for tal_p, extra_kw, exp_code in (
                (tal_broken, {}, "ERR_INVALID_TAL"),
                (tal_foreign_vin, {}, "ERR_VIN_MISMATCH"),
                (tal_sw_only, {"allow_sw_deploy": False}, "ERR_EMPTY_TAL_SCOPE"),
                (tal_other_ecu, {"include_ecus_hex": ["0x40"]}, "ERR_EMPTY_TAL_SCOPE"),
            ):
                r_tal = json.loads(
                    tools["esys_tal_execute"].fn(
                        vin=VIN_A,
                        fa_xml_path=str(files["fa"]),
                        svt_soll_xml_path=str(files["svt_ist"]),
                        tal_xml_path=str(tal_p),
                        interface="ENET",
                        enet_ip=IP_A,
                        project="S15A",
                        vehicle_info="S15A",
                        confirm_vehicle_stationary_pn_brake=True,
                        dry_run=True,
                        **extra_kw,
                    )
                )
                assert r_tal["ok"] is False and r_tal.get("error_code") == exp_code, (tal_p.name, r_tal)
                assert not r_tal.get("plan_hash"), r_tal

            # 4. esys_tal_execute: valid VIN-less TAL passes dry-run & live!
            r_tal_ok = json.loads(
                tools["esys_tal_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_soll_xml_path=str(files["svt_ist"]),
                    tal_xml_path=str(tal_valid_vinless),
                    include_ecus_hex=["0x40"],
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert r_tal_ok["ok"] is True and r_tal_ok.get("plan_hash"), r_tal_ok
            r_tal_live = json.loads(
                tools["esys_tal_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_soll_xml_path=str(files["svt_ist"]),
                    tal_xml_path=str(tal_valid_vinless),
                    include_ecus_hex=["0x40"],
                    interface="ENET",
                    enet_ip=IP_A,
                    project="S15A",
                    vehicle_info="S15A",
                    confirm_vehicle_stationary_pn_brake=True,
                    confirm_plan_hash=r_tal_ok["plan_hash"],
                    dry_run=False,
                )
            )
            assert r_tal_live["ok"] is True and len(live_writes) == 2, r_tal_live
        finally:
            orch.close()
