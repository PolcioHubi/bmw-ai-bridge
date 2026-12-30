"""Release scan of the PSdZ worker and the tools that read its replies: one failing case and one control per finding."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from bmw_ai_bridge.clients.esys_java_client import EsysJavaWorkerClient
from bmw_ai_bridge.clients.psdz_identity import esys_properties_path, resolve_psdz_identity
from bmw_ai_bridge.config import BridgeConfig, PsdzIdentityConfig
from bmw_ai_bridge.server_helpers.health_audit_helpers import evaluate_psdz_forensics_result
from tests.test_audit_idr_restore_plan import _call as _idr_call
from tests.test_wave1_idr_backup import VIN_A, _make_idr_env

OWN_VIN = "WBA00000XAA000001"
OTHER_VIN = "WBA000001AA000002"
EXEC = 'status="Executable"'

ESYS_FILE = {
    "DealerID": "0", "PlantID": "PlantID", "PlantIDhex": "04D2", "SystemSupplierIDdec": "0",
    "ProgrammierGeraeteSeriennummer": "1000", "Testereinsatzkennung": "F", "ProgrammingSequenceUseCase": "DEVELOPMENT",
}


# --- J-1: the PSdZ caller identity -----------------------------------------------------------------------------------


def _esys(home: Path, **changes: str | None) -> Path:
    path = esys_properties_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    values = {k: v for k, v in {**ESYS_FILE, **changes}.items() if v is not None}
    text = "#Pr\u00fcfstand\r\n" + "".join(f"{k}={v}\r\n" for k, v in values.items())
    path.write_bytes(text.encode("iso-8859-1"))
    return home


def test_j1_empty_config_takes_all_five_values_of_esys(tmp_path: Path) -> None:
    identity = resolve_psdz_identity(PsdzIdentityConfig(), _esys(tmp_path))
    assert identity.worker_args() == [
        "--dealer-id", "0", "--plant-id", "04D2", "--tester-serial", "1000",
        "--tester-usage-code", "F", "--programming-use-case", "DEVELOPMENT",
    ]
    assert not identity.warning and not identity.config_error
    assert "04D2" not in repr(identity)


@pytest.mark.parametrize(("in_file", "plant"), [
    ({"PlantID": "SystemSupplierID", "SystemSupplierIDdec": "12"}, "18"),
    ({"PlantID": "SystemSupplierID", "SystemSupplierIDdec": "0123"}, "0123"),
    ({"PlantID": "1A"}, "1A"),
])
def test_j1_plant_id_is_selected_like_in_esys(tmp_path: Path, in_file: dict[str, str], plant: str) -> None:
    assert resolve_psdz_identity(None, _esys(tmp_path, **in_file)).values["plant_id"] == plant


def test_j1_config_overrides_single_fields(tmp_path: Path) -> None:
    _esys(tmp_path)
    one = resolve_psdz_identity(PsdzIdentityConfig(programming_use_case="dealer"), tmp_path).values
    assert (one["programming_use_case"], one["plant_id"], one["tester_serial"]) == ("DEALER", "04D2", "1000")
    # A dealer in the config replaces the plant of the E-Sys file, because PSdZ accepts only one of them.
    dealer = resolve_psdz_identity(PsdzIdentityConfig(dealer_id="1a2b"), tmp_path).values
    assert (dealer["dealer_id"], dealer["plant_id"]) == ("1A2B", "0")


@pytest.mark.parametrize("config", [
    {"programming_use_case": "SERVICE"}, {"programming_use_case": "AFTERMARKET"},
    {"dealer_id": "1", "plant_id": "2"}, {"dealer_id": "0", "plant_id": "0"}, {"plant_id": "P01"}, {"tester_usage_code": "G"},
])
def test_j1_config_that_psdz_refuses_is_reported_without_a_worker(
    cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, config: dict[str, str]
) -> None:
    cfg.paths.esys_home, cfg.psdz = _esys(tmp_path / "esys"), PsdzIdentityConfig(**config)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("no worker may start"))
    client = EsysJavaWorkerClient(cfg)
    res = client.call("info", {})
    assert (res["ok"], res["error_code"], res["execution_outcome"]) == (False, "ERR_CONFIG_INVALID", "NOT_SENT")
    assert "[psdz]" in res["error"]
    if config.get("programming_use_case"):
        assert "DEVELOPMENT, DEALER, PLANT, RSU, SEPARATE_RESETS" in res["error"]
    client.close()


@pytest.mark.parametrize(("in_file", "named"), [
    ({"DealerID": None}, "dealer_id / DealerID"), ({"PlantIDhex": ""}, "plant_id / PlantID"),
    ({"Testereinsatzkennung": "7"}, "tester_usage_code"), (None, "programming_use_case / ProgrammingSequenceUseCase"),
])
def test_j1_unusable_esys_file_starts_without_identity_and_says_so(
    cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, in_file: dict[str, str | None] | None, named: str
) -> None:
    cfg.paths.esys_home = tmp_path / "esys"
    if in_file is not None:
        _esys(cfg.paths.esys_home, **in_file)
    cfg.workers.esys_java_classes = tmp_path / "classes"
    cfg.workers.esys_java_classes.mkdir()
    (cfg.workers.esys_java_classes / "EsysPsdzWorker.class").write_bytes(b"")
    started: list[list[str]] = []

    def _popen(cmd: list[str], **_kw: Any) -> Any:
        started.append(cmd)
        raise OSError("not started in this test")

    monkeypatch.setattr(EsysJavaWorkerClient, "_java_exe", lambda self: Path("java.exe"))
    monkeypatch.setattr(subprocess, "Popen", _popen)
    client = EsysJavaWorkerClient(cfg)
    with pytest.raises(OSError, match="not started"):
        client.call("calculate_svt_tal", {})
    assert not any(part in started[0] for part in ("--dealer-id", "--plant-id", "--programming-use-case"))

    monkeypatch.setattr(client, "_call_unlocked", lambda *a, **k: {"ok": True})
    warning = client.call("calculate_svt_tal", {})["psdz_identity_warning"]
    assert named in warning and str(esys_properties_path(cfg.paths.esys_home)) in warning
    assert "04D2" not in warning and "1000" not in warning
    assert "psdz_identity_warning" not in client.call("inspect_caf", {}), "this command does not use the identity"
    client.close()


# --- J-1, J-2, J-3 in the worker --------------------------------------------------------------------------------------

_PROBE = """
import com.bmw.psdz.api.data.FA;
import com.bmw.psdz.api.exceptions.PSdZResourceException;
import com.bmw.psdz.common.base.codes.PSdZErrorCode;
import java.util.LinkedHashMap;
import java.util.Map;

public final class ReleaseScanProbe {
    static final String OWN = "WBA00000XAA000001", OTHER = "WBA000001AA000002";

    static void refuse(String part, String... v) {
        try {
            PsdzSessionManager.identityProperties(v[0], v[1], v[2], v[3], v[4]);
        } catch (IllegalArgumentException expected) {
            assert expected.getMessage().contains(part) : expected.getMessage();
            return;
        }
        throw new AssertionError("accepted: " + part);
    }

    static Map<String, Object> backupFa(String backupVin, String faVin) {
        Map<String, Object> backup = new LinkedHashMap<>();
        if (backupVin != null) backup.put("vin", backupVin);
        FA fa = new FA();
        assert PsdzFaService.trySetHeaderVin(fa, faVin);
        PsdzLiveVehicleService.putBackupFa(backup, fa, OWN);
        assert faVin.equals(((Map<?, ?>) backup.get("fa")).get("vin")) : backup;
        return backup;
    }

    static PSdZResourceException resource(int id) {
        return new PSdZResourceException(new PSdZErrorCode() {
            public int getId() { return id; }
            public String getMessage() { return "synthetic"; }
        });
    }

    public static void main(String[] args) {
        if (!ReleaseScanProbe.class.desiredAssertionStatus()) throw new AssertionError("Run with -ea");
        var id = PsdzSessionManager.identityProperties("0", "04d2", "1000", "F", "DEVELOPMENT");
        assert id.size() == 5 && "FF".equals(id.getProperty("Testereinsatzkennung")) && "04D2".equals(id.getProperty("PlantID")) : id;
        assert PsdzSessionManager.identityProperties(null, "", null, null, null).isEmpty();
        refuse("missing: --plant-id", "1", null, "1000", "F", "DEVELOPMENT");
        refuse("--programming-use-case", "0", "1", "1000", "F", "SERVICE");
        refuse("must be 0", "0", "0", "1000", "F", "PLANT");
        refuse("must be 0", "1", "1", "1000", "F", "PLANT");

        assert !backupFa(OWN, OWN).containsKey("fa_vin_mismatch");
        assert Boolean.TRUE.equals(backupFa(OTHER, OTHER).get("fa_vin_mismatch"));
        assert Boolean.TRUE.equals(backupFa(OWN, OTHER).get("fa_vin_mismatch"));
        assert Boolean.TRUE.equals(backupFa(null, OTHER).get("fa_vin_mismatch"));

        assert PsdzLiveVehicleService.isNotPresent(resource(2254)) && PsdzLiveVehicleService.isNotPresent(resource(1971));
        assert !PsdzLiveVehicleService.isNotPresent(resource(12)) && !PsdzLiveVehicleService.isNotPresent(new RuntimeException("2254"));
    }
}
"""


def test_j1_j2_j3_worker_rules(cfg: BridgeConfig, tmp_path: Path) -> None:
    javac, java = shutil.which("javac"), shutil.which("java")
    classes = cfg.workers.esys_java_classes
    jars = sorted((cfg.paths.esys_home / "lib").rglob("*.jar"))
    if not javac or not java or not jars or not (classes / "PsdzLiveVehicleService.class").is_file():
        pytest.skip("Compile the Java worker and configure the local E-Sys classpath for this probe")
    classpath = tmp_path / "classpath.args"
    entries = os.pathsep.join(p.resolve().as_posix() for p in (tmp_path, classes, *jars))
    classpath.write_text(f'-classpath "{entries}"\n', encoding="utf-8")
    probe = tmp_path / "ReleaseScanProbe.java"
    probe.write_text(_PROBE, encoding="utf-8")
    subprocess.run(
        [javac, "--release", "11", "-proc:none", "-encoding", "UTF-8", f"@{classpath}", "-d", str(tmp_path), str(probe)],
        check=True, timeout=60, cwd=tmp_path,
    )
    subprocess.run([java, "-ea", f"@{classpath}", "ReleaseScanProbe"], check=True, timeout=60, cwd=tmp_path)


# --- J-2, J-3: what the pre-purchase audit makes of the reply ----------------------------------------------------------


def _verdicts(**changes: Any) -> dict[str, str]:
    reply = {
        "ok": True, "partial_errors": False, "errors": {},
        "odometer": {"eeprom_km": 54000, "kombi_display_km": 54000},
        "vcm_backup": {"vin": OWN_VIN, "fa": {"vin": OWN_VIN}},
        "ecu_context": [{"diag_addr": "0x12", "base_variant": "DME", "performed_flash_cycles": 1}],
        **changes,
    }
    if reply["errors"]:
        reply["partial_errors"] = True
    vb, seen = Mock(), {}
    for state in ("ok", "warn", "unavailable", "fail"):
        getattr(vb, state).side_effect = lambda name, _msg="", _state=state, **_kw: seen.update({name: _state})
    evaluate_psdz_forensics_result(
        reply, audit={"vin": OWN_VIN, "odometer_sources": {}}, vb=vb, motor_grp="g_motor", discovered_prgs={},
    )
    return seen


def test_j2_foreign_vcm_backup_fails_the_audit() -> None:
    assert _verdicts()["psdz_vcm_backup_vin"] == "ok" and "psdz_vcm_backup_fa_vin" not in _verdicts()
    assert _verdicts(vcm_backup={"vin": OTHER_VIN, "vin_mismatch": True})["psdz_vcm_backup_vin"] == "fail"
    only_fa = _verdicts(vcm_backup={"vin": OWN_VIN, "fa": {"vin": OTHER_VIN}, "fa_vin_mismatch": True})
    assert (only_fa["psdz_vcm_backup_vin"], only_fa["psdz_vcm_backup_fa_vin"]) == ("ok", "fail")


@pytest.mark.parametrize("name", ["bat_haf_switch1", "secoc_state_failures", "secoc_state", "msm_status"])
def test_j3_reads_the_audit_does_not_need_do_not_block_pass(name: str) -> None:
    assert set(_verdicts(errors={name: "PSdZException: no answer"}).values()) == {"ok"}


@pytest.mark.parametrize("changes", [
    {"errors": {"odometer": "no answer"}, "odometer": None},
    {"errors": {"vcm_backup_vin": "no answer"}, "vcm_backup": {}},
    {"errors": {"ecu_context": "no answer"}, "ecu_context": []},
    {"errors": {"bat_haf_switch1": "x", "swt_status": "no answer"}},
    {"errors": {"something_new": "no answer"}},
    {"partial_errors": True},
])
def test_j3_real_read_failures_still_block_pass(changes: dict[str, Any]) -> None:
    assert _verdicts(**changes)["psdz_forensics_complete"] == "unavailable"


# --- J-4 to J-6: the tools --------------------------------------------------------------------------------------------


@pytest.fixture
def env(cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    lines = "".join(f'<talLine baseVariant="E" diagAddress="{a}" {EXEC}><idBackup {EXEC}/></talLine>' for a in ("40", "60"))
    orch, tools, files = _make_idr_env(cfg, tmp_path, monkeypatch, tal_xml_body=f"<tal>{lines}</tal>")
    yield orch, tools, files
    orch.close()


def test_j4_measures_plan_takes_and_names_the_shipment_istep(env: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    orch, tools, files = env
    sent: list[dict[str, Any]] = []

    def _psdz(_cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        sent.append(params)
        given = params.get("istep_shipment")
        return {
            "ok": True, "svt_soll_xml": "<svt/>", "tal_xml": "<tal/>", "svb_matcher_ok": bool(given),
            "istep_shipment": given or "F056-26-03-550", "istep_shipment_source": "requested" if given else "assumed_oldest_possible_for_fa",
            "istep_target": "F056-26-03-550", "istep_target_source": "requested",
        }

    monkeypatch.setattr(orch.esys_java, "call", _psdz)
    plan = tools["ista_measures_plan"].fn
    paths = {"fa_xml_path": str(files["fa"]), "svt_ist_xml_path": str(files["svt"])}
    guessed = json.loads(plan(**paths))
    assert "istep_shipment=F056-26-03-550 was assumed" in guessed["istep_warning"] and guessed["svb_matcher_warning"], guessed
    given = json.loads(plan(**paths, istep_shipment="F056-15-11-505"))
    assert sent[-1]["istep_shipment"] == "F056-15-11-505"
    assert "istep_warning" not in given and "svb_matcher_warning" not in given, given


@pytest.mark.parametrize(("action", "rows_key", "worker_total", "worker_page", "total_key"), [
    ("potential_cafds", "mappings", "total_mappings", "mapping_count", "total_mapping_count"),
    ("potential_swes", "ecus", "total_ecus", "ecu_count", "total_ecu_count"),
])
def test_j5_kis_total_is_not_the_page_size(
    env: Any, monkeypatch: pytest.MonkeyPatch, action: str, rows_key: str, worker_total: str, worker_page: str, total_key: str
) -> None:
    orch, tools, files = env

    def _psdz(_cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        rows = [{"n": i} for i in range(240)][: int(params["limit"])]
        return {"ok": True, rows_key: rows, worker_total: 240, worker_page: len(rows), "returned_count": len(rows), "truncated": len(rows) < 240}

    monkeypatch.setattr(orch.esys_java, "call", _psdz)
    for limit in (100, 240):
        res = json.loads(tools["esys_kis_explorer"].fn(action=action, fa_xml_path=str(files["fa"]), limit=limit))
        assert (res[total_key], res["total_count"], res["returned_count"], res["truncated"]) == (240, 240, limit, limit < 240)


@pytest.mark.parametrize(("ecus", "error_code", "omitted"), [
    ((), "ERR_INVALID_TAL", None), (("12",), "ERR_INVALID_TAL", None), (("40",), None, ["0x60"]), (("40", "60"), None, None),
])
def test_j6_offline_idr_tal_without_ecus_is_refused(
    env: Any, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch, ecus: tuple[str, ...], error_code: str | None, omitted: list[str] | None
) -> None:
    orch, tools, files = env

    def _psdz(_cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        lines = "".join(f'<talLine baseVariant="E" diagAddress="{a}" {EXEC}><idRestore {EXEC}/></talLine>' for a in ecus)
        Path(params["out_tal_file"]).write_text(f"<tal>{lines}</tal>", encoding="utf-8")
        return {"ok": True, "mode": "restore_offline", "out_tal_file": params["out_tal_file"], "line_count": len(ecus)}

    monkeypatch.setattr(orch.esys_java, "call", _psdz)
    res = _idr_call(tools, "restore_offline", files["tal"], cfg.paths.backups_dir / VIN_A / "idr", dry_run=False)
    assert (res["ok"], res.get("error_code"), res.get("omitted_ecus_hex")) == (error_code is None, error_code, omitted), res
