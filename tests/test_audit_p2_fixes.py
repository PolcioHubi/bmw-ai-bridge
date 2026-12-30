"""Regression tests for the P2 audit findings: missing or misleading information in tool answers and local files."""

from __future__ import annotations

import json
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bmw_ai_bridge.bmw_dictionaries import lookup_sfa_description
from bmw_ai_bridge.cheatsheets import CheatsheetCatalog
from bmw_ai_bridge.doctor import run_doctor
from bmw_ai_bridge.opencafdmap.enrichment import enrich_diff_result
from bmw_ai_bridge.opencafdmap.fa_options import _norm_opt_code
from bmw_ai_bridge.opencafdmap.models import NameHit
from bmw_ai_bridge.presets import F48_ECU_MAP
from bmw_ai_bridge.safety.standstill import normalize_sa_code
from bmw_ai_bridge.safety.backup_assessment import assess_backup, operation_requirement
from bmw_ai_bridge.server_helpers.backup_tool_helpers import RollbackProtection, build_rollback_fa_step
from bmw_ai_bridge.server_helpers.cafd_tool_helpers import annotate_missing_fa_codes, missing_fa_remove_codes
from bmw_ai_bridge.server_helpers.coding_validation import validate_tal_xml_content
from bmw_ai_bridge.server_helpers.ista_live_helpers import _classify_abl_effective_risk
from bmw_ai_bridge.server_helpers.ncd_staging import _stage_ncd_files_for_esys
from bmw_ai_bridge.server_helpers.tal_svt_binding import find_missing_swe_files
from tests.test_audit_tal_svt_binding import SWFL, _part, _ta, _tal
from tests.test_esys24_ista439_compat import _check_by_name, _patch_doctor_host_probes, _populate_synthetic_ista_439_layout
from tests.test_wave2_coding_validation import IP_A, VIN_A, _make_svt_xml, _record_fresh_telemetry, _setup_env

ROOT = Path(__file__).resolve().parents[1]


# --- N4: doctor ------------------------------------------------------------------------------------------------------


def test_doctor_is_not_healthy_without_the_worker_of_an_installed_ista(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _populate_synthetic_ista_439_layout(tmp_path, worker_arch="x86")
    _patch_doctor_host_probes(monkeypatch)
    assert run_doctor(cfg)["healthy"] is True

    Path(cfg.workers.ista_dotnet_exe).unlink()
    report = run_doctor(cfg)
    workers = _check_by_name(report, "compiled_workers")
    assert report["healthy"] is False
    assert workers["severity"] == "error" and "BmwIstaBridge.exe" in workers["detail"]["error"], workers


# --- F8, F12, F9: TAL ------------------------------------------------------------------------------------------------


def _tal_tool(tools: Any, files: dict[str, Path], svt: Path, tal: Path, **kw: Any) -> dict[str, Any]:
    return json.loads(tools["esys_tal_execute"].fn(
        vin=VIN_A, fa_xml_path=str(files["fa"]), svt_soll_xml_path=str(svt), tal_xml_path=str(tal),
        interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A",
        confirm_vehicle_stationary_pn_brake=True, dry_run=True, **kw,
    ))


def test_filter_for_preprocessing_only_is_refused_when_it_would_stop_something(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    orch, tools, files = _setup_env(tmp_path, monkeypatch)
    try:
        _record_fresh_telemetry(orch)
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda *_a, **_k: {"ok": True, "exit_code": 0})
        monkeypatch.setattr(orch.esys_cli, "supports_batch_property", lambda _name: True)  # E-Sys 26.10 option
        svt = files["work"] / "SVT.xml"
        svt.write_text(_make_svt_xml([
            ("40", "00001111", [("000017BE", 62, 10, 112)]), ("63", "00002222", [("000017BE", 62, 10, 112)]),
        ]), encoding="utf-8")
        both = files["work"] / "both.xml"
        both.write_text('<tal><talLine diagAddress="40"><cdDeploy/></talLine><talLine diagAddress="63"><cdDeploy/></talLine></tal>', encoding="utf-8")
        one = files["work"] / "one.xml"
        one.write_text('<tal><talLine diagAddress="40"><cdDeploy/></talLine></tal>', encoding="utf-8")

        refused = _tal_tool(tools, files, svt, both, include_ecus_hex=["0x40"], filter_preprocessing_only=True)
        assert refused["ok"] is False and refused["error_code"] == "ERR_SAFETY_BLOCKED", refused
        assert "plan_hash" not in refused
        for tal, extra in ((both, {"include_ecus_hex": ["0x40"]}), (one, {"include_ecus_hex": ["0x40"], "filter_preprocessing_only": True})):
            allowed = _tal_tool(tools, files, svt, tal, **extra)
            assert allowed["ok"] is True, allowed
    finally:
        orch.close()


@pytest.mark.parametrize("stored_as", ["file", "folder", None])
def test_missing_software_file_is_named_before_flashing(tmp_path: Path, stored_as: str | None) -> None:
    tal = _tal(tmp_path / "TAL.xml", ("40", _ta("swDeploy", _part(SWFL, "sgbmid"))))
    summary, err = validate_tal_xml_content(tal)
    assert err is None, err
    swfl = tmp_path / "swe" / "swfl"
    swfl.mkdir(parents=True)
    if stored_as == "file":
        (swfl / "swfl_00002419.bin.061_010_112").touch()
    elif stored_as == "folder":
        (swfl / "swfl_00002419_061_010_112").mkdir()
    out = find_missing_swe_files(tal, tmp_path / "swe", summary, None)
    if stored_as:
        assert out == {}
    else:
        assert out["missing_swe_count"] == 1 and "00002419" in out["missing_swe_files"][0], out
    assert "swe_check" in find_missing_swe_files(tal, tmp_path / "nowhere", summary, None)


# --- F10, F11: what the answer must say ------------------------------------------------------------------------------


@pytest.mark.parametrize(("source", "warned"), [("assumed_from_fa", True), ("requested", False)])
def test_an_assumed_istep_is_marked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: str, warned: bool) -> None:
    orch, tools, files = _setup_env(tmp_path, monkeypatch)
    try:
        monkeypatch.setattr(orch.esys_java, "call", lambda *_a, **_k: {
            "ok": True, "istep_shipment": "F056-18-03-520", "istep_shipment_source": source,
            "istep_target": "F056-26-07-530", "istep_target_source": "requested",
        })
        res = json.loads(tools["esys_svt_tal_calculate"].fn(fa_xml_path=str(files["fa"]), svt_ist_xml_path=str(files["svt_ist"])))
        assert ("istep_warning" in res) is warned, res
        if warned:
            assert "istep_shipment=F056-18-03-520" in res["istep_warning"] and "istep_target" not in res["istep_warning"]
    finally:
        orch.close()


def test_abort_never_claims_that_flashing_has_stopped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    orch, tools, _files = _setup_env(tmp_path, monkeypatch)
    try:
        monkeypatch.setattr(orch.arbiter, "get_esys_server_session_snapshot", lambda: (True, VIN_A, IP_A, 1, "tal-1"))
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda *_a, **_k: {"ok": True, "exit_code": 0})
        res = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="server_abort_tal", vin=VIN_A, enet_ip=IP_A, interface="ENET", dry_run=True,
        ))
        assert res["ok"] is True, res
        assert "not cut off" in res["warning"]
        assert any("TAL command itself has ended" in s for s in res["post_abort_verification_steps"])
    finally:
        orch.close()


# --- J2: FSC backup --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("silent", [[], [{"diag_addr": "0x63", "base_variant": "HU_NBT"}]])
def test_backup_with_silent_fsc_ecus_is_partial(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, silent: list[dict[str, str]]) -> None:
    orch, tools, files = _setup_env(tmp_path, monkeypatch)
    try:
        def fake(cmd: str, *_a: Any, **_k: Any) -> dict[str, Any]:
            if cmd != "live_read_vcm":
                return {"ok": True}
            return {
                "ok": True, "vin": VIN_A,
                "fa_xml": files["fa"].read_text(encoding="utf-8"), "ecu_svt_xml": files["svt_ist"].read_text(encoding="utf-8"),
                "swt_entries": [{"diag_addr": "0x40", "app_id": "0x0143", "status": "ACCEPTED"}],
                "swt_non_responded_ecus": silent,
            }

        monkeypatch.setattr(orch.esys_java, "call", fake)
        res = json.loads(tools["vehicle_snapshot_backup"].fn(
            vin=VIN_A, interface="ENET", enet_ip=IP_A,
            include_ncds=False, include_fp=False, include_dtc=False, include_isteps=False, include_fsc=True,
        ))
        manifest = json.loads((Path(res["backup_dir"]) / "golden_manifest.json").read_text(encoding="utf-8"))
        assert bool(manifest.get("fsc_partial")) is bool(silent), manifest
        assert bool(manifest.get("partial")) is bool(silent), manifest
        assert any("0x63" in w for w in manifest.get("backup_warnings") or []) is bool(silent)
    finally:
        orch.close()


# --- G3: ABL risk ----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("jobs", "expected"), [
    (["STATUS_LESEN", "STATUS_PUMPE", "STEUERN_ROUTINE", "STEUERGERAETE_RESET"], "service_actuation"),
    (["PRUEFSTEMPEL_SCHREIBEN"], "coding"),
    (["AIF_SCHREIBEN"], "flash"),
    (["STATUS_LESEN", "GWSZ_SCHREIBEN"], "security_lifecycle"),
])
def test_abl_is_as_risky_as_the_worst_job_it_names(jobs: list[str], expected: str) -> None:
    assert _classify_abl_effective_risk("service_actuation", "ABL-DIT-AT6131", {"referenced_ediabas_jobs": jobs}) == (expected, False)


def test_abl_inspector_sees_writing_jobs_with_any_prefix() -> None:
    source = (ROOT / "workers/ista-dotnet/Ista/IstaOperationBridge.AblInspector.cs").read_text(encoding="utf-8")
    pattern = re.compile(re.search(r'WritingJobNameRegex = new Regex\(\s*@"([^"]+)"', source)[1])  # type: ignore[index]
    for job in ("C_FG_SCHREIBEN", "SFA_WRITE_TOKEN", "PRUEFSTEMPEL_SCHREIBEN", "STEUERGERAETE_RESET", "FLASH_PROGRAMMIER_STATUS", "ADAP_SELEKTIV_LOESCHEN"):
        assert pattern.match(job), job
    for other in ("STAT_FLASH_WERT", "JOB_STATUS", "Programmierung", "ABL_CODIERUNG", "ECU_STATUS"):
        assert not pattern.match(other), other


# --- N5, N7: backups and NCD staging ---------------------------------------------------------------------------------


@pytest.mark.parametrize("fresh", [True, False])
def test_rollback_note_matches_the_age_of_the_selected_backup(tmp_path: Path, fresh: bool) -> None:
    def record(name: str, age: float) -> dict[str, Any]:
        return {"ok": True, "path": str(tmp_path / name), "name": name, "in_backup_store": True, "published": True,
                "has_both_fa_and_svt": True, "created_utc_valid": True, "age_hours_exact": age}

    class Store:
        def find_latest_backup(self, _vin: str, **_kw: Any) -> Path:
            return tmp_path / ("selected" if fresh else "newer")

        def verify_backup_dir(self, path: Path, *, expected_vin: str) -> dict[str, Any]:
            return record(path.name, 1.0)

    selected = assess_backup(record("selected", 1.0 if fresh else 30.0), operation_requirement("security_lifecycle", 24.0))
    step, blocked, warnings = build_rollback_fa_step(
        fa_p=tmp_path / "FA.xml", vin_clean=VIN_A, selected=selected,
        protection=RollbackProtection(Store(), VIN_A, required=True, max_age_hours=24.0),
    )
    assert step["ready"] is True and not blocked
    assert ("30.0h old" in step["note"]) is not fresh
    assert bool(warnings) is not fresh


def test_unidentifiable_ncd_is_not_mistaken_for_the_file_before_it(tmp_path: Path) -> None:
    named = tmp_path / "00002418_000017be.caf.062_010_112.ncd"
    named.write_bytes(b"first")
    unknown = tmp_path / "unknown.ncd"
    unknown.write_bytes(b"second")
    for paths in ([named, unknown], [unknown, named]):
        effective, _staged, _warnings, err = _stage_ncd_files_for_esys([str(p) for p in paths], "40", [], stage_root=tmp_path / "stage")
        # Whatever the verdict on the unidentifiable file, it must not depend on the file processed before it.
        assert "COLLISION" not in (err or ""), err
        assert err is not None or len(effective) == 2


# --- K5: CAFD map ----------------------------------------------------------------------------------------------------


def test_f48_map_names_no_cafd_of_another_control_unit() -> None:
    cafds = {e["diag_hex"]: set(e["cafd_ids"]) for e in F48_ECU_MAP}
    assert all(cafds.values()), "KIS lists a CAFD for every address of this map"
    assert cafds["0x2C"] == {"00001AB7", "0000146B"}  # 000022D3 is an IHKA of the G series
    assert cafds["0x56"] == {"00001412", "00001413"}  # 0000106D is a footwell module
    assert cafds["0x06"] == {"00001D75"}  # 000017BC is a BDC of the G series
    owners: dict[str, set[str]] = {}
    for address, ids in cafds.items():
        for cafd in ids:
            owners.setdefault(cafd, set()).add(address)
    assert {c for c, a in owners.items() if len(a) > 1} == {"0000180B", "000024C3"}  # left and right headlight


# --- K6, K9: cheat sheets --------------------------------------------------------------------------------------------

_SHEET = """<?xml version="1.0" encoding="utf-8"?>
<!-- licence -->
<FDL>
  <!-- author note -->
  <cafd id="000017BE" name="BDC" series="F056">
    <!-- disabled code -->
    <code description="Family"><group id="3000"><function start="0" end="0" mask="00000001b">01</function></group></code>
  </cafd>
  <cafd id="000017BF" name="BDC" series="F48">
    <code description="Chassis"><group id="3000"><function start="0" end="0" mask="00000001b">01</function></group></code>
  </cafd>
  <cafd id="000017C0" name="BDC" series="F020,F030">
    <code description="Other family"><group id="3000"><function start="0" end="0" mask="00000001b">01</function></group></code>
  </cafd>
  <cafd id="000017C1" name="BDC">
    <code description="Untagged"><group id="3000"><function start="0" end="0" mask="00000001b">01</function></group></code>
  </cafd>
</FDL>
<!-- end -->
"""


def _catalog(tmp_path: Path) -> tuple[CheatsheetCatalog, Path]:
    sheet = tmp_path / "sheets" / "own.xml"
    sheet.parent.mkdir()
    sheet.write_text(_SHEET, encoding="utf-8")
    return CheatsheetCatalog(sheet.parent), sheet


def test_editing_a_sheet_keeps_its_comments(tmp_path: Path) -> None:
    catalog, sheet = _catalog(tmp_path)
    comments = ("<!-- licence -->", "<!-- author note -->", "<!-- disabled code -->", "<!-- end -->")
    patch = {"did_hex": "3001", "start": 0, "end": 0, "mask_bin": "00000001", "value_hex": "01"}
    assert catalog.save_entry(caf_id="000017BE", description="New", patches=[patch], filename="own.xml")["ok"] is True
    assert all(c in sheet.read_text(encoding="utf-8") for c in comments), sheet.read_text(encoding="utf-8")
    for entry in catalog.search(caf_id="000017BE")["entries"]:
        catalog.delete_entry(entry["cheat_id"])
    assert all(c in sheet.read_text(encoding="utf-8") for c in comments), sheet.read_text(encoding="utf-8")
    assert catalog.search(caf_id="000017BE")["matched_count"] == 0


@pytest.mark.parametrize(("series", "expected", "untagged"), [
    ("F48", {"Family", "Chassis"}, 1), ("F048", {"Family", "Chassis"}, 1), ("F056", {"Family", "Chassis"}, 1),
    ("F45", {"Family"}, 1), ("F30", {"Other family"}, 1), ("G20", set(), 1), ("", {"Family", "Chassis", "Other family", "Untagged"}, 0),
])
def test_series_filter_knows_the_family_and_counts_untagged(tmp_path: Path, series: str, expected: set[str], untagged: int) -> None:
    res = _catalog(tmp_path)[0].search(series=series)
    assert {e["description"] for e in res["entries"]} == expected, res
    assert res.get("untagged_series_count", 0) == untagged


# --- K7, K8: where a name comes from ---------------------------------------------------------------------------------


@pytest.mark.parametrize("verified", [True, False])
def test_option_name_says_whether_it_is_verified(verified: bool) -> None:
    table = SimpleNamespace(
        resolve_group=lambda *_a, **_k: None, resolve_function=lambda *_a, **_k: None,
        resolve_value=lambda *_a, **_k: NameHit("aktiv", "community", verified),
    )
    store: Any = SimpleNamespace(available=True, get_table=lambda _c: table, lookup_ecu_for_cafd=lambda _c: [])
    row = {"did_hex": "3000", "start": 0, "end": 0, "mask_bin": "00000001", "function_name": "X", "value_b_hex": "01", "option_b": "."}
    enrich_diff_result(store, "000017BE", {"ok": True, "caf_id": "000017BE", "diffs": [row]})
    assert row["option_b"] == "aktiv" and row["option_b_verified"] is verified and row["option_b_source"] == "community"


def test_sfa_names_are_marked_as_unverified() -> None:
    known, unknown = lookup_sfa_description("0x001005"), lookup_sfa_description("0xFFFFFF")
    assert known["known"] is True and known["verified"] is False and known["note"]
    assert unknown["known"] is False and unknown["verified"] is False


# --- JC-3: SA codes --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("raw", ["205", "0205", "S205", "S205A", "S0205A", "SA205", "SA0205", "$205", " s205a "])
def test_every_spelling_of_an_sa_code_is_the_same_code(raw: str) -> None:
    assert normalize_sa_code(raw) == _norm_opt_code(raw) == "205"


def test_removing_a_code_that_is_not_in_the_fa_is_reported(tmp_path: Path) -> None:
    fa = tmp_path / "FA.xml"
    fa.write_text(
        "<faList><fa><standardFA><saCodes><saCode>S205A</saCode></saCodes><eCodes><eCode>E123</eCode></eCodes></standardFA></fa></faList>",
        encoding="utf-8",
    )
    assert missing_fa_remove_codes(fa, sa=["205"], e_words=["E123"]) == []
    missing = missing_fa_remove_codes(fa, sa=["205", "6CP"], ho_words=["H1"])
    assert missing == ["6CP", "H1"]
    res: dict[str, Any] = {"ok": True}
    annotate_missing_fa_codes(res, missing)
    assert res["remove_codes_not_in_fa"] == missing and "changed nothing" in res["warnings"][0]
    annotate_missing_fa_codes(clean := {"ok": True}, [])
    assert clean == {"ok": True}


# --- B1: build command -----------------------------------------------------------------------------------------------


def test_documented_build_writes_where_the_config_looks() -> None:
    for doc in ("AGENTS.md", ".agents/skills/multi-agent-audit/SKILL.md"):
        assert "-p:Platform=x64" not in (ROOT / doc).read_text(encoding="utf-8"), doc
