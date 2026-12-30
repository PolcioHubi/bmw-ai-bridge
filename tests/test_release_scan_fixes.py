"""Regressions for the defects found by the full scan before v0.4.0."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

import bmw_ai_bridge

from bmw_ai_bridge.arbiter.processes import _EXTERNAL_BMW_PROCS
from bmw_ai_bridge.cheatsheets.catalog import CheatsheetCatalog
from bmw_ai_bridge.mcp_helpers import parse_all_dtc_hex_candidates, parse_dtc_hex
from bmw_ai_bridge.opencafdmap.store import OpenCafdMapStore
from bmw_ai_bridge.operation_outcome import classify_operation_outcome
from bmw_ai_bridge.server_helpers.transport import bind_opened_dcan_port
from bmw_ai_bridge.server_helpers.svt_fa import _validate_idr_backup_vin_shared
from bmw_ai_bridge.tools.ediabas_tools import _count_remaining_memory_entries
from bmw_ai_bridge.tools.esys_coding_flash_tools import _finalize_tal_idr_backup

VIN = "WBXHT3301PCH12345"


def test_individual_data_saved_before_a_failed_flash_is_reported_but_not_certified(tmp_path: Path) -> None:
    kw: dict[str, Any] = {
        "exec_ok": False, "tal_has_id_backup": True, "id_backup_ecus": ["0x40"], "target_vin": VIN, "tal_xml_path": "tal.xml",
    }
    folder = tmp_path / "idr"
    folder.mkdir()
    empty, manifest, warning = _finalize_tal_idr_backup(eff_idr_dir=str(folder), **kw)
    assert (empty["status"], empty["files"], manifest, warning) == ("execution_failed", [], None, None)
    (folder / "IDBackup.bak").write_bytes(b"individual data")
    res, manifest, warning = _finalize_tal_idr_backup(eff_idr_dir=str(folder), **kw)
    assert res["status"] == "execution_failed_files_present" and res["files"] == ["IDBackup.bak"] and res["sha256"]
    assert res["idr_backup_created"] is False and manifest is None and "Keep this folder" in str(warning)
    assert _validate_idr_backup_vin_shared(str(folder), VIN) is not None, "an unproven copy must not pass the restore check"


@pytest.mark.parametrize("disabled_code", [True, False])
def test_deleting_the_last_active_cheat_code_keeps_disabled_ones(tmp_path: Path, disabled_code: bool) -> None:
    catalog = CheatsheetCatalog(tmp_path)
    patch = {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "0xFF", "value_hex": "01"}
    saved = catalog.save_entry(caf_id="00001234", description="first", patches=[patch], filename="mine.xml")
    path = tmp_path / "mine.xml"
    if disabled_code:
        text = path.read_text(encoding="utf-8")
        cut = text.rindex("</code>") + len("</code>")
        path.write_text(text[:cut] + '<!-- <code description="disabled"/> -->' + text[cut:], encoding="utf-8")
    res = catalog.delete_entry(catalog.load_all()[0][0].cheat_id)
    assert saved["ok"] and res["ok"] and res["file_removed"] is not disabled_code
    assert path.exists() is disabled_code and (not disabled_code or 'description="disabled"' in path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("bom", [b"", b"\xef\xbb\xbf"])
def test_custom_names_saved_by_excel_or_powershell_stay_editable(tmp_path: Path, bom: bytes) -> None:
    (tmp_path / "names").mkdir()
    store = OpenCafdMapStore(tmp_path, tmp_path)
    store.my_names_path.parent.mkdir(parents=True, exist_ok=True)
    store.my_names_path.write_bytes(bom + b"# my notes\n00001234\t3000\t0\t0\t11111111b\t\tNAME\tc\t\t\n")
    entry = {"did": "3001", "did_hex": "0x3001", "start": 0, "end": 0, "mask": "11111111b", "name": "X", "comment": "BimmerCode diff"}
    store.save_custom_names("00001234", [entry])
    text = store.my_names_path.read_text(encoding="utf-8")
    assert "# my notes" in text and "NAME" in text and "\tX\t" in text


@pytest.mark.parametrize(
    ("interface", "asked", "opened", "target", "noted"),
    [
        ("DCAN", "", "COM3", "COM3", True),
        ("STD:OBD", "", "com7", "COM7", True),
        ("DCAN", "", "FTDI0", "", True),
        ("DCAN", "COM4", "COM4", "COM4", False),
        ("ENET", "", "169.254.1.1", "", False),
    ],
)
def test_a_dcan_session_is_bound_to_the_port_that_was_opened(interface: str, asked: str, opened: str, target: str, noted: bool) -> None:
    bound, note = bind_opened_dcan_port(interface, asked, {"ok": True, "remote_host": opened})
    assert (bound, bool(note)) == (target, noted)


def test_every_tool_that_opens_a_session_names_its_dcan_port() -> None:
    tools = Path(bmw_ai_bridge.__file__).parent / "tools"
    for name in ("setup_tools.py", "health_audit_tools.py"):
        text = (tools / name).read_text(encoding="utf-8")
        assert text.count('"ediabas_init", {"interface": interface, "remote_host": eff_ip}') == text.count("= bind_opened_dcan_port("), name


@pytest.mark.parametrize(
    ("row", "code"),
    [
        ({"F_ORT_NR": 10927, "F_HEX_CODE": "2A AF 24"}, "2AAF"),  # KWP: code and status byte (msd80, cas, dsc_87)
        ({"F_ORT_NR": 18, "F_HEX_CODE": "12 84"}, "0012"),  # DS2 (bfs_64)
        ({"F_ORT_NR": 0x8041B6, "F_HEX_CODE": "80 41 B6 2C"}, "8041B6"),  # UDS
        ({"F_ORT_NR": 0x40BD, "F_HEX_CODE": "00 40 BD 4C"}, "0040BD"),  # UDS code that starts with 00
        ({"F_HEX_CODE": "8041B6"}, "8041B6"),
    ],
)
def test_the_status_byte_is_no_part_of_a_fault_code(row: dict[str, Any], code: str) -> None:
    assert parse_dtc_hex(row) == code
    assert {c for _field, c in parse_all_dtc_hex_candidates(row)} <= {code, code.lstrip("0").zfill(4)}, "no false conflict"
    info = {key.replace("F_", "I_", 1): value for key, value in row.items()}
    assert _count_remaining_memory_entries({"sets": [{}, info]}, is_info_memory=True) == ([code], 0)


def test_two_different_fault_codes_in_one_row_still_conflict() -> None:
    assert len(parse_all_dtc_hex_candidates({"F_ORT_NR": 10927, "F_HEX_CODE": "8041B6"})) == 2


@pytest.mark.parametrize("status", ["ERROR_ECU_INCORRECT_LIN_LEN", "ERROR_ECU_INCORRECT_LIN_RESPONSE_ID", "ERROR_ECU_ROUTINE_NOT_COMPLETE"])
def test_an_unfinished_or_damaged_answer_is_no_rejection(status: str) -> None:
    reply = {"ok": False, "sgbd": "cas", "job": "FS_LOESCHEN", "job_status": status, "execution_outcome": "CONFIRMED_REJECTED"}
    assert classify_operation_outcome(reply, bus_owner="ediabas").state == "UNKNOWN"


def test_ncs_expert_and_winkfp_are_known_by_their_real_file_names() -> None:
    assert {"NCSEXPER.EXE", "WINKFPT.EXE", "INPALOAD.EXE", "TOOL32.EXE"} <= {name.upper() for name in _EXTERNAL_BMW_PROCS}
