"""A TAL, an SVT_soll and an FA must describe the same car, including smart actuators and bootloader writes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.bmw_dictionaries import describe_svt_xml, edit_svt_xml
from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.safety.validators import normalize_diag_address, normalize_tal_diag_address
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.server_helpers.coding_validation import (
    _TAL_CATEGORY_CANON,
    parse_svt_all_ecus,
    validate_tal_xml_content,
)
from tests.test_wave1_idr_backup import VIN_A

# Every category PSdZ 4.62 writes into a TAL (com.bmw.psdz.api.data.tal.TACategories).
PSDZ_TAL_CATEGORIES = (
    "blFlash", "cdDeploy", "hwDeinstall", "hwInstall", "idBackup", "idRestore", "swDeploy", "fscDeploy", "fscBackup",
    "ibaDeploy", "hddUpdate", "fscDeployPreHWD", "gatewayTableDeploy", "sfaDeploy", "ecuActivate", "ecuPoll",
    "ecuMirrorDeploy", "smacTransferStart", "smacTransferStatus",
)
BTLD, SWFL, CAFD = ("BTLD", "00002418", 61), ("SWFL", "00002419", 61), ("CAFD", "000017be", 62)
VIN_OTHER = "WBXHT3304PCH54321"


def _part(part: tuple[str, str, int], tag: str) -> str:
    cls, sid, main = part
    return (
        f"<{tag}><processClass>{cls}</processClass><id>{sid}</id><mainVersion>{main:03d}</mainVersion>"
        f"<subVersion>010</subVersion><patchVersion>112</patchVersion></{tag}>"
    )


def _ecu(address: str, *parts: tuple[str, str, int]) -> str:
    return (
        f'<ecu baseVariant="ECU_{address}"><diagnosticAddress physicalOffset="{int(address, 16)}"/>'
        f"<standardSVK>{''.join(_part(p, 'standardSGBMID') for p in parts)}</standardSVK></ecu>"
    )


def _svt(path: Path, *ecus: str, vin: str = "") -> Path:
    vin_el = f"<vin>{vin}</vin>" if vin else ""
    path.write_text(f'<?xml version="1.0" encoding="UTF-8"?><svt>{vin_el}{"".join(ecus)}</svt>', encoding="utf-8")
    return path


def _ta(category: str, body: str, ta: str = "") -> str:
    ta = ta or f"{category}TA"
    return f'<{category} status="Executable"><{ta} status="Executable">{body}</{ta}></{category}>'


def _tal(path: Path, *lines: tuple[str, str]) -> Path:
    body = "".join(f'<talLine baseVariant="E" diagAddress="{a}" status="Executable">{b}</talLine>' for a, b in lines)
    path.write_text(f'<?xml version="1.0" encoding="UTF-8"?><tal status="Executable">{body}</tal>', encoding="utf-8")
    return path


def test_every_psdz_category_is_known():
    assert [c for c in PSDZ_TAL_CATEGORIES if c.lower() not in _TAL_CATEGORY_CANON] == []


def test_bootloader_only_tal_is_empty_without_bl_update(tmp_path):
    tal = _tal(tmp_path / "TAL.xml", ("40", _ta("blFlash", _part(BTLD, "sgbmid"))))
    _, err = validate_tal_xml_content(tal, allowed_categories=frozenset({"swDeploy", "cdDeploy"}))
    assert err is not None and err["error_code"] == "ERR_EMPTY_TAL_SCOPE", err
    summary, err = validate_tal_xml_content(tal, allowed_categories=frozenset({"blUpdate", "swDeploy"}))
    assert err is None, err
    assert summary["per_ecu_actions"]["0x40"]


@pytest.mark.parametrize(("raw", "address", "line"), [
    ("0x40", "40", "40"), (0x78000B, "78000b", "78"), ("78000B", "78000b", "78"), ("0x010000", "010000", "01"),
    ("1FF", "", ""), ("0x00FFFF", "", ""), ("1000000", "", ""), (None, "", ""), (True, "", ""),
])
def test_diag_address_range_is_the_one_psdz_accepts(raw, address, line):
    assert normalize_diag_address(raw) == address
    assert normalize_tal_diag_address(raw) == line


def test_svt_with_smart_actuator_is_readable_and_follows_its_master(tmp_path):
    svt = _svt(tmp_path / "SVT.xml", _ecu("40", BTLD), _ecu("78", BTLD), _ecu("78000B", SWFL))
    ecus, err = parse_svt_all_ecus(svt)
    assert err is None, err
    assert set(ecus) == {"40", "78", "78000b"}
    actuator = next(e for e in describe_svt_xml(svt)["ecus"] if e.get("smart_actuator_master_hex"))
    assert actuator["smart_actuator_master_hex"] == "0x78"

    for kwargs, expected in (({"remove_ecus_hex": ["78"]}, {"40"}), ({"keep_ecus_hex": ["0x78"]}, {"78", "78000b"})):
        out = tmp_path / f"{next(iter(kwargs))}.xml"
        res = edit_svt_xml(svt, out, **kwargs)
        assert res["ok"] is True, res
        assert set(parse_svt_all_ecus(out)[0]) == expected


def test_svt_with_impossible_address_is_still_refused(tmp_path):
    _, err = parse_svt_all_ecus(_svt(tmp_path / "SVT.xml", _ecu("40", BTLD), _ecu("1FF", BTLD)))
    assert err is not None


def _bind(tal: Path, svt: Path, **kw: Any) -> tuple[dict[str, Any], dict[str, Any] | None]:
    return validate_tal_xml_content(tal, svt_soll_path=svt, **kw)


def test_tal_matching_its_svt_soll_is_accepted_without_vin(tmp_path):
    svt = _svt(tmp_path / "SVT.xml", _ecu("40", BTLD, SWFL, CAFD), _ecu("78", BTLD), _ecu("78000B", SWFL))
    updater = ("SWFL", "0000aaaa", 1)
    tal = _tal(
        tmp_path / "TAL.xml",
        ("40", _ta("blFlash", _part(updater, "sgbmid") + _part(BTLD, "containedBootloader"))
         + _ta("swDeploy", _part(SWFL, "sgbmid")) + _ta("cdDeploy", _part(CAFD, "sgbmid"))
         + _ta("swDeploy", _part(("SWFL", "0000dead", 1), "sgbmid"), ta="swDeleteTA")),
        ("78", _ta("swDeploy", _part(SWFL, "sgbmid"))),
    )
    summary, err = _bind(tal, svt)
    assert err is None, err
    assert summary["svt_soll_binding"]["parts_checked"] == 4


@pytest.mark.parametrize(("category", "part"), [
    ("swDeploy", ("SWFL", "00009999", 61)), ("swDeploy", ("SWFL", "00002419", 60)),
    ("cdDeploy", ("CAFD", "000017be", 61)), ("blFlash", ("BTLD", "00002418", 60)),
])
def test_tal_from_another_calculation_is_refused(tmp_path, category, part):
    svt = _svt(tmp_path / "SVT.xml", _ecu("40", BTLD, SWFL, CAFD), _ecu("63", SWFL, part))
    tal = _tal(tmp_path / "TAL.xml", ("40", _ta(category, _part(part, "sgbmid"))))
    _, err = _bind(tal, svt)
    assert err is not None and err["error_code"] == "ERR_TAL_SVT_MISMATCH", err
    assert err["parts_not_in_svt_soll"][0].startswith("0x40 ")


def test_writes_outside_the_scope_are_not_compared(tmp_path):
    svt = _svt(tmp_path / "SVT.xml", _ecu("40", SWFL), _ecu("12", SWFL))
    tal = _tal(
        tmp_path / "TAL.xml",
        ("40", _ta("swDeploy", _part(SWFL, "sgbmid"))), ("12", _ta("swDeploy", _part(("SWFL", "00009999", 1), "sgbmid"))),
    )
    assert _bind(tal, svt, exclude_ecus_hex=["12"])[1] is None
    assert _bind(tal, svt)[1]["error_code"] == "ERR_TAL_SVT_MISMATCH"


@pytest.fixture
def calculate(cfg: BridgeConfig, tmp_path, monkeypatch):
    cfg.paths.data_dir = tmp_path / "data"
    cfg.paths.data_dir.mkdir(parents=True, exist_ok=True)
    orch = ExecutionOrchestrator(cfg)
    fn = create_server(orchestrator=orch)._tool_manager._tools["esys_svt_tal_calculate"].fn
    sent: list[str] = []
    reply: dict[str, Any] = {"ok": True, "project": "S15A_21_03_520", "vehicle_info": "S15A"}

    def fake_java(cmd: str, _params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        sent.append(cmd)
        return dict(reply)

    monkeypatch.setattr(orch.esys_java, "call", fake_java)
    fa = tmp_path / "FA.xml"
    fa.write_text(f'<faList><standardFA vinLong="{VIN_A}" typeKey="HT33"/></faList>', encoding="utf-8")

    def run(svt: Path) -> dict[str, Any]:
        return json.loads(fn(fa_xml_path=str(fa), svt_ist_xml_path=str(svt), target_selector="S15A_21_03_520", dry_run=False))

    return run, sent, reply


def test_calculation_refuses_fa_and_svt_of_different_cars(calculate, tmp_path):
    run, sent, _ = calculate
    res = run(_svt(tmp_path / "SVT.xml", _ecu("40", BTLD), vin=VIN_OTHER))
    assert res["ok"] is False and sent == [], res
    assert run(tmp_path / "missing.xml")["error_code"] == "ERR_FILE_NOT_FOUND"
    assert run(_svt(tmp_path / "SVT2.xml", _ecu("40", BTLD), vin=VIN_A))["ok"] is True


def test_calculation_warns_when_kis_does_not_recognise_the_car(calculate, tmp_path):
    run, _, reply = calculate
    svt = _svt(tmp_path / "SVT.xml", _ecu("40", BTLD))
    assert "svb_matcher_warning" not in run(svt)
    reply["svb_matcher_ok"] = False
    assert "same car" in run(svt)["svb_matcher_warning"]
