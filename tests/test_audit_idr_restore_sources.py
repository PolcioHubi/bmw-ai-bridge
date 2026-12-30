"""A TAL may restore individual data only from the backup that was verified for this vehicle."""

from __future__ import annotations

from pathlib import Path

import pytest

from bmw_ai_bridge.server_helpers.idr_restore_sources import check_tal_restore_sources
from bmw_ai_bridge.server_helpers.svt_fa import _walk_idr_backup_dir

VIN = "WBA00000000000000"
OTHER_VIN = "WBA11111111111111"


def _backup(root: Path, vin: str = VIN, saved: str = "ecu78.bin", record: str = "0A0B0C") -> Path:
    """Writes the file layout of PSdZ `ApplicationBackupData.getAsXML()`: decimal ECU address, relative data file."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "ecu78.bin").write_bytes(b"\x01\x02")
    bak = root / "IDBackup.bak"
    bak.write_text(
        f'<ApplicationBackupData xmlns="http://bmw.com/2005/psdz.data.idbackup" VIN="{vin}">'
        '<applicationData><ecuID baseVariantName="IHKA" diagnosticAddress="120"/>'
        f'<memoryObjects memoryObjectIdentifier="0001" memorySize="2" savedToFile="{saved}"/></applicationData>'
        '<applicationData><ecuID baseVariantName="KOMBI" diagnosticAddress="96"/>'
        f'<dataRecord dataIdentifier="F190">{record}</dataRecord></applicationData>'
        "</ApplicationBackupData>",
        encoding="utf-8",
    )
    return bak


def _tal(tmp_path: Path, steps: str) -> Path:
    tal = tmp_path / "tal.xml"
    tal.write_text(f'<tal xmlns="http://bmw.com/2005/psdz.data.tal">{steps}</tal>', encoding="utf-8")
    return tal


def _file_step(source: object, addr: str = "0x78", status: str = "Executable") -> str:
    src = f' loadFromFile="{source}"' if source is not None else ""
    return (
        f'<talLine diagAddress="{addr}" baseVariant="IHKA"><idRestore status="{status}">'
        f'<idRestoreTA status="{status}" memoryObjectIdentifier="" memorySize="0"{src}/></idRestore></talLine>'
    )


def _light_step(record: str) -> str:
    return (
        '<talLine diagAddress="0x60" baseVariant="KOMBI"><idRestore status="Executable"><idRestoreLightTA status="Executable">'
        f'<dataRecord dataIdentifier="F190">{record}</dataRecord></idRestoreLightTA></idRestore></talLine>'
    )


def _code(tal: Path, bdir: Path, **kw) -> str:
    sources, err = check_tal_restore_sources(tal, bdir, VIN, **kw)
    assert (err is None) or (err["blocked_by_safety"] is True and sources == [])
    return "ok" if err is None else err["error_code"]


def test_sources_from_the_verified_backup_are_listed(tmp_path: Path) -> None:
    bak = _backup(tmp_path / "idr")
    sources, err = check_tal_restore_sources(_tal(tmp_path, _file_step(bak) + _light_step("0a0b0c")), tmp_path / "idr", VIN)
    assert err is None
    assert [(s["ecu_hex"], s["kind"]) for s in sources] == [("0x78", "file"), ("0x60", "embedded")]


def test_other_backup_is_refused_even_when_the_parameter_backup_is_valid(tmp_path: Path) -> None:
    _backup(tmp_path / "idr")
    foreign = _backup(tmp_path / "other", vin=OTHER_VIN)
    assert _code(_tal(tmp_path, _file_step(foreign)), tmp_path / "idr") == "ERR_IDR_SOURCE_UNVERIFIED"
    assert _code(_tal(tmp_path, _file_step(tmp_path / "idr" / ".." / "other" / "IDBackup.bak")), tmp_path / "idr") == "ERR_IDR_SOURCE_UNVERIFIED"
    assert _code(_tal(tmp_path, _file_step("IDBackup.bak")), tmp_path / "idr") == "ERR_IDR_SOURCE_UNVERIFIED"


def test_backup_file_of_another_vehicle_is_refused(tmp_path: Path) -> None:
    bak = _backup(tmp_path / "idr", vin=OTHER_VIN)
    assert _code(_tal(tmp_path, _file_step(bak)), tmp_path / "idr") == "ERR_VIN_MISMATCH"
    assert _code(_tal(tmp_path, _light_step("0A0B0C")), tmp_path / "idr") == "ERR_VIN_MISMATCH"


@pytest.mark.parametrize("saved", ["../other/ecu78.bin", "missing.bin"])
def test_data_file_named_by_the_backup_must_be_inside_it(tmp_path: Path, saved: str) -> None:
    _backup(tmp_path / "other")
    bak = _backup(tmp_path / "idr", saved=saved)
    assert _code(_tal(tmp_path, _file_step(bak)), tmp_path / "idr") == "ERR_IDR_SOURCE_UNVERIFIED"


def test_embedded_data_must_equal_the_backup(tmp_path: Path) -> None:
    _backup(tmp_path / "idr")
    assert _code(_tal(tmp_path, _light_step("0A0B0D")), tmp_path / "idr") == "ERR_IDR_SOURCE_UNVERIFIED"


def test_ecu_missing_from_the_backup_is_refused(tmp_path: Path) -> None:
    bak = _backup(tmp_path / "idr")
    assert _code(_tal(tmp_path, _file_step(bak, addr="0x40")), tmp_path / "idr") == "ERR_IDR_SOURCE_UNVERIFIED"


def test_step_without_source_is_refused_only_when_it_would_run(tmp_path: Path) -> None:
    _backup(tmp_path / "idr")
    assert _code(_tal(tmp_path, _file_step(None)), tmp_path / "idr") == "ERR_IDR_SOURCE_MISSING"
    assert _code(_tal(tmp_path, _file_step(None, status="Inactive")), tmp_path / "idr") == "ok"
    foreign = _backup(tmp_path / "other")
    assert _code(_tal(tmp_path, _file_step(foreign, status="Inactive")), tmp_path / "idr") == "ERR_IDR_SOURCE_UNVERIFIED"


def test_only_ecus_in_scope_are_checked(tmp_path: Path) -> None:
    _backup(tmp_path / "idr")
    tal = _tal(tmp_path, _file_step(_backup(tmp_path / "other")))
    assert _code(tal, tmp_path / "idr", exclude_ecus_hex=["78"]) == "ok"
    assert _code(tal, tmp_path / "idr", include_ecus_hex=["0x60"]) == "ok"
    assert _code(tal, tmp_path / "idr", include_ecus_hex=["0x78"]) == "ERR_IDR_SOURCE_UNVERIFIED"


def test_walker_reads_the_vin_inside_the_backup_file(tmp_path: Path) -> None:
    _backup(tmp_path / "idr", vin=OTHER_VIN)
    _, vins, err = _walk_idr_backup_dir(tmp_path / "idr")
    assert err is None
    assert vins == {OTHER_VIN}


@pytest.mark.parametrize("name", ["ecu78.bin", "sub"])
def test_unreadable_entry_is_a_refusal_not_a_crash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    _backup(tmp_path / "idr")
    (tmp_path / "idr" / "sub").mkdir()
    real = Path.is_symlink

    def deny(self: Path) -> bool:
        if self.name == name:
            raise PermissionError("denied")
        return real(self)

    monkeypatch.setattr(Path, "is_symlink", deny)
    _, _, err = _walk_idr_backup_dir(tmp_path / "idr", resolved_bdir=(tmp_path / "idr").resolve())
    assert err is not None and err["error_code"] == "ERR_IDR_SCAN_FAILED"
