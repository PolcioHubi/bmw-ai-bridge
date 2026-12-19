"""Shared pytest fixtures and test helpers for bmw-ai-bridge test suite."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from bmw_ai_bridge.config import BridgeConfig, load_config
from bmw_ai_bridge.safety import SafetyGate, sha256_file


@pytest.fixture(scope="function")
def cfg(tmp_path: Path) -> BridgeConfig:
    """Isolated BridgeConfig with data_dir & bus mutex/state redirected to tmp_path so tests NEVER pollute live host state."""
    c = load_config()
    c.paths.data_dir = tmp_path / "bridge_data"
    c.safety.bus_mutex_name = f"Local\\BmwAiBridge_Pytest_{tmp_path.name}"
    c.safety.bus_state_file = str(tmp_path / "bridge_data" / "bus_state.json")
    c.ensure_data_dirs()
    return c


def _sample_f48_fa_xml(
    path: Path,
    *,
    vin: str = "WBXHT3C30G5E48324",
    type_key: str = "HT33",
    time_criteria: str = "0316",
) -> Path:
    path.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<faList xmlns:ns2="http://bmw.com/2005/psdz.data.fa">\n'
        '  <id>1</id>\n'
        '  <ns2:fa>\n'
        f'    <ns2:header createdBy="test" vinLong="{vin}"/>\n'
        f'    <ns2:standardFA colourCode="0668" faVersion="3" fabricCode="LCSW" series="F048" timeCriteria="{time_criteria}" typeKey="{type_key}">\n'
        '      <ns2:eCodes><ns2:eCode>B080</ns2:eCode></ns2:eCodes>\n'
        '      <ns2:saCodes><ns2:saCode>249</ns2:saCode><ns2:saCode>5A4</ns2:saCode><ns2:saCode>645</ns2:saCode><ns2:saCode>853</ns2:saCode></ns2:saCodes>\n'
        '    </ns2:standardFA>\n'
        '  </ns2:fa>\n'
        '</faList>\n',
        encoding="utf-8",
    )
    return path


def _create_verified_backup(cfg: BridgeConfig, vin: str) -> Path:
    bdir = cfg.paths.backups_dir / vin / "20261127_120000"
    bdir.mkdir(parents=True, exist_ok=True)
    fa_file = _sample_f48_fa_xml(bdir / "FA.xml", vin=vin)
    svt_file = bdir / "SVT_ist.xml"
    svt_file.write_text(
        '<?xml version="1.0" encoding="UTF-8"?><svt><ecu><diagnosticAddress physicalOffsetAsHex="40"/></ecu></svt>',
        encoding="utf-8",
    )
    ncd_dir = bdir / "ncds"
    ncd_dir.mkdir(parents=True, exist_ok=True)
    ncd_file = ncd_dir / "0x40_cafd_000017be.ncd"
    ncd_file.write_text("S00A0000000017BE550A1CBB\nS804000000FB\n", encoding="utf-8")
    manifest = {
        "ok": True,
        "vin": vin,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "files": {
            "fa_xml": str(fa_file),
            "svt_ist_xml": str(svt_file),
            "ncd_0x40_cafd_000017be": str(ncd_file),
        },
        "sha256": {
            "fa_xml": sha256_file(fa_file),
            "svt_ist_xml": sha256_file(svt_file),
            "ncd_0x40_cafd_000017be": sha256_file(ncd_file),
        },
        "ncd_count": 1,
    }
    SafetyGate(cfg).sign_backup_manifest(manifest)
    (bdir / "golden_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return bdir
