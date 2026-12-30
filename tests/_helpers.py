"""Shared non-fixture test helper functions for bmw-ai-bridge test suite."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.safety import SafetyGate, sha256_file
from bmw_ai_bridge.worker_contract import CONTRACT_MARKER, PROTOCOL_VERSION, TRANSPORTS, WorkerAgreement

# Appended to a stub worker binary, it makes doctor take the stub for a build of the current message contract.
CURRENT_CONTRACT_MARK = CONTRACT_MARKER.encode("utf-8") + CONTRACT_MARKER.encode("utf-16-le")


class _EveryCommand(frozenset):  # type: ignore[type-arg]
    def __contains__(self, _command: object) -> bool:
        return True


def _is_real_worker(proc: object) -> bool:
    argv = getattr(proc, "args", None)
    return isinstance(argv, list) and bool(argv) and Path(str(argv[0])).name.lower() in ("bmwistabridge.exe", "java.exe")


def agree_for_fake_workers(real_negotiate):  # type: ignore[no-untyped-def]
    """Answers the version handshake for the stand-ins of a worker process; a real worker is always asked itself.

    The stand-ins of the older tests answer exactly one scripted command. tests/test_policy_ipc.py covers the handshake with
    stand-ins that do speak it and switches this off.
    """

    def _negotiate(proc, q, *, worker, deadline):  # type: ignore[no-untyped-def]
        if _is_real_worker(proc):
            return real_negotiate(proc, q, worker=worker, deadline=deadline)
        return WorkerAgreement(worker, PROTOCOL_VERSION, _EveryCommand())

    return _negotiate


def psdz_runs_in_fake_workers(real_start):  # type: ignore[no-untyped-def]
    """The same for the PSdZ start before the first live command."""

    def _start(self, proc, q, cmd, **kw):  # type: ignore[no-untyped-def]
        return real_start(self, proc, q, cmd, **kw) if _is_real_worker(proc) else None

    return _start


def with_protocol_version(worker: str, request: dict) -> dict:  # type: ignore[type-arg]
    """Adds the current protocol version to a raw request that a test writes to a real worker by itself."""
    return {**request, TRANSPORTS[worker].protocol_version: PROTOCOL_VERSION}


def _sample_f48_fa_xml(
    path: Path,
    *,
    vin: str = "WBXHT3C30G5E00001",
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


def hide_host_processes(monkeypatch) -> None:
    """Makes latch-clearing tests independent of real java/BmwIstaBridge processes running on this PC."""
    import bmw_ai_bridge.arbiter as arbiter_mod

    for name in ("_has_live_process_by_name", "_has_orphaned_process_by_name", "_has_live_esys_java_process"):
        monkeypatch.setattr(arbiter_mod, name, lambda *_a, **_kw: False)


def write_generated_tal(args: list[str], *, ecu: str = "40", vin: str = "") -> bool:
    """Does what a real `E-Sys -talcalculation` does for a coding plan: writes the TAL named in its config file."""
    if len(args) < 2 or args[0] != "-talcalculation":
        return False
    line = next(ln for ln in Path(args[1]).read_text(encoding="ascii").splitlines() if ln.startswith("GENERATED_TAL = "))
    target = Path(line.split("=", 1)[1].strip())
    target.parent.mkdir(parents=True, exist_ok=True)
    vin_attr = f' vin="{vin}"' if vin else ""
    target.write_text(f'<tal{vin_attr}><talLine diagAddress="{ecu}"><cdDeploy/></talLine></tal>', encoding="utf-8")
    return True
