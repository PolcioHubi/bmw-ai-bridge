"""Second audit, zone `tal`: VCM sections, TAL scope, SVT namespaces and process classes, IDR limits, backup choice and list."""

from __future__ import annotations

import errno
import json
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.bmw_dictionaries import edit_svt_xml
from bmw_ai_bridge.clients.ista_kb.svg import sanitize_svg_xml
from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator, snapshots
from bmw_ai_bridge.safety import SafetyGate
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.server_helpers import svt_fa
from bmw_ai_bridge.server_helpers.coding_validation import extract_tal_allowed_categories, validate_tal_xml_content
from bmw_ai_bridge.server_helpers.idr_readiness import check_idr_restore_readiness
from bmw_ai_bridge.server_helpers.svt_fa import _collect_idr_backup_files, _publish_idr_manifest_atomic, _tal_has_id_backup_step
from bmw_ai_bridge.server_helpers.tal_lines import parse_tal_lines
from bmw_ai_bridge.tools.esys_coding_flash_tools import _finalize_tal_idr_backup
from bmw_ai_bridge.tools.esys_vcm_tal_tools import _VCM_BATCH_READ_TARGETS
from bmw_ai_bridge.xml_namespaces import ET_NAMESPACE_LOCK, scan_xml_ns_and_qnames, scoped_namespace_prefixes
from tests.test_audit2_f3_backups import VIN_TEST, _create_signed_backup
from tests.test_audit_idr_restore_plan import _call as _idr_call
from tests.test_wave1_idr_backup import IP_A, VIN_A, _make_idr_env

EXEC = 'status="Executable"'
CDDEPLOY = f"<cdDeploy {EXEC}><cdDeployTA {EXEC}/></cdDeploy>"
SWDEPLOY = f"<swDeploy {EXEC}><swDeployTA {EXEC}/></swDeploy>"


@pytest.fixture
def env(cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    orch, tools, files = _make_idr_env(
        cfg, tmp_path, monkeypatch, tal_xml_body=f'<tal><talLine diagAddress="40" {EXEC}><idBackup {EXEC}/></talLine></tal>'
    )
    yield orch, tools, files
    orch.close()


# --- C01: a live VCM read must return the section it was asked for ---------------------------------------------------

VCM_FULL: dict[str, Any] = {
    "ok": True, "read_only": True, "vin": VIN_A,
    "istep_triple": {"shipment": "F056-18-03-520", "last": "F056-20-07-540", "current": "F056-24-03-530"},
    "fa": {"vin": VIN_A, "series": "F048"},
    "vcm_svt_ecus": [{"diag_hex": "0x40"}],
    "ecu_svt_ecus": [{"diag_hex": "0x40"}],
    "vpc": {"supported": True, "vpc_version": 3, "vpc_crc_hex": "A1B2"},
}


def _read_vcm(env: Any, monkeypatch: pytest.MonkeyPatch, reply: dict[str, Any], target: str, **kw: Any) -> dict[str, Any]:
    orch, tools, _files = env
    monkeypatch.setattr(orch.esys_java, "call", lambda cmd, p=None, **_kw: json.loads(json.dumps(reply)))
    return json.loads(tools["esys_read_vcm"].fn(vcm_target=target, vin=VIN_A, enet_ip=IP_A, dry_run=False, **kw))


@pytest.mark.parametrize("target", ["FA", "SVT", "ISTUFEN", "VPC", "VCP"])
def test_c01_vin_alone_is_not_the_requested_section(env, monkeypatch, target):
    only_vin = {"ok": True, "vin": VIN_A, "fa_error": "timeout ECU 0x10", "vcm_svt_failures": [{"ecu": "0x10"}]}
    res = _read_vcm(env, monkeypatch, only_vin, target)
    assert res["ok"] is False and res["error_code"] == "ERR_VCM_SECTION_MISSING", res
    assert res["vin"] == VIN_A and res["partial"] is True, "what did arrive stays in the reply"
    if target == "FA":
        assert "timeout ECU 0x10" in res["error"]


@pytest.mark.parametrize("target", ["FA", "SVT", "ISTUFEN", "VPC", "VIN"])
def test_c01_requested_section_is_named_with_its_source(env, monkeypatch, target):
    res = _read_vcm(env, monkeypatch, VCM_FULL, target)
    assert res["ok"] is True, res
    assert res["requested_section"]["present"] is True and res["requested_section"]["sources"]


def test_c01_svt_source_and_incomplete_istep_triple(env, monkeypatch):
    vcm_only = {k: v for k, v in VCM_FULL.items() if k != "ecu_svt_ecus"} | {"ecu_svt_error": "no answer"}
    assert _read_vcm(env, monkeypatch, vcm_only, "SVT")["requested_section"]["sources"] == ["vcm_master"]
    res = _read_vcm(env, monkeypatch, VCM_FULL | {"istep_triple": {"shipment": "F056-18-03-520", "last": None, "current": ""}}, "ISTUFEN")
    assert res["ok"] is False and "last, current" in res["error"]


def test_c01_worker_failure_is_passed_on_unchanged(env, monkeypatch):
    res = _read_vcm(env, monkeypatch, {"ok": False, "error_code": "ERR_CONNECT", "error": "no gateway"}, "FA")
    assert res["error_code"] == "ERR_CONNECT" and "requested_section" not in res


@pytest.mark.parametrize(("mode", "target"), [
    ("java_psdz", "BACKUP_FA"), ("psdz_live", "BACKUP_FA"), ("java_psdz", "ISTUFFEN"), ("batch", "DISCOVER"), ("batch", "FAA"),
])
def test_c01_wrong_target_opens_nothing(env, monkeypatch, cfg, mode, target):
    orch, _tools, _files = env
    monkeypatch.setattr(orch.esys_cli, "run_batch", lambda *a, **k: pytest.fail("must not run"))
    before = sorted(cfg.paths.exports_dir.glob("*")) if cfg.paths.exports_dir.exists() else []
    monkeypatch.setattr(orch, "execute_readonly", lambda **k: pytest.fail("must not open a session"))
    res = _read_vcm(env, monkeypatch, VCM_FULL, target, mode=mode)
    assert res["error_code"] == "ERR_INVALID_INPUT", res
    if mode == "batch":
        listed = res["error"].split("Valid: ")[1].split(".")[0].split(", ")
        assert "DISCOVER" not in listed and set(_VCM_BATCH_READ_TARGETS) <= set(listed)
    assert (sorted(cfg.paths.exports_dir.glob("*")) if cfg.paths.exports_dir.exists() else []) == before


def test_c01_every_listed_batch_target_has_its_own_command(env, monkeypatch):
    orch, tools, _files = env
    sent: dict[str, tuple[str, ...]] = {}
    for target in _VCM_BATCH_READ_TARGETS:
        monkeypatch.setattr(
            orch.esys_cli, "run_batch", lambda args, _t=target, **k: sent.update({_t: tuple(args)}) or {"ok": True, "exit_code": 0}
        )
        assert json.loads(tools["esys_read_vcm"].fn(vcm_target=target, mode="batch", vin=VIN_A, enet_ip=IP_A))["ok"] is True
    assert sent["BACKUP_FA"][:2] == ("-readVcmBackup", "FA") and sent["FA"][0] == "-readfa"
    assert sent["BACKUP_VERSIONS"][0] == "-readVcmVersionsinfoBackup"


# --- C02: every active TAL action needs one certain ECU ---------------------------------------------------------------


def _tal(tmp_path: Path, *lines: str, extra: str = "") -> Path:
    path = tmp_path / "TAL.xml"
    path.write_text(f'<tal schemaVersion="25.10.00">{"".join(lines)}{extra}</tal>', encoding="utf-8")
    return path


def _line(addr_attrs: str, body: str = CDDEPLOY, status: str = "Executable") -> str:
    return f'<talLine baseVariant="E" {addr_attrs} status="{status}">{body}</talLine>'


FILTERS: list[dict[str, Any]] = [{}, {"exclude_ecus_hex": ["0x12"]}, {"include_ecus_hex": ["0x40"]}]


@pytest.mark.parametrize("filters", FILTERS)
@pytest.mark.parametrize("attrs", ["", 'diagAddress=""', 'diagAddress="GG"', 'diagAddress="1FF"', 'diagAddress="40" diagAddr="12"'])
def test_c02_active_line_without_one_address_is_refused(tmp_path, attrs, filters):
    tal = _tal(tmp_path, _line('diagAddress="40"'), _line(attrs))
    _summary, err = validate_tal_xml_content(tal, **filters)
    assert err is not None and err["error_code"] == "ERR_TAL_ADDRESS_UNRESOLVED", err
    assert len(err["unresolved_tal_lines"]) == 1


@pytest.mark.parametrize("attrs", ['diagAddress="40"', 'diagAddress="40" diagAddr="0x40"', 'diagAddress="78000B"'])
def test_c02_one_consistent_address_passes(tmp_path, attrs):
    summary, err = validate_tal_xml_content(_tal(tmp_path, _line(attrs)))
    assert err is None, err
    assert len(summary["effective_ecus_hex"]) == summary["effective_tal_lines"] == 1


def test_c02_inactive_line_without_address_and_excluded_ecu_do_not_block(tmp_path):
    tal = _tal(tmp_path, _line('diagAddress="40"'), _line('diagAddress="12"'), _line("", status="NotExecutable", body="<cdDeploy/>"))
    summary, err = validate_tal_xml_content(tal, exclude_ecus_hex=["0x12"])
    assert err is None, err
    assert summary["effective_ecus_hex"] == ["0x40"]


def test_c02_global_steps_are_listed_apart_and_accepted(tmp_path):
    # tal.xsd: steps for the whole car are TechnicalTALExecutionAction elements next to the lines.
    glob = (
        f'<TechnicalTALExecutionAction name="VehicleFinalization" {EXEC}><affectedEcus>'
        '<ecuID baseVariantName="BDC" diagnosticAddress="64"/></affectedEcus></TechnicalTALExecutionAction>'
        '<TechnicalTALExecutionAction name="Done" status="Finished"/>'
    )
    summary, err = validate_tal_xml_content(_tal(tmp_path, _line('diagAddress="40"'), extra=glob))
    assert err is None, err
    assert summary["global_actions"] == ["VehicleFinalization"] and summary["effective_ecus_hex"] == ["0x40"]


@pytest.mark.parametrize("mode", ["restore_offline", "backup_live", "restore_live"])
def test_c02_idr_refuses_the_same_line_instead_of_skipping_it(env, monkeypatch, cfg, tmp_path, mode):
    orch, tools, _files = env
    monkeypatch.setattr(orch.esys_java, "call", lambda *a, **k: pytest.fail("must not reach PSdZ"))
    tal = _tal(tmp_path, _line('diagAddress="40"', f"<idBackup {EXEC}/>"), _line('diagAddress="ZZ"', f"<idBackup {EXEC}/>"))
    res = _idr_call(tools, mode, tal, cfg.paths.backups_dir / VIN_A / "idr_new", dry_run=True)
    assert res["ok"] is False and res["error_code"] == "ERR_TAL_ADDRESS_UNRESOLVED", res


# --- C03: switched-off TAL actions are not active ---------------------------------------------------------------------


def _parsed(xml: str) -> Any:
    return parse_tal_lines(ET.fromstring(f"<tal>{xml}</tal>"))[0]


@pytest.mark.parametrize(("body", "attrs", "active"), [
    ('<cdDeploy status="NotExecutable"/>', 'category="cdDeploy"', ()),
    ('<cdDeploy status="excluded"><cdDeployTA/></cdDeploy>', "", ()),
    (f'<cdDeploy {EXEC}><cdDeployTA status="NotExecutable"/></cdDeploy>', "", ()),
    (f'<cdDeploy {EXEC}><cdDeployTA status="NotExecutable"/><cdDeployTA {EXEC}/></cdDeploy>', "", ("cdDeploy",)),
    (f'<cdDeploy status="NotExecutable"/>{CDDEPLOY}', "", ("cdDeploy",)),
    (f'<cdDeploy status="NotExecutable"/>{SWDEPLOY}', 'category="cdDeploy swDeploy"', ("swDeploy",)),
    (f'<swDeploy {EXEC}><swDeleteTA status="NotExecutable"/></swDeploy>', "", ()),
    (f'{SWDEPLOY}<previousRun no="1" status="Finished"><cdDeployTA {EXEC}/></previousRun>', "", ("swDeploy",)),
    ("", 'category="cdDeploy"', ("cdDeploy",)),
    (CDDEPLOY, "", ("cdDeploy",)),
])
def test_c03_active_categories(body, attrs, active):
    line = _parsed(_line(f'diagAddress="40" {attrs}', body))
    assert line.active_categories == active and line.has_explicit_categories is True


def test_c03_running_step_below_a_disabled_parent_needs_an_answer_first(tmp_path):
    # PSdZ looks at the transaction (ExecutionStatuses.doesSomething), so it may run although its parent is NotExecutable.
    mixed = f'<cdDeploy status="NotExecutable"><cdDeployTA {EXEC}/></cdDeploy>'
    tal = _tal(tmp_path, _line('diagAddress="40"', mixed), _line('diagAddress="60"', SWDEPLOY))
    _s, err = validate_tal_xml_content(tal)
    assert err is not None and err["error_code"] == "ERR_TAL_STATUS_CONFLICT", err
    assert err["conflicting_tal_actions"] == ["0x40 cdDeploy"]
    for filters in ({"exclude_ecus_hex": ["40"]}, {"include_ecus_hex": ["60"]}, {"allowed_categories": {"swDeploy"}}):
        summary, err = validate_tal_xml_content(tal, **filters)
        assert err is None and summary["effective_ecus_hex"] == ["0x60"], (filters, err)
    off_line = _tal(tmp_path, _line('diagAddress="40"', CDDEPLOY, status="NotExecutable"), _line('diagAddress="60"', SWDEPLOY))
    assert validate_tal_xml_content(off_line)[1]["error_code"] == "ERR_TAL_STATUS_CONFLICT"


def test_c03_idr_need_follows_the_same_rule(tmp_path):
    off = _tal(tmp_path, _line('diagAddress="40" category="idBackup"', '<idBackup status="NotExecutable"/>'))
    assert _tal_has_id_backup_step(off) == (False, [])
    summary, err = validate_tal_xml_content(off, allowed_categories=extract_tal_allowed_categories(allow_id_backup=True))
    assert err is not None and err["error_code"] == "ERR_EMPTY_TAL_SCOPE" and summary["effective_ecus_hex"] == []
    on = _tal(tmp_path, _line('diagAddress="40"', f"<idBackup {EXEC}><idBackupLightTA {EXEC}/></idBackup>"))
    assert _tal_has_id_backup_step(on) == (True, ["0x40"])


# --- C04: prefixes keep their meaning ---------------------------------------------------------------------------------

XSI = "http://www.w3.org/2001/XMLSchema-instance"
SVT_NS = "http://bmw.com/2005/psdz.data.svt"


def _svt_file(path: Path, body: str, root_attrs: str = "") -> Path:
    path.write_text(f'<svt xmlns="{SVT_NS}" xmlns:xsi="{XSI}" {root_attrs}>{body}</svt>', encoding="utf-8")
    return path


def _expanded_types(path: Path) -> set[tuple[str, str]]:
    return {(uri, local) for _tag, _p, local, uri in scan_xml_ns_and_qnames(path)[2]}


def test_c04_locally_redefined_prefix_is_refused_and_nothing_written(tmp_path):
    src = _svt_file(
        tmp_path / "SVT.xml",
        '<ecu xmlns:a="urn:one" diagAddress="0x40" xsi:type="a:Ecu"/><ecu xmlns:a="urn:two" diagAddress="0x60" xsi:type="a:Ecu"/>',
    )
    out = tmp_path / "out.xml"
    with pytest.raises(ValueError, match="redefinition"):
        edit_svt_xml(src, out, remove_ecus_hex=["12"])
    assert not out.exists()


def test_c04_single_prefixes_and_aliases_keep_their_types(tmp_path):
    src = _svt_file(
        tmp_path / "SVT.xml",
        '<ecu diagAddress="0x40" xsi:type="a:Ecu"/><ecu diagAddress="0x60" xsi:type="b:Ecu"/><ecu diagAddress="0x12" xsi:type="Ecu"/>',
        'xmlns:a="urn:one" xmlns:b="urn:one"',
    )
    table = dict(getattr(ET, "_namespace_map"))
    assert edit_svt_xml(src, tmp_path / "out.xml", remove_ecus_hex=["0x99"])["ok"] is True
    assert _expanded_types(tmp_path / "out.xml") == _expanded_types(src) == {("urn:one", "Ecu"), (SVT_NS, "Ecu")}
    assert dict(getattr(ET, "_namespace_map")) == table


def test_c04_all_writers_share_one_lock_and_restore_the_table(tmp_path):
    table = dict(getattr(ET, "_namespace_map"))
    with pytest.raises(RuntimeError), scoped_namespace_prefixes({"urn:x": "p"}):
        raise RuntimeError
    assert "xlink:href" in sanitize_svg_xml(
        '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><a xlink:href="#x"/></svg>'
    )
    assert dict(getattr(ET, "_namespace_map")) == table

    src = _svt_file(tmp_path / "SVT.xml", '<ecu diagAddress="0x40"/>')
    done: list[str] = []
    jobs = [
        lambda: sanitize_svg_xml('<svg xmlns="http://www.w3.org/2000/svg"/>'),
        lambda: edit_svt_xml(src, tmp_path / "out.xml", remove_ecus_hex=["12"]),
    ]
    threads = [threading.Thread(target=lambda j=j: (j(), done.append("x")), daemon=True) for j in jobs]
    with ET_NAMESPACE_LOCK:
        for t in threads:
            t.start()
        for t in threads:
            t.join(0.3)
        assert done == [], "a writer ran while another one held the prefix table"
    for t in threads:
        t.join(10)
    assert len(done) == 2


def test_c04_svt_fa_and_svg_do_not_disturb_each_other(tmp_path):
    src = _svt_file(tmp_path / "SVT.xml", '<ecu diagAddress="0x40" xsi:type="xlink:Ecu"/>', 'xmlns:xlink="urn:bmw:link"')
    want = _expanded_types(src)
    errors: list[BaseException] = []

    def svt(n: int) -> None:
        try:
            for i in range(15):
                out = tmp_path / f"o{n}_{i}.xml"
                edit_svt_xml(src, out, remove_ecus_hex=["12"])
                assert _expanded_types(out) == want
        except BaseException as exc:  # noqa: BLE001 - reported by the main thread
            errors.append(exc)

    def svg() -> None:
        for _ in range(200):
            sanitize_svg_xml('<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"/>')

    threads = [threading.Thread(target=svt, args=(n,)) for n in range(2)] + [threading.Thread(target=svg)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert errors == []


# --- C05: a removed process class is really gone ----------------------------------------------------------------------


def _part(cls: str, tag: str = "partIdentification") -> str:
    return f"<{tag}><processClass>{cls}</processClass><id>000017BE</id></{tag}>"


@pytest.mark.parametrize("entry", [_part("CAFD"), _part("cafd", "sgbmid"), _part("CAFD", "standardSGBMID"), '<cafd id="000017BE"/>'])
@pytest.mark.parametrize("ecu_attrs", ['diagAddress="0x40"', ""])
def test_c05_every_form_is_removed_also_from_an_unnamed_ecu(tmp_path, entry, ecu_attrs):
    src = _svt_file(tmp_path / "SVT.xml", f"<ecu {ecu_attrs}><standardSVK>{entry}{_part('BTLD')}</standardSVK></ecu>")
    res = edit_svt_xml(src, tmp_path / "out.xml", remove_process_classes=["CAFD"])
    text = (tmp_path / "out.xml").read_text(encoding="utf-8")
    assert res["swes_removed_count"] == 1 and "cafd" not in text.lower() and "BTLD" in text


def test_c05_unknown_form_is_refused_without_writing(tmp_path):
    src = _svt_file(tmp_path / "SVT.xml", f'<ecu diagAddress="0x40">{_part("CAFD", "vendorPart")}</ecu>')
    with pytest.raises(ValueError, match="vendorpart"):
        edit_svt_xml(src, tmp_path / "out.xml", remove_process_classes=["CAFD"])
    assert not (tmp_path / "out.xml").exists()
    assert edit_svt_xml(src, tmp_path / "out.xml", remove_process_classes=["BTLD"])["swes_removed_count"] == 0


def test_c05_entries_outside_the_ecus_stay(tmp_path):
    src = _svt_file(tmp_path / "SVT.xml", f'<ecu diagAddress="0x40">{_part("CAFD")}</ecu><history>{_part("CAFD")}</history>')
    edit_svt_xml(src, tmp_path / "out.xml", remove_process_classes=["CAFD"])
    assert (tmp_path / "out.xml").read_text(encoding="utf-8").count("CAFD") == 1


# --- C06 / C07: readiness uses the limits of the later restore --------------------------------------------------------


def _idr_dir(tmp_path: Path, files: dict[str, bytes]) -> Path:
    bdir = tmp_path / "idr"
    for name, data in files.items():
        (bdir / name).parent.mkdir(parents=True, exist_ok=True)
        (bdir / name).write_bytes(data)
    return bdir


def _publish(bdir: Path) -> Path:
    shas, sizes, err = _collect_idr_backup_files(bdir, target_vin=VIN_A)
    assert err is None, err
    return _publish_idr_manifest_atomic(
        bdir, vin=VIN_A, status="completed", source="test", mode="backup_live", files_sha256=shas, file_sizes=sizes
    )


@pytest.mark.parametrize(("slack", "ready"), [(1, True), (0, True), (-1, False)])
def test_c06_manifest_limit_is_measured_in_bytes_on_disk(tmp_path, monkeypatch, slack, ready):
    bdir = _idr_dir(tmp_path, {"żółć_ąęśćń.bin": b"DATA", "a.bin": b"DATA"})
    size = _publish(bdir).stat().st_size
    monkeypatch.setattr(svt_fa, "_IDR_MAX_MANIFEST_BYTES", size + slack)
    report, err = check_idr_restore_readiness(bdir, VIN_A)
    assert report["manifest_bytes"] == size
    assert (err is None) is ready, err
    assert (svt_fa._validate_idr_backup_vin_shared(str(bdir), VIN_A) is None) is ready, "restore and report must agree"
    if not ready:
        assert err["error_code"] == "ERR_IDR_RESTORE_LIMIT" and (bdir / "a.bin").read_bytes() == b"DATA"


@pytest.mark.parametrize(("slack", "ready"), [(1, True), (0, True), (-1, False)])
def test_c06_total_size_limit_includes_the_manifest(tmp_path, monkeypatch, slack, ready):
    bdir = _idr_dir(tmp_path, {"big.bin": b"x" * 5000})
    total = _publish(bdir).stat().st_size + 5000
    monkeypatch.setattr(snapshots, "_MAX_SNAPSHOT_DIR_BYTES", total + slack)
    report, err = check_idr_restore_readiness(bdir, VIN_A)
    assert report["total_bytes"] == total and (err is None) is ready, err
    if ready:
        snapshots.safe_file_sha(str(bdir))
    else:
        assert err["error_code"] == "ERR_IDR_RESTORE_LIMIT"
        with pytest.raises(OSError):
            snapshots.safe_file_sha(str(bdir))


def test_c06_tal_backup_over_the_limit_stays_a_success_with_a_separate_warning(tmp_path, monkeypatch):
    kw: dict[str, Any] = {"exec_ok": True, "tal_has_id_backup": True, "id_backup_ecus": ["0x40"], "target_vin": VIN_A, "tal_xml_path": "t"}
    good = _idr_dir(tmp_path / "good", {"a.bin": b"DATA"})
    res, manifest, _w = _finalize_tal_idr_backup(eff_idr_dir=str(good), **kw)
    assert res["status"] == "completed" and res["idr_backup_ready_for_restore"] is True and manifest

    monkeypatch.setattr(svt_fa, "_IDR_MAX_MANIFEST_BYTES", 100)
    over = _idr_dir(tmp_path / "over", {"a.bin": b"DATA"})
    res, manifest, _w = _finalize_tal_idr_backup(eff_idr_dir=str(over), **kw)
    assert res["idr_backup_created"] is True and res["files"] == ["a.bin"] and Path(str(manifest)).is_file()
    assert res["idr_backup_ready_for_restore"] is False and res["error_code"] == "ERR_IDR_RESTORE_LIMIT"
    assert res["local_idr_error"] is True and res["do_not_rerun_tal"] is True


@pytest.mark.parametrize("limit", [None, 100])
def test_c06_backup_live_keeps_its_result_and_reports_the_limit(env, monkeypatch, cfg, limit):
    orch, tools, files = env

    def fake_java(cmd: str, p: dict[str, Any], **kw: Any) -> dict[str, Any]:
        Path(p["backup_dir"]).mkdir(parents=True, exist_ok=True)
        (Path(p["backup_dir"]) / "ecu_40.bin").write_bytes(b"DATA")
        Path(p["out_tal_file"]).write_text(f'<tal><talLine diagAddress="40" {EXEC}><idBackup {EXEC}/></talLine></tal>', encoding="utf-8")
        return {"ok": True, "mode": p["mode"], "out_tal_file": p["out_tal_file"]}

    monkeypatch.setattr(orch.esys_java, "call", fake_java)
    if limit:
        monkeypatch.setattr(svt_fa, "_IDR_MAX_MANIFEST_BYTES", limit)
    bdir = cfg.paths.backups_dir / VIN_A / "idr_c06"
    dry = _idr_call(tools, "backup_live", files["tal"], bdir, dry_run=True)
    res = _idr_call(tools, "backup_live", files["tal"], bdir, dry_run=False, confirm_plan_hash=dry["plan_hash"])
    assert res["ok"] is True and res["idr_backup_files"] == ["ecu_40.bin"], res
    assert res["idr_backup_ready_for_restore"] is (limit is None)
    if limit:
        assert res["idr_backup_status"] == "not_restorable" and res["idr_restore_error_code"] == "ERR_IDR_RESTORE_LIMIT"
        assert res["do_not_rerun_tal"] is True and (bdir / "ecu_40.bin").is_file()


@pytest.mark.parametrize(("count", "ok"), [(4, True), (5, True), (6, False)])
def test_c07_creation_readiness_and_restore_count_the_same_files(tmp_path, monkeypatch, count, ok):
    monkeypatch.setattr(svt_fa, "_IDR_MAX_SCAN_FILES", 5)
    # A manifest name in a subfolder is data; only the ones directly in the backup folder are left out.
    names = ["sub/golden_manifest.json", *(f"f{i}.bin" for i in range(count - 1))]
    bdir = _idr_dir(tmp_path, {n: b"x" for n in names})
    _shas, _sizes, err = _collect_idr_backup_files(bdir, target_vin=VIN_A)
    assert (err is None) is ok
    if ok:
        _publish(bdir)
        report, not_ready = check_idr_restore_readiness(bdir, VIN_A)
        assert not_ready is None and report["data_files"] == count and "idr_manifest.json" in report["counting"]
    else:
        (bdir / "idr_manifest.json").write_text(json.dumps({"vin": VIN_A, "status": "completed"}), encoding="utf-8")
        assert svt_fa._validate_idr_backup_vin_shared(str(bdir), VIN_A)["error_code"] == "ERR_SAFETY_BLOCKED"


def test_c07_xml_count_uses_the_file_name_only(tmp_path, monkeypatch):
    monkeypatch.setattr(svt_fa, "_IDR_MAX_XML_SCAN", 2)
    bdir = _idr_dir(tmp_path, {"A.XML": b"<a/>", ".xml": b"<a/>"})
    _publish(bdir)
    assert check_idr_restore_readiness(bdir, VIN_A)[0]["xml_files"] == 2
    (bdir / "sub.xml").write_bytes(b"<a/>")
    assert _collect_idr_backup_files(bdir, target_vin=VIN_A)[2]["error_code"] == "ERR_SAFETY_BLOCKED"


# --- C08: an ECU without coding data must not hide the complete backup ------------------------------------------------

CAFD_40, CAFD_60 = [("000017be", 42, 10, 10)], [("00002cd7", 12, 1, 3)]
NCD_40, NCD_60 = ("0x40", "000017be-042_010_010"), ("0x60", "00002cd7-012_001_003")


def _rollback(cfg: BridgeConfig, **kw: Any) -> dict[str, Any]:
    orch = ExecutionOrchestrator(cfg)
    try:
        return json.loads(create_server(orchestrator=orch)._tool_manager._tools["vehicle_backups_manage"].fn(
            action="rollback_plan", vin=VIN_TEST, **kw))
    finally:
        orch.close()


def _two_backups(cfg: BridgeConfig, svt: list[Any]) -> tuple[Path, Path]:
    now = time.time()
    full = _create_signed_backup(cfg, VIN_TEST, "a_full", created_ts=now - 7200, svt_entries=svt, ncds=[NCD_40, NCD_60])
    part = _create_signed_backup(cfg, VIN_TEST, "b_partial", created_ts=now - 600, svt_entries=svt, ncds=[NCD_40])
    return full, part


def test_c08_auto_choice_skips_ecu_without_cafd(cfg):
    full, part = _two_backups(cfg, [("0x40", CAFD_40), ("0x60", CAFD_60), ("0x10", [])])
    res = _rollback(cfg)
    assert res["backup_dir"] == str(full), res.get("warnings")
    assert res["selected_over_newer_incomplete_backup"] == str(part)
    assert res["ncd_covered_ecus"] == ["0x40", "0x60"] and res["missing_ncd_ecus"] == []


def test_c08_only_cafd_less_ecus_keep_the_newest_backup(cfg):
    now = time.time()
    _create_signed_backup(cfg, VIN_TEST, "a_old", created_ts=now - 7200, svt_entries=[("0x40", CAFD_40)], ncds=[NCD_40])
    new = _create_signed_backup(cfg, VIN_TEST, "b_new", created_ts=now - 600, svt_entries=[("0x10", [])])
    assert _rollback(cfg)["backup_dir"] == str(new)


def test_c08_explicit_request_for_such_an_ecu_stays_blocked(cfg):
    _two_backups(cfg, [("0x40", CAFD_40), ("0x60", CAFD_60), ("0x10", [])])
    res = _rollback(cfg, target_ecus_hex=["0x10"])
    assert res["ready_for_execution"] is False and "verify_svt_ecu_0x10" in res["blocked_steps"]


def test_c08_ambiguous_svt_stays_blocked(cfg):
    # The same address twice: the CAFDs of 0x40 cannot be told, so nothing is skipped and no other backup is preferred.
    _full, part = _two_backups(cfg, [("0x40", CAFD_40), ("0x40", CAFD_60), ("0x10", [])])
    res = _rollback(cfg)
    assert res["backup_dir"] == str(part) and res["ready_for_execution"] is False and res["svt_parse_errors_by_ecu"]


# --- C10: the backup list says what it could not read -----------------------------------------------------------------


def _list_both(cfg: BridgeConfig) -> tuple[dict[str, Any], dict[str, Any]]:
    orch = ExecutionOrchestrator(cfg)
    try:
        mcp = create_server(orchestrator=orch)
        return (
            json.loads(mcp._tool_manager._tools["vehicle_backups_manage"].fn(vin=VIN_TEST, action="list")),
            json.loads(mcp._resource_manager._templates["bmw://backups/{vin}"].fn(vin=VIN_TEST)),
        )
    finally:
        orch.close()


def _deny(monkeypatch: pytest.MonkeyPatch, method: str, target: Path) -> None:
    real = getattr(Path, method)

    def denied(self: Path, *a: Any, **kw: Any) -> Any:
        if self == target:
            raise PermissionError(errno.EACCES, "Access is denied", str(self))
        return real(self, *a, **kw)

    monkeypatch.setattr(Path, method, denied)


@pytest.mark.parametrize(("method", "name", "stage"), [
    ("stat", "", "directory_entry"),
    ("stat", ".unpublished", "directory_entry"),
    ("stat", "golden_manifest.json", "directory_entry"),
    ("read_bytes", "golden_manifest.json", "manifest_read"),
])
def test_c10_denied_backup_is_shown_and_the_list_is_incomplete(cfg, monkeypatch, method, name, stage):
    now = time.time()
    _create_signed_backup(cfg, VIN_TEST, "good", created_ts=now - 600, svt_entries=[("0x40", CAFD_40)], ncds=[NCD_40])
    locked = _create_signed_backup(cfg, VIN_TEST, "locked", created_ts=now - 300, svt_entries=[("0x40", CAFD_40)], ncds=[NCD_40])
    _deny(monkeypatch, method, locked / name if name else locked)
    for res in _list_both(cfg):
        assert res["ok"] is True and res["complete"] is False and res["status"] == "partial_read", res
        assert [b["name"] for b in res["backups"] if b["ok"]] == ["good"]
        assert res["skipped_count"] == 1 and res["unreadable_backups"] in (["locked"], [str(locked)])
        assert [(e["name"], e["error_kind"], e["stage"]) for e in res["read_errors"]] == [("locked", "access", stage)]
        assert "Corrupt" not in json.dumps(res["backups"])


def test_c10_denied_artifact_makes_the_list_incomplete(cfg, monkeypatch):
    bdir = _create_signed_backup(cfg, VIN_TEST, "good", created_ts=time.time() - 600, svt_entries=[("0x40", CAFD_40)])
    import bmw_ai_bridge.safety.backups as backups

    real = backups.sha256_file
    monkeypatch.setattr(
        backups, "sha256_file", lambda p: (_ for _ in ()).throw(PermissionError("in use")) if p.name == "FA.xml" else real(p)
    )
    res = SafetyGate(cfg).list_backups_with_status(VIN_TEST)
    assert res["complete"] is False and res["read_errors"][0]["stage"] == "artifact_read:fa_xml", (bdir, res)


def test_c10_damaged_manifest_is_a_finding_not_a_read_error(cfg):
    now = time.time()
    _create_signed_backup(cfg, VIN_TEST, "good", created_ts=now - 600, svt_entries=[("0x40", CAFD_40)])
    bad = _create_signed_backup(cfg, VIN_TEST, "bad", created_ts=now - 300, svt_entries=[("0x40", CAFD_40)])
    for content in (b"{broken", b"\xff\xfe\x00"):
        (bad / "golden_manifest.json").write_bytes(content)
        for res in _list_both(cfg):
            assert res["complete"] is True and res["status"] == "ok" and res["skipped_count"] == 0 and res["count"] == 2, res
            assert [b["error_kind"] for b in res["backups"] if not b["ok"]] == ["corrupt_manifest"]


def test_c10_denied_vin_folder_is_not_a_missing_one(cfg, monkeypatch):
    vin_dir = cfg.paths.backups_dir / VIN_TEST
    vin_dir.mkdir(parents=True)
    monkeypatch.setattr("os.path.exists", lambda p, _r=__import__("os").path.exists: False if Path(p) == vin_dir else _r(p))
    _deny(monkeypatch, "stat", vin_dir)
    res = SafetyGate(cfg).list_backups_with_status(VIN_TEST)
    assert res["ok"] is False and res["status"] == "permission_denied" and res["complete"] is False
