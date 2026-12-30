"""Second-audit regressions: FDL function ids, NCD metadata export, CAFD version choice, UNDO pairing, torque rows, setup."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.cheatsheets import CheatsheetCatalog
from bmw_ai_bridge.cheatsheets.patch_targets import patch_ncd_needs_fdl_backend
from bmw_ai_bridge.cheatsheets.validator import (
    detect_and_merge_patch_conflicts,
    patches_from_diff_ncd,
    resolve_patches_against_caf_struct,
    validate_and_enrich_patches_with_caf,
    validate_and_normalize_patch_inputs,
)
from bmw_ai_bridge.cli import main as cli_main
from bmw_ai_bridge.clients.ista_kb.parsers import _extract_torques_from_xml
from bmw_ai_bridge.config import BridgeConfig
from tests.test_wave2_fdl_cheatsheets import (
    _TEST_CAF,
    _make_sample_caf_struct,
    _make_server_with_fake_java,
    _write_fa_xml,
)

REPO = Path(__file__).resolve().parents[1]


def _tool(mcp: Any, name: str) -> Any:
    fn = mcp._tool_manager._tools[name].fn
    return lambda **kw: json.loads(fn(**kw))


def _c23_group(*functions: dict[str, Any]) -> dict[str, Any]:
    """Coding 2/3 group in the shape inspect_caf returns it (function rows carry `id`)."""
    return {
        "did_hex": "HEADUNIT",
        "name": "HEADUNIT",
        "datagroup_class": "CODING23_GROUP",
        "functions": [
            {"index": i, "coding_schema": "coding23", "ncd_data_type": "uint8", "group_id": "HEADUNIT", **fn}
            for i, fn in enumerate(functions)
        ],
    }


def _c23_caf(*functions: dict[str, Any]) -> dict[str, Any]:
    return {"ok": True, "caf_id": _TEST_CAF, "coding_schema": "coding23", "datagroups": [_c23_group(*functions)]}


_FN_A = {"name": "SPEED_LOCK_X_KMH_MIN", "id": "F_101", "start": 4, "end": 4, "mask": 255, "mask_bin": "11111111"}
_FN_B = {"name": "SPEED_LOCK_X_KMH_MAX", "id": "F_102", "start": 5, "end": 5, "mask": 255, "mask_bin": "11111111"}


# --------------------------------------------------------------------------- B06
class TestB06FunctionId:
    @pytest.mark.parametrize("alias", ["function_id", "functionId", "id"])
    def test_aliases_become_one_key(self, alias: str) -> None:
        out, errs = validate_and_normalize_patch_inputs([{"did_hex": "HEADUNIT", alias: " F_101 ", "value_hex": "05"}])
        assert errs == []
        assert out[0]["function_id"] == "F_101"
        assert not {"functionId", "id"} & out[0].keys()

    def test_disagreeing_aliases_are_refused(self) -> None:
        _, errs = validate_and_normalize_patch_inputs([{"did_hex": "HEADUNIT", "function_id": "F_101", "id": "F_102", "value_hex": "05"}])
        assert len(errs) == 1 and "conflicting function id aliases" in errs[0]
        out, errs = validate_and_normalize_patch_inputs([{"did_hex": "HEADUNIT", "function_id": "F_101", "id": "f_101", "value_hex": "05"}])
        assert errs == [] and out[0]["function_id"] == "F_101"

    def test_name_of_a_with_id_of_b_is_refused_and_matching_pair_resolves(self) -> None:
        caf = _c23_caf(_FN_A, _FN_B)
        errs: list[str] = []
        resolve_patches_against_caf_struct(
            [{"did_hex": "HEADUNIT", "function_name": _FN_A["name"], "function_id": "F_102", "value_hex": "05"}], caf, errors=errs
        )
        assert errs and "function_id='F_102'" in errs[0]
        errs = []
        resolve_patches_against_caf_struct([{"did_hex": "HEADUNIT", "start": 4, "function_id": "F_102", "value_hex": "05"}], caf, errors=errs)
        assert errs, "coordinates of A with the id of B"
        for patch in (
            {"did_hex": "HEADUNIT", "function_name": _FN_B["name"], "function_id": "F_102", "value_hex": "05"},
            {"did_hex": "HEADUNIT", "functionId": "f_102", "value_hex": "05"},
        ):
            errs = []
            out = resolve_patches_against_caf_struct([patch], caf, errors=errs)
            assert errs == [] and (out[0]["start"], out[0]["end"]) == (5, 5)

    def test_id_selects_one_of_two_equal_names(self) -> None:
        caf = _c23_caf({**_FN_A, "name": "DUP"}, {**_FN_B, "name": "DUP"})
        errs: list[str] = []
        out = resolve_patches_against_caf_struct(
            [
                {"did_hex": "HEADUNIT", "function_name": "DUP", "value_hex": "05"},
                {"did_hex": "HEADUNIT", "function_name": "DUP", "function_id": "F_102", "value_hex": "05"},
            ],
            caf,
            errors=errs,
        )
        assert errs == []
        assert out[0].get("start") is None, "an ambiguous name is not guessed"
        assert out[1]["start"] == 5

    def test_cheatsheet_validation_checks_the_id(self) -> None:
        by_did = {"HEADUNIT": _c23_group(_FN_A, _FN_B)}
        patch = {"did_hex": "HEADUNIT", "function_name": _FN_A["name"], "value_hex": "05"}
        assert validate_and_enrich_patches_with_caf([{**patch, "id": "F_102"}], by_did)[1]
        good, errs = validate_and_enrich_patches_with_caf([{**patch, "id": "F_101"}], by_did)
        assert errs == [] and good[0]["start"] == 4
        only_id, errs = validate_and_enrich_patches_with_caf([{"did_hex": "HEADUNIT", "id": "F_102", "value_hex": "05"}], by_did)
        assert errs == [] and only_id[0]["start"] == 5
        # A Coding 1 CAF lists no ids, so a requested id cannot be confirmed there
        caf1 = {"0X3000": _make_sample_caf_struct()["datagroups"][1]}
        c1 = {"did_hex": "0x3000", "function_name": "BYTE_FN_DISJOINT", "value_hex": "01"}
        assert validate_and_enrich_patches_with_caf([{**c1, "function_id": "F_9"}], caf1)[1]
        assert validate_and_enrich_patches_with_caf([c1], caf1)[1] == []

    def test_symbolic_conflicts_use_the_canonical_id(self) -> None:
        def merge(a: dict[str, Any], b: dict[str, Any]) -> tuple[int, int]:
            merged, conflicts = detect_and_merge_patch_conflicts([{"did_hex": "HEADUNIT", **a}, {"did_hex": "HEADUNIT", **b}])
            return len(merged), len(conflicts)

        assert merge({"id": "F_1", "value_hex": "01"}, {"functionId": "f_1", "value_hex": "00"})[1] == 1
        assert merge({"id": "F_1", "value_hex": "01"}, {"function_id": "F_1", "value_hex": "01"}) == (1, 0)
        assert merge({"id": "F_1", "function_name": "X", "value_hex": "01"}, {"id": "F_2", "function_name": "X", "value_hex": "00"}) == (2, 0)
        # The id is missing on one side: may be the same function
        assert merge({"id": "F_1", "function_name": "X", "value_hex": "01"}, {"function_name": "X", "value_hex": "00"})[1] == 1
        assert merge({"id": "F_1", "function_name": "X", "value_hex": "01"}, {"function_name": "X", "value_hex": "01"}) == (2, 0)

    @pytest.mark.parametrize(
        ("error", "falls_back"),
        [
            ("UnsupportedOperationException: Coding 2/3 CAF (coding2) byte-block patching is not supported via patch_ncd; use patch_fdl", True),
            ("UnsupportedOperationException: Word-layout CAF (ML_WORD) patching is not supported via byte-indexed patch_ncd; use patch_fdl", True),
            ("UnsupportedOperationException: Coding 2/3 advanced-coding NCD byte-block patching is not supported; use FWL/FDL workflow", True),
            ("IllegalArgumentException: Patch[0] selector contradiction: function_id=F_2 vs CAF id=F_1 (function_name=ML_WORD_CFG)", False),
            ("IllegalArgumentException: Patch[0]: Coding 2/3 mask width must be 1 byte, got 2", False),
        ],
    )
    def test_auto_never_retries_after_a_selector_contradiction(
        self, cfg: BridgeConfig, tmp_path: Path, error: str, falls_back: bool
    ) -> None:
        assert patch_ncd_needs_fdl_backend({"ok": False, "error": error}) is falls_back

        def handler(cmd: str, _p: dict[str, Any]) -> dict[str, Any]:
            if cmd == "inspect_caf":
                return _make_sample_caf_struct()
            return {"ok": False, "error": error} if cmd == "patch_ncd" else {"ok": True, "applied_patches": []}

        mcp, calls = _make_server_with_fake_java(cfg, handler)
        ncd = tmp_path / "base.ncd"
        ncd.write_bytes(b"\x00" * 32)
        res = _tool(mcp, "esys_fdl_patch_ncd")(
            caf_id=_TEST_CAF,
            ncd_file_path=str(ncd),
            patches=[{"did_hex": "0x3000", "start": 5, "end": 5, "mask": "11110000b", "functionId": "F_2", "value_hex": "01"}],
        )
        cmds = [c for c, _ in calls if c.startswith("patch_")]
        assert cmds == (["patch_ncd", "patch_fdl"] if falls_back else ["patch_ncd"])
        assert res["ok"] is falls_back
        sent = next(p for c, p in calls if c == "patch_ncd")["patches"][0]
        assert sent["function_id"] == "F_2" and "functionId" not in sent

    def test_cheatsheet_keeps_the_id(self, cfg: BridgeConfig) -> None:
        cat = CheatsheetCatalog(cfg.paths.cheatsheets_dir)
        saved = cat.save_entry(
            caf_id=_TEST_CAF,
            description="Speed lock",
            patches=[{"did_hex": "HEADUNIT", "coding_schema": "coding23", "function_name": "DUP", "id": "F_102", "value_hex": "05"}],
        )
        entry = cat.get(saved["cheat_id"])
        assert entry is not None and entry.patches[0].to_worker_dict()["function_id"] == "F_102"


# --------------------------------------------------------------------------- B07
def _diff_row(**over: Any) -> dict[str, Any]:
    return {
        "did_hex": "0x3000",
        "datagroup": "3000",
        "datagroup_class": "USER",
        "metadata_block": False,
        "function_name": ".",
        "start": 5,
        "end": 5,
        "mask_bin": "00000011",
        "value_a_hex": "00",
        "value_b_hex": "01",
        **over,
    }


@pytest.mark.parametrize(
    "meta",
    [
        {"metadata_block": True, "metadata_kind": "TL_ID", "datagroup_class": "USER"},
        {"metadata_block": True, "metadata_kind": "SIGNATURE", "datagroup_class": None},
        {"metadata_kind": "SIGNATURE"},
        {"datagroup_class": "SIGNATURE"},
        {"datagroup_class": "TL_ID"},
        {"datagroup_class": "SYSTEM"},
    ],
)
def test_b07_metadata_with_a_neutral_name_never_becomes_a_change(cfg: BridgeConfig, tmp_path: Path, meta: dict[str, Any]) -> None:
    rows = [_diff_row(), _diff_row(did_hex="0x37FD", datagroup="37FD", start=0, end=0, mask_bin="11111111", **meta)]
    apply_p, undo_p, skipped = patches_from_diff_ncd({"ok": True, "diffs": rows}, direction="b_is_target")
    assert [p["did_hex"] for p in apply_p] == ["0x3000"] and [p["did_hex"] for p in undo_p] == ["0x3000"]
    assert any("Skipped protected block 0x37FD (" in s for s in skipped)

    # The other layer: a manual patch against a group with the same neutral name
    dg = {"did_hex": "0x37FD", "name": "37FD", "functions": [{"index": 0, "name": ".", "start": 0, "end": 0, "mask": 255}], **meta}
    patch = {"did_hex": "0x37FD", "start": 0, "end": 0, "value_hex": "01"}
    assert "refusing to target protected" in validate_and_enrich_patches_with_caf([patch], {"0X37FD": dg})[1][0]
    user_dg = {**dg, "datagroup_class": "USER", "metadata_block": False, "metadata_kind": None}
    assert validate_and_enrich_patches_with_caf([patch], {"0X37FD": user_dg})[1] == []

    # End to end: the XML and its UNDO hold only the ordinary change, the reason is in the summary
    mcp, _ = _make_server_with_fake_java(
        cfg, lambda cmd, _p: {"ok": True, "diffs": rows} if cmd == "diff_ncd" else _make_sample_caf_struct()
    )
    for n in ("a.ncd", "b.ncd"):
        (tmp_path / n).write_bytes(b"\x00" * 16)
    res = _tool(mcp, "esys_fdl_patch_ncd")(
        save_cheatsheet=True,
        caf_id=_TEST_CAF,
        cheatsheet_description="One change",
        cheatsheet_file="b07.xml",
        source_before_ncd_path=str(tmp_path / "a.ncd"),
        ncd_file_path=str(tmp_path / "b.ncd"),
    )
    assert res["ok"] is True and res["undo_generated"] is True, res
    assert any("0x37FD" in s for s in res["diff_skipped"])
    assert "37FD" not in (cfg.paths.cheatsheets_dir / "b07.xml").read_text(encoding="utf-8")


# --------------------------------------------------------------------------- B11
def _install_cafds(cfg: BridgeConfig, tmp_path: Path, *versions: str) -> None:
    cfg.paths.psdz_home = tmp_path / "psdz_root"
    caf_dir = cfg.paths.psdzdata_dir / "swe" / "cafd"
    caf_dir.mkdir(parents=True)
    for v in versions:
        (caf_dir / f"cafd_000017be.caf.{v}").write_bytes(b"x")


def _b11_calls(tmp_path: Path) -> dict[str, dict[str, Any]]:
    fa = _write_fa_xml(tmp_path / "fa.xml")
    ncd = tmp_path / "in.ncd"
    ncd.write_bytes(b"\x00" * 16)
    return {
        "generate_ncd": {"fa_xml_path": str(fa)},
        "ncd_to_fdl": {"ncd_file_path": str(ncd)},
        "sign_ncd": {"ncd_file_path": str(ncd)},
        "verify_ncd": {"fa_xml_path": str(fa), "ncd_file_path": str(ncd)},
        "decode_blocks": {"ncd_file_path": str(ncd)},
    }


def _b11_server(cfg: BridgeConfig) -> tuple[Any, list[tuple[str, dict[str, Any]]]]:
    def handler(cmd: str, p: dict[str, Any]) -> dict[str, Any]:
        if p.get("out_ncd_file"):
            Path(p["out_ncd_file"]).write_bytes(b"\x00" * 16)
        return {"ok": True, "out_ncd_file": p.get("out_ncd_file"), "fdl_xml": "<fdl/>" if cmd == "ncd_to_fdl" else None}

    mcp, calls = _make_server_with_fake_java(cfg, handler)
    return _tool(mcp, "esys_cafd_inspect_search"), calls


def test_b11_two_versions_block_creation_and_reads_name_their_choice(cfg: BridgeConfig, tmp_path: Path) -> None:
    _install_cafds(cfg, tmp_path, "062_010_112", "085_010_028")
    inspect, calls = _b11_server(cfg)
    args = _b11_calls(tmp_path)
    for mode in ("generate_ncd", "ncd_to_fdl", "sign_ncd"):
        res = inspect(mode=mode, caf_id="000017BE", **args[mode])
        assert res["ok"] is False and res["error_code"] == "ERR_CAFD_VERSION_AMBIGUOUS", (mode, res)
        assert res["available_versions"] == ["cafd_000017be.caf.062_010_112", "cafd_000017be.caf.085_010_028"]
    assert calls == [] and [p for p in cfg.paths.exports_dir.iterdir() if p.is_file()] == []

    for mode in ("verify_ncd", "decode_blocks"):
        res = inspect(mode=mode, caf_id="000017BE", **args[mode])
        assert res["resolved_caf_id"] == "cafd_000017be.caf.085_010_028", (mode, res)
        assert res["caf_version_basis"] == "highest_installed_version"

    # Explicit older version keeps working and is what the worker gets
    for mode in ("generate_ncd", "ncd_to_fdl", "sign_ncd"):
        assert inspect(mode=mode, caf_id=_TEST_CAF, **args[mode])["ok"] is True, mode
        assert calls[-1][0] == mode and calls[-1][1]["caf"] == _TEST_CAF


def test_b11_one_version_is_used_and_none_is_refused(cfg: BridgeConfig, tmp_path: Path) -> None:
    _install_cafds(cfg, tmp_path, "062_010_112")
    inspect, calls = _b11_server(cfg)
    args = _b11_calls(tmp_path)
    for mode in ("generate_ncd", "ncd_to_fdl", "sign_ncd", "verify_ncd"):
        res = inspect(mode=mode, caf_id="000017BE", **args[mode])
        assert res["ok"] is True and res["resolved_caf_id"] == _TEST_CAF, (mode, res)
        assert res["caf_version_basis"] == "only_installed_version"
    calls.clear()
    res = inspect(mode="generate_ncd", caf_id="0000ABCD", **args["generate_ncd"])
    assert res["error_code"] == "ERR_CAFD_NOT_FOUND" and res["available_versions"] == [] and calls == []


def test_b11_patch_and_diff_cheatsheet_need_one_version(cfg: BridgeConfig, tmp_path: Path) -> None:
    _install_cafds(cfg, tmp_path, "062_010_112", "085_010_028")
    mcp, calls = _make_server_with_fake_java(cfg, lambda _c, _p: {"ok": True, "applied_patches": []})
    patch_ncd = _tool(mcp, "esys_fdl_patch_ncd")
    ncd = tmp_path / "in.ncd"
    ncd.write_bytes(b"\x00" * 16)
    patch = {"did_hex": "0x3000", "start": 5, "end": 5, "mask": "00000011b", "value_hex": "01"}
    assert patch_ncd(caf_id="000017BE", ncd_file_path=str(ncd), patches=[patch])["error_code"] == "ERR_CAFD_VERSION_AMBIGUOUS"
    res = patch_ncd(
        save_cheatsheet=True, validate_with_psdz=False, caf_id="000017BE", cheatsheet_description="From diff",
        cheatsheet_file="b11.xml", source_before_ncd_path=str(ncd), ncd_file_path=str(ncd),
    )
    assert res["error_code"] == "ERR_CAFD_VERSION_AMBIGUOUS"
    assert calls == [] and not (cfg.paths.cheatsheets_dir / "b11.xml").exists()
    # An offline draft with explicit coordinates is still allowed; it stays unversioned
    draft = patch_ncd(
        save_cheatsheet=True, validate_with_psdz=False, caf_id="000017BE", cheatsheet_description="Draft",
        cheatsheet_file="b11.xml", patches=[patch],
    )
    assert draft["ok"] is True and "cafd_version" not in draft["entry"]


# --------------------------------------------------------------------------- B12
_P_OLD = {"did_hex": "0x3000", "start": 5, "end": 5, "mask": "00000011b", "value_hex": "01"}
_P_NEW = {"did_hex": "0x3000", "start": 5, "end": 5, "mask": "11110000b", "value_hex": "02"}


@pytest.fixture
def sheet(cfg: BridgeConfig, tmp_path: Path) -> Any:
    """Saves through the tool with a worker that reports before-values for exactly the patched coordinates."""

    def handler(cmd: str, p: dict[str, Any]) -> dict[str, Any]:
        if cmd == "inspect_caf":
            return _make_sample_caf_struct()
        return {
            "ok": True,
            "applied_patches": [
                {k: q[k] for k in ("did_hex", "start", "end", "mask")} | {"before_hex": "00", "after_hex": q["value_hex"]}
                for q in p.get("patches") or []
            ],
        }

    mcp, calls = _make_server_with_fake_java(cfg, handler)
    tool = _tool(mcp, "esys_fdl_patch_ncd")
    ncd = tmp_path / "base.ncd"
    ncd.write_bytes(b"\x00" * 32)

    class Sheet:
        path = cfg.paths.cheatsheets_dir / "b12.xml"
        catalog = CheatsheetCatalog(cfg.paths.cheatsheets_dir)
        run = staticmethod(tool)
        worker_calls = calls

        @staticmethod
        def save(patch: dict[str, Any], *, undo: bool | None = None, desc: str = "Mirror fold", **kw: Any) -> dict[str, Any]:
            return tool(
                save_cheatsheet=True, caf_id=_TEST_CAF, cheatsheet_description=desc, cheatsheet_file="b12.xml",
                patches=[patch], generate_undo_cheatsheet=undo, ncd_file_path=str(ncd) if undo else "", **kw,
            )

        @staticmethod
        def apply(cheat_id: str) -> dict[str, Any]:
            return tool(caf_id=_TEST_CAF, cheat_id=cheat_id, ncd_file_path=str(ncd), preview_only=True)

        def entry(self, desc: str) -> Any:
            return next(e for e in self.catalog.load_all()[0] if e.description == desc)

    return Sheet()


class TestB12UndoPairing:
    def test_undo_is_stale_after_overwrite_without_a_new_one(self, sheet: Any) -> None:
        first = sheet.save(_P_OLD, undo=True)
        assert first["undo_entry"]["undo_state"] == "current" and "stale_undo_cheat_ids" not in first
        assert sheet.apply(first["undo_cheat_id"])["ok"] is True

        second = sheet.save(_P_NEW, cheatsheet_overwrite=True)
        assert second["ok"] is True and second["stale_undo_cheat_ids"] == [first["undo_cheat_id"]]
        assert "undo_cheat_id" not in second and any("stale" in w for w in second["warnings"])
        listed = {e["description"]: e for e in sheet.run(list_cheatsheets=True)["entries"]}
        assert listed["[UNDO] Mirror fold"]["undo_state"] == "stale" and "undo_state" not in listed["Mirror fold"]

        sheet.worker_calls.clear()
        refused = sheet.apply(first["undo_cheat_id"])
        assert refused["error_code"] == "ERR_STALE_UNDO" and refused["patches"], refused
        assert not any(c.startswith("patch_") for c, _ in sheet.worker_calls)
        assert sheet.apply(second["cheat_id"])["ok"] is True

    def test_same_content_keeps_the_undo_and_new_undo_replaces_the_stale_one(self, sheet: Any) -> None:
        first = sheet.save(_P_OLD, undo=True)
        again = sheet.save(_P_OLD, cheatsheet_overwrite=True)
        assert "stale_undo_cheat_ids" not in again and sheet.entry("[UNDO] Mirror fold").undo_state == "current"
        sheet.save(_P_NEW, cheatsheet_overwrite=True)
        fresh = sheet.save(_P_NEW, undo=True, cheatsheet_overwrite=True)
        assert fresh["undo_entry"]["undo_state"] == "current" and "stale_undo_cheat_ids" not in fresh
        assert sheet.catalog.get(first["undo_cheat_id"]) is None

    def test_entry_without_key_is_marked_but_never_removed(self, sheet: Any) -> None:
        # What an older bridge version left behind: a pair without a key, then only the primary entry is replaced
        sheet.save(_P_OLD, undo=True)
        text = sheet.path.read_text(encoding="utf-8")
        sheet.path.write_text(re.sub(r' undo_of="[^"]*"', "", text), encoding="utf-8")
        assert sheet.entry("[UNDO] Mirror fold").undo_state == "unverified"
        res = sheet.save(_P_NEW, cheatsheet_overwrite=True)
        assert len(res["stale_undo_cheat_ids"]) == 1
        # Coordinates alone expose a pair that was already broken on disk
        text = sheet.path.read_text(encoding="utf-8")
        sheet.path.write_text(re.sub(r' undo_of="[^"]*"', "", text), encoding="utf-8")
        assert sheet.entry("[UNDO] Mirror fold").undo_state == "stale"

    def test_foreign_entry_with_the_undo_name_is_not_overwritten(self, sheet: Any) -> None:
        foreign = {"did_hex": "0x3000", "start": 10, "end": 11, "value_hex": "1234"}
        sheet.save(foreign, desc="[UNDO] Mirror fold")
        sheet.save(_P_OLD)
        before = sheet.path.read_bytes()
        res = sheet.save(_P_NEW, undo=True, cheatsheet_overwrite=True)
        assert res["error_code"] == "ERR_ALREADY_EXISTS" and "not proven" in res["error"]
        assert sheet.path.read_bytes() == before
        assert sheet.entry("[UNDO] Mirror fold").patches[0].value_hex == "1234"

    def test_auto_undo_collision_does_not_pair_the_old_undo(self, sheet: Any, tmp_path: Path) -> None:
        sheet.save({**_P_OLD, "value_hex": "00"}, desc="[UNDO] Mirror fold")
        res = sheet.save(_P_OLD)
        assert res["ok"] is True and len(res["stale_undo_cheat_ids"]) == 1
        assert sheet.apply(res["stale_undo_cheat_ids"][0])["error_code"] == "ERR_STALE_UNDO"

    def test_delete_reports_and_marks_the_undo(self, sheet: Any) -> None:
        first = sheet.save(_P_OLD, undo=True)
        other = sheet.save(_P_NEW, desc="Other", undo=True)
        res = sheet.run(delete_cheat_id=first["cheat_id"])
        assert res["ok"] is True and res["stale_undo_cheat_ids"] == [first["undo_cheat_id"]]
        assert sheet.entry("[UNDO] Mirror fold").undo_state == "stale"
        assert sheet.entry("[UNDO] Other").undo_state == "current" and sheet.catalog.get(other["cheat_id"]) is not None

    def test_failed_write_keeps_the_old_pair(self, sheet: Any, monkeypatch: pytest.MonkeyPatch) -> None:
        sheet.save(_P_OLD, undo=True)
        before = sheet.path.read_bytes()

        def boom(*_a: Any, **_kw: Any) -> None:
            raise OSError("disk full")

        monkeypatch.setattr("bmw_ai_bridge.cheatsheets.validator.atomic_write_text", boom)
        assert sheet.save(_P_NEW, cheatsheet_overwrite=True)["error_code"] == "ERR_WRITE_FAILED"
        assert sheet.path.read_bytes() == before and sheet.entry("[UNDO] Mirror fold").undo_state == "current"


# --------------------------------------------------------------------------- E03
def _torques(*rows: str) -> list[dict[str, Any]]:
    body = "".join(f"<ROW>{r}</ROW>" for r in rows)
    return _extract_torques_from_xml(
        f"<TIGHTENINGTORQUES><TABLE><TBODY>{body}</TBODY></TABLE></TIGHTENINGTORQUES>", "DOC", "Torques", ["bolt"], []
    )


_ROW_A = (
    "<ENTRY><RELATION><ADDRESS>1AZ</ADDRESS><PARAGRAPH>E-transmission to electrical machine</PARAGRAPH></RELATION></ENTRY>"
    "<ENTRY><SCREW>M12x1.5x60</SCREW></ENTRY><ENTRY><TORQUE>35 Nm</TORQUE></ENTRY>"
)
_VAL_I12 = "<VALIDITIES><VALIDITY><MODEL>I12</MODEL></VALIDITY></VALIDITIES>"
_VAL_I15 = "<VALIDITIES><VALIDITY><MODEL>I15</MODEL></VALIDITY></VALIDITIES>"


class TestE03TorquePosition:
    @pytest.mark.parametrize(
        ("header", "link_id", "screw"),
        [
            ("<SCREW>M12x1.5x160</SCREW>", "", "M12x1.5x160"),
            ("<ADDRESS>2AZ</ADDRESS>", "2AZ", ""),
            (f"<SCREW>M12x1.5x160</SCREW>{_VAL_I12}", "", "M12x1.5x160"),
        ],
    )
    def test_steps_after_a_bare_header_belong_to_it(self, header: str, link_id: str, screw: str) -> None:
        a, b = _torques(
            _ROW_A,
            "<OPERATINGSTEP>Angle</OPERATINGSTEP><TORQUE>90 deg</TORQUE>",
            header,
            "<OPERATINGSTEP>Replace screw</OPERATINGSTEP><TORQUE>40 Nm</TORQUE>",
            "<OPERATINGSTEP>Angle</OPERATINGSTEP><TORQUE>180 deg</TORQUE>",
        )
        assert a["torque_values"] == ["35 Nm", "Angle: 90 deg"] and a["replace_bolt"] is not True
        assert (b["link_id"], b["bolt_thread"]) == (link_id, screw)
        assert b["torque_values"] == ["40 Nm", "Angle: 180 deg"] and b["replace_bolt"] is True
        assert "position_unclear" not in a and "position_unclear" not in b
        assert b["validity"] == ("I12" if _VAL_I12 in header else "")

    def test_changed_validity_is_reported_as_unclear(self) -> None:
        a, b = _torques(_ROW_A, f"<SCREW>M8</SCREW>{_VAL_I12}", f"<TORQUE>40 Nm</TORQUE>{_VAL_I15}")
        assert a["torque_values"] == ["35 Nm"]
        assert b["bolt_thread"] == "" and b["position_unclear"]
        a, b = _torques(_ROW_A, _VAL_I15, "<TORQUE>40 Nm</TORQUE>")
        assert a["torque_values"] == ["35 Nm"] and b["validity"] == "I15" and b["position_unclear"]

    def test_real_steps_of_a_stay_with_a(self) -> None:
        # Real tables also write a loosening step into the SCREW column and leave empty spacer rows
        (a,) = _torques(_ROW_A, "<SCREW>2. Loosen screws</SCREW>", "<ENTRY/>", "<OPERATINGSTEP>3. Jointing torque</OPERATINGSTEP><TORQUE>20 Nm</TORQUE>")
        assert a["torque_values"] == ["35 Nm", "3. Jointing torque: 20 Nm"]


# --------------------------------------------------------------------------- E06
_PS = shutil.which("powershell")


def _run_setup_function(tmp_path: Path, body: str) -> subprocess.CompletedProcess[str]:
    """Loads only the function definitions of setup.ps1 (never the script itself) in Windows PowerShell 5.1."""
    script = tmp_path / "probe.ps1"
    script.write_text(
        "$ErrorActionPreference = 'Stop'\n$t = $null; $e = $null\n"
        f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{REPO / 'setup.ps1'}', [ref]$t, [ref]$e)\n"
        "if ($e.Count) { throw \"setup.ps1 has $($e.Count) parse errors\" }\n"
        "$ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false) |"
        " ForEach-Object { . ([scriptblock]::Create($_.Extent.Text)) }\n" + body,
        encoding="utf-8-sig",
    )
    return subprocess.run(
        [str(_PS), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
        capture_output=True, text=True, timeout=60,
    )


def _tree(d: Path) -> dict[str, str]:
    return {str(p.relative_to(d)): p.read_text() for p in sorted(d.rglob("*")) if p.is_file()}


@pytest.mark.skipif(_PS is None, reason="Windows PowerShell 5.1 required")
class TestE06JavaDeploy:
    @pytest.fixture
    def dirs(self, tmp_path: Path) -> tuple[Path, Path, Path]:
        src, build, stage = tmp_path / "src", tmp_path / "src" / "build", tmp_path / "src" / "build" / "_stage"
        stage.mkdir(parents=True)
        for d in (src, build):
            for n in ("EsysPsdzWorker", "PsdzFaService", "RemovedClass"):
                (d / f"{n}.class").write_text(f"old {n}")
        (src / "EsysPsdzWorker.java").write_text("java")
        for n in ("EsysPsdzWorker", "PsdzFaService", "PsdzFaService$Inner"):
            (stage / f"{n}.class").write_text(f"new {n}")
        return src, build, stage

    def _publish(self, tmp_path: Path, dirs: tuple[Path, Path, Path], before: str = "", sources: str = "EsysPsdzWorker,PsdzFaService") -> Any:
        src, build, stage = dirs
        names = ",".join(f"'C:\\x\\{n}.java'" for n in sources.split(","))
        return _run_setup_function(
            tmp_path,
            f"{before}\ntry {{ Publish-JavaClasses -StageDir '{stage}' -SourceFiles @({names}) -TargetDirs @('{build}','{src}'); 'DEPLOYED' }}"
            " catch { \"FAILED: $($_.Exception.Message)\" }",
        )

    def test_success_replaces_the_whole_set(self, tmp_path: Path, dirs: tuple[Path, Path, Path]) -> None:
        src, build, stage = dirs
        out = self._publish(tmp_path, dirs)
        assert out.stdout.strip() == "DEPLOYED", out.stdout + out.stderr
        shutil.rmtree(stage)
        want = {"EsysPsdzWorker.class", "PsdzFaService.class", "PsdzFaService$Inner.class"}
        assert set(_tree(build)) == want and all(v.startswith("new") for v in _tree(build).values())
        assert {p.name for p in src.iterdir()} == want | {"build", "EsysPsdzWorker.java"}

    @pytest.mark.parametrize(
        "fail_when",
        [
            # copy into the second folder / moving old classes there / moving the 2nd new class in the 1st folder / in the 2nd folder
            "Copy-Item|$n -like '*Service.class' -and $Destination -like '*src\\_new_*'",
            "Move-Item|$n -like 'PsdzFaService.class' -and $Destination -like '*src\\_old_*'",
            "Move-Item|$n -eq 'PsdzFaService.class' -and $Destination -like '*src\\build' -and -not $script:done",
            "Move-Item|$n -eq 'PsdzFaService.class' -and $Destination -like '*\\src' -and -not $script:done",
        ],
    )
    def test_any_failure_restores_both_folders(self, tmp_path: Path, dirs: tuple[Path, Path, Path], fail_when: str) -> None:
        before = _tree(dirs[0])
        out = self._publish(tmp_path, dirs, before=self._failing(*fail_when.split("|")))
        assert "FAILED: file is locked; the previous classes were restored" in out.stdout, out.stdout + out.stderr
        assert _tree(dirs[0]) == before
        assert not [p for p in dirs[0].rglob("_*") if p.is_dir() and p.name != "_stage"]

    def test_failed_restore_keeps_and_names_the_old_classes(self, tmp_path: Path, dirs: tuple[Path, Path, Path]) -> None:
        always = "$n -eq 'PsdzFaService.class' -and $Destination -like '*src\\build'"
        out = self._publish(tmp_path, dirs, before=self._failing("Move-Item", always))
        assert "restoring the previous classes also failed" in out.stdout and "were restored" not in out.stdout
        (kept,) = dirs[1].glob("_old_*")
        assert (kept / "PsdzFaService.class").read_text() == "old PsdzFaService" and kept.name in out.stdout

    @staticmethod
    def _failing(cmd: str, cond: str) -> str:
        return (
            f"$script:done = $false\nfunction {cmd} {{ [CmdletBinding()] param([Parameter(ValueFromPipeline=$true)]$InputObject,"
            " [string]$LiteralPath, [string]$Destination, [switch]$Force)\n process {\n"
            " $p = if ($LiteralPath) { $LiteralPath } else { $InputObject.FullName }; $n = Split-Path $p -Leaf\n"
            f" if ({cond}) {{ $script:done = $true; throw 'file is locked' }}\n"
            f" Microsoft.PowerShell.Management\\{cmd} -LiteralPath $p -Destination $Destination -Force:$Force }} }}"
        )

    def test_incomplete_set_is_not_deployed(self, tmp_path: Path, dirs: tuple[Path, Path, Path]) -> None:
        before = _tree(dirs[0])
        out = self._publish(tmp_path, dirs, sources="EsysPsdzWorker,PsdzKisService")
        assert "PsdzKisService.class is missing" in out.stdout and _tree(dirs[0]) == before

    def test_message_and_exit_code_share_one_condition(self, tmp_path: Path) -> None:
        out = _run_setup_function(
            tmp_path,
            "Get-SetupExitCode 0 @(); Get-SetupExitCode 0 @('Failed to deploy'); Get-SetupExitCode 3 @(); Get-SetupExitCode 3 @('x')",
        )
        assert out.stdout.split() == ["0", "1", "3", "3"], out.stderr
        text = (REPO / "setup.ps1").read_text(encoding="utf-8-sig")
        assert "if ($setupRc -eq 0) {" in text.split("Setup complete!")[0][-300:]
        assert "exit $setupRc" in text and "if ($doctorRc -eq 0)" not in text


# --------------------------------------------------------------------------- E07
def _setup_config(tmp_path: Path, *, psdz_exists: bool) -> Path:
    psdz = tmp_path / "psdz"
    if psdz_exists:
        (psdz / "psdzdata").mkdir(parents=True)
    path = tmp_path / "bridge.toml"
    text = (REPO / "src" / "bmw_ai_bridge" / "default_bridge.toml").read_text(encoding="utf-8")
    for key, value in (("data_dir", tmp_path / "data"), ("psdz_home", psdz)):
        text, n = re.subn(rf"(?m)^{key} = .*$", lambda _m, k=key, v=value: f"{k} = '{v.as_posix()}'", text)
        assert n == 1, key
    path.write_text(text, encoding="utf-8")
    return path


def test_e07_refused_setup_creates_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    toml = _setup_config(tmp_path, psdz_exists=False)
    assert cli_main(["setup", "--config", str(toml), "--link-data-swi"]) == 1
    assert json.loads(capsys.readouterr().out)["actions"] == [] and not (tmp_path / "data").exists()

    monkeypatch.setattr("bmw_ai_bridge.doctor._require_winreg", lambda what: {"ok": False, "error": f"{what} needs the registry"})
    assert cli_main(["setup", "--config", str(toml), "--interface", "ENET"]) == 1
    assert not (tmp_path / "data").exists()


def test_e07_accepted_setup_still_creates_the_directories(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    toml = _setup_config(tmp_path, psdz_exists=True)
    assert cli_main(["setup", "--config", str(toml)]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True and (tmp_path / "data").is_dir()
