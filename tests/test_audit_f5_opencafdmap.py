"""Wave 5 offline regression tests for OpenCAFDMap & XML index (P1-35..P1-41, P2-11, P2-12, P2-06)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.cafd_norm import normalize_did, normalize_did_aliases
from bmw_ai_bridge.cheatsheets.models import normalize_did_hex
from bmw_ai_bridge.opencafdmap.store import OpenCafdMapStore
from bmw_ai_bridge.server_helpers.cafd_tool_helpers import (
    _validate_cheatsheet_patches_with_psdz,
    _validate_ocm_save_entries_with_psdz,
)


def _make_ocm_root(tmp_path: Path) -> Path:
    root = tmp_path / "opencafdmap"
    (root / "names").mkdir(parents=True, exist_ok=True)
    return root


class _FakePsdzForSave:
    """Minimal fake EsysJavaWorker for _validate_ocm_save_entries_with_psdz & _validate_cheatsheet_patches_with_psdz."""

    def __init__(self, datagroups_by_caf: dict[str, list[dict[str, Any]]]) -> None:
        self._dgs = datagroups_by_caf
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def call(self, cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        self.calls.append((cmd, dict(params)))
        if cmd != "inspect_caf":
            return {"ok": False, "error": f"unexpected cmd {cmd}"}
        target = str(params.get("target") or "")
        did_f = str(params.get("did_filter") or "").strip().upper().removeprefix("0X")
        dgs = self._dgs.get(target, [])
        matched = [
            dg for dg in dgs
            if not did_f or str(dg.get("did_hex") or "").strip().upper().removeprefix("0X") == did_f
        ]
        return {"ok": True, "caf_id": target, "datagroups": matched}


# =====================================================================
# P1-35: save_name version range vs PSdZ-validated version
# =====================================================================
def test_p1_35_save_name_rejects_range_excluding_validated_version_and_separates_wider_range(tmp_path: Path) -> None:
    ocm_root = _make_ocm_root(tmp_path)
    store = OpenCafdMapStore(ocm_root)
    caf_a = "cafd_000017be.caf.062_010_112"
    caf_b = "cafd_000017be.caf.063_010_112"

    # Official BMW name exists on B (different layout/function) to confirm unvalidated wider range does not shadow B
    comm_tsv = ocm_root / "names" / "versioned" / "community_b.tsv"
    comm_tsv.parent.mkdir(parents=True, exist_ok=True)
    comm_tsv.write_text(
        "000017BE\t3020\t5\t5\t11111111b\t\tOFFICIAL_B_NAME\tverified on B\t063_010_112\n",
        encoding="utf-8",
    )

    fake_psdz = _FakePsdzForSave({
        caf_a: [{
            "did_hex": "0x3020",
            "name": ".",
            "length": 16,
            "functions": [{"start": 5, "end": 5, "mask": 255, "mask_bin": "11111111", "name": "."}],
        }],
    })

    # 1. Explicit versions=B while validating A -> MUST reject before touching TSV
    bad_entries = [{
        "did_hex": "0x3020",
        "start": 5,
        "end": 5,
        "mask": "11111111b",
        "name": "WRONG_VER_NAME",
        "comment": "tested on A",
        "verified": True,
        "versions": "063_010_112",
    }]
    ok_psdz, _, err_json = _validate_ocm_save_entries_with_psdz(fake_psdz, caf_a, bad_entries)
    assert ok_psdz is False and err_json is not None
    err_obj = json.loads(err_json)
    assert err_obj["ok"] is False
    assert "excludes" in err_obj["error"].lower()
    assert not store.my_names_path.exists()

    # Also rejected directly in save_custom_names when caf_structure is provided
    with pytest.raises(ValueError, match="excludes"):
        store.save_custom_names(
            caf_a,
            bad_entries,
            caf_structure={"caf_id": caf_a, "datagroups": fake_psdz._dgs[caf_a]},
        )
    assert not store.my_names_path.exists()

    # 2. Wider range 062-064 covering A (validated) and B (unchecked)
    wide_entries = [{
        "did_hex": "0x3020",
        "start": 5,
        "end": 5,
        "mask": "11111111b",
        "name": "WIDE_LOCAL_NAME",
        "comment": "checked on A only",
        "verified": True,
        "versions": "062-064",
    }]
    ok_psdz_w, struct_w, err_w = _validate_ocm_save_entries_with_psdz(fake_psdz, caf_a, wide_entries)
    assert ok_psdz_w is True and err_w is None
    assert wide_entries[0]["versions"] == "062-064"
    assert wide_entries[0]["validated_versions"] == "062_010_112"

    res_w = store.save_custom_names(caf_a, wide_entries, caf_structure=struct_w, force_override_verified=True)
    assert res_w["ok"] is True and res_w["saved_count"] == 1
    assert res_w["saved"][0]["declared_versions"] == "062-064"
    assert res_w["saved"][0]["validated_versions"] == "062_010_112"

    tbl = store.get_table("000017BE")
    assert tbl is not None
    # On A (validated): verified=True, local_verified
    hit_a = tbl.resolve_function("3020", "", 5, 5, "11111111b", caf_version=(62, 10, 112))
    assert hit_a is not None and hit_a.name == "WIDE_LOCAL_NAME" and hit_a.verified is True and hit_a.source == "local_verified"
    # On B (unchecked): OFFICIAL_B_NAME (verified) is NOT shadowed by unchecked wider range!
    hit_b = tbl.resolve_function("3020", "", 5, 5, "11111111b", caf_version=(63, 10, 112))
    assert hit_b is not None and hit_b.name == "OFFICIAL_B_NAME" and hit_b.verified is True
    # On C (064_010_112, unchecked and no official name): falls back as unverified hypothesis (verified=False)
    hit_c = tbl.resolve_function("3020", "", 5, 5, "11111111b", caf_version=(64, 10, 112))
    assert hit_c is not None and hit_c.name == "WIDE_LOCAL_NAME" and hit_c.verified is False and hit_c.source == "local_re_hypothesis"

    # 3. Exact version A (versions omitted -> auto-scoped to A) still works cleanly
    exact_entries = [{
        "did_hex": "0x3020",
        "start": 6,
        "end": 6,
        "mask": "11111111b",
        "name": "EXACT_A_NAME",
        "comment": "checked on A",
        "verified": True,
    }]
    fake_psdz._dgs[caf_a][0]["functions"].append({"start": 6, "end": 6, "mask": 255, "mask_bin": "11111111", "name": "."})
    ok_e, struct_e, err_e = _validate_ocm_save_entries_with_psdz(fake_psdz, caf_a, exact_entries)
    assert ok_e is True and err_e is None
    res_e = store.save_custom_names(caf_a, exact_entries, caf_structure=struct_e)
    assert res_e["ok"] is True and res_e["saved"][0]["versions"] == "062_010_112"
    tbl2 = store.get_table("000017BE")
    assert tbl2 is not None
    ha2 = tbl2.resolve_function("3020", "", 6, 6, "11111111b", caf_version=(62, 10, 112))
    hb2 = tbl2.resolve_function("3020", "", 6, 6, "11111111b", caf_version=(63, 10, 112))
    assert ha2 is not None and ha2.name == "EXACT_A_NAME" and ha2.verified is True
    assert hb2 is None


# =====================================================================
# P1-36: Numeric DID consistency across inspect / save / delete / XML
# =====================================================================
def test_p1_36_numeric_did_consistency_group_function_and_xml(tmp_path: Path) -> None:
    ocm_root = _make_ocm_root(tmp_path)
    store = OpenCafdMapStore(ocm_root)
    caf = "cafd_000017be.caf.062_010_112"
    fake_psdz = _FakePsdzForSave({
        caf: [
            {
                "did_hex": "0x1000",
                "name": ".",
                "length": 8,
                "functions": [{"start": 0, "end": 0, "mask": 255, "mask_bin": "11111111", "name": "."}],
            },
            {
                "did_hex": "0x4096",
                "name": ".",
                "length": 8,
                "functions": [{"start": 0, "end": 0, "mask": 255, "mask_bin": "11111111", "name": "."}],
            },
            {
                "did_hex": "C23_GROUP_ALPHA",
                "datagroup_class": "CODING23_GROUP",
                "name": "C23_GROUP_ALPHA",
                "length": 8,
                "functions": [{"start": 0, "end": 0, "mask": 255, "mask_bin": "11111111", "name": "C23_FN"}],
            },
        ],
    })

    # Int 4096 == "0x1000", string "4096" == "0x4096"
    assert normalize_did(4096, with_prefix=True) == "0x1000"
    assert normalize_did("0x1000", with_prefix=True) == "0x1000"
    assert normalize_did("4096", with_prefix=True) == "0x4096"
    assert normalize_did_hex(4096) == "0x1000"
    assert normalize_did_hex("4096") == "0x4096"

    # Conflicting aliases rejected
    with pytest.raises(ValueError, match="conflicting"):
        normalize_did_aliases({"did_hex": 4096, "address": "4096"})

    # Group-level + function-level save using JSON int 4096 -> must inspect & save 0x1000 (NOT 0x4096!)
    entries_1000 = [
        {"did_hex": 4096, "name": "GRP_1000", "comment": "int 4096 -> 0x1000", "verified": False},
        {"did_hex": 4096, "start": 0, "end": 0, "mask": "11111111b", "name": "FN_1000", "comment": "int 4096 -> 0x1000", "verified": False},
    ]
    ok1, struct1, err1 = _validate_ocm_save_entries_with_psdz(fake_psdz, caf, entries_1000)
    assert ok1 is True and err1 is None
    assert entries_1000[0]["did_hex"] == "0x1000"
    assert entries_1000[1]["did_hex"] == "0x1000"
    assert fake_psdz.calls[-1][1]["did_filter"] == "1000"
    sv1 = store.save_custom_names(caf, entries_1000, caf_structure=struct1)
    assert sv1["saved_count"] == 2
    assert all(item["did_hex"] == "0x1000" for item in sv1["saved"])

    # Group-level + function-level save using string "4096" -> must inspect & save 0x4096!
    entries_4096 = [
        {"did_hex": "4096", "name": "GRP_4096", "comment": "str 4096 -> 0x4096", "verified": False},
        {"did_hex": "4096", "start": 0, "end": 0, "mask": "11111111b", "name": "FN_4096", "comment": "str 4096 -> 0x4096", "verified": False},
    ]
    ok2, struct2, err2 = _validate_ocm_save_entries_with_psdz(fake_psdz, caf, entries_4096)
    assert ok2 is True and err2 is None
    assert entries_4096[0]["did_hex"] == "0x4096"
    assert entries_4096[1]["did_hex"] == "0x4096"
    assert fake_psdz.calls[-1][1]["did_filter"] == "4096"
    sv2 = store.save_custom_names(caf, entries_4096, caf_structure=struct2)
    assert sv2["saved_count"] == 2
    assert all(item["did_hex"] == "0x4096" for item in sv2["saved"])

    # Read back both blocks
    tbl = store.get_table("000017BE")
    assert tbl is not None
    assert tbl.resolve_group("0x1000", "").name == "GRP_1000"  # type: ignore[union-attr]
    assert tbl.resolve_function("0x1000", "", 0, 0, "11111111b").name == "FN_1000"  # type: ignore[union-attr]
    assert tbl.resolve_group("0x4096", "").name == "GRP_4096"  # type: ignore[union-attr]
    assert tbl.resolve_function("0x4096", "", 0, 0, "11111111b").name == "FN_4096"  # type: ignore[union-attr]

    # Delete int 4096 (group + function) -> removes ONLY 0x1000, leaves 0x4096 untouched!
    del1 = store.delete_custom_names("000017BE", [
        {"did_hex": 4096},
        {"did_hex": 4096, "start": 0, "end": 0, "mask": "11111111b"},
    ])
    assert del1["deleted_count"] == 2
    assert {d["did_hex"] for d in del1["deleted"]} == {"0x1000"}
    lst = store.list_custom_names(caf_id="000017BE")
    assert {e["did_hex"] for e in lst["entries"]} == {"0x4096"}

    # Delete string "4096" -> removes 0x4096 cleanly
    del2 = store.delete_custom_names("000017BE", [
        {"did_hex": "4096"},
        {"did_hex": "4096", "start": 0, "end": 0, "mask": "11111111b"},
    ])
    assert del2["deleted_count"] == 2 and del2["remaining_custom_entries"] == 0

    # XML cheatsheet validation preserves int 4096 -> 0x1000, str "4096" -> 0x4096, and Coding 2/3 text group ID
    enr_xml, _, xml_err = _validate_cheatsheet_patches_with_psdz(
        fake_psdz,
        store,
        eff_psdz_caf=caf,
        eff_save_patches=[
            {"did_hex": 4096, "start": 0, "end": 0, "mask": "11111111b", "value_hex": "01"},
            {"did_hex": "4096", "start": 0, "end": 0, "mask": "11111111b", "value_hex": "02"},
            {"did_hex": "C23_GROUP_ALPHA", "start": 0, "end": 0, "mask": "11111111b", "value_hex": "03"},
        ],
    )
    assert xml_err is None
    assert [p["did_hex"] for p in enr_xml] == ["0x1000", "0x4096", "C23_GROUP_ALPHA"]


# =====================================================================
# P1-37: delete_name conflicting masks & mask_hex
# =====================================================================
def test_p1_37_delete_name_conflicting_masks_and_mask_hex(tmp_path: Path) -> None:
    ocm_root = _make_ocm_root(tmp_path)
    store = OpenCafdMapStore(ocm_root)
    cid = "000017BE"
    store.save_custom_names(cid, [
        {"did_hex": "0x3020", "start": 2, "end": 2, "mask": "00000001b", "name": "BIT0_FN", "comment": "bit0"},
        {"did_hex": "0x3020", "start": 2, "end": 2, "mask_hex": "02", "name": "BIT1_FN", "comment": "bit1"},
        {"did_hex": "0x3020", "start": 2, "end": 2, "name": "FULLBYTE_FN", "comment": "full byte"},
    ])
    before_bytes = store.my_names_path.read_bytes()

    # Conflicting mask + mask_bin -> rejected, TSV byte-identical
    with pytest.raises(ValueError, match="conflicting"):
        store.delete_custom_names(cid, [{
            "did_hex": "0x3020", "start": 2, "end": 2, "mask": "0x01", "mask_bin": "00000010b",
        }])
    assert store.my_names_path.read_bytes() == before_bytes

    # Conflicting mask + mask_hex in batch with a valid item -> whole batch rejected, TSV byte-identical
    with pytest.raises(ValueError, match="conflicting"):
        store.delete_custom_names(cid, [
            {"did_hex": "0x3020", "start": 2, "end": 2, "mask": "00000001b"},
            {"did_hex": "0x3020", "start": 2, "end": 2, "mask": "0x01", "mask_hex": "02"},
        ])
    assert store.my_names_path.read_bytes() == before_bytes

    # mask_hex alone deletes ONLY BIT1_FN (00000010b), NOT FULLBYTE_FN!
    del_mh = store.delete_custom_names(cid, [
        {"did_hex": "0x3020", "start": 2, "end": 2, "mask_hex": "02"},
    ])
    assert del_mh["deleted_count"] == 1
    assert del_mh["deleted"][0]["name"] == "BIT1_FN"
    remaining = {e["name"] for e in store.list_custom_names(caf_id=cid)["entries"]}
    assert remaining == {"BIT0_FN", "FULLBYTE_FN"}

    # Agreeing aliases (mask + mask_bin + mask_hex) delete BIT0_FN cleanly
    del_agree = store.delete_custom_names(cid, [{
        "did_hex": "0x3020", "start": 2, "end": 2, "mask": "0x01", "mask_bin": "00000001b", "mask_hex": "01",
    }])
    assert del_agree["deleted_count"] == 1
    assert del_agree["deleted"][0]["name"] == "BIT0_FN"
    remaining2 = {e["name"] for e in store.list_custom_names(caf_id=cid)["entries"]}
    assert remaining2 == {"FULLBYTE_FN"}


# =====================================================================
# P1-38: delete_name durable entry_key & scoped vs unversioned ambiguity
# =====================================================================
def test_p1_38_delete_name_entry_key_and_scope_ambiguity(tmp_path: Path) -> None:
    ocm_root = _make_ocm_root(tmp_path)
    store = OpenCafdMapStore(ocm_root)
    cid = "000017BE"
    caf_a = "cafd_000017be.caf.062_010_112"

    sv = store.save_custom_names(cid, [
        {"did_hex": "0x3020", "start": 3, "end": 3, "mask": "11111111b", "name": "FN_ALL", "comment": "general", "verified": False},
        {"did_hex": "0x3020", "start": 3, "end": 3, "mask": "11111111b", "name": "FN_A", "comment": "vA", "verified": True, "versions": "062_010_112"},
        {"did_hex": "0x3020", "start": 3, "end": 3, "mask": "11111111b", "name": "FN_B", "comment": "vB", "verified": True, "versions": "063_010_112"},
    ])
    assert sv["saved_count"] == 3
    ek_by_name = {item["name"]: item["entry_key"] for item in sv["saved"]}
    assert all(ek_by_name.values())

    # Omitting versions when multiple scopes exist -> MUST raise ambiguity error, TSV untouched
    before = store.my_names_path.read_bytes()
    with pytest.raises(ValueError, match="ambiguous"):
        store.delete_custom_names(caf_a, [{"did_hex": "0x3020", "start": 3, "end": 3, "mask": "11111111b"}])
    assert store.my_names_path.read_bytes() == before

    # Delete specific entry_key (FN_A) -> keeps FN_ALL and FN_B intact
    d1 = store.delete_custom_names(caf_a, [{"entry_key": ek_by_name["FN_A"]}])
    assert d1["ok"] is True and d1["changed"] is True and d1["deleted_count"] == 1
    assert {e["name"] for e in store.list_custom_names(caf_id=cid)["entries"]} == {"FN_ALL", "FN_B"}

    # Repeat delete of same entry_key -> changed=False, deleted_count=0, not_found_count=1
    d1_again = store.delete_custom_names(caf_a, [{"entry_key": ek_by_name["FN_A"]}])
    assert d1_again["ok"] is True and d1_again["changed"] is False and d1_again["deleted_count"] == 0
    assert d1_again["not_found_count"] == 1

    # Delete FN_B by entry_key -> only FN_ALL remains
    d2 = store.delete_custom_names(cid, [{"entry_key": ek_by_name["FN_B"]}])
    assert d2["deleted_count"] == 1
    assert {e["name"] for e in store.list_custom_names(caf_id=cid)["entries"]} == {"FN_ALL"}

    # Full CAFD ID without versions when ONLY unversioned entry exists -> still rejects ambiguous scope
    with pytest.raises(ValueError, match="ambiguous"):
        store.delete_custom_names(caf_a, [{"did_hex": "0x3020", "start": 3, "end": 3, "mask": "11111111b"}])

    # Intentional unversioned delete with explicit versions="" succeeds
    d3 = store.delete_custom_names(caf_a, [{"did_hex": "0x3020", "start": 3, "end": 3, "mask": "11111111b", "versions": ""}])
    assert d3["changed"] is True and d3["deleted_count"] == 1 and d3["remaining_custom_entries"] == 0


# =====================================================================
# P1-39: Strict my_names.tsv read before write/delete
# =====================================================================
def test_p1_39_strict_my_names_tsv_preserves_original_on_corrupt_line_and_utf8(tmp_path: Path) -> None:
    ocm_root = _make_ocm_root(tmp_path)
    store = OpenCafdMapStore(ocm_root)
    cid = "000017BE"

    # 1. Good entry + malformed line on line 3
    bad_tsv = (
        "# custom user comment\n"
        "000017BE\t3020\t1\t1\t11111111b\t\tGOOD_FN\tvalid row\n"
        "000017BE\t3020\tBAD_INT\t1\t11111111b\t\tBROKEN_FN\tcorrupt row\n"
    )
    store.my_names_path.write_text(bad_tsv, encoding="utf-8")
    orig_bytes = store.my_names_path.read_bytes()

    with pytest.raises(ValueError, match="line 3"):
        store.save_custom_names(cid, [{"did_hex": "0x3020", "start": 2, "name": "NEW_FN", "comment": "new"}])
    assert store.my_names_path.read_bytes() == orig_bytes

    with pytest.raises(ValueError, match="line 3"):
        store.delete_custom_names(cid, [{"did_hex": "0x3020", "start": 1, "end": 1, "mask": "11111111b"}])
    assert store.my_names_path.read_bytes() == orig_bytes

    # 2. Invalid UTF-8 bytes on line 2
    bad_utf8 = b"000017BE\t3020\t1\t1\t11111111b\t\tGOOD_FN\tvalid\n\xff\xfe\tbad\n"
    store.my_names_path.write_bytes(bad_utf8)
    with pytest.raises(ValueError, match="line 2.*UTF-8"):
        store.save_custom_names(cid, [{"did_hex": "0x3020", "start": 2, "name": "NEW_FN", "comment": "new"}])
    assert store.my_names_path.read_bytes() == bad_utf8
    with pytest.raises(ValueError, match="line 2.*UTF-8"):
        store.delete_custom_names(cid, [{"did_hex": "0x3020", "start": 1, "end": 1, "mask": "11111111b"}])
    assert store.my_names_path.read_bytes() == bad_utf8

    # 3. Valid file with custom comment + 1 entry -> comment preserved on save; valid file without custom comments deleted when 0 entries remain
    store.my_names_path.write_text(
        "# my special note\n000017BE\t3020\t1\t1\t11111111b\t\tGOOD_FN\tvalid\n",
        encoding="utf-8",
    )
    store.save_custom_names(cid, [{"did_hex": "0x3020", "start": 2, "name": "SECOND_FN", "comment": "ok"}])
    assert "# my special note" in store.my_names_path.read_text(encoding="utf-8")

    # Clean file with 1 entry -> deleting it removes file
    store.my_names_path.unlink()
    store.save_custom_names(cid, [{"did_hex": "0x3020", "start": 1, "name": "ONLY_FN", "comment": "only"}])
    assert store.my_names_path.is_file()
    del_last = store.delete_custom_names(cid, [{"did_hex": "0x3020", "start": 1, "end": 1, "mask": "11111111b"}])
    assert del_last["deleted_count"] == 1 and del_last["file_removed"] is True
    assert not store.my_names_path.exists()


# =====================================================================
# P1-40: Overlapping version ranges in local entries
# =====================================================================
def test_p1_40_overlapping_version_ranges_order_independent_and_conflict_checked(tmp_path: Path) -> None:
    # 1. Nested refinement: 062-064 (WIDE) + 063 (NARROW) -> identical results in BOTH orders!
    def _run_nested(order: list[tuple[str, str]]) -> tuple[str | None, str | None, str | None]:
        sub = tmp_path / f"nested_{order[0][1]}"
        root = _make_ocm_root(sub)
        st = OpenCafdMapStore(root)
        lines = [f"000017BE\t3020\t1\t1\t11111111b\t\t{nm}\tverified\t{ver}" for ver, nm in order]
        st.my_names_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        tbl = st.get_table("000017BE")
        assert tbl is not None
        r62 = tbl.resolve_function("3020", "", 1, 1, "11111111b", caf_version=(62, 10, 1))
        r63 = tbl.resolve_function("3020", "", 1, 1, "11111111b", caf_version=(63, 10, 1))
        r64 = tbl.resolve_function("3020", "", 1, 1, "11111111b", caf_version=(64, 10, 1))
        return (
            r62.name if (r62 and r62.name) else None,
            r63.name if (r63 and r63.name) else None,
            r64.name if (r64 and r64.name) else None,
        )

    res_a = _run_nested([("062-064", "WIDE_NAME"), ("063", "NARROW_NAME")])
    res_b = _run_nested([("063", "NARROW_NAME"), ("062-064", "WIDE_NAME")])
    assert res_a == ("WIDE_NAME", "NARROW_NAME", "WIDE_NAME")
    assert res_b == res_a

    # 2. Equal-specificity partial overlap in legacy TSV (062-063 vs 063-064) -> NEVER silently picks for 063 in either order!
    def _run_partial(order: list[tuple[str, str]]) -> tuple[str | None, str | None, str | None]:
        sub = tmp_path / f"partial_{order[0][1]}"
        root = _make_ocm_root(sub)
        st = OpenCafdMapStore(root)
        lines = [f"000017BE\t3020\t1\t1\t11111111b\t\t{nm}\tverified\t{ver}" for ver, nm in order]
        st.my_names_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        tbl = st.get_table("000017BE")
        assert tbl is not None
        r62 = tbl.resolve_function("3020", "", 1, 1, "11111111b", caf_version=(62, 10, 1))
        r63 = tbl.resolve_function("3020", "", 1, 1, "11111111b", caf_version=(63, 10, 1))
        r64 = tbl.resolve_function("3020", "", 1, 1, "11111111b", caf_version=(64, 10, 1))
        return (
            r62.name if (r62 and r62.name) else None,
            r63.name if (r63 and r63.name) else None,
            r64.name if (r64 and r64.name) else None,
        )

    p_a = _run_partial([("062-063", "NAME_A"), ("063-064", "NAME_B")])
    p_b = _run_partial([("063-064", "NAME_B"), ("062-063", "NAME_A")])
    assert p_a == ("NAME_A", None, "NAME_B")
    assert p_b == p_a

    # 3. Write-time check rejects non-nested conflicting overlap (both within batch and across saves)
    st_w = OpenCafdMapStore(_make_ocm_root(tmp_path / "write_overlap"))
    with pytest.raises(ValueError, match="overlapping"):
        st_w.save_custom_names("000017BE", [
            {"did_hex": "0x3020", "start": 1, "name": "NAME_A", "comment": "ev", "verified": True, "versions": "062-063"},
            {"did_hex": "0x3020", "start": 1, "name": "NAME_B", "comment": "ev", "verified": True, "versions": "063-064"},
        ])
    # Disjoint ranges allowed
    st_w.save_custom_names("000017BE", [
        {"did_hex": "0x3020", "start": 1, "name": "NAME_62", "comment": "ev", "verified": True, "versions": "062"},
        {"did_hex": "0x3020", "start": 1, "name": "NAME_64", "comment": "ev", "verified": True, "versions": "064"},
    ])
    # Agreeing overlapping ranges allowed
    st_w.save_custom_names("000017BE", [
        {"did_hex": "0x3020", "start": 2, "name": "SAME_NAME", "comment": "ev", "verified": True, "versions": "062-063"},
        {"did_hex": "0x3020", "start": 2, "name": "SAME_NAME", "comment": "ev", "verified": True, "versions": "063-064"},
    ])
    tbl_w = st_w.get_table("000017BE")
    assert tbl_w is not None
    assert tbl_w.resolve_function("3020", "", 2, 2, "11111111b", caf_version=(63, 1, 1)).name == "SAME_NAME"  # type: ignore[union-attr]


# =====================================================================
# P1-41: XML cheatsheet index preserves version, source, and incomplete
# =====================================================================
def test_p1_41_xml_cheatsheet_index_version_and_incomplete_order_independent(tmp_path: Path) -> None:
    xml_a = """<?xml version="1.0" encoding="utf-8"?>
<FDL><cafd id="cafd_000017be.caf.062_010_112" name="BDC">
  <code description="Sheet A">
    <group id="3020">
      <function start="4" end="4" mask="11111111b" comment="FN_VER_A">01</function>
    </group>
  </code>
</cafd></FDL>"""
    xml_b = """<?xml version="1.0" encoding="utf-8"?>
<FDL><cafd id="cafd_000017be.caf.063_010_112" name="BDC">
  <code description="Sheet B">
    <group id="3020">
      <function start="4" end="4" mask="11111111b" comment="FN_VER_B">01</function>
    </group>
  </code>
</cafd></FDL>"""
    # Incomplete sheet (contains a broken <function> so parser marks entry.incomplete=True)
    xml_inc = """<?xml version="1.0" encoding="utf-8"?>
<FDL><cafd id="cafd_000017be.caf.062_010_112" name="BDC">
  <code description="Sheet Incomplete">
    <group id="3020">
      <function start="4" end="4" mask="11111111b" comment="FN_INCOMPLETE">01</function>
      <function start="bad_int" end="bad_int" mask="11111111b" comment="BROKEN">01</function>
    </group>
  </code>
</cafd></FDL>"""

    for order_tag, names in (("ab", ("01_a.xml", "02_b.xml", "00_inc.xml")), ("ba", ("99_a.xml", "01_b.xml", "00_inc.xml"))):
        sub = tmp_path / f"cs_{order_tag}"
        ocm_root = _make_ocm_root(sub)
        cs_dir = sub / "cheatsheets"
        cs_dir.mkdir(parents=True, exist_ok=True)
        (cs_dir / names[0]).write_text(xml_a, encoding="utf-8")
        (cs_dir / names[1]).write_text(xml_b, encoding="utf-8")
        (cs_dir / names[2]).write_text(xml_inc, encoding="utf-8")

        store = OpenCafdMapStore(ocm_root, cheatsheets_dir=cs_dir)
        tbl = store.get_table("000017BE")
        assert tbl is not None

        # Version A resolves FN_VER_A (never FN_VER_B or FN_INCOMPLETE)
        ha = tbl.resolve_function("3020", "", 4, 4, "11111111b", caf_version=(62, 10, 112))
        assert ha is not None and ha.name == "FN_VER_A" and "Sheet A" in ha.comment

        # Version B resolves FN_VER_B (never FN_VER_A or FN_INCOMPLETE)
        hb = tbl.resolve_function("3020", "", 4, 4, "11111111b", caf_version=(63, 10, 112))
        assert hb is not None and hb.name == "FN_VER_B" and "Sheet B" in hb.comment

        # Version C (unknown/unmatched) resolves None
        hc = tbl.resolve_function("3020", "", 4, 4, "11111111b", caf_version=(64, 10, 112))
        assert hc is None

        # Unknown version (caf_version=None): does NOT auto-substitute, surfaces deterministic candidates!
        payload_unk: dict[str, Any] = {
            "ok": True,
            "caf_id": "000017BE",
            "datagroups": [{
                "did_hex": "0x3020",
                "name": ".",
                "functions": [{"start": 4, "end": 4, "mask": "11111111b", "name": "."}],
            }],
        }
        store.enrich_caf_payload("000017BE", payload_unk)
        fn_unk = payload_unk["datagroups"][0]["functions"][0]
        assert fn_unk["name"] == "."  # NOT auto-substituted!
        cands = fn_unk.get("name_candidates") or []
        cand_names = {c["name"] for c in cands}
        assert cand_names == {"FN_VER_A", "FN_VER_B"}
        assert "FN_INCOMPLETE" not in cand_names


# =====================================================================
# P2-11: list_custom_names pagination offset
# =====================================================================
def test_p2_11_list_custom_names_pagination_offset(tmp_path: Path) -> None:
    ocm_root = _make_ocm_root(tmp_path)
    store = OpenCafdMapStore(ocm_root)
    cid = "000017BE"
    store.save_custom_names(cid, [
        {"did_hex": "0x3020", "start": 0, "name": "FN_0", "comment": "ev"},
        {"did_hex": "0x3020", "start": 1, "name": "FN_1", "comment": "ev"},
        {"did_hex": "0x3020", "start": 2, "name": "FN_2", "comment": "ev"},
    ])

    p0 = store.list_custom_names(caf_id=cid, limit=2, offset=0)
    p2 = store.list_custom_names(caf_id=cid, limit=2, offset=2)
    p3 = store.list_custom_names(caf_id=cid, limit=2, offset=3)
    assert p0["returned_count"] == 2 and p0["truncated"] is True and [e["name"] for e in p0["entries"]] == ["FN_0", "FN_1"]
    assert p2["returned_count"] == 1 and p2["truncated"] is False and [e["name"] for e in p2["entries"]] == ["FN_2"]
    assert p3["returned_count"] == 0 and p3["truncated"] is False and p3["entries"] == []

    # Negative offset rejected
    bad_off = store.list_custom_names(caf_id=cid, offset=-1)
    assert bad_off["ok"] is False

    # Boundary 500 + filter
    lines = [f"000017BE\t3020\t{i}\t{i}\t11111111b\t\tBULK_{i:04d}\tev" for i in range(505)]
    lines.append("000017BE\t3021\t0\t0\t11111111b\t\tOTHER_DID\tev")
    store.my_names_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    b0 = store.list_custom_names(caf_id=cid, did_hex="0x3020", limit=500, offset=0)
    b500 = store.list_custom_names(caf_id=cid, did_hex="0x3020", limit=500, offset=500)
    assert b0["matched_count"] == 505 and b0["returned_count"] == 500 and b0["truncated"] is True
    assert b500["matched_count"] == 505 and b500["returned_count"] == 5 and b500["truncated"] is False
    assert {e["name"] for e in b0["entries"]}.isdisjoint({e["name"] for e in b500["entries"]})


# =====================================================================
# P2-12: Strict my_names.tsv access error in list & stats
# =====================================================================
def test_p2_12_my_names_access_error_vs_missing_and_transient_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ocm_root = _make_ocm_root(tmp_path)
    store = OpenCafdMapStore(ocm_root)

    # 1. Missing file -> ok=True, count=0, file_exists=False
    lst_missing = store.list_custom_names()
    st_missing = store.summary()
    assert lst_missing["ok"] is True and lst_missing["file_exists"] is False and lst_missing["total_custom_entries"] == 0
    assert st_missing["custom_names_count"] == 0 and st_missing["custom_names_available"] is True

    # 2. Empty file -> ok=True, count=0, file_exists=True
    store.my_names_path.write_text("", encoding="utf-8")
    lst_empty = store.list_custom_names()
    st_empty = store.summary()
    assert lst_empty["ok"] is True and lst_empty["file_exists"] is True and lst_empty["total_custom_entries"] == 0
    assert st_empty["custom_names_count"] == 0 and st_empty["custom_names_available"] is True

    # 3. Persistent PermissionError -> list returns ok=False, summary marks count=None & available=False
    store.my_names_path.write_text("000017BE\t3020\t1\t1\t11111111b\t\tREAL_FN\tev\n", encoding="utf-8")
    orig_read_bytes = Path.read_bytes

    def _always_denied(self: Path) -> bytes:
        if self == store.my_names_path:
            raise PermissionError("access denied")
        return orig_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", _always_denied)
    lst_denied = store.list_custom_names()
    st_denied = store.summary()
    assert lst_denied["ok"] is False and lst_denied["error_code"] == "ERR_MY_NAMES_UNREADABLE"
    assert st_denied["custom_names_count"] is None and st_denied["custom_names_available"] is False
    assert "access denied" in st_denied.get("custom_names_error", "")

    # 4. Transient PermissionError (2 failures then succeeds on 3rd attempt) -> BOTH succeed!
    attempts = {"n": 0}

    def _fail_twice(self: Path) -> bytes:
        if self == store.my_names_path:
            attempts["n"] += 1
            if attempts["n"] <= 2:
                raise PermissionError("transient lock")
        return orig_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", _fail_twice)
    lst_retry = store.list_custom_names()
    assert lst_retry["ok"] is True and lst_retry["total_custom_entries"] == 1
    assert attempts["n"] == 3
    attempts["n"] = 0
    st_retry = store.summary()
    assert st_retry["custom_names_count"] == 1 and st_retry["custom_names_available"] is True
    assert attempts["n"] == 3


# =====================================================================
# P2-06: Atomic writes in esys_cafd_tools.py exports
# =====================================================================
def test_p2_06_esys_cafd_tools_uses_atomic_write_text() -> None:
    src = Path(__file__).resolve().parents[1] / "src" / "bmw_ai_bridge" / "tools" / "esys_cafd_tools.py"
    text = src.read_text(encoding="utf-8")
    assert "from ..file_io import atomic_write_text" in text
    assert ".write_text(" not in text
    assert text.count("atomic_write_text(") >= 2
