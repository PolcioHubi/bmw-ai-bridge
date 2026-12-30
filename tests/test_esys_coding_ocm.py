"""E-Sys XML cheatsheets, OpenCAFDMap untrimming/symbolic patch/write,
E-Sys Ultra offline parity, Coding 2 NCD roundtrip, and AI ergonomics tests."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from tests._helpers import _sample_f48_fa_xml

from bmw_ai_bridge.clients.esys_java_client import EsysJavaWorkerClient
from bmw_ai_bridge.config import load_config
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.server import create_server


# =============================================================================
# 19. Real Coding 2 NCD round-trip + distinct Coding 1 / Coding 2 / Coding 3 detection
# =============================================================================

_CODING2_CAF = "cafd_0000aa23.caf.003_010_003"  # real psdzdata CAFD, <caf version="02.03.00">, mainseries G020
_CODING1_CAF = "cafd_000017be.caf.085_010_028"  # real psdzdata CAFD, <caf version="01.04.00">, F48


def _sample_g20_fa_xml(path: Path) -> Path:
    # Type key 5X11 is present in the G020 FA2FP; VIN carries a valid ISO 3779 check digit (Coding 2 NCDs are VIN-bound).
    path.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<faList xmlns:ns2="http://bmw.com/2005/psdz.data.fa">\n'
        '  <id>1</id>\n'
        '  <ns2:fa>\n'
        '    <ns2:header createdBy="test" vinLong="WBA5X110XLFH12345"/>\n'
        '    <ns2:standardFA colourCode="0668" faVersion="3" fabricCode="LCSW" series="G020" timeCriteria="0319" typeKey="5X11">\n'
        '      <ns2:eCodes><ns2:eCode>B080</ns2:eCode></ns2:eCodes>\n'
        '      <ns2:saCodes></ns2:saCodes>\n'
        '    </ns2:standardFA>\n'
        '  </ns2:fa>\n'
        '</faList>\n',
        encoding="utf-8",
    )
    return path


def test_real_coding2_ncd_roundtrip_and_coding_generation_detection(cfg, tmp_path):
    cafd_dir = cfg.paths.psdzdata_dir / "swe" / "cafd"
    if not (cafd_dir / _CODING2_CAF).exists():
        pytest.skip(f"Real Coding 2 CAFD {_CODING2_CAF} not installed in psdzdata")

    java = EsysJavaWorkerClient(cfg)
    try:
        # 1. inspect_caf distinguishes Coding 1 vs Coding 2 strictly from the CAF schema version
        i1 = java.call("inspect_caf", {"target": _CODING1_CAF})
        i2 = java.call("inspect_caf", {"target": _CODING2_CAF})
        assert i1["coding_generation"] == "coding1" and i1["caf_schema_version"].startswith("01.")
        assert i2["coding_generation"] == "coding2" and i2["caf_schema_version"].startswith("02.")

        # 2. Real PSdZ factory NCD for a Coding 2 CAF (advanced userData, no Coding 1 blocks)
        fa = _sample_g20_fa_xml(tmp_path / "FaG20.xml")
        base = tmp_path / "c2_base.ncd"
        gen = java.call("generate_ncd", {"caf": _CODING2_CAF, "fa_file": str(fa), "out_ncd_file": str(base)})
        assert gen["ok"] is True, gen
        assert gen["caf_coding_generation"] == "coding2" and gen["coding_generation"] == "coding2"
        n0 = gen["ncds"][0]
        assert n0["coding_version"].startswith("02.") and n0["coding_generation"] == "coding2"
        assert n0["coding1_blocks"] == [] and len(n0["advanced_coding_hex"]) >= 2
        # Coding 1 NCD from the F48 CAF is still detected as coding1
        g1 = java.call("generate_ncd", {"caf": _CODING1_CAF, "fa_file": str(_sample_f48_fa_xml(tmp_path / "FaF48.xml"))})
        assert g1["ok"] is True and g1["coding_generation"] == "coding1"

        # 3. patch_fdl on the real Coding 2 NCD -> PSdZ FDL2 re-parse -> toNCD -> exactly 1 function changed
        ncd_to_fdl = java.call("ncd_to_fdl", {"caf": _CODING2_CAF, "ncd_file": str(base)})
        assert "<value>" in (ncd_to_fdl.get("fdl_xml") or "")
        before = re.search(r"<storageInfo>\s*<start>0</start>.*?<interpretation>.*?<value>([0-9A-Fa-f]{2})</value>",
                           ncd_to_fdl["fdl_xml"], re.S)
        assert before, "Expected a uint8 Coding 2 function at storage byte 0"
        old_hex = before.group(1).upper()
        new_hex = f"{(int(old_hex, 16) + 1) & 0xFF:02X}"

        patched = tmp_path / "c2_patched.ncd"
        p = java.call("patch_fdl", {
            "caf": _CODING2_CAF, "ncd_file": str(base), "out_ncd_file": str(patched),
            "patches": [{"did_hex": "1", "function_index": 0, "value_hex": new_hex}],
        })
        assert p["ok"] is True, p
        assert p["coding_mode"] == "advanced_fdl" and p["coding_generation"] == "coding2"
        assert p["applied_patches"][0]["coding_schema"] == "coding23"
        assert p["applied_patches"][0]["old_value_hex"] == old_hex and p["applied_patches"][0]["new_value_hex"] == new_hex
        assert patched.exists()

        d = java.call("diff_ncd", {"caf": _CODING2_CAF, "ncd_file_a": str(base), "ncd_file_b": str(patched)})
        assert d["ok"] is True and d["coding_generation"] == "coding2"
        assert d["diff_count"] == 1, d
        assert d["diffs"][0]["value_a"].upper().endswith(old_hex) and d["diffs"][0]["value_b"].upper().endswith(new_hex)

        # 4. Fail-closed: value wider than ncdDataType=uint8 / storage span is rejected BEFORE touching the NCD
        ovf = java.call("patch_fdl", {
            "caf": _CODING2_CAF, "ncd_file": str(base),
            "patches": [{"did_hex": "1", "function_index": 0, "value_hex": "01" + new_hex}],
        })
        assert ovf["ok"] is False and "uint8" in str(ovf.get("error", ""))

        # 5. Fail-closed: Coding 2 NCD against a Coding 1 CAF is a hard mismatch
        mis = java.call("patch_fdl", {
            "caf": _CODING1_CAF, "ncd_file": str(base),
            "patches": [{"did_hex": "3000", "function_index": 1, "value_hex": "01"}],
        })
        assert mis["ok"] is False and "mismatch" in str(mis.get("error", "")).lower()

        # 6. Coding 3: report honestly whether any caf_V030400 CAFD is installed locally
        has_c3 = any(
            re.search(rb'<caf\b[^>]*\bversion="03\.', f.read_bytes()[:400])
            for f in cafd_dir.glob("cafd_*")
        )
        if not has_c3:
            print("NOTE: no Coding 3 (caf_V030400) CAFDs installed in local psdzdata; Coding 3 live round-trip not exercised.")
    finally:
        java.close()


def test_esys_xml_cheatsheets_parser_and_live_trimmed_cafd_patch(cfg, tmp_path, request):
    """End-to-end test for standard E-Sys XML cheat sheets: parser, CAFD-mismatch interlock, and real Java PSdZ trimmed CAFD patching by (did_hex, start, end, mask)."""
    from bmw_ai_bridge.cheatsheets import (
        CheatsheetCatalog,
        extract_cafd_prefix,
        parse_bitmask,
        parse_function_value,
    )

    # 1. Unit checks for CAFD prefix, bitmask, and value classification
    assert extract_cafd_prefix("cafd_000017be.caf.085_010_028") == "000017BE"
    assert extract_cafd_prefix("00000794") == "00000794"
    assert parse_bitmask("00000001b") == ("00000001", 1)
    assert parse_bitmask("11111111b") == ("11111111", 255)
    assert parse_bitmask("0x04") == ("00000100", 4)
    assert parse_function_value("32", byte_len=1) == ("32", "")
    assert parse_function_value("werte=00, 01", byte_len=2) == ("0001", "")
    assert parse_function_value("aktiv", byte_len=1) == ("", "aktiv")
    assert parse_function_value("fade", byte_len=1) == ("", "fade")  # 4-char word != 1-byte hex

    # 2. Spin up server with real Java PSdZ worker and inspect a real writable function in trimmed cafd_000017be.caf.085_010_028
    orch_cs = ExecutionOrchestrator(cfg)
    request.addfinalizer(orch_cs.close)
    mcp = create_server(orchestrator=orch_cs)
    tools = mcp._tool_manager._tools
    real_caf = "cafd_000017be.caf.085_010_028"

    inspect_res = json.loads(tools["esys_cafd_inspect_search"].fn(
        mode="inspect", caf_id=real_caf, did_filter="3000", limit=25,
    ))
    assert inspect_res["ok"] is True, inspect_res
    dgs = inspect_res.get("datagroups") or []
    assert dgs and dgs[0].get("functions"), inspect_res
    # Pick a real 1-byte or masked function from DID 0x3000 (skipping index 0 just in case)
    target_fn = next((f for f in dgs[0]["functions"] if int(f.get("start", -1)) >= 0 and int(f.get("end", -1)) == int(f.get("start", -1)) and int(f.get("mask", 0)) > 0), dgs[0]["functions"][1])
    t_start = int(target_fn["start"])
    t_end = int(target_fn["end"])
    t_mask_bin = str(target_fn.get("mask_bin") or format(int(target_fn["mask"]), "08b")).rstrip("bB")

    # 3. Write standard TokenMaster/Almaretto XML cheatsheet + one corrupt XML to cheatsheets_dir
    cs_dir = cfg.paths.cheatsheets_dir
    cs_dir.mkdir(parents=True, exist_ok=True)
    (cs_dir / "broken.xml").write_text("<FDL><cafd id='000017BE'>UNCLOSED", encoding="utf-8")
    (cs_dir / "Almaretto_Sample.xml").write_text(
        f"""<?xml version="1.0" encoding="utf-8"?>
<FDL>
  <cafd id="000017BE" name="BDC_BODY" author="Almaretto" series="F048,F056">
    <code description="Real Trimmed CAFD Bit-Mask Test">
      <group id="3000">
        <function start="{t_start}" end="{t_end}" comment="TRIMMED_SYMBOLIC_NAME" mask="{t_mask_bin}b">01</function>
      </group>
    </code>
    <code description="Mirror Fold Symbolic Option">
      <group id="3110">
        <function start="1" end="1" comment="ASP_BEIKLAPPEN_BEI_KOMFORTSCHLIESSEN" mask="00000001b">aktiv</function>
      </group>
    </code>
  </cafd>
  <cafd id="00000794" name="FEM_BODY" author="TokenMaster" series="F030">
    <code description="Angel Eyes Brightness 50%">
      <group id="3062">
        <function start="68" end="68" mask="11111111b">32</function>
      </group>
    </code>
  </cafd>
</FDL>
""",
        encoding="utf-8",
    )

    # 4. Browse & search via MCP tool (and verify corrupt XML produced a warning without breaking valid entries)
    ls_res = json.loads(tools["esys_fdl_patch_ncd"].fn(list_cheatsheets=True))
    assert ls_res["ok"] is True and ls_res["total_entries"] == 3 and ls_res["warnings"], ls_res

    srch_f48 = json.loads(tools["esys_fdl_patch_ncd"].fn(search_cheatsheets="trimmed", caf_id=real_caf, cheatsheet_series="F48"))
    assert srch_f48["ok"] is True and srch_f48["matched_count"] == 1, srch_f48
    real_cheat_id = srch_f48["entries"][0]["cheat_id"]
    assert srch_f48["entries"][0]["trimmed_cafd_ready"] is True

    srch_fem = json.loads(tools["esys_fdl_patch_ncd"].fn(search_cheatsheets="angel eyes", cheatsheet_series="F30"))
    assert srch_fem["ok"] is True and srch_fem["matched_count"] == 1, srch_fem
    fem_cheat_id = srch_fem["entries"][0]["cheat_id"]

    # 5. Hard safety interlock: FEM_BODY (00000794) cheat sheet MUST be rejected for BDC_BODY (000017BE) CAFD!
    fa_in = _sample_f48_fa_xml(tmp_path / "cs_f48_fa.xml")
    bad_caf_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id=real_caf, cheat_id=fem_cheat_id, fa_xml_path=str(fa_in),
    ))
    assert bad_caf_res["ok"] is False and bad_caf_res["error_code"] == "ERR_CAFD_MISMATCH", bad_caf_res

    # 6. Real end-to-end trimmed CAFD patching via Java PSdZ worker using cheat_id (did_hex + start + end + mask + value_hex)!
    ok_patch = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id=real_caf,
        cheat_id=real_cheat_id,
        fa_xml_path=str(fa_in),
    ))
    assert ok_patch["ok"] is True, ok_patch
    assert ok_patch["cheatsheet_used"] == real_cheat_id
    assert Path(ok_patch["out_ncd_file"]).exists()
    assert len(ok_patch.get("applied_patches") or []) == 1
    assert int(ok_patch["applied_patches"][0]["start"]) == t_start
    assert int(ok_patch["applied_patches"][0]["end"]) == t_end

    # 7. Resource bmw://vehicle/presets exposes cheatsheets metadata cleanly
    res_fn = mcp._resource_manager._resources["bmw://vehicle/presets"].fn
    res_payload = json.loads(res_fn())
    assert res_payload["cheatsheets"]["total_entries"] == 3

    # 8. AI Cheatsheet Maker: reject path traversal, create new XML entry, enforce overwrite guard, patch real NCD with it, then delete it!
    trav_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True,
        caf_id=real_caf,
        cheatsheet_description="Evil Path",
        cheatsheet_file="../evil.xml",
        patches=[{"did_hex": "3000", "start": t_start, "end": t_end, "mask": f"{t_mask_bin}b", "value_hex": "01"}],
    ))
    assert trav_res["ok"] is False and trav_res["error_code"] == "ERR_INVALID_INPUT", trav_res

    maker_create = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True,
        caf_id=real_caf,
        cheatsheet_description="AI Generated BDC Tweak",
        cheatsheet_ecu="BDC_BODY",
        cheatsheet_series="F048,F056",
        cheatsheet_author="AI-Bridge",
        cheatsheet_file="ai_custom.xml",
        patches=[{"did_hex": "3000", "start": t_start, "end": t_end, "mask": f"{t_mask_bin}b", "function_name": "AI_TEST_FN", "value_hex": "01"}],
    ))
    assert maker_create["ok"] is True and maker_create["action"] == "created", maker_create
    ai_cheat_id = maker_create["cheat_id"]
    assert maker_create["entry"]["trimmed_cafd_ready"] is True
    assert "<function" in maker_create["xml_snippet"] and (cs_dir / "ai_custom.xml").exists()

    # Duplicate description without overwrite=True must fail with ERR_ALREADY_EXISTS
    maker_dup = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True,
        caf_id=real_caf,
        cheatsheet_description="AI Generated BDC Tweak",
        cheatsheet_file="ai_custom.xml",
        patches=[{"did_hex": "3000", "start": t_start, "end": t_end, "mask": f"{t_mask_bin}b", "value_hex": "00"}],
    ))
    assert maker_dup["ok"] is False and maker_dup["error_code"] == "ERR_ALREADY_EXISTS", maker_dup

    # Overwrite=True succeeds cleanly
    maker_upd = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True,
        caf_id=real_caf,
        cheatsheet_description="AI Generated BDC Tweak",
        cheatsheet_file="ai_custom.xml",
        cheatsheet_overwrite=True,
        patches=[{"did_hex": "3000", "start": t_start, "end": t_end, "mask": f"{t_mask_bin}b", "function_name": "AI_TEST_FN", "value_hex": "01"}],
    ))
    assert maker_upd["ok"] is True and maker_upd["action"] == "updated", maker_upd
    ai_cheat_id = maker_upd["cheat_id"]

    # Immediately apply the AI-created cheat code on real trimmed CAFD via Java PSdZ worker!
    ai_patch = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id=real_caf, cheat_id=ai_cheat_id, fa_xml_path=str(fa_in),
    ))
    assert ai_patch["ok"] is True and ai_patch["cheatsheet_used"] == ai_cheat_id and Path(ai_patch["out_ncd_file"]).exists(), ai_patch
    assert maker_create["psdz_validated"] is True

    # PRO #1: PSdZ CAFD validation rejects out-of-range offset & oversized value_hex before touching disk
    bad_off = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True,
        caf_id=real_caf,
        cheatsheet_description="Invalid Offset Tweak",
        cheatsheet_file="ai_custom.xml",
        patches=[{"did_hex": "3000", "start": 99999, "end": 99999, "mask": "11111111b", "value_hex": "01"}],
    ))
    assert bad_off["ok"] is False and bad_off["error_code"] == "ERR_CAFD_VALIDATION_FAILED", bad_off
    bad_width = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True,
        caf_id=real_caf,
        cheatsheet_description="Oversized Hex Tweak",
        cheatsheet_file="ai_custom.xml",
        patches=[{"did_hex": "3000", "start": t_start, "end": t_end, "mask": f"{t_mask_bin}b", "value_hex": "AABBCC"}],
    ))
    assert bad_width["ok"] is False and bad_width["error_code"] == "ERR_CAFD_VALIDATION_FAILED", bad_width

    # PRO #2: Reverse-engineer cheat sheet + auto-[UNDO] from real before.ncd vs after.ncd diff, then verify [UNDO] restores bit-exact match!
    gen_base = json.loads(tools["esys_cafd_inspect_search"].fn(
        mode="generate_ncd", caf_id=real_caf, fa_xml_path=str(fa_in),
    ))
    assert gen_base["ok"] is True, gen_base
    before_ncd = gen_base["out_ncd_file"]
    # Pick a value guaranteed different from baseline before_hex
    orig_hex = str(ai_patch["applied_patches"][0].get("before_hex") or "00").upper()
    diff_target_hex = "00" if orig_hex == "01" else "01"
    after_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id=real_caf,
        ncd_file_path=before_ncd,
        fa_xml_for_cps=str(fa_in),
        patches=[{"did_hex": "3000", "start": t_start, "end": t_end, "mask": f"{t_mask_bin}b", "value_hex": diff_target_hex}],
    ))
    assert after_res["ok"] is True, after_res
    after_ncd = after_res["out_ncd_file"]

    re_maker = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True,
        caf_id=real_caf,
        source_before_ncd_path=before_ncd,
        ncd_file_path=after_ncd,
        cheatsheet_description="Reverse Engineered BDC Tweak",
        cheatsheet_ecu="BDC_BODY",
        cheatsheet_series="F048",
        cheatsheet_file="ai_re.xml",
    ))
    assert re_maker["ok"] is True and re_maker["created_from_diff"] is True and re_maker["psdz_validated"] is True, re_maker
    assert re_maker.get("undo_cheat_id"), re_maker

    # Apply auto-generated [UNDO] cheat code to after_ncd -> must match before_ncd with 0 diffs!
    restored_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id=real_caf,
        cheat_id=re_maker["undo_cheat_id"],
        ncd_file_path=after_ncd,
        fa_xml_for_cps=str(fa_in),
    ))
    assert restored_res["ok"] is True, restored_res
    verify_restore = json.loads(tools["esys_diff_compare"].fn(
        mode="ncd_vs_ncd", caf_id=real_caf, ncd_file_a=before_ncd, ncd_file_b=restored_res["out_ncd_file"],
    ))
    assert verify_restore["ok"] is True and verify_restore["diff_count"] == 0 and verify_restore["matches_target"] is True, verify_restore

    # PRO #3: preview_only=True returns BEFORE->AFTER review table without writing a persistent .ncd file
    prev_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id=real_caf,
        cheat_id=re_maker["cheat_id"],
        ncd_file_path=before_ncd,
        preview_only=True,
    ))
    assert prev_res["ok"] is True and prev_res["preview_only"] is True and prev_res["out_ncd_file"] is None, prev_res
    assert len(prev_res.get("review_changes") or []) >= 1 and prev_res["review_changes"][0]["changed"] is True, prev_res

    # PRO #4: cheatsheet_mode='overwrite_file' replaces entire XML file cleanly
    ovf_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True,
        caf_id=real_caf,
        cheatsheet_description="Fresh Single Entry",
        cheatsheet_file="ai_re.xml",
        cheatsheet_mode="overwrite_file",
        patches=[{"did_hex": "3000", "start": t_start, "end": t_end, "mask": f"{t_mask_bin}b", "value_hex": "01"}],
    ))
    assert ovf_res["ok"] is True and ovf_res["action"] == "overwritten_file", ovf_res
    assert len(CheatsheetCatalog(cs_dir).search(query="Reverse Engineered")["entries"]) == 0

    # PRO #5: Author filter + available_authors + Multi-Apply (cheat_ids=[...]) + Conflict Detection (ERR_CHEATSHEET_CONFLICT)!
    auth_srch = json.loads(tools["esys_fdl_patch_ncd"].fn(cheatsheet_author="Almaretto"))
    assert auth_srch["ok"] is True and auth_srch["matched_count"] >= 2 and "Almaretto" in auth_srch.get("available_authors", []), auth_srch

    # Pick a second distinct 1-byte function in DID 0x3000 (different start byte from t_start)
    second_fn = next(
        f for f in dgs[0]["functions"]
        if int(f.get("start", -1)) >= 0
        and int(f.get("end", -1)) == int(f.get("start", -1))
        and int(f.get("start", -1)) != t_start
        and int(f.get("mask", 0)) > 0
    )
    t2_start = int(second_fn["start"])
    t2_end = int(second_fn["end"])
    t2_mask_bin = str(second_fn.get("mask_bin") or format(int(second_fn["mask"]), "08b")).rstrip("bB")

    cs_a = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True, caf_id=real_caf, cheatsheet_description="Multi Tweak A",
        cheatsheet_file="multi_test.xml",
        patches=[{"did_hex": "3000", "start": t_start, "end": t_end, "mask": f"{t_mask_bin}b", "value_hex": "01"}],
    ))
    cs_b = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True, caf_id=real_caf, cheatsheet_description="Multi Tweak B",
        cheatsheet_file="multi_test.xml",
        patches=[{"did_hex": "3000", "start": t2_start, "end": t2_end, "mask": f"{t2_mask_bin}b", "value_hex": "01"}],
    ))
    cs_conflict = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True, caf_id=real_caf, cheatsheet_description="Conflicting Tweak A",
        cheatsheet_file="multi_test.xml",
        patches=[{"did_hex": "3000", "start": t_start, "end": t_end, "mask": f"{t_mask_bin}b", "value_hex": "00"}],
    ))
    assert cs_a["ok"] and cs_b["ok"] and cs_conflict["ok"]

    # Conflicting pair must fail-closed with ERR_CHEATSHEET_CONFLICT
    conf_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id=real_caf, cheat_ids=[cs_a["cheat_id"], cs_conflict["cheat_id"]], ncd_file_path=before_ncd,
    ))
    assert conf_res["ok"] is False and conf_res["error_code"] == "ERR_CHEATSHEET_CONFLICT" and conf_res.get("conflicts"), conf_res

    # Non-conflicting pair succeeds in BOTH preview_only=True and real NCD write (2 applied patches in one NCD!)
    multi_prev = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id=real_caf, cheat_ids=[cs_a["cheat_id"], cs_b["cheat_id"]], ncd_file_path=before_ncd, preview_only=True,
    ))
    assert multi_prev["ok"] is True and multi_prev["preview_only"] is True and len(multi_prev["review_changes"]) == 2, multi_prev
    assert multi_prev["cheatsheets_used"] == [cs_a["cheat_id"], cs_b["cheat_id"]]

    multi_apply = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id=real_caf, cheat_ids=[cs_a["cheat_id"], cs_b["cheat_id"]], ncd_file_path=before_ncd, fa_xml_for_cps=str(fa_in),
    ))
    assert multi_apply["ok"] is True and Path(multi_apply["out_ncd_file"]).exists() and len(multi_apply["applied_patches"]) == 2, multi_apply

    # Delete the AI-created cheat code cleanly
    del_res = json.loads(tools["esys_fdl_patch_ncd"].fn(delete_cheat_id=ai_cheat_id))
    assert del_res["ok"] is True and del_res["deleted_cheat_id"] == ai_cheat_id, del_res
    assert CheatsheetCatalog(cs_dir).get(ai_cheat_id) is None

    # PRO #6: Self-audit regressions: exact duplicate-description delete, multi-0x hex, zero mask rejection, non-contiguous bitmask check, and standalone cheatsheet_ecu search
    from bmw_ai_bridge.cheatsheets import _normalize_hex_bytes, validate_and_enrich_patches_with_caf
    assert _normalize_hex_bytes("0x00, 0x01") == "0001"
    assert _normalize_hex_bytes("0x0A, 0xFF") == "0AFF"

    # Zero mask rejected by maker
    zero_mask_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True, caf_id=real_caf, cheatsheet_description="Zero Mask Bad",
        cheatsheet_file="multi_test.xml", validate_with_psdz=False,
        patches=[{"did_hex": "3000", "start": 1, "end": 1, "mask": "00000000b", "value_hex": "01"}],
    ))
    assert zero_mask_res["ok"] is False and zero_mask_res["error_code"] == "ERR_INVALID_INPUT", zero_mask_res

    # Non-contiguous bitmask (0xA0 = 10100000b, shift=5): 0x02<<5 = 0x40 sets bit outside 0xA0 -> rejected; 0x05<<5 = 0xA0 -> accepted
    _, nc_errs_bad = validate_and_enrich_patches_with_caf(
        [{"did_hex": "3000", "start": 1, "end": 1, "mask": "10100000b", "value_hex": "02"}],
        {"0X3000": {"did_hex": "0x3000", "name": "TEST", "functions": [{"name": ".", "start": 1, "end": 1, "mask": 0xA0, "mask_bin": "10100000"}]}},
    )
    assert nc_errs_bad, "Expected non-contiguous mask violation for 0x02 under 0xA0"
    _, nc_errs_ok = validate_and_enrich_patches_with_caf(
        [{"did_hex": "3000", "start": 1, "end": 1, "mask": "10100000b", "value_hex": "05"}],
        {"0X3000": {"did_hex": "0x3000", "name": "TEST", "functions": [{"name": ".", "start": 1, "end": 1, "mask": 0xA0, "mask_bin": "10100000"}]}},
    )
    assert not nc_errs_ok, nc_errs_ok

    # Duplicate description delete removes ONLY the exact target cheat_id (even inside nested <category>)
    (cs_dir / "dup_del.xml").write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<FDL>
  <cafd id="000017BE" name="BDC_BODY" series="F048">
    <category name="Lighting">
      <code description="Same Name">
        <group id="3000"><function start="1" end="1" mask="00000001b">01</function></group>
      </code>
      <code description="Same Name">
        <group id="3000"><function start="2" end="2" mask="00000001b">00</function></group>
      </code>
    </category>
  </cafd>
</FDL>
""",
        encoding="utf-8",
    )
    dup_entries = [e for e in CheatsheetCatalog(cs_dir).load_all()[0] if e.source_file == "dup_del.xml"]
    assert len(dup_entries) == 2
    del_second = json.loads(tools["esys_fdl_patch_ncd"].fn(delete_cheat_id=dup_entries[1].cheat_id))
    assert del_second["ok"] is True, del_second
    rem_entries = [e for e in CheatsheetCatalog(cs_dir).load_all()[0] if e.source_file == "dup_del.xml"]
    assert len(rem_entries) == 1 and rem_entries[0].cheat_id == dup_entries[0].cheat_id, rem_entries

    # Standalone cheatsheet_ecu search works without list_cheatsheets=True
    ecu_srch = json.loads(tools["esys_fdl_patch_ncd"].fn(cheatsheet_ecu="FEM_BODY"))
    assert ecu_srch["ok"] is True and ecu_srch["matched_count"] >= 1, ecu_srch

    # 9. Verify production data/cheatsheets/ bundle (packetpilot/bmw-f + OpenCAFDMap community sheets) loads cleanly when present
    prod_cs_dir = load_config().paths.cheatsheets_dir
    if prod_cs_dir.exists() and any(prod_cs_dir.glob("*.xml")):
        prod_entries, prod_files, _ = CheatsheetCatalog(prod_cs_dir).load_all()
        assert len(prod_files) >= 23 and len(prod_entries) >= 2800, (len(prod_files), len(prod_entries))


def test_opencafdmap_untrimming_symbolic_patch_and_sa_tables(cfg, tmp_path, monkeypatch):
    """Verifies OpenCAFDMap untrimming, layout_hash matching, provenance flags, symbolic FDL resolution, and offline SA/FA tables."""
    import gzip

    from bmw_ai_bridge.opencafdmap import OpenCafdMapStore, compute_layout_hash, norm_mask_bin
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator

    # 1. Build synthetic OpenCAFDMap directory inside isolated tmp cfg.paths.opencafdmap_dir
    ocm_dir = cfg.paths.opencafdmap_dir
    (ocm_dir / "untrimmed" / "bmw").mkdir(parents=True, exist_ok=True)
    (ocm_dir / "untrimmed" / "transferred").mkdir(parents=True, exist_ok=True)
    (ocm_dir / "names").mkdir(parents=True, exist_ok=True)
    (ocm_dir / "data" / "fa").mkdir(parents=True, exist_ok=True)

    # Trimmed CAFD fixture matching two datagroups
    dg_3000_fns = [
        {
            "index": 0, "name": ".", "start": 0, "end": 0, "mask": 1, "mask_bin": "00000001b",
            "options": [
                {"name": ".", "value_hex": "00"},
                {"name": ".", "value_hex": "01", "series_rules": {"G020": "SA5AC"}},
            ],
        },
        {
            "index": 1, "name": ".", "start": 1, "end": 1, "mask": 255, "mask_bin": "11111111b",
            "options": [{"name": ".", "value_hex": "00"}, {"name": ".", "value_hex": "01"}],
        },
    ]
    dg_3221_fns = [
        {
            "index": 0, "name": ".", "start": 9, "end": 9, "mask": 255, "mask_bin": "11111111b",
            "options": [{"name": ".", "value_hex": "00"}, {"name": ".", "value_hex": "01"}],
        },
        # Deliberate duplicate symbolic name target in another byte to test ambiguity guard
        {
            "index": 1, "name": ".", "start": 10, "end": 10, "mask": 255, "mask_bin": "11111111b",
            "options": [{"name": ".", "value_hex": "00"}, {"name": ".", "value_hex": "01"}],
        },
    ]
    lhash_3000 = compute_layout_hash(dg_3000_fns)
    lhash_3221 = compute_layout_hash(dg_3221_fns)
    assert len(lhash_3000) == 16 and norm_mask_bin(1) == "00000001b"
    # Bare 8-bit binary masks from XML cheatsheets (no trailing 'b') MUST parse as binary, NOT 32-bit hex!
    assert norm_mask_bin("01000000") == "01000000b" and norm_mask_bin("10000000") == "10000000b"

    # BMW official untrimmed for 000017BE group 3000 (verified=True)
    bmw_tsv = "\n".join([
        "# kind\taddress\tlayout_hash\tstart\tend\tmask\tvalue_hex\tname",
        f"G\t3000\t{lhash_3000}\t\t\t\t\tAnzeige_Konfiguration",
        f"F\t3000\t{lhash_3000}\t0\t0\t00000001b\t\tBC_DIGITAL_V",
        f"V\t3000\t{lhash_3000}\t0\t0\t00000001b\t00\tnicht_aktiv",
        f"V\t3000\t{lhash_3000}\t0\t0\t00000001b\t01\taktiv",
    ]) + "\n"
    with gzip.open(ocm_dir / "untrimmed" / "bmw" / "000017BE.tsv.gz", "wt", encoding="utf-8") as f:
        f.write(bmw_tsv)

    # Transferred (unverified=False) for 000017BE group 3000 byte 1 and ambiguous duplicate in 3221
    tr_tsv = "\n".join([
        "# kind\taddress\tlayout_hash\tstart\tend\tmask\tvalue_hex\tname",
        f"G\t3221\t{lhash_3221}\t\t\t\t\tPfFesMaster",
        f"F\t3000\t{lhash_3000}\t1\t1\t11111111b\t\tTRANSFERRED_PARAM",
        f"F\t3221\t{lhash_3221}\t9\t9\t11111111b\t\tDUP_PARAM",
        f"F\t3221\t{lhash_3221}\t10\t10\t11111111b\t\tDUP_PARAM",
    ]) + "\n"
    with gzip.open(ocm_dir / "untrimmed" / "transferred" / "000017BE.tsv.gz", "wt", encoding="utf-8") as f:
        f.write(tr_tsv)

    # Community TSV override (highest priority, verified=True) + offline SA/typekey/series/ECU tables
    (ocm_dir / "names" / "BDC_TEST.tsv").write_text(
        "# cafd_id\taddress\tstart\tend\tmask\tvalue_hex\tname\tcomment\n"
        "000017BE\t3221\t9\t9\t11111111b\t\t\tSport+ mode note\n",
        encoding="utf-8",
    )
    (ocm_dir / "data" / "sa_titles.tsv").write_text("code\ttitle\n5AC\tHigh-beam assistant\n8KA\tOil service interval\n", encoding="utf-8")
    (ocm_dir / "data" / "ecu_cafd.tsv").write_text("BDC_BODY\t000017BE\n", encoding="utf-8")
    with gzip.open(ocm_dir / "data" / "fa" / "series.tsv.gz", "wt", encoding="utf-8") as f:
        f.write("series\tkind\tcodes\nF048\tSA\t5AC 8KA\n")
    with gzip.open(ocm_dir / "data" / "fa" / "typekeys.tsv.gz", "wt", encoding="utf-8") as f:
        f.write("typekey\tmain_series\tseries\tmodel\tbody\tmarket\tdrive\tengine\nHT31\tF045\tF48\tX1 xDrive20i\tSAV\tEUR\tALLR\tB48M\n")

    # 2. Wire MCP server with stubbed Java inspect_caf / patch_ncd / diff_ncd / decode_fa_fp
    orch = ExecutionOrchestrator(cfg)
    captured_patch_req: list[dict] = []

    def _fake_java(cmd, params=None, **kw):
        params = params or {}
        if cmd == "inspect_caf":
            return {
                "ok": True,
                "caf_id": "000017BE",
                "is_trimmed": True,
                "datagroups": [
                    {"did_hex": "0x3000", "address": "3000", "name": ".", "functions": [dict(x) for x in dg_3000_fns]},
                    {"did_hex": "0x3221", "address": "3221", "name": ".", "functions": [dict(x) for x in dg_3221_fns]},
                ],
            }
        if cmd == "patch_ncd":
            captured_patch_req.append(dict(params))
            p0 = params["patches"][0]
            return {
                "ok": True,
                "out_ncd_file": params.get("out_ncd_file"),
                "applied_patches": [{
                    "did_hex": p0["did_hex"],
                    "start": p0["start"],
                    "end": p0["end"],
                    "mask_bin": p0["mask"],
                    "function": ".",
                    "before_hex": "00",
                    "before_option": ".",
                    "after_hex": p0["value_hex"],
                    "after_option": ".",
                }],
            }
        if cmd == "diff_ncd":
            return {
                "ok": True,
                "caf": "cafd_000017be.caf.085_010_117",
                "diffs": [{
                    "did_hex": "0x3000",
                    "datagroup": ".",
                    "function_name": ".",
                    "start": 0,
                    "end": 0,
                    "mask_bin": "00000001b",
                    "value_a_hex": "00",
                    "option_a": ".",
                    "value_b_hex": "01",
                    "option_b": ".",
                }],
            }
        if cmd == "decode_fa_fp":
            return {"ok": True, "valid": True, "valid_b": True, "sa_codes": ["5AC"]}
        return {"ok": True}

    monkeypatch.setattr(orch.esys_java, "call", _fake_java)
    try:
        mcp = create_server(orchestrator=orch)
        tools = mcp._tool_manager._tools

        # 3. esys_cafd_inspect_search untrims BEFORE query filtering + annotates SA coding rules!
        insp_hit = json.loads(tools["esys_cafd_inspect_search"].fn(
            caf_id="cafd_000017be.caf.085_010_117", query="BC_DIGITAL_V",
        ))
        assert insp_hit["ok"] is True and insp_hit["total_matches"] == 1, insp_hit
        dg0 = insp_hit["datagroups"][0]
        fn0 = dg0["functions"][0]
        assert dg0["name"] == "Anzeige_Konfiguration" and dg0["name_verified"] is True
        assert fn0["name"] == "BC_DIGITAL_V" and fn0["name_source"] == "bmw_untrimmed" and fn0["name_verified"] is True
        assert fn0["options"][1]["name"] == "aktiv"
        assert fn0["options"][1]["rule_sa_titles"]["SA5AC"] == "High-beam assistant"
        assert insp_hit["opencafdmap"]["ecu_names"] == ["BDC_BODY"]

        # Transferred names MUST be flagged name_verified=False!
        insp_tr = json.loads(tools["esys_cafd_inspect_search"].fn(
            caf_id="cafd_000017be.caf.085_010_117", query="TRANSFERRED_PARAM",
        ))
        assert insp_tr["ok"] is True and insp_tr["total_matches"] == 1
        assert insp_tr["datagroups"][0]["functions"][0]["name_source"] == "transferred"
        assert insp_tr["datagroups"][0]["functions"][0]["name_verified"] is False

        # untrim=False preserves raw trimmed '.' names (query won't match untrimmed name)
        insp_raw = json.loads(tools["esys_cafd_inspect_search"].fn(
            caf_id="cafd_000017be.caf.085_010_117", query="BC_DIGITAL_V", untrim=False,
        ))
        assert insp_raw["ok"] is True and insp_raw["total_matches"] == 0

        # 4. esys_fdl_patch_ncd resolves symbolic function_name + option_name="aktiv" -> coords + value_hex="01"
        base_ncd = tmp_path / "base.ncd"
        base_ncd.write_bytes(b"\x00\x01")
        prev_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
            caf_id="cafd_000017be.caf.085_010_117",
            ncd_file_path=str(base_ncd),
            patches=[{"function_name": "BC_DIGITAL_V", "option_name": "aktiv"}],
            preview_only=True,
        ))
        assert prev_res["ok"] is True and prev_res["preview_only"] is True, prev_res
        sent_p = captured_patch_req[-1]["patches"][0]
        assert sent_p["did_hex"] == "0x3000" and sent_p["start"] == 0 and sent_p["end"] == 0 and sent_p["value_hex"] == "01"
        assert "option_name" not in sent_p and "function_name" not in sent_p
        assert prev_res["review_changes"][0]["function"] == "BC_DIGITAL_V"
        assert prev_res["review_changes"][0]["before_option"] == "nicht_aktiv"
        assert prev_res["review_changes"][0]["after_option"] == "aktiv"

        # Ambiguous symbolic function_name MUST fail closed with ERR_AMBIGUOUS_PATCH
        ambig_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
            caf_id="cafd_000017be.caf.085_010_117",
            ncd_file_path=str(base_ncd),
            patches=[{"function_name": "DUP_PARAM", "value_hex": "01"}],
            preview_only=True,
        ))
        assert ambig_res["ok"] is False and ambig_res["error_code"] == "ERR_AMBIGUOUS_PATCH", ambig_res

        # 5. esys_diff_compare untrims diff_ncd rows
        ncd_b = tmp_path / "b.ncd"
        ncd_b.write_bytes(b"\x01\x01")
        diff_out = json.loads(tools["esys_diff_compare"].fn(
            mode="ncd_vs_ncd", caf_id="cafd_000017be.caf.085_010_117",
            ncd_file_a=str(base_ncd), ncd_file_b=str(ncd_b),
        ))
        assert diff_out["ok"] is True
        d0 = diff_out["diffs"][0]
        assert d0["datagroup"] == "Anzeige_Konfiguration" and d0["function_name"] == "BC_DIGITAL_V"
        assert d0["option_a"] == "nicht_aktiv" and d0["option_b"] == "aktiv"

        # 6. esys_fa_edit attaches offline SA titles, typekey decode & series compatibility warning
        fa_p = tmp_path / "FA_ocm.xml"
        fa_p.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<faList xmlns="http://bmw.com/2005/psdz.data.fa">'
            '<id name="FA"/><header vinLong="WBXHT3C30G5E00001"/>'
            '<standardFA series="F048" typeKey="HT31" timeCriteria="0716" colourCode="0300" fabricCode="KCSW">'
            '<saCodes><saCode>5AC</saCode></saCodes>'
            '</standardFA></faList>',
            encoding="utf-8",
        )
        fa_edit_res = json.loads(tools["esys_fa_edit"].fn(
            fa_xml_path=str(fa_p), add_salapa=["9ZZ"], validate_with_psdz=True,
        ))
        assert fa_edit_res["ok"] is True, fa_edit_res
        ocm_fa = fa_edit_res["opencafdmap_fa"]
        assert ocm_fa["sa_titles"]["5AC"]["title"] == "High-beam assistant"
        assert ocm_fa["typekey_info"]["model"] == "X1 xDrive20i"
        assert any("9ZZ" in w for w in ocm_fa["series_sa_warnings"])
    finally:
        orch.close()

    # 7. Verify production data/opencafdmap/ bundle loads cleanly when present
    prod_ocm = OpenCafdMapStore(load_config().paths.opencafdmap_dir)
    if prod_ocm.available:
        s = prod_ocm.summary()
        assert s["bmw_untrimmed_cafds"] >= 200 and s["transferred_cafds"] >= 300, s
        assert s["sa_titles_count"] >= 5000 and s["typekeys_count"] >= 8000, s
        assert prod_ocm.lookup_sa("5AC")["title"] == "High-beam assistant"
        assert "BDC_BODY3" in prod_ocm.lookup_ecu_for_cafd("cafd_00007083.caf.034_085_012")


def test_ai_ergonomics_compact_payloads_and_clean_snippets(cfg, tmp_path, monkeypatch):
    """Verifies AI-ergonomics optimizations: clean ISTA snippets, compact doctor/generate_ncd/fa_edit/sgbd_catalog/inspect, and diff group_name untrimming."""
    from bmw_ai_bridge.clients.ista_kb import _strip_xml_readable
    from bmw_ai_bridge.opencafdmap import OpenCafdMapStore
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator

    # 1. _strip_xml_readable strips SVG <style> CSS blocks and truncated trailing open XML tags
    dirty_svg = (
        '<svg><title>Wash/wipe system</title>'
        '<style>a:link {fill: #339900;} .cunit {font-family:Arial;}</style>'
        '<text>A258 BDC</text><tf:SIMPLE_TEXTFRAGMENT xml:space="preserve'
    )
    clean_txt = _strip_xml_readable(dirty_svg)
    assert "Wash/wipe system" in clean_txt and "A258 BDC" in clean_txt
    assert "font-family" not in clean_txt and "#339900" not in clean_txt and "SIMPLE_TEXTFRAGMENT" not in clean_txt, clean_txt

    # 2. Compact bridge_doctor, compact generate_ncd, max_options_per_fn, compact sgbd_catalog, and review_changes mask_hex fallback
    orch = ExecutionOrchestrator(cfg)

    def _fake_java(cmd, params=None, **kw):
        if cmd == "generate_ncd":
            return {
                "ok": True,
                "out_ncd_file": params.get("out_ncd_file"),
                "ncds": [{"valid": True, "signed": False, "coding1_blocks": [{"did": i, "hex": "00" * 64} for i in range(80)]}],
            }
        if cmd == "inspect_caf":
            return {
                "ok": True,
                "caf_id": "000017BE",
                "datagroups": [{
                    "did_hex": "0x3000", "name": ".",
                    "functions": [{
                        "index": 0, "name": "TEST_MANY_OPTS", "start": 0, "end": 0, "mask": 255, "mask_bin": "11111111b",
                        "options": [{"name": f"wert_{i:02d}", "value_hex": f"{i:02X}"} for i in range(40)],
                    }],
                }],
            }
        if cmd == "decode_fa_fp":
            return {"ok": True, "valid": True, "valid_b": True, "criteria_by_category": {"CATEGORY_0": [1], "CATEGORY_1": [2]}}
        if cmd == "patch_ncd":
            return {
                "ok": True,
                "applied_patches": [{"did_hex": "0x3056", "start": 0, "end": 0, "mask_hex": "0x80", "function": "F1", "before_hex": "01", "after_hex": "00"}],
            }
        return {"ok": True}

    monkeypatch.setattr(orch.esys_java, "call", _fake_java)
    monkeypatch.setattr(
        orch.ista_net, "call",
        lambda cmd, params=None, **kw: {
            "ok": True, "total_prg_count": 1433, "matches": [{"sgbd": f"m{i}"} for i in range(50)],
            "inspected_sgbd": "bdc", "jobs": ["STATUS_LESEN"],
        },
    )
    try:
        mcp = create_server(orchestrator=orch)
        tools = mcp._tool_manager._tools

        doc_c = json.loads(tools["bridge_doctor"].fn(compact=True))
        assert doc_c["ok"] is True and "checks_ok" in doc_c and "checks" not in doc_c, doc_c

        fa_p = tmp_path / "fa_erg.xml"
        fa_p.write_text('<faList><header vinLong="WBXHT3C30G5E00001"/><standardFA series="F048" typeKey="HT33"/></faList>', encoding="utf-8")
        gen_c = json.loads(tools["esys_cafd_inspect_search"].fn(mode="generate_ncd", caf_id="cafd_000017be.caf.085_010_117", fa_xml_path=str(fa_p)))
        assert gen_c["ok"] is True and gen_c["block_count"] == 80 and "coding1_blocks" not in gen_c["ncds"][0], gen_c

        insp_c = json.loads(tools["esys_cafd_inspect_search"].fn(caf_id="cafd_000017be.caf.085_010_117", max_options_per_fn=5))
        fn0 = insp_c["datagroups"][0]["functions"][0]
        assert len(fn0["options"]) == 5 and fn0["options_total"] == 40 and fn0["options_truncated"] is True, fn0

        fa_ed = json.loads(tools["esys_fa_edit"].fn(fa_xml_path=str(fa_p), add_salapa=["544"]))
        assert fa_ed["ok"] is True and "criteria_by_category" not in fa_ed["psdz_validation"] and fa_ed["psdz_validation"]["criteria_category_count"] == 2

        sgbd_c = json.loads(tools["ediabas_sgbd_catalog"].fn(inspect_sgbd="bdc"))
        assert sgbd_c["ok"] is True and "matches" not in sgbd_c and sgbd_c["inspected_sgbd"] == "bdc", sgbd_c

        ncd_p = tmp_path / "b.ncd"
        ncd_p.write_bytes(b"\x01")
        prev_r = json.loads(tools["esys_fdl_patch_ncd"].fn(
            caf_id="cafd_000017be.caf.085_010_117", ncd_file_path=str(ncd_p),
            patches=[{"did_hex": "0x3056", "start": 0, "end": 0, "mask": "10000000b", "value_hex": "00"}], preview_only=True,
        ))
        assert prev_r["review_changes"][0]["mask"] == "0x80", prev_r

        # 3. OpenCAFDMap enrich_diff_result untrims `group_name` (used by diff_fa_coding)
        prod_ocm = OpenCafdMapStore(load_config().paths.opencafdmap_dir)
        if prod_ocm.available:
            fake_diff = {"ok": True, "diff_groups": [{"did_hex": "0x3023", "group_name": ".", "diff_functions": []}]}
            prod_ocm.enrich_diff_result("cafd_000017be.caf.085_010_117", fake_diff)
            assert fake_diff["diff_groups"][0]["group_name"] != ".", fake_diff
    finally:
        orch.close()


def test_wave10_opencafdmap_write_and_cheatsheet_synergy(cfg, tmp_path, monkeypatch):
    """Wave 10: Writable OpenCAFDMap (`my_names.tsv`), versioned TSVs, verified/unverified precedence,
    bidirectional XML cheatsheet fallback, and full OpenCAFDMap <-> Cheat Maker synergy."""
    import copy
    import gzip

    from bmw_ai_bridge.opencafdmap import (
        OpenCafdMapStore,
        compute_layout_hash,
        extract_cafd_version,
        version_matches_spec,
    )
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.server import create_server

    # 1. Version parser & matcher unit checks
    assert extract_cafd_version("cafd_00007083.caf.031_020_010") == (31, 20, 10)
    assert extract_cafd_version("00007083") is None
    assert version_matches_spec((62, 10, 106), "062_010_106") is True
    assert version_matches_spec((62, 10, 107), "062_010_106") is False
    assert version_matches_spec((65, 1, 0), "062-") is True
    assert version_matches_spec((50, 1, 0), "062-") is False
    assert version_matches_spec((52, 0, 0), "-052") is True
    assert version_matches_spec((55, 0, 0), "052-061") is True
    assert version_matches_spec(None, "062-") is False  # fail-safe when version unknown

    # 2. Isolated OpenCAFDMap + Cheatsheets sandbox under tmp_path/data
    ocm_root = tmp_path / "data" / "opencafdmap"
    (ocm_root / "untrimmed" / "bmw").mkdir(parents=True, exist_ok=True)
    (ocm_root / "names" / "versioned").mkdir(parents=True, exist_ok=True)
    cs_dir = tmp_path / "data" / "cheatsheets"
    cs_dir.mkdir(parents=True, exist_ok=True)

    # Synthetic trimmed CAFD structure (2 datagroups: 0x3023 with 2 functions, 0x3221 with 1 function + SYSTEM block 0x3FFF)
    base_fns_3023 = [
        {"index": 0, "name": ".", "start": 10, "end": 10, "mask": 1, "mask_bin": "00000001b", "options": [{"name": "wert_00", "value_hex": "00"}, {"name": "wert_01", "value_hex": "01"}]},
        {"index": 1, "name": ".", "start": 11, "end": 11, "mask": 255, "mask_bin": "11111111b", "options": [{"name": "wert_00", "value_hex": "00"}, {"name": "wert_01", "value_hex": "01"}]},
    ]
    base_fns_3221 = [
        {"index": 0, "name": ".", "start": 9, "end": 9, "mask": 255, "mask_bin": "11111111b", "options": [{"name": "wert_00", "value_hex": "00"}, {"name": "wert_02", "value_hex": "02"}]},
        {"index": 1, "name": ".", "start": 12, "end": 12, "mask": 255, "mask_bin": "11111111b", "options": [{"name": "wert_00", "value_hex": "00"}, {"name": "wert_02", "value_hex": "02"}]},
    ]
    lhash_3023 = compute_layout_hash(base_fns_3023)

    # Seed official BMW untrimmed for 0x3023 start=10 (verified=True), leave start=11 and 0x3221 start=9 trimmed '.'
    bmw_tsv = (
        f"G\t3023\t{lhash_3023}\t\t\t\t\tTcMaster\n"
        f"F\t3023\t{lhash_3023}\t10\t10\t00000001b\t\tTC_MSA_MEMORY\n"
        f"V\t3023\t{lhash_3023}\t10\t10\t00000001b\t00\tnicht_aktiv\n"
        f"V\t3023\t{lhash_3023}\t10\t10\t00000001b\t01\taktiv\n"
    )
    with gzip.open(ocm_root / "untrimmed" / "bmw" / "000017BE.tsv.gz", "wt", encoding="utf-8") as gz:
        gz.write(bmw_tsv)

    # Seed community versioned TSV for 0x3221 start=9 only for versions 080-
    (ocm_root / "names" / "versioned" / "BDC_BODY.tsv").write_text(
        "# cafd_id\taddress\tstart\tend\tmask\tvalue_hex\tname\tcomment\tversions\n"
        "000017BE\t3221\t9\t9\t11111111b\t\tFES_NEW_V80_NAME\tNew layout from v080\t080-\n",
        encoding="utf-8",
    )

    store = OpenCafdMapStore(ocm_root, cheatsheets_dir=cs_dir)

    # Check versioned matching: v085 matches 080-, v062 does NOT
    tbl = store.get_table("000017BE")
    assert tbl is not None
    assert tbl.resolve_function("3221", "", 9, 9, "11111111b", caf_version=(85, 10, 28)).name == "FES_NEW_V80_NAME"
    assert tbl.resolve_function("3221", "", 9, 9, "11111111b", caf_version=(62, 10, 112)) is None

    # Save unverified RE hypothesis for trimmed 0x3023 start=11 + comment provenance required
    with pytest.raises(ValueError, match="comment"):
        store.save_custom_names("000017BE", [{"did_hex": "0x3023", "start": 11, "end": 11, "mask": "11111111b", "name": "MY_HYP", "comment": ""}])

    res_hyp = store.save_custom_names(
        "cafd_000017be.caf.062_010_112",
        [
            {"did_hex": "0x3023", "start": 11, "end": 11, "mask": "11111111b", "name": "AI_RE_SECRET_PARAM", "comment": "BimmerCode diff", "verified": False},
            {"did_hex": "0x3023", "start": 11, "end": 11, "mask": "11111111b", "value_hex": "01", "name": "secret_aktiv", "comment": "BimmerCode diff", "verified": False},
        ],
    )
    assert res_hyp["ok"] is True and res_hyp["saved_count"] == 2
    assert store.my_names_path.is_file()
    tsv_txt = store.my_names_path.read_text(encoding="utf-8")
    assert "[unverified]" in tsv_txt and "AI_RE_SECRET_PARAM" in tsv_txt

    # Verify reload worked immediately: inspect enrichment resolves AI_RE_SECRET_PARAM with verified=False
    fake_payload = {
        "ok": True,
        "caf_id": "cafd_000017be.caf.062_010_112",
        "datagroups": [{"did_hex": "0x3023", "name": ".", "functions": copy.deepcopy(base_fns_3023)}],
    }
    store.enrich_caf_payload("cafd_000017be.caf.062_010_112", fake_payload)
    fn0, fn1 = fake_payload["datagroups"][0]["functions"]
    assert fn0["name"] == "TC_MSA_MEMORY" and fn0["name_source"] == "bmw_untrimmed" and fn0["name_verified"] is True
    assert fn1["name"] == "AI_RE_SECRET_PARAM" and fn1["name_source"] == "local_re_hypothesis" and fn1["name_verified"] is False
    assert fn1["options"][1]["name"] == "secret_aktiv" and fn1["options"][1]["name_verified"] is False

    # Official verified BMW name protection: attempting to overwrite TC_MSA_MEMORY without force_override_verified is skipped!
    caf_struct = {"caf_id": "cafd_000017be.caf.062_010_112", "datagroups": [{"did_hex": "0x3023", "name": ".", "functions": copy.deepcopy(base_fns_3023)}]}
    res_conflict = store.save_custom_names(
        "cafd_000017be.caf.062_010_112",
        [{"did_hex": "0x3023", "start": 10, "end": 10, "mask": "00000001b", "name": "WRONG_GUESS", "comment": "bad guess", "verified": False}],
        caf_structure=caf_struct,
        force_override_verified=False,
    )
    assert res_conflict["saved_count"] == 0 and len(res_conflict["skipped_verified_conflicts"]) == 1
    assert res_conflict["skipped_verified_conflicts"][0]["existing_official_name"] == "TC_MSA_MEMORY"

    # Delete custom names -> my_names.tsv auto-removed when empty!
    del_res = store.delete_custom_names(
        "000017BE",
        [
            {"did_hex": "0x3023", "start": 11, "end": 11, "mask": "11111111b"},
            {"did_hex": "0x3023", "start": 11, "end": 11, "mask": "11111111b", "value_hex": "01"},
        ],
    )
    assert del_res["ok"] is True and del_res["deleted_count"] == 2 and del_res["file_removed"] is True
    assert not store.my_names_path.exists()

    # 3. Full MCP server wiring tests (40 tools intact + save_name / list_custom_names / delete_name + Cheat Maker synergy!)
    cfg_local = copy.deepcopy(cfg)
    cfg_local.paths.data_dir = tmp_path / "data"
    cfg_local.paths.exports_dir.mkdir(parents=True, exist_ok=True)
    orch = ExecutionOrchestrator(cfg_local)
    try:
        mcp = create_server(cfg_local, orchestrator=orch)
        tools = mcp._tool_manager._tools
        # Exact 40 tools preserved!
        assert len(tools) == 40, f"Expected 40 MCP tools, got {len(tools)}"

        def _fake_java_call(cmd, params=None, timeout_s=60.0):
            params = params or {}
            if cmd == "inspect_caf":
                df = str(params.get("did_filter") or "").upper().removeprefix("0X")
                dgs = [
                    {"did_hex": "0x3023", "name": ".", "datagroup_class": "DATA", "functions": copy.deepcopy(base_fns_3023)},
                    {"did_hex": "0x3221", "name": ".", "datagroup_class": "DATA", "functions": copy.deepcopy(base_fns_3221)},
                    {"did_hex": "0x3FFF", "name": "SIGNATURE", "datagroup_class": "SYSTEM", "functions": [{"index": 0, "name": ".", "start": 0, "end": 3, "mask": 255, "mask_bin": "11111111b"}]},
                ]
                if df:
                    dgs = [d for d in dgs if d["did_hex"].upper().removeprefix("0X") == df]
                return {"ok": True, "caf_id": params.get("target"), "datagroups": dgs}
            if cmd == "patch_ncd":
                applied = []
                for p in params.get("patches") or []:
                    applied.append({
                        "did_hex": p.get("did_hex"),
                        "start": p.get("start"),
                        "end": p.get("end"),
                        "mask": p.get("mask"),
                        "function": ".",  # Simulate trimmed PSdZ returning '.'
                        "before_hex": "00",
                        "after_hex": p.get("value_hex", "01"),
                    })
                return {"ok": True, "applied_patches": applied}
            return {"ok": True}

        monkeypatch.setattr(orch.esys_java, "call", _fake_java_call)

        # (a) mode='save_name' blocks SYSTEM/SIGNATURE datagroups!
        sys_blk = json.loads(tools["esys_cafd_inspect_search"].fn(
            mode="save_name",
            caf_id="cafd_000017be.caf.062_010_112",
            name_entries=[{"did_hex": "0x3FFF", "start": 0, "end": 3, "mask": "11111111b", "name": "BAD_SYS", "comment": "attempt"}],
        ))
        assert sys_blk["ok"] is False and sys_blk["error_code"] == "ERR_CAFD_VALIDATION_FAILED", sys_blk

        # (b) mode='save_name' blocks verified BMW official name overwrite unless force_override_verified=True!
        ver_blk = json.loads(tools["esys_cafd_inspect_search"].fn(
            mode="save_name",
            caf_id="cafd_000017be.caf.062_010_112",
            name_entries=[{"did_hex": "0x3023", "start": 10, "end": 10, "mask": "00000001b", "name": "OVERWRITE_ATTEMPT", "comment": "guess", "verified": False}],
        ))
        assert ver_blk["ok"] is False and ver_blk["error_code"] == "ERR_VERIFIED_NAME_CONFLICT", ver_blk

        # (c) mode='save_name' succeeds on trimmed parameter, immediately visible via mode='inspect' & mode='list_custom_names'!
        sv_ok = json.loads(tools["esys_cafd_inspect_search"].fn(
            mode="save_name",
            caf_id="cafd_000017be.caf.062_010_112",
            name_entries=[
                {"did_hex": "0x3023", "start": 11, "name": "DISCOVERED_BLINK_PARAM", "comment": "RE from NCD diff", "verified": False},
                {"did_hex": "0x3023", "start": 11, "value_hex": "01", "name": "blink_aktiv", "comment": "RE from NCD diff", "verified": False},
            ],
        ))
        assert sv_ok["ok"] is True and sv_ok["psdz_validated"] is True and sv_ok["saved_count"] == 2, sv_ok

        lst_ok = json.loads(tools["esys_cafd_inspect_search"].fn(mode="list_custom_names", caf_id="000017BE"))
        assert lst_ok["ok"] is True and lst_ok["matched_count"] == 2, lst_ok

        insp_after = json.loads(tools["esys_cafd_inspect_search"].fn(
            mode="inspect", caf_id="cafd_000017be.caf.062_010_112", query="DISCOVERED_BLINK_PARAM",
        ))
        assert insp_after["ok"] is True and insp_after["function_count"] == 1
        found_fn = insp_after["datagroups"][0]["functions"][0]
        assert found_fn["name"] == "DISCOVERED_BLINK_PARAM" and found_fn["name_source"] == "local_re_hypothesis" and found_fn["name_verified"] is False

        # (d) Cheat Maker (`save_cheatsheet=True`) now resolves SYMBOLIC OpenCAFDMap names (both BMW official AND newly saved!) + enriches [UNDO] + also_save_ocm_names!
        fake_ncd = tmp_path / "base.ncd"
        fake_ncd.write_bytes(b"\x00" * 16)
        cs_save = json.loads(tools["esys_fdl_patch_ncd"].fn(
            caf_id="cafd_000017be.caf.062_010_112",
            save_cheatsheet=True,
            cheatsheet_description="Symbolic Combo Cheat",
            cheatsheet_file="wave10_test.xml",
            ncd_file_path=str(fake_ncd),
            generate_undo_cheatsheet=True,
            also_save_ocm_names=True,
            ocm_name_verified=False,
            ocm_name_comment="Verified in Wave10 test",
            patches=[
                {"function_name": "TC_MSA_MEMORY", "option_name": "aktiv"},  # Symbolic from bmw_untrimmed!
                {"function_name": "DISCOVERED_BLINK_PARAM", "option_name": "blink_aktiv"},  # Symbolic from my_names.tsv!
                {"did_hex": "0x3221", "start": 12, "end": 12, "mask": "11111111b", "value_hex": "02", "function_name": "BRAND_NEW_CS_PARAM", "option_name": "mode_two"},
            ],
        ))
        assert cs_save["ok"] is True and cs_save["psdz_validated"] is True, cs_save
        saved_patches = cs_save["entry"]["patches"]
        saved_fn_names = {p["function_name"] for p in saved_patches}
        assert {"TC_MSA_MEMORY", "DISCOVERED_BLINK_PARAM", "BRAND_NEW_CS_PARAM"} == saved_fn_names, saved_patches
        # [UNDO] entry ALSO has untrimmed function names despite Java returning '.'!
        undo_fn_names = {p["function_name"] for p in cs_save["undo_entry"]["patches"]}
        assert {"TC_MSA_MEMORY", "DISCOVERED_BLINK_PARAM", "BRAND_NEW_CS_PARAM"} == undo_fn_names, cs_save["undo_entry"]
        # also_save_ocm_names skipped TC_MSA_MEMORY (verified official) and exported BRAND_NEW_CS_PARAM!
        assert any(r["name"] == "BRAND_NEW_CS_PARAM" for r in cs_save.get("ocm_names_saved") or []), cs_save
        assert any(r["existing_official_name"] == "TC_MSA_MEMORY" for r in cs_save.get("ocm_names_skipped_verified") or []), cs_save

        # (e) Bidirectional XML cheatsheet fallback: delete BRAND_NEW_CS_PARAM from my_names.tsv -> inspect STILL resolves it from wave10_test.xml (`cheatsheet_xml`)!
        del_ocm = json.loads(tools["esys_cafd_inspect_search"].fn(
            mode="delete_name",
            caf_id="000017BE",
            name_entries=[
                {"did_hex": "0x3221", "start": 12, "end": 12, "mask": "11111111b"},
                {"did_hex": "0x3221", "start": 12, "end": 12, "mask": "11111111b", "value_hex": "02"},
            ],
        ))
        assert del_ocm["ok"] is True and del_ocm["deleted_count"] == 2, del_ocm
        insp_xml_fb = json.loads(tools["esys_cafd_inspect_search"].fn(
            mode="inspect", caf_id="cafd_000017be.caf.062_010_112", query="BRAND_NEW_CS_PARAM",
        ))
        assert insp_xml_fb["ok"] is True and insp_xml_fb["function_count"] == 1, insp_xml_fb
        fb_fn = insp_xml_fb["datagroups"][0]["functions"][0]
        assert fb_fn["name"] == "BRAND_NEW_CS_PARAM" and fb_fn["name_source"] == "cheatsheet_xml" and fb_fn["name_verified"] is False

        # (f) Deleting both XML entries reloads OpenCAFDMap so BRAND_NEW_CS_PARAM disappears cleanly!
        d1 = json.loads(tools["esys_fdl_patch_ncd"].fn(delete_cheat_id=cs_save["cheat_id"]))
        d2 = json.loads(tools["esys_fdl_patch_ncd"].fn(delete_cheat_id=cs_save["undo_cheat_id"]))
        assert d1["ok"] is True and d2["ok"] is True and d2["file_removed"] is True
        insp_gone = json.loads(tools["esys_cafd_inspect_search"].fn(
            mode="inspect", caf_id="cafd_000017be.caf.062_010_112", query="BRAND_NEW_CS_PARAM",
        ))
        assert insp_gone["ok"] is True and insp_gone["function_count"] == 0, insp_gone
    finally:
        orch.close()


def test_wave12_esys_ultra_offline_parity(cfg, tmp_path, monkeypatch):
    """Wave 12: E-Sys Ultra offline feature parity pack (40 MCP tools intact):
      1. Offline FSC AppID descriptions (`esys_fsc_swt(action='describe'|'status')`)
      2. Offline SFA Token descriptions (`esys_secure_diagnostics(action='describe_sfa'|'status')`)
      3. Offline SVT Description & SVT-Editor multi-delete/filter (`esys_svt_tal_calculate(svt_action='describe'|'edit')`)
      4. KIS Exclusion (`esys_svt_tal_calculate(kis_exclude_ecus_hex=...)`)
      5. Expanded Full Backup (`vehicle_snapshot_backup(full_backup=True)` -> FA, SVT, NCDs, FP, FSC, DTC, I-Steps)
      6. Read ECU Serial Number & ECU Info (`vehicle_health_report(include_ecu_serials=True)`)
      7. Guarded Reboot ECU & Reboot all ECUs (`ista_abl_session(action='reboot_ecus', ecu_sgbds=['ALL'])` with DME exclusion)
      8. Customizable Java Heap (`workers.java_heap_mb` + `BMW_AI_BRIDGE_JAVA_HEAP_MB`)
    """
    import copy

    from bmw_ai_bridge.config import WorkersConfig, load_config
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.server import create_server

    vin = "WBXHT3C30G5E00001"

    # 8. Customizable Java Heap validation & env override
    with pytest.raises(ValueError, match="java_heap_mb"):
        WorkersConfig(ista_dotnet_exe=Path("a.exe"), esys_java_classes=Path("b"), java_heap_mb=256)
    with pytest.raises(ValueError, match="java_heap_mb"):
        WorkersConfig(ista_dotnet_exe=Path("a.exe"), esys_java_classes=Path("b"), java_heap_mb=32768)
    monkeypatch.setenv("BMW_AI_BRIDGE_JAVA_HEAP_MB", "4096")
    cfg_heap = load_config(ensure_dirs=False)
    assert cfg_heap.workers.java_heap_mb == 4096
    monkeypatch.delenv("BMW_AI_BRIDGE_JAVA_HEAP_MB", raising=False)

    cfg_l = copy.deepcopy(cfg)
    cfg_l.paths.data_dir = tmp_path / "data"
    cfg_l.paths.exports_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.safety.bus_mutex_name = f"Local\\BmwAiBridge_W12_{tmp_path.name}"
    cfg_l.safety.bus_state_file = str(tmp_path / "w12_bus.json")
    cfg_l.safety.require_golden_backup = False

    svt_src = tmp_path / "SVT_ist_w12.xml"
    svt_src.write_text(
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<svt><vin>{vin}</vin><standardSVT>'
        '<ecu><ecuIdentifier><baseVariant>DME_BAC2</baseVariant><diagAddress>12</diagAddress></ecuIdentifier>'
        '<standardSGBMIDs><id><processClass>SWFL</processClass><id>00001234</id><mainVersion>001</mainVersion><subVersion>002</subVersion><patchVersion>003</patchVersion></id></standardSGBMIDs></ecu>'
        '<ecu><ecuIdentifier><baseVariant>BDC_BODY</baseVariant><diagAddress>40</diagAddress></ecuIdentifier>'
        '<standardSGBMIDs><id><processClass>CAFD</processClass><id>000017BE</id><mainVersion>085</mainVersion><subVersion>010</subVersion><patchVersion>117</patchVersion></id></standardSGBMIDs></ecu>'
        '<ecu><ecuIdentifier><baseVariant>HU_NBT2</baseVariant><diagAddress>63</diagAddress></ecuIdentifier>'
        '<standardSGBMIDs>'
        '<id><processClass>CAFD</processClass><id>00001EF6</id><mainVersion>006</mainVersion><subVersion>031</subVersion><patchVersion>020</patchVersion></id>'
        '<id><processClass>IBAD</processClass><id>00002222</id><mainVersion>001</mainVersion><subVersion>000</subVersion><patchVersion>000</patchVersion></id>'
        '</standardSGBMIDs></ecu>'
        '</standardSVT></svt>',
        encoding="utf-8",
    )
    fa_src = tmp_path / "FA_w12.xml"
    fa_src.write_text(
        f'<fa:fa xmlns:fa="http://bmw.com/2005/psdz.data.fa"><fa:header vinLong="{vin}"/><fa:standardFA series="F048" typeKey="HT33"/></fa:fa>',
        encoding="utf-8",
    )

    orch = ExecutionOrchestrator(cfg_l)
    try:
        mcp = create_server(cfg_l, orchestrator=orch)
        tools = mcp._tool_manager._tools
        assert len(tools) == 40, f"Expected 40 MCP tools, got {len(tools)}"

        # 1. Offline FSC Descriptions + -swtstatus enrichment
        fsc_desc = json.loads(tools["esys_fsc_swt"].fn(action="describe", application_number="0143", upgrade_index="0001"))
        assert fsc_desc["ok"] is True and "CarPlay" in fsc_desc["fsc"]["name"], fsc_desc
        monkeypatch.setattr(
            orch.esys_cli,
            "run_batch",
            lambda args, **kw: {"ok": True, "stdout": "AppID 0x0143 Accepted\nAppID 0x00A0 Accepted\n"},
        )
        fsc_stat = json.loads(tools["esys_fsc_swt"].fn(action="status", vin=vin, dry_run=True))
        assert fsc_stat["ok"] is True and "0x0143" in fsc_stat.get("fsc_descriptions", {}), fsc_stat
        assert "0x00A0" in fsc_stat.get("fsc_descriptions", {}), fsc_stat

        # 2. Offline SFA Token Descriptions + status enrichment
        sfa_desc = json.loads(tools["esys_secure_diagnostics"].fn(action="describe_sfa", operation="001005"))
        assert sfa_desc["ok"] is True and "Driving Assistant Professional" in sfa_desc["sfa"]["name"], sfa_desc
        monkeypatch.setattr(
            orch.esys_java,
            "call",
            lambda cmd, params=None, **kw: (
                {"ok": True, "sfa_tokens": [{"feature_id": "0x001008", "status": "ENABLED"}]}
                if cmd == "live_secure_diagnostics"
                else {"ok": True}
            ),
        )
        sfa_stat = json.loads(tools["esys_secure_diagnostics"].fn(
            action="status", vin=vin, perform_auth_service29=False, dry_run=False,
        ))
        assert sfa_stat["ok"] is True and "0x001008" in sfa_stat.get("sfa_descriptions", {}), sfa_stat
        assert "Drive Recorder" in sfa_stat["sfa_tokens"][0]["sfa_description"], sfa_stat

        # 3. Offline SVT Description + SVT-Editor (multi-delete ECU + strip IBAD SWE)
        svt_desc = json.loads(tools["esys_svt_tal_calculate"].fn(svt_action="describe", svt_ist_xml_path=str(svt_src)))
        assert svt_desc["ok"] is True and svt_desc["ecu_count"] == 3, svt_desc
        dme_rec = next(e for e in svt_desc["ecus"] if e["diag_hex"] == "0x12")
        assert dme_rec["protected_dme"] is True and "Engine" in dme_rec["description"]

        svt_ed = json.loads(tools["esys_svt_tal_calculate"].fn(
            svt_action="edit",
            svt_ist_xml_path=str(svt_src),
            remove_ecus_hex=["0x12"],
            remove_process_classes=["IBAD"],
            out_svt_file="svt_edited_w12.xml",
        ))
        assert svt_ed["ok"] is True and svt_ed["ecus_before_count"] == 3 and svt_ed["ecus_after_count"] == 2, svt_ed
        assert svt_ed["swes_removed_count"] == 1 and Path(svt_ed["out_svt_path"]).is_file(), svt_ed
        assert "0x12" not in svt_ed["ecus_kept"]

        # 4. KIS Exclusion (strips 0x63 from temp SVT_ist before calculate_svt_tal & adds 0x63 to exclude_ecus_hex)
        kis_seen: dict[str, object] = {}
        def _fake_kis_java(cmd, params=None, **kw):
            params = params or {}
            if cmd == "calculate_svt_tal":
                kis_seen["exclude_ecus_hex"] = params.get("exclude_ecus_hex")
                kis_seen["svt_content"] = Path(params["svt_ist_file"]).read_text(encoding="utf-8")
                return {"ok": True, "svt_soll_xml": kis_seen["svt_content"], "tal_xml": "<tal/>"}
            return {"ok": True}
        monkeypatch.setattr(orch.esys_java, "call", _fake_kis_java)
        kis_res = json.loads(tools["esys_svt_tal_calculate"].fn(
            fa_xml_path=str(fa_src), svt_ist_xml_path=str(svt_src), kis_exclude_ecus_hex=["0x63"],
        ))
        assert kis_res["ok"] is True and "0x63" in (kis_seen.get("exclude_ecus_hex") or []), kis_res
        assert "HU_NBT2" not in kis_seen["svt_content"] and "BDC_BODY" in kis_seen["svt_content"]
        assert any(e["diag_hex"] == "0x63" for e in kis_res.get("kis_excluded_ecus") or []), kis_res
        assert kis_res.get("svt_soll_description", {}).get("ecu_count") == 2, kis_res

        # 5. Expanded Full Backup (full_backup=True -> FA, SVT, NCDs, FP, FSC with descriptions, I-Steps, DTC)
        def _fake_full_bkp_java(cmd, params=None, **kw):
            params = params or {}
            if cmd == "live_read_vcm":
                return {
                    "ok": True,
                    "vin": vin,
                    "fa_xml": fa_src.read_text(encoding="utf-8"),
                    "ecu_svt_xml": svt_src.read_text(encoding="utf-8"),
                    "istep_shipment": "F056-16-03-500",
                    "istep_last": "F056-22-07-530",
                    "istep_current": "F056-24-11-520",
                    "swt_status": [{"app_id": "0x0143", "status": "ACCEPTED"}],
                }
            if cmd == "live_read_ncds":
                out_d = Path(params["out_dir"])
                ncd_p = out_d / "40_000017be.ncd"
                ncd_p.write_bytes(b"\x01\x02\x03\x04")
                return {"ok": True, "count": 1, "saved_ncds": [{"diag_addr": "40", "cafd": "000017be", "path": str(ncd_p)}]}
            if cmd == "decode_fa_fp":
                return {"ok": True, "standard_fa": {"series": "F048", "type_key": "HT33", "sa_codes": ["6CP"]}}
            return {"ok": True}
        monkeypatch.setattr(orch.esys_java, "call", _fake_full_bkp_java)
        monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda **kw: {"state": "clear", "processes": [], "error": ""})
        def _fake_full_bkp_ed(cmd, params=None, **kw):
            params = params or {}
            if cmd == "ediabas_job":
                jb = str(params.get("job") or "").upper()
                if jb in ("STATUS_FAHRGESTELLNUMMER", "C_FG_LESEN", "AIF_LESEN"):
                    return {"ok": True, "sets": [{"FGNR": vin}]}
                if jb == "FS_LESEN":
                    return {"ok": True, "sets": [{}, {"F_ORT_NR": "0x8040B9", "F_ORT_TEXT": "Test DTC"}]}
            return {"ok": True}
        monkeypatch.setattr(orch.ista_net, "call", _fake_full_bkp_ed)
        fb_res = json.loads(tools["vehicle_snapshot_backup"].fn(vin=vin, full_backup=True, enet_ip="169.254.1.10"))
        assert fb_res["ok"] is True and fb_res["verification"]["ok"] is True, fb_res
        for req_key in ("fa_xml", "svt_ist_xml", "fp_decoded_json", "isteps_json", "fsc_status_json", "dtc_snapshot_json"):
            assert req_key in fb_res["files"] and Path(fb_res["files"][req_key]).is_file(), (req_key, fb_res["files"])
        fsc_saved = json.loads(Path(fb_res["files"]["fsc_status_json"]).read_text(encoding="utf-8"))
        assert "0x0143" in fsc_saved.get("fsc_descriptions", {}), fsc_saved

        # 6. Read ECU Serial Number & ECU Info via vehicle_health_report(include_ecu_serials=True)
        def _fake_hr_serials(cmd, params=None, **kw):
            params = params or {}
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd == "ediabas_job":
                jb = str(params.get("job") or "").upper()
                sg = str(params.get("sgbd") or "").lower()
                if jb in ("STATUS_FAHRGESTELLNUMMER", "C_FG_LESEN"):
                    return {"ok": True, "sets": [{"FGNR": vin}]}
                if jb == "IDENT":
                    if sg in ("g_cas", "g_kombi"):
                        return {"ok": True, "sets": [{"VARIANTE": f"{sg}_prg", "ID_SG_ADR": "0x40" if sg == "g_cas" else "0x60", "ID_BMW_NR": "9389123", "ID_HW_NR": "001", "ID_DATUM": "2016-05-12"}]}
                    return {"ok": False}
                if jb == "SERIENNUMMER_LESEN":
                    return {"ok": True, "sets": [{"SERIENNUMMER": f"SN_{sg.upper()}_001"}]}
                if jb == "FS_LESEN":
                    return {"ok": True, "sets": [{}]}
                return {"ok": True, "sets": [{"STAT_UBATT": 13.6}]}
            return {"ok": True}
        monkeypatch.setattr(orch.ista_net, "call", _fake_hr_serials)
        hr_res = json.loads(tools["vehicle_health_report"].fn(
            interface="ENET", enet_ip="169.254.1.10", vin_hint=vin,
            scan_mode="f48_groups", include_freeze_frames=False, include_ecu_serials=True,
        ))
        assert hr_res["ok"] is True and len(hr_res.get("ecu_serials") or []) == 2, hr_res
        assert any(e["serial_number"] == "SN_G_CAS_001" and e["diag_hex"] == "0x40" for e in hr_res["ecu_serials"]), hr_res["ecu_serials"]

        # 7. Guarded Reboot all ECUs (`ista_abl_session(action='reboot_ecus', ecu_sgbds=['ALL'])`) auto-excludes DME!
        orch.arbiter.record_vehicle_context(
            vin=vin, interface="ENET", target_ip="169.254.1.10",
            voltage_v=13.6, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P", telemetry_source="live_ediabas",
        )
        # Restrict the synthetic topology to responding modules and a genuinely optional target.
        monkeypatch.setattr("bmw_ai_bridge.tools.ista_live_tools.UNIVERSAL_SCAN_GROUPS",
                            {"BN2020": ["g_cas", "g_kombi", "g_motor", "g_pdc"]})
        reset_called: list[str] = []
        def _fake_reboot_ed(cmd, params=None, **kw):
            params = params or {}
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd == "ediabas_job":
                jb = str(params.get("job") or "").upper()
                sg = str(params.get("sgbd") or "").lower()
                if jb == "IDENT":
                    if sg in ("g_cas", "g_kombi", "g_motor"):
                        return {"ok": True}
                    return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}
                if jb == "STEUERGERAETE_RESET":
                    reset_called.append(sg)
                    return {"ok": True, "job_status": "OKAY"}
            return {"ok": True}
        monkeypatch.setattr(orch.ista_net, "call", _fake_reboot_ed)
        rb_dry = json.loads(tools["ista_abl_session"].fn(
            action="reboot_ecus", ecu_sgbds=["ALL"], vin=vin, interface="ENET", enet_ip="169.254.1.10",
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert rb_dry["ok"] is True and rb_dry.get("plan_hash"), rb_dry
        assert "g_motor" in rb_dry["excluded_dme_sgbds"] and "g_motor" not in rb_dry["target_sgbds"], rb_dry

        rb_live = json.loads(tools["ista_abl_session"].fn(
            action="reboot_ecus", ecu_sgbds=["ALL"], vin=vin, interface="ENET", enet_ip="169.254.1.10",
            confirm_vehicle_stationary_pn_brake=True, dry_run=False, confirm_plan_hash=rb_dry["plan_hash"],
        ))
        assert rb_live["ok"] is True and rb_live["rebooted_ok"] == 2 and "g_motor" not in reset_called, (rb_live, reset_called)
    finally:
        orch.close()
