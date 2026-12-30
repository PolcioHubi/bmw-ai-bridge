"""Offline regression tests for Wave 2C Java worker audit remediations (A04, A05, A08, D09, D10).

Exercises the compiled Java 11 worker classes in ``workers/esys-java/`` directly via a minimal
in-process JVM harness against synthetic PSdZ/XML objects (no vehicle, no network, no live E-Sys).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
ESYS_JAVA_DIR = REPO_ROOT / "workers" / "esys-java"
ESYS_LIB_CANDIDATES = (
    Path(r"C:\EC-APPS\E-Sys2510\lib"),
    Path(r"C:\EC-APPS\E-Sys\lib"),
    Path(r"C:\EC-APPS\E-Sys2610\lib"),
    Path(r"C:\EC-APPS\E-Sys2410\lib"),
    Path(r"C:\EC-APPS\E-Sys2310\lib"),
)

_HARNESS_JAVA = r"""
import com.bmw.psdz.api.data.ProcessClass;
import com.bmw.psdz.api.data.SGBMID;
import com.bmw.psdz.api.data.SVT;
import com.bmw.psdz.api.data.StandardSVK;
import com.bmw.psdz.api.data.caf.NCD;
import com.bmw.psdz.api.data.ecu.DiagAddress;
import com.bmw.psdz.api.data.ecu.ECU;
import com.bmw.psdz.api.data.ecu.ECUDetailInfo;
import com.bmw.psdz.api.data.ecu.ECUIdentifier;
import com.bmw.psdz.api.data.ecu.ECUStatusInfo;
import com.google.gson.Gson;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class Wave2CJavaHarness {
    private static final Gson GSON = new Gson();

    private static ECU makeEcu(int diagAddr, String baseVar, String btldId, String cafdId, int cafdPatch) {
        ECUIdentifier ecuId = new ECUIdentifier(new DiagAddress(diagAddr), baseVar);
        ECU ecu = new ECU(ecuId);
        ecu.setBaseVariant(baseVar);
        ecu.setDetailInfo(new ECUDetailInfo((byte) (
            ECUDetailInfo.ISO14229_MASK | ECUDetailInfo.FLASH_MASK | ECUDetailInfo.CODING_MASK
        )));
        ecu.setStatusInfo(new ECUStatusInfo((byte) (
            ECUStatusInfo.IDENTIY_RESPONSE_MASK | ECUStatusInfo.SVKREAD_MASK
        )));
        StandardSVK svk = new StandardSVK();
        svk.setSVKVersion((byte) 1);
        svk.add(new SGBMID(ProcessClass.PC_BTLD, Long.parseLong(btldId, 16), 62, 10, 1));
        svk.add(new SGBMID(ProcessClass.PC_CAFD, Long.parseLong(cafdId, 16), 62, 10, cafdPatch));
        ecu.setSVK(svk);
        return ecu;
    }

    private static File writeSvtFile(File tmpDir, String name, ECU... ecus) throws Exception {
        SVT svt = new SVT();
        svt.setVersion(1);
        svt.setCreatedBy("wave2c-test");
        for (ECU e : ecus) {
            svt.addECU(e, false, false);
        }
        File out = new File(tmpDir, name);
        Files.writeString(out.toPath(), svt.getAsXML(), StandardCharsets.UTF_8);
        return out;
    }

    private static SGBMID makeCafd(String id, int maj, int sub, int pat) {
        return new SGBMID(ProcessClass.PC_CAFD, Long.parseLong(id, 16), maj, sub, pat);
    }

    private static String expectIae(Runnable r) {
        try {
            r.run();
            return "NO_EXCEPTION";
        } catch (IllegalArgumentException iae) {
            return "IAE:" + iae.getMessage();
        } catch (Throwable t) {
            return "OTHER:" + t.getClass().getSimpleName() + ":" + t.getMessage();
        }
    }

    private static Map<String, Object> runA04(File tmpDir) throws Exception {
        Map<String, Object> out = new LinkedHashMap<>();
        SGBMID targetCaf = makeCafd("000017BE", 62, 10, 112);

        // 1. Two ECUs, same exact CAFD, DIFFERENT BTLDs (order A and reversed order B)
        File svtAmbA = writeSvtFile(tmpDir, "svt_amb_a.xml",
            makeEcu(0x40, "BDC_BODY", "00002418", "000017BE", 112),
            makeEcu(0x63, "HU_NBT2", "00009999", "000017BE", 112)
        );
        File svtAmbB = writeSvtFile(tmpDir, "svt_amb_b.xml",
            makeEcu(0x63, "HU_NBT2", "00009999", "000017BE", 112),
            makeEcu(0x40, "BDC_BODY", "00002418", "000017BE", 112)
        );

        out.put("ambiguous_order_a", expectIae(() -> {
            try { PsdzNcdPatcher.resolveBtldFromSvt(svtAmbA.getAbsolutePath(), targetCaf); }
            catch (RuntimeException re) { throw re; }
            catch (Exception e) { throw new RuntimeException(e); }
        }));
        out.put("ambiguous_order_b", expectIae(() -> {
            try { PsdzNcdPatcher.resolveBtldFromSvt(svtAmbB.getAbsolutePath(), targetCaf); }
            catch (RuntimeException re) { throw re; }
            catch (Exception e) { throw new RuntimeException(e); }
        }));

        // 2. Explicit ecu_addr disambiguates cleanly in either order
        SGBMID dis40 = PsdzNcdPatcher.resolveBtldFromSvt(svtAmbB.getAbsolutePath(), targetCaf, "0x40");
        SGBMID dis63 = PsdzNcdPatcher.resolveBtldFromSvt(svtAmbA.getAbsolutePath(), targetCaf, "63");
        out.put("disambiguated_40", dis40 != null ? dis40.toString() : null);
        out.put("disambiguated_63", dis63 != null ? dis63.toString() : null);

        // 3. Two ECUs, same CAFD, SAME BTLD -> unambiguous
        File svtSameBtld = writeSvtFile(tmpDir, "svt_same_btld.xml",
            makeEcu(0x40, "BDC_BODY", "00002418", "000017BE", 112),
            makeEcu(0x63, "HU_NBT2", "00002418", "000017BE", 112)
        );
        SGBMID sameRes = PsdzNcdPatcher.resolveBtldFromSvt(svtSameBtld.getAbsolutePath(), targetCaf);
        out.put("same_btld_unambiguous", sameRes != null ? sameRes.toString() : null);

        // 4. Exact versioned CAFD match wins over earlier bare-ID match regardless of XML order
        File svtExactVsId = writeSvtFile(tmpDir, "svt_exact_vs_id.xml",
            makeEcu(0x63, "HU_NBT2", "00009999", "000017BE", 100),
            makeEcu(0x40, "BDC_BODY", "00002418", "000017BE", 112)
        );
        SGBMID exactWins = PsdzNcdPatcher.resolveBtldFromSvt(svtExactVsId.getAbsolutePath(), targetCaf);
        out.put("exact_wins_over_bare_id", exactWins != null ? exactWins.toString() : null);

        // 5. Bare-ID fallback ambiguity with two different BTLDs -> throws IAE
        File svtBareAmb = writeSvtFile(tmpDir, "svt_bare_amb.xml",
            makeEcu(0x40, "BDC_BODY", "00002418", "000017BE", 100),
            makeEcu(0x63, "HU_NBT2", "00009999", "000017BE", 101)
        );
        out.put("bare_id_ambiguous", expectIae(() -> {
            try { PsdzNcdPatcher.resolveBtldFromSvt(svtBareAmb.getAbsolutePath(), targetCaf); }
            catch (RuntimeException re) { throw re; }
            catch (Exception e) { throw new RuntimeException(e); }
        }));
        return out;
    }

    private static Map<String, Object> runA05() throws Exception {
        Map<String, Object> out = new LinkedHashMap<>();

        // 1. Disjoint bitmasks in same byte -> allowed
        PsdzNcdDiffService.BitPatchConflictTracker tDisjoint = new PsdzNcdDiffService.BitPatchConflictTracker();
        tDisjoint.recordCoding1BytePatch("patch[0] (0x3000/FN_A)", "0x3000", 2, 2, 0x03, "00000011b", "02");
        tDisjoint.recordCoding1BytePatch("patch[1] (0x3000/FN_B)", "0x3000", 2, 2, 0x0C, "00001100b", "03");
        tDisjoint.recordCoding1BytePatch("patch[2] (0x3000/FN_C)", "0x3000", 2, 2, 0xF0, "11110000b", "0A");
        out.put("disjoint_ok", true);

        // 2. Identical duplicate target value -> allowed
        PsdzNcdDiffService.BitPatchConflictTracker tDup = new PsdzNcdDiffService.BitPatchConflictTracker();
        tDup.recordCoding1BytePatch("patch[0] (0x3000/FN_A)", "0x3000", 2, 2, 0x03, "00000011b", "02");
        tDup.recordCoding1BytePatch("patch[1] (0x3000/FN_A_ALIAS)", "0x3000", 2, 2, 0x03, "00000011b", "0x02");
        out.put("identical_dup_ok", true);

        // 3. Same coordinate conflicting values -> IAE naming both entries
        out.put("exact_conflict", expectIae(() -> {
            PsdzNcdDiffService.BitPatchConflictTracker t = new PsdzNcdDiffService.BitPatchConflictTracker();
            t.recordCoding1BytePatch("patch[0] (0x3000/FN_FIRST)", "0x3000", 2, 2, 0x03, "00000011b", "01");
            t.recordCoding1BytePatch("patch[1] (0x3000/FN_SECOND)", "0x3000", 2, 2, 0x03, "00000011b", "02");
        }));

        // 4. Partial overlapping bitmasks (0x03 vs 0x06) conflicting on bit 1 (both orders)
        out.put("partial_conflict_ab", expectIae(() -> {
            PsdzNcdDiffService.BitPatchConflictTracker t = new PsdzNcdDiffService.BitPatchConflictTracker();
            t.recordCoding1BytePatch("patch[0] (0x3000/LOW_MASK)", "0x3000", 5, 5, 0x03, "00000011b", "02");
            t.recordCoding1BytePatch("patch[1] (0x3000/MID_MASK)", "0x3000", 5, 5, 0x06, "00000110b", "00");
        }));
        out.put("partial_conflict_ba", expectIae(() -> {
            PsdzNcdDiffService.BitPatchConflictTracker t = new PsdzNcdDiffService.BitPatchConflictTracker();
            t.recordCoding1BytePatch("patch[0] (0x3000/MID_MASK)", "0x3000", 5, 5, 0x06, "00000110b", "00");
            t.recordCoding1BytePatch("patch[1] (0x3000/LOW_MASK)", "0x3000", 5, 5, 0x03, "00000011b", "02");
        }));

        // 5. Partial overlapping bitmasks agreeing on shared bit 1 -> allowed
        PsdzNcdDiffService.BitPatchConflictTracker tAgree = new PsdzNcdDiffService.BitPatchConflictTracker();
        tAgree.recordCoding1BytePatch("patch[0] (0x3000/LOW_MASK)", "0x3000", 5, 5, 0x03, "00000011b", "02");
        tAgree.recordCoding1BytePatch("patch[1] (0x3000/MID_MASK)", "0x3000", 5, 5, 0x06, "00000110b", "03");
        out.put("partial_agree_ok", true);

        // 6. Word-layout FDL conflict vs disjoint
        Document wordDoc = PsdzPathXmlUtils.parseXmlSafely(
            "<root>"
            + "<function name=\"W_A\"><storageInfo><start>1</start><end>1</end><mask>0x000F</mask></storageInfo></function>"
            + "<function name=\"W_B\"><storageInfo><start>1</start><end>1</end><mask>0x00F0</mask></storageInfo></function>"
            + "<function name=\"W_C\"><storageInfo><start>1</start><end>1</end><mask>0x000C</mask></storageInfo></function>"
            + "</root>"
        );
        Element wA = (Element) wordDoc.getElementsByTagName("function").item(0);
        Element wB = (Element) wordDoc.getElementsByTagName("function").item(1);
        Element wC = (Element) wordDoc.getElementsByTagName("function").item(2);
        PsdzNcdDiffService.BitPatchConflictTracker tWordOk = new PsdzNcdDiffService.BitPatchConflictTracker();
        tWordOk.recordFdlFunctionPatch("patch[0] (0x3000/W_A)", "0x3000", wA, "0005", true, false, 0);
        tWordOk.recordFdlFunctionPatch("patch[1] (0x3000/W_B)", "0x3000", wB, "000A", true, false, 1);
        out.put("word_disjoint_ok", true);
        out.put("word_conflict", expectIae(() -> {
            PsdzNcdDiffService.BitPatchConflictTracker t = new PsdzNcdDiffService.BitPatchConflictTracker();
            t.recordFdlFunctionPatch("patch[0] (0x3000/W_A)", "0x3000", wA, "000F", true, false, 0);
            t.recordFdlFunctionPatch("patch[1] (0x3000/W_C)", "0x3000", wC, "0000", true, false, 2);
        }));

        // 7. Coding 2/3 cross-group conflict on flat byte offset + boolean alias equivalence
        Document c23Doc = PsdzPathXmlUtils.parseXmlSafely(
            "<root>"
            + "<function name=\"C23_BOOL\" ncdDataType=\"boolean\"><storageInfo><start>4</start><end>4</end><mask>04</mask></storageInfo></function>"
            + "<function name=\"C23_OTHER\" ncdDataType=\"uint8\"><storageInfo><start>4</start><end>4</end><mask>0C</mask></storageInfo></function>"
            + "</root>"
        );
        Element cBool = (Element) c23Doc.getElementsByTagName("function").item(0);
        Element cOther = (Element) c23Doc.getElementsByTagName("function").item(1);
        PsdzNcdDiffService.BitPatchConflictTracker tC23Alias = new PsdzNcdDiffService.BitPatchConflictTracker();
        tC23Alias.recordFdlFunctionPatch("patch[0] (GRP1/C23_BOOL)", "GRP1", cBool, "01", false, true, 0);
        tC23Alias.recordFdlFunctionPatch("patch[1] (GRP2/C23_BOOL_HEX)", "GRP2", cBool, "04", false, true, 0);
        out.put("coding23_bool_alias_ok", true);
        out.put("coding23_cross_group_conflict", expectIae(() -> {
            PsdzNcdDiffService.BitPatchConflictTracker t = new PsdzNcdDiffService.BitPatchConflictTracker();
            t.recordFdlFunctionPatch("patch[0] (GRP1/C23_BOOL)", "GRP1", cBool, "01", false, true, 0);
            t.recordFdlFunctionPatch("patch[1] (GRP2/C23_OTHER)", "GRP2", cOther, "08", false, true, 1);
        }));
        return out;
    }

    private static Map<String, Object> runA08() {
        Map<String, Object> out = new LinkedHashMap<>();
        SGBMID caf = makeCafd("000017BE", 62, 10, 112);

        // 1. Both block maps empty, no filter -> matches_target=false, compared_blocks=0, comparison_evidence=false
        out.put("empty_unfiltered", PsdzNcdDiffService.diffCoding1BlockMaps(
            caf, Map.of(), Map.of(), List.of(), null
        ));

        // 2. Both block maps empty, with filter -> matches_target=false, filter_matched=false
        out.put("empty_filtered", PsdzNcdDiffService.diffCoding1BlockMaps(
            caf, Map.of(), Map.of(), List.of(), "0x3000"
        ));

        // 3. Non-empty identical block with 1 mapped function -> matches_target=true, comparison_evidence=true, raw_bytes_equal=true
        Map<String, Object> fn1 = new LinkedHashMap<>();
        fn1.put("index", 0);
        fn1.put("name", "TEST_FN");
        fn1.put("start", 0);
        fn1.put("end", 0);
        fn1.put("mask", 0x01);
        fn1.put("mask_hex", "0x01");
        fn1.put("mask_bin", "00000001b");
        fn1.put("options", List.of());
        Map<String, Object> grp = new LinkedHashMap<>();
        grp.put("did_hex", "0x3000");
        grp.put("name", "DG_TEST");
        grp.put("datagroup_class", "USER");
        grp.put("functions", List.of(fn1));
        Map<String, byte[]> bmA = new LinkedHashMap<>();
        bmA.put("0x3000", new byte[]{0x01});
        Map<String, byte[]> bmB = new LinkedHashMap<>();
        bmB.put("0x3000", new byte[]{0x01});
        out.put("non_empty_equal", PsdzNcdDiffService.diffCoding1BlockMaps(
            caf, bmA, bmB, List.of(grp), null
        ));

        // 4. Mapped function equal (bit 0 = 1), unmapped bit 7 differs -> raw_bytes_equal=false, matches_target=false
        Map<String, byte[]> bmBUnmapped = new LinkedHashMap<>();
        bmBUnmapped.put("0x3000", new byte[]{(byte) 0x81});
        out.put("unmapped_byte_diff", PsdzNcdDiffService.diffCoding1BlockMaps(
            caf, bmA, bmBUnmapped, List.of(grp), null
        ));

        // 5. buildFdlDiffResult with empty Coding1 NCD block maps -> compared_blocks=0, matches_target=false, comparison_evidence=false
        NCD emptyNcdA = new NCD(List.of(), "01.00.00", null, null, new byte[0], "", 0, true, 0, false);
        NCD emptyNcdB = new NCD(List.of(), "01.00.00", null, null, new byte[0], "", 0, true, 0, false);
        out.put("fdl_empty_blocks", PsdzNcdDiffService.buildFdlDiffResult(
            caf, Map.of("0x3000/FN", "0x01"), Map.of("0x3000/FN", "0x01"), emptyNcdA, emptyNcdB, null
        ));

        // 6. buildFdlDiffResult with equal functions but different raw bytes -> raw_bytes_equal=false, matches_target=false
        NCD ncdA = new NCD(List.of(new NCD.Coding1NcdEntry(0x3000, new byte[]{0x01}, true)),
            "01.00.00", null, null, new byte[0], "", 0, true, 0, false);
        NCD ncdBDiff = new NCD(List.of(new NCD.Coding1NcdEntry(0x3000, new byte[]{(byte) 0x81}, true)),
            "01.00.00", null, null, new byte[0], "", 0, true, 0, false);
        out.put("fdl_equal_fn_diff_raw", PsdzNcdDiffService.buildFdlDiffResult(
            caf, Map.of("0x3000/FN", "0x01"), Map.of("0x3000/FN", "0x01"), ncdA, ncdBDiff, null
        ));

        // 7. buildFdlDiffResult with equal functions and equal raw bytes -> matches_target=true
        NCD ncdBSame = new NCD(List.of(new NCD.Coding1NcdEntry(0x3000, new byte[]{0x01}, true)),
            "01.00.00", null, null, new byte[0], "", 0, true, 0, false);
        out.put("fdl_full_equal", PsdzNcdDiffService.buildFdlDiffResult(
            caf, Map.of("0x3000/FN", "0x01"), Map.of("0x3000/FN", "0x01"), ncdA, ncdBSame, null
        ));
        return out;
    }

    private static Map<String, Object> runD09() {
        Map<String, Object> out = new LinkedHashMap<>();
        SGBMID caf = makeCafd("000017BE", 62, 10, 112);

        NCD ncdA = new NCD(List.of(
            new NCD.Coding1NcdEntry(0x3000, new byte[]{0x01}, true),
            new NCD.Coding1NcdEntry(0x3001, new byte[]{0x10}, true)
        ), "01.00.00", null, null, new byte[0], "", 0, true, 0, false);
        NCD ncdBRawDiff = new NCD(List.of(
            new NCD.Coding1NcdEntry(0x3000, new byte[]{0x01}, true),
            new NCD.Coding1NcdEntry(0x3001, new byte[]{0x20}, true)
        ), "01.00.00", null, null, new byte[0], "", 0, true, 0, false);

        // 1. Equal decoded functions, different raw bytes -> propagated faithfully
        Map<String, Object> fdlDiffRaw = PsdzNcdDiffService.buildFdlDiffResult(
            caf,
            Map.of("0x3000/FN_A", "0x01", "0x3001/FN_B", "0x10"),
            Map.of("0x3000/FN_A", "0x01", "0x3001/FN_B", "0x10"),
            ncdA, ncdBRawDiff, null
        );
        Map<String, Object> faOutRaw = new LinkedHashMap<>();
        PsdzFaService.propagateFdlDiffFields(faOutRaw, fdlDiffRaw, null);
        out.put("equal_fn_raw_diff", faOutRaw);

        // 2. Filtered to 0x3000 while raw diff is in 0x3001 -> filter_matched=true, raw_bytes_equal=false, matches_target=true
        Map<String, Object> fdlDiffFiltered = PsdzNcdDiffService.buildFdlDiffResult(
            caf,
            Map.of("0x3000/FN_A", "0x01", "0x3001/FN_B", "0x10"),
            Map.of("0x3000/FN_A", "0x01", "0x3001/FN_B", "0x20"),
            ncdA, ncdBRawDiff, "0x3000"
        );
        Map<String, Object> faOutFiltered = new LinkedHashMap<>();
        PsdzFaService.propagateFdlDiffFields(faOutFiltered, fdlDiffFiltered, "0x3000");
        out.put("diff_outside_filter", faOutFiltered);

        // 3. Filter miss -> filter_matched=false, matches_target=false, comparison_evidence=false
        Map<String, Object> fdlDiffMiss = PsdzNcdDiffService.buildFdlDiffResult(
            caf,
            Map.of("0x3000/FN_A", "0x01"),
            Map.of("0x3000/FN_A", "0x01"),
            ncdA, ncdA, "0x9999"
        );
        Map<String, Object> faOutMiss = new LinkedHashMap<>();
        PsdzFaService.propagateFdlDiffFields(faOutMiss, fdlDiffMiss, "0x9999");
        out.put("filter_miss", faOutMiss);

        // 4. Full equality
        Map<String, Object> fdlDiffEq = PsdzNcdDiffService.buildFdlDiffResult(
            caf,
            Map.of("0x3000/FN_A", "0x01"),
            Map.of("0x3000/FN_A", "0x01"),
            ncdA, ncdA, null
        );
        Map<String, Object> faOutEq = new LinkedHashMap<>();
        PsdzFaService.propagateFdlDiffFields(faOutEq, fdlDiffEq, null);
        out.put("full_equal", faOutEq);
        return out;
    }

    private static Element parseValuesContainer(String xml) throws Exception {
        Document doc = PsdzPathXmlUtils.parseXmlSafely(xml);
        Element vals = PsdzPathXmlUtils.findFirstByLocalName(doc.getDocumentElement(), "values");
        return vals != null ? vals : doc.getDocumentElement();
    }

    private static Map<String, Object> runD10() throws Exception {
        Map<String, Object> out = new LinkedHashMap<>();

        // 1. Valid byte units
        out.put("valid_bytes", PsdzCafdInspector.extractUnitValsHex(
            parseValuesContainer("<function><storageInfo><start>0</start><end>2</end></storageInfo>"
                + "<condParam><values><unitVal position=\"0\">1</unitVal><unitVal position=\"1\">0A</unitVal><unitVal position=\"2\">FF</unitVal></values></condParam></function>"),
            2
        ));

        // 2. Valid word units
        out.put("valid_words", PsdzCafdInspector.extractUnitValsHex(
            parseValuesContainer("<function><storageInfo><start>0</start><end>1</end></storageInfo>"
                + "<condParam><values><unitVal position=\"0\">1</unitVal><unitVal position=\"1\">00FF</unitVal></values></condParam></function>"),
            4
        ));

        // 3. Permissible sparse gap within declared span [0..2]
        out.put("valid_sparse_gap", PsdzCafdInspector.extractUnitValsHex(
            parseValuesContainer("<function><storageInfo><start>0</start><end>2</end></storageInfo>"
                + "<condParam><values><unitVal position=\"0\">01</unitVal><unitVal position=\"2\">03</unitVal></values></condParam></function>"),
            2
        ));

        // 4. Identical duplicate at same position -> allowed
        out.put("identical_duplicate", PsdzCafdInspector.extractUnitValsHex(
            parseValuesContainer("<function><storageInfo><start>0</start><end>1</end></storageInfo>"
                + "<condParam><values><unitVal position=\"0\">0A</unitVal><unitVal position=\"0\">0x0a</unitVal></values></condParam></function>"),
            2
        ));

        // 5. Negative position -> rejected
        Element negEl = parseValuesContainer("<values><unitVal position=\"-1\">01</unitVal></values>");
        out.put("negative_pos", expectIae(() -> PsdzCafdInspector.extractUnitValsHex(negEl, 2)));

        // 6. Non-numeric position -> rejected
        Element badPosEl = parseValuesContainer("<values><unitVal position=\"abc\">01</unitVal></values>");
        out.put("non_numeric_pos", expectIae(() -> PsdzCafdInspector.extractUnitValsHex(badPosEl, 2)));

        // 7. Conflicting duplicate position -> rejected
        Element dupConflictEl = parseValuesContainer(
            "<function><storageInfo><start>0</start><end>1</end></storageInfo>"
            + "<condParam><values><unitVal position=\"1\">0A</unitVal><unitVal position=\"1\">0B</unitVal></values></condParam></function>"
        );
        out.put("conflicting_duplicate", expectIae(() -> PsdzCafdInspector.extractUnitValsHex(dupConflictEl, 2)));

        // 8. Position exceeding declared <storageInfo> span (start=0, end=1 -> width 2, pos=2) -> rejected
        Element overflowEl = parseValuesContainer(
            "<function><storageInfo><start>0</start><end>1</end></storageInfo>"
            + "<condParam><values><unitVal position=\"2\">01</unitVal></values></condParam></function>"
        );
        out.put("exceeds_declared_width", expectIae(() -> PsdzCafdInspector.extractUnitValsHex(overflowEl, 2)));

        // 9. Invalid hex syntax -> rejected
        Element badHexEl = parseValuesContainer("<values><unitVal position=\"0\">ZZ</unitVal></values>");
        out.put("invalid_hex_syntax", expectIae(() -> PsdzCafdInspector.extractUnitValsHex(badHexEl, 2)));

        // 10. Hex value wider than unit width (3 hex digits in byte layout, 5 in word layout) -> rejected
        Element wideByteEl = parseValuesContainer("<values><unitVal position=\"0\">1FF</unitVal></values>");
        out.put("hex_wider_than_byte", expectIae(() -> PsdzCafdInspector.extractUnitValsHex(wideByteEl, 2)));
        Element wideWordEl = parseValuesContainer("<values><unitVal position=\"0\">1FFFF</unitVal></values>");
        out.put("hex_wider_than_word", expectIae(() -> PsdzCafdInspector.extractUnitValsHex(wideWordEl, 4)));

        // 11. Huge undeclared position (safety cap) -> rejected
        Element hugePosEl = parseValuesContainer("<values><unitVal position=\"99999\">01</unitVal></values>");
        out.put("exceeds_undeclared_cap", expectIae(() -> PsdzCafdInspector.extractUnitValsHex(hugePosEl, 2)));
        return out;
    }

    public static void main(String[] args) throws Exception {
        File tmpDir = new File(args[0]);
        Map<String, Object> all = new LinkedHashMap<>();
        all.put("a04", runA04(tmpDir));
        all.put("a05", runA05());
        all.put("a08", runA08());
        all.put("d09", runD09());
        all.put("d10", runD10());
        System.out.println(GSON.toJson(all));
    }
}
"""


def _find_esys_lib_dir() -> Path | None:
    for cand in ESYS_LIB_CANDIDATES:
        if cand.is_dir():
            return cand
    return None


def _build_esys_classpath(esys_lib: Path, extra_dirs: list[Path]) -> str:
    entries: list[str] = [str(d) for d in extra_dirs]
    entries.extend(str(p) for p in sorted(esys_lib.rglob("*.jar")))
    return ";".join(entries)


@pytest.fixture(scope="module")
def java_harness_results(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    javac = shutil.which("javac")
    java = shutil.which("java")
    esys_lib = _find_esys_lib_dir()
    if not javac or not java or esys_lib is None:
        pytest.skip("JDK (java/javac) or E-Sys lib JARs not available on host")

    work_dir = tmp_path_factory.mktemp("wave2c_java_harness")
    harness_src = work_dir / "Wave2CJavaHarness.java"
    harness_src.write_text(_HARNESS_JAVA, encoding="utf-8")

    cp = _build_esys_classpath(esys_lib, [ESYS_JAVA_DIR, work_dir])
    comp = subprocess.run(
        [javac, "--release", "11", "-encoding", "UTF-8", "-proc:none", "-cp", cp, "-d", str(work_dir), str(harness_src)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert comp.returncode == 0, f"Harness javac failed:\nSTDOUT:\n{comp.stdout}\nSTDERR:\n{comp.stderr}"

    run = subprocess.run(
        [java, "-cp", cp, "Wave2CJavaHarness", str(work_dir)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert run.returncode == 0, f"Harness java failed:\nSTDOUT:\n{run.stdout}\nSTDERR:\n{run.stderr}"
    lines = [ln.strip() for ln in run.stdout.splitlines() if ln.strip()]
    assert lines, f"Empty harness output; stderr={run.stderr}"
    return json.loads(lines[-1])


class TestJavaWorkerInvariants:
    """Static invariants that always run without needing a JVM."""

    def test_all_java_files_within_1800_line_srp_cap(self) -> None:
        java_files = sorted(ESYS_JAVA_DIR.glob("*.java"))
        assert len(java_files) == 14, f"Expected 14 Java worker source files, found {len(java_files)}"
        over_cap = {}
        for jf in java_files:
            line_count = len(jf.read_text(encoding="utf-8").splitlines())
            if line_count > 1800:
                over_cap[jf.name] = line_count
        assert not over_cap, f"Java files exceed 1,800-line SRP cap: {over_cap}"

    def test_compiled_classes_exist_and_target_java_11(self) -> None:
        required_classes = (
            "EsysPsdzWorker.class",
            "PsdzNcdPatcher.class",
            "PsdzFaService.class",
            "PsdzNcdDiffService.class",
            "PsdzCafdInspector.class",
        )
        for cls_name in required_classes:
            cls_path = ESYS_JAVA_DIR / "build" / cls_name
            assert cls_path.is_file(), f"Missing compiled class: {cls_path}"
            raw = cls_path.read_bytes()
            assert raw[:4] == b"\xca\xfe\xba\xbe", f"Invalid class magic in {cls_name}"
            major = int.from_bytes(raw[6:8], "big")
            assert major == 55, f"{cls_name} compiled for class major {major}, expected 55 (Java 11)"


class TestA04BtldAmbiguity:
    def test_ambiguous_btld_across_ecus_rejected_in_both_xml_orders(self, java_harness_results: dict[str, Any]) -> None:
        a04 = java_harness_results["a04"]
        for key in ("ambiguous_order_a", "ambiguous_order_b"):
            msg = str(a04[key])
            assert msg.startswith("IAE:"), f"{key} should throw IllegalArgumentException, got {msg}"
            assert "Ambiguous BTLD" in msg
            assert "0x40" in msg and "0x63" in msg

    def test_explicit_ecu_addr_disambiguates_btld(self, java_harness_results: dict[str, Any]) -> None:
        a04 = java_harness_results["a04"]
        assert "00002418" in str(a04["disambiguated_40"])
        assert "00009999" in str(a04["disambiguated_63"])

    def test_same_btld_across_multiple_ecus_is_unambiguous(self, java_harness_results: dict[str, Any]) -> None:
        a04 = java_harness_results["a04"]
        assert "00002418" in str(a04["same_btld_unambiguous"])

    def test_exact_versioned_cafd_beats_earlier_bare_id_match(self, java_harness_results: dict[str, Any]) -> None:
        a04 = java_harness_results["a04"]
        assert "00002418" in str(a04["exact_wins_over_bare_id"])

    def test_bare_id_fallback_ambiguity_is_rejected(self, java_harness_results: dict[str, Any]) -> None:
        a04 = java_harness_results["a04"]
        msg = str(a04["bare_id_ambiguous"])
        assert msg.startswith("IAE:") and "Ambiguous BTLD" in msg


class TestA05BitConflictDetection:
    def test_disjoint_and_identical_patches_allowed(self, java_harness_results: dict[str, Any]) -> None:
        a05 = java_harness_results["a05"]
        assert a05["disjoint_ok"] is True
        assert a05["identical_dup_ok"] is True
        assert a05["partial_agree_ok"] is True
        assert a05["word_disjoint_ok"] is True
        assert a05["coding23_bool_alias_ok"] is True

    def test_exact_and_partial_conflicts_rejected_naming_both_entries(self, java_harness_results: dict[str, Any]) -> None:
        a05 = java_harness_results["a05"]
        exact = str(a05["exact_conflict"])
        assert exact.startswith("IAE:")
        assert "FN_FIRST" in exact and "FN_SECOND" in exact

        for key in ("partial_conflict_ab", "partial_conflict_ba"):
            msg = str(a05[key])
            assert msg.startswith("IAE:"), f"{key} should throw IAE, got {msg}"
            assert "LOW_MASK" in msg and "MID_MASK" in msg

    def test_word_and_coding23_conflicts_rejected(self, java_harness_results: dict[str, Any]) -> None:
        a05 = java_harness_results["a05"]
        w_msg = str(a05["word_conflict"])
        assert w_msg.startswith("IAE:") and "W_A" in w_msg and "W_C" in w_msg

        c23_msg = str(a05["coding23_cross_group_conflict"])
        assert c23_msg.startswith("IAE:") and "C23_BOOL" in c23_msg and "C23_OTHER" in c23_msg


class TestA08EmptyMapDiffGuard:
    def test_empty_maps_never_emit_matches_target_true(self, java_harness_results: dict[str, Any]) -> None:
        a08 = java_harness_results["a08"]
        for key in ("empty_unfiltered", "empty_filtered", "fdl_empty_blocks"):
            res = a08[key]
            assert res["compared_blocks"] == 0, (key, res)
            assert res["matches_target"] is False, (key, res)
            assert res["comparison_evidence"] is False, (key, res)
            assert res["raw_bytes_equal"] is False, (key, res)
        assert a08["empty_filtered"]["filter_matched"] is False

    def test_non_empty_diff_emits_explicit_evidence_and_raw_status(self, java_harness_results: dict[str, Any]) -> None:
        a08 = java_harness_results["a08"]
        eq = a08["non_empty_equal"]
        assert eq["compared_blocks"] == 1
        assert eq["compared_functions"] == 1
        assert eq["raw_bytes_equal"] is True
        assert eq["comparison_evidence"] is True
        assert eq["matches_target"] is True

        unmapped = a08["unmapped_byte_diff"]
        assert unmapped["compared_blocks"] == 1
        assert unmapped["diff_count"] == 0
        assert unmapped["raw_block_diff_count"] == 1
        assert unmapped["raw_bytes_equal"] is False
        assert unmapped["comparison_evidence"] is True
        assert unmapped["matches_target"] is False

        fdl_raw = a08["fdl_equal_fn_diff_raw"]
        assert fdl_raw["compared_blocks"] == 1
        assert fdl_raw["compared_functions"] == 1
        assert fdl_raw["diff_count"] == 0
        assert fdl_raw["raw_block_diff_count"] == 1
        assert fdl_raw["raw_bytes_equal"] is False
        assert fdl_raw["matches_target"] is False

        fdl_eq = a08["fdl_full_equal"]
        assert fdl_eq["compared_blocks"] == 1
        assert fdl_eq["compared_functions"] == 1
        assert fdl_eq["raw_bytes_equal"] is True
        assert fdl_eq["matches_target"] is True


class TestD09FaDiffRawBytePropagation:
    def test_raw_byte_fields_preserved_on_equal_functions_different_bytes(
        self, java_harness_results: dict[str, Any]
    ) -> None:
        res = java_harness_results["d09"]["equal_fn_raw_diff"]
        assert res["changed_function_count"] == 0
        assert res["compared_blocks"] == 2
        assert res["raw_block_diff_count"] == 1
        assert res["raw_bytes_equal"] is False
        assert res["matches_target"] is False
        assert res["comparison_evidence"] is True

    def test_filter_scope_and_raw_status_preserved(self, java_harness_results: dict[str, Any]) -> None:
        filt = java_harness_results["d09"]["diff_outside_filter"]
        assert filt["did_filter"] == "0x3000"
        assert filt["filter_matched"] is True
        assert filt["changed_function_count"] == 0
        assert filt["compared_blocks"] == 2
        assert filt["raw_block_diff_count"] == 1
        assert filt["raw_bytes_equal"] is False
        assert filt["matches_target"] is True

        miss = java_harness_results["d09"]["filter_miss"]
        assert miss["filter_matched"] is False
        assert miss["matches_target"] is False
        assert miss["comparison_evidence"] is False

        eq = java_harness_results["d09"]["full_equal"]
        assert eq["raw_bytes_equal"] is True
        assert eq["matches_target"] is True
        assert eq["raw_block_diff_count"] == 0
        assert eq["compared_blocks"] == 2


class TestD10ExtractUnitValsHexValidation:
    def test_valid_byte_word_sparse_gap_and_identical_duplicate(self, java_harness_results: dict[str, Any]) -> None:
        d10 = java_harness_results["d10"]
        assert d10["valid_bytes"] == "010AFF"
        assert d10["valid_words"] == "000100FF"
        assert d10["valid_sparse_gap"] == "010003"
        assert d10["identical_duplicate"] == "0A"

    def test_invalid_positions_hex_duplicates_and_width_overflow_rejected(
        self, java_harness_results: dict[str, Any]
    ) -> None:
        d10 = java_harness_results["d10"]
        for key in (
            "negative_pos",
            "non_numeric_pos",
            "conflicting_duplicate",
            "exceeds_declared_width",
            "invalid_hex_syntax",
            "hex_wider_than_byte",
            "hex_wider_than_word",
            "exceeds_undeclared_cap",
        ):
            msg = str(d10[key])
            assert msg.startswith("IAE:"), f"{key} should throw IllegalArgumentException, got {msg}"
