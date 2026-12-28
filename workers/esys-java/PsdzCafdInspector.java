import com.bmw.psdz.api.data.FA;
import com.bmw.psdz.api.data.FP;
import com.bmw.psdz.api.data.ProcessClass;
import com.bmw.psdz.api.data.SGBMID;
import com.bmw.psdz.api.data.caf.NCD;
import com.bmw.psdz.api.data.ecu.DiagAddress;
import com.google.gson.JsonObject;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import java.io.File;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * CAFD decryption, XML/structure inspection, SWE-to-CAFD detection, NCD block decoding,
 * FA verification, and shared CAFD/SGBMID/block I/O helpers.
 */
final class PsdzCafdInspector {
    private PsdzCafdInspector() {}

    static Document loadCafDoc(String target) throws Exception {
        String safeTarget = target;
        if (target != null && (target.contains("/") || target.contains("\\") || target.contains(":"))) {
            safeTarget = PsdzPathXmlUtils.validateSafePath(target, false);
        }
        File f = new File(safeTarget);
        return (f.exists() && f.isFile())
            ? PsdzSessionManager.logic.decryptVerifyCAF(f)
            : PsdzSessionManager.logic.decryptVerifyCAF(PsdzSessionManager.resolveSgbmId(safeTarget));
    }

    static String extractCafCodingVersion(Document cafDoc) {
        if (cafDoc != null) {
            NodeList sweHeaders = PsdzPathXmlUtils.elementsByLocalName(cafDoc, "sweHeader");
            if (sweHeaders != null && sweHeaders.getLength() > 0 && sweHeaders.item(0).getNodeType() == Node.ELEMENT_NODE) {
                Element sh = (Element) sweHeaders.item(0);
                String cv = sh.getAttribute("codingVersion");
                if (cv != null && !cv.isBlank()) return cv.trim();
                cv = sh.getAttribute("version");
                if (cv != null && !cv.isBlank()) return cv.trim();
            }
            Element root = cafDoc.getDocumentElement();
            if (root != null) {
                String cv = root.getAttribute("codingVersion");
                if (cv != null && !cv.isBlank()) return cv.trim();
            }
        }
        return "01.00.00";
    }

    private static int extractSystemDatagroupAddress(Document cafDoc, String targetName) {
        if (cafDoc == null || targetName == null) return 0;
        NodeList dgs = cafDoc.getElementsByTagNameNS("*", "datagroup");
        if (dgs.getLength() == 0) dgs = cafDoc.getElementsByTagName("datagroup");
        for (int i = 0; i < dgs.getLength(); i++) {
            if (dgs.item(i).getNodeType() != Node.ELEMENT_NODE) continue;
            Element dg = (Element) dgs.item(i);
            String cls = dg.getAttribute("datagroupClass");
            String name = dg.getAttribute("name");
            if ("SYSTEM".equalsIgnoreCase(cls != null ? cls.trim() : "")
                && targetName.equalsIgnoreCase(name != null ? name.trim() : "")) {
                String addr = dg.getAttribute("address");
                if (addr == null || addr.isBlank()) addr = dg.getAttribute("id");
                if (addr == null || addr.isBlank()) addr = dg.getAttribute("did");
                if (addr != null && !addr.isBlank()) {
                    return PsdzPathXmlUtils.parseHexOrInt(addr, 0);
                }
            }
        }
        return 0;
    }

    static int extractCafSignBlockAddress(Document cafDoc) {
        if (cafDoc != null) {
            int sysAddr = extractSystemDatagroupAddress(cafDoc, "SIGNATURE");
            if (sysAddr != 0) return sysAddr;
            NodeList sweHeaders = PsdzPathXmlUtils.elementsByLocalName(cafDoc, "sweHeader");
            if (sweHeaders != null && sweHeaders.getLength() > 0 && sweHeaders.item(0).getNodeType() == Node.ELEMENT_NODE) {
                Element sh = (Element) sweHeaders.item(0);
                String signAddr = sh.getAttribute("ncdSignAddress");
                if (signAddr != null && !signAddr.isBlank()) {
                    return PsdzPathXmlUtils.parseHexOrInt(signAddr, 0);
                }
            }
        }
        return 0;
    }

    static int extractCafTlidBlockAddress(Document cafDoc) {
        if (cafDoc != null) {
            int sysAddr = extractSystemDatagroupAddress(cafDoc, "TL_ID");
            if (sysAddr != 0) return sysAddr;
            NodeList sweHeaders = PsdzPathXmlUtils.elementsByLocalName(cafDoc, "sweHeader");
            if (sweHeaders != null && sweHeaders.getLength() > 0 && sweHeaders.item(0).getNodeType() == Node.ELEMENT_NODE) {
                Element sh = (Element) sweHeaders.item(0);
                String tlid = sh.getAttribute("tlidBlockAddress");
                if (tlid == null || tlid.isBlank()) tlid = sh.getAttribute("tlidAddress");
                if (tlid != null && !tlid.isBlank()) {
                    return PsdzPathXmlUtils.parseHexOrInt(tlid, 0);
                }
            }
        }
        return 0;
    }

    static byte[] buildCafIdBytes(SGBMID sgbmId) {
        if (sgbmId == null) return new byte[0];
        // SGBMID.getAsBytes() returns the full 8-byte binary SGBMID (processClass + 4-byte ID + 3-byte version)
        // which matches PSdZ NCD.getCafId() format; fallback to 4-byte hex ID if needed.
        byte[] raw = sgbmId.getAsBytes();
        if (raw != null && raw.length > 0) {
            return raw;
        }
        String idHex = sgbmId.getID();
        return (idHex != null && !idHex.isBlank()) ? PsdzPathXmlUtils.hexToBytes(idHex) : new byte[0];
    }

    static boolean isAdvancedCodingNcd(NCD ncd) {
        return ncd != null
            && (ncd.getUserDataCoding1() == null || ncd.getUserDataCoding1().isEmpty())
            && ncd.getUserDataAdvancedCoding() != null
            && ncd.getUserDataAdvancedCoding().length > 0;
    }

    /** Raw {@code <caf version="MM.mm.pp">} schema version (caf_V010x00 / caf_V020300 / caf_V030400), or null. */
    private static String extractCafSchemaVersion(Document cafDoc) {
        if (cafDoc == null || cafDoc.getDocumentElement() == null) return null;
        String v = cafDoc.getDocumentElement().getAttribute("version");
        return (v != null && !v.isBlank()) ? v.trim() : null;
    }

    /**
     * Distinguishes Coding 1 / Coding 2 / Coding 3 CAFs strictly per PSdZ 4.62 schemas:
     * caf_V01xx00.xsd (datagroup/storageInfo) = coding1, caf_V020300.xsd (groups/data/function) = coding2,
     * caf_V030400.xsd (adds structHash/functionCrc/dataCrc64/asilCrcRef) = coding3.
     */
    static String detectCafCodingGeneration(Document cafDoc) {
        String ver = extractCafSchemaVersion(cafDoc);
        if (ver != null) {
            String major = ver.split("\\.")[0].replaceFirst("^0+(?=\\d)", "");
            if ("1".equals(major)) return "coding1";
            if ("2".equals(major)) return "coding2";
            if ("3".equals(major)) return "coding3";
        }
        if (cafDoc == null) return "unknown";
        if (cafDoc.getElementsByTagNameNS("*", "functionCrc").getLength() > 0
            || cafDoc.getElementsByTagName("functionCrc").getLength() > 0) {
            return "coding3";
        }
        Element root = cafDoc.getDocumentElement();
        if (root != null && (root.hasAttribute("structHash") || root.hasAttribute("dataCrc64"))) return "coding3";
        if (cafDoc.getElementsByTagNameNS("*", "datagroup").getLength() > 0
            || cafDoc.getElementsByTagName("datagroup").getLength() > 0) {
            return "coding1";
        }
        if (cafDoc.getElementsByTagNameNS("*", "groups").getLength() > 0
            || cafDoc.getElementsByTagName("groups").getLength() > 0) {
            return "coding2";
        }
        return "unknown";
    }

    /**
     * Distinguishes Coding 1 / 2 / 3 NCDs: Coding 1 has byte blocks; advanced NCDs are serialized by PSdZ
     * SecureCoding as ncd2.xsd (Coding 2.0) or ncd3.xsd (Coding 3.0, which adds mandatory {@code <structHash>}).
     * If the CAF generation is already known it wins (authoritative source).
     */
    static String detectNcdCodingGeneration(NCD ncd, String cafGeneration) {
        if (ncd == null) return "unknown";
        if (!isAdvancedCodingNcd(ncd)) {
            return (ncd.getUserDataCoding1() != null && !ncd.getUserDataCoding1().isEmpty()) ? "coding1" : "unknown";
        }
        if ("coding2".equals(cafGeneration) || "coding3".equals(cafGeneration)) {
            return cafGeneration;
        }
        String ncdCv = ncd.getCodingVersion();
        if (ncdCv != null && !ncdCv.isBlank()) {
            String major = ncdCv.trim().split("\\.")[0].replaceFirst("^0+(?=\\d)", "");
            if ("2".equals(major)) return "coding2";
            if ("3".equals(major)) return "coding3";
        }
        if (PsdzSessionManager.secureCoding != null) {
            try {
                String ser = PsdzSessionManager.secureCoding.serializeNcd(ncd);
                if (ser != null) {
                    if (ser.contains("structHash")) return "coding3";
                    return "coding2";
                }
            } catch (Throwable ignored) {
            }
        }
        return "advanced_unknown";
    }

    static String detectCodingGenerationForCaf(String cafTarget) {
        try {
            return detectCafCodingGeneration(loadCafDoc(cafTarget));
        } catch (Throwable t) {
            return "unknown";
        }
    }

    static NCD buildNcdFromBlocks(SGBMID sgbmId, Document cafDoc, Map<String, byte[]> blocks) {
        List<NCD.Coding1NcdEntry> entries = new ArrayList<>();
        for (Map.Entry<String, byte[]> e : blocks.entrySet()) {
            int addr = Integer.parseInt(e.getKey().replace("0x", "").replace("0X", ""), 16);
            entries.add(new NCD.Coding1NcdEntry(addr, e.getValue(), true));
        }
        String codingVersion = extractCafCodingVersion(cafDoc);
        byte[] cafIdBytes = buildCafIdBytes(sgbmId);
        int signBlockAddr = extractCafSignBlockAddress(cafDoc);
        int tlidBlockAddr = extractCafTlidBlockAddress(cafDoc);
        String motorolaS = PsdzNcdPatcher.buildMotorolaSString(sgbmId, entries);
        // Exact PSdZ 10-arg NCD constructor order verified via javap:
        // (entries, codingVersion, obdCrc32, obdRelevantBytes, cafIdBytes,
        //  motorolaS, signatureBlockAddress, isValid, tlidBlockAddress, isSigned)
        return new NCD(
            entries,
            codingVersion,
            null,
            null,
            cafIdBytes,
            motorolaS,
            signBlockAddr,
            true,
            tlidBlockAddr,
            false
        );
    }

    static void writeNcdToFile(NCD ncd, String outPath) throws Exception {
        writeNcdToFile(ncd, outPath, false, null);
    }

    static void writeNcdToFileExclusive(NCD ncd, String outPath) throws Exception {
        writeNcdToFile(ncd, outPath, true, null);
    }

    static void writeNcdToFile(NCD ncd, String outPath, boolean failIfExists) throws Exception {
        writeNcdToFile(ncd, outPath, failIfExists, null);
    }

    static void writeNcdToFile(NCD ncd, String outPath, boolean failIfExists, String sourceInputPath) throws Exception {
        if (ncd == null) {
            throw new IllegalArgumentException("Cannot write null NCD to file");
        }
        if (sourceInputPath != null && !sourceInputPath.isBlank()) {
            PsdzPathXmlUtils.assertDistinctInputOutputPaths(sourceInputPath, outPath, "ncd_file", "out_ncd_file");
        }
        if (PsdzSessionManager.secureCoding == null) {
            throw new IllegalStateException("PSdZ SecureCoding service is not available for NCD serialization");
        }
        String serialized = PsdzSessionManager.secureCoding.serializeNcd(ncd);
        if (serialized == null) {
            throw new IllegalStateException("SecureCoding.serializeNcd returned null");
        }
        PsdzPathXmlUtils.writeStringAtomically(new File(outPath), serialized, failIfExists);
    }

    static boolean isWordMemoryLayout(String ml) {
        return ml != null && ml.trim().toUpperCase(Locale.ROOT).contains("WORD");
    }

    static Integer resolveMemoryLayoutUnitBytes(String ml) {
        if (ml == null || ml.isBlank()) return null;
        String u = ml.trim().toUpperCase(Locale.ROOT);
        if (u.contains("WORD")) return 2;
        if (u.contains("BYTE")) return 1;
        return null;
    }

    static NCD loadNcdFromFile(String ncdFile) throws Exception {
        if (PsdzSessionManager.secureCoding == null) {
            throw new IllegalStateException("PSdZ SecureCoding service is not available for NCD deserialization");
        }
        // Uses readXmlFileSafely for validateSafePath, 64MB cap, UTF-16 BOM, XML encoding, and UTF-8 -> ISO-8859-1 fallback
        String content = PsdzPathXmlUtils.stripBom(PsdzPathXmlUtils.readXmlFileSafely(ncdFile));
        // XXE defense: PSdZ SecureCoding.deserializeNcd dispatches non-"S" (non-Motorola-S) content to unhardened JAXB XML parsing!
        if (!content.trim().startsWith("S")) {
            PsdzPathXmlUtils.parseXmlSafely(content);
        }
        NCD ncd = PsdzSessionManager.secureCoding.deserializeNcd(content);
        if (ncd == null) {
            throw new IllegalArgumentException("Failed to deserialize NCD file: " + ncdFile);
        }
        return ncd;
    }

    static NCD loadNcd(JsonObject req, SGBMID sgbmId, Document cafDoc) throws Exception {
        String ncdFile = PsdzPathXmlUtils.optString(req, "ncd_file");
        if (ncdFile != null && !ncdFile.isBlank()) {
            return loadNcdFromFile(ncdFile);
        }
        String blocksSpec = PsdzPathXmlUtils.optString(req, "blocks_spec");
        if (blocksSpec != null && !blocksSpec.isBlank()) {
            return buildNcdFromBlocks(sgbmId, cafDoc, parseBlocksSpec(blocksSpec));
        }
        throw new IllegalArgumentException("Missing required parameter: ncd_file or blocks_spec");
    }

    static void verifyNcdMatchesCafSgbmId(NCD ncd, SGBMID expected, String label) {
        if (ncd == null || expected == null) return;
        byte[] embedded = ncd.getCafId();
        if (embedded == null || embedded.length == 0) return;
        byte[] expFull = buildCafIdBytes(expected);
        if (expFull == null || expFull.length == 0) return;

        boolean matched = false;
        if (embedded.length == expFull.length) {
            matched = Arrays.equals(embedded, expFull);
        } else if (embedded.length == 7 && expFull.length == 8) {
            // S0 payload format: 4-byte ID + 3-byte version (without leading processClass byte)
            matched = Arrays.equals(embedded, Arrays.copyOfRange(expFull, 1, 8));
        } else if (embedded.length == 8 && expFull.length == 7) {
            matched = Arrays.equals(Arrays.copyOfRange(embedded, 1, 8), expFull);
        } else if (embedded.length == 4 && expFull.length >= 5) {
            // Legacy 4-byte ID-only header
            byte[] expId4 = (expFull.length == 8) ? Arrays.copyOfRange(expFull, 1, 5) : Arrays.copyOfRange(expFull, 0, 4);
            matched = Arrays.equals(embedded, expId4);
        }
        if (!matched) {
            throw new IllegalArgumentException(
                "NCD CAFD SGBMID mismatch (" + label + "): embedded NCD CAFD '" + PsdzPathXmlUtils.bytesToHex(embedded)
                + "' does NOT match selected CAF '" + expected.toFileName("caf")
                + "' (expected '" + PsdzPathXmlUtils.bytesToHex(expFull) + "'). Refusing to decode/patch/diff with mismatched CAFD version."
            );
        }
    }

    static Map<String, byte[]> ncdToBlockMap(NCD ncd) {
        Map<String, byte[]> blocks = new LinkedHashMap<>();
        if (ncd != null && ncd.getUserDataCoding1() != null) {
            for (NCD.Coding1NcdEntry e : ncd.getUserDataCoding1()) {
                if (e.getUserData() != null) {
                    String didHex = String.format("0x%04X", e.getBlockAddress());
                    byte[] copy = Arrays.copyOf(e.getUserData(), e.getUserData().length);
                    byte[] prev = blocks.get(didHex);
                    if (prev != null && !Arrays.equals(prev, copy)) {
                        throw new IllegalArgumentException("Duplicate conflicting block DID " + didHex + " in NCD");
                    }
                    blocks.put(didHex, copy);
                }
            }
        }
        return blocks;
    }

    static Map<String, Object> handleCaf(String target, boolean includeXml, String didFilter) throws Exception {
        Document doc = loadCafDoc(target);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("target", target);
        out.putAll(extractCafStructure(doc, didFilter));
        if (includeXml) {
            out.put("xml", PsdzPathXmlUtils.documentToString(doc));
        }
        return out;
    }

    private static SGBMID resolveCafSgbmIdWithDocFallback(String target, Document doc) {
        try {
            return PsdzSessionManager.resolveSgbmId(target);
        } catch (Throwable ignored) {
            NodeList identNodes = PsdzPathXmlUtils.elementsByLocalName(doc, "cafIdent");
            if (identNodes != null && identNodes.getLength() > 0 && identNodes.item(0).getNodeType() == Node.ELEMENT_NODE) {
                Element ident = (Element) identNodes.item(0);
                String id = PsdzPathXmlUtils.childText(ident, "id");
                String maj = PsdzPathXmlUtils.childText(ident, "mainVersion");
                String sub = PsdzPathXmlUtils.childText(ident, "subVersion");
                String pat = PsdzPathXmlUtils.childText(ident, "patchVersion");
                if (id != null && !id.isBlank() && maj != null && sub != null && pat != null) {
                    return new SGBMID(
                        ProcessClass.PC_CAFD,
                        Long.parseLong(id.trim().replaceFirst("(?i)^0x", ""), 16),
                        Integer.parseInt(maj.trim()),
                        Integer.parseInt(sub.trim()),
                        Integer.parseInt(pat.trim())
                    );
                }
            }
            throw new IllegalArgumentException("Could not resolve CAF SGBMID from target '" + target + "' or document <cafIdent>");
        }
    }

    static Map<String, Object> handleDecodeBlocks(JsonObject req) throws Exception {
        String target = PsdzPathXmlUtils.reqString(req, "target");
        Document doc = loadCafDoc(target);
        Map<String, byte[]> liveBlocks;
        String ncdFile = PsdzPathXmlUtils.optString(req, "ncd_file");
        if (ncdFile != null && !ncdFile.isBlank()) {
            SGBMID targetSgbm = resolveCafSgbmIdWithDocFallback(target, doc);
            NCD ncd = loadNcdFromFile(ncdFile);
            verifyNcdMatchesCafSgbmId(ncd, targetSgbm, "decode_blocks");
            if (isAdvancedCodingNcd(ncd)) {
                throw new UnsupportedOperationException(
                    "Coding 2/3 advanced-coding NCD byte-block decoding is not supported; use FWL/FDL workflow"
                );
            }
            liveBlocks = ncdToBlockMap(ncd);
        } else {
            liveBlocks = parseBlocksSpec(PsdzPathXmlUtils.reqString(req, "blocks_spec"));
        }

        Map<String, Object> parsed = extractCafStructure(doc, null);
        String decodeGen = String.valueOf(parsed.getOrDefault("coding_generation", "coding1"));
        if ("coding2".equalsIgnoreCase(decodeGen) || "coding3".equalsIgnoreCase(decodeGen)) {
            throw new UnsupportedOperationException(
                "Coding 2/3 CAF (" + decodeGen + ") byte-block decoding is not supported; use ncd_to_fdl workflow"
            );
        }
        String memLayout = (String) parsed.get("memory_layout");
        if (isWordMemoryLayout(memLayout)) {
            throw new UnsupportedOperationException(
                "Byte-block decoding for word-layout CAF (" + memLayout + ") is not supported; use ncd_to_fdl workflow"
            );
        }
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> groups = (List<Map<String, Object>>) parsed.get("datagroups");

        List<Map<String, Object>> decodedGroups = new ArrayList<>();
        Set<String> matchedDids = new LinkedHashSet<>();
        List<String> truncatedBlocks = new ArrayList<>();
        int skippedFunctions = 0;
        int totalDecodedFunctions = 0;
        for (Map<String, Object> g : groups) {
            String didHex = (String) g.get("did_hex");
            byte[] raw = liveBlocks.get(didHex);
            if (raw == null) continue;
            matchedDids.add(didHex);

            Map<String, Object> dg = new LinkedHashMap<>();
            dg.put("did_hex", didHex);
            dg.put("group_name", g.get("name"));
            dg.put("expected_units", g.get("units"));
            Integer declaredByteLen = (g.get("byte_length") instanceof Number) ? ((Number) g.get("byte_length")).intValue() : null;
            int actualByteLen = raw.length;
            boolean truncatedByLen = (declaredByteLen != null && actualByteLen < declaredByteLen);
            dg.put("declared_byte_length", declaredByteLen);
            dg.put("actual_byte_length", actualByteLen);
            dg.put("actual_len", actualByteLen);

            @SuppressWarnings("unchecked")
            List<Map<String, Object>> fns = (List<Map<String, Object>>) g.get("functions");
            List<Map<String, Object>> decodedFns = new ArrayList<>();
            int blockSkippedFns = 0;

            for (Map<String, Object> fn : fns) {
                if (!(fn.get("start") instanceof Number) || !(fn.get("end") instanceof Number) || !(fn.get("mask") instanceof Number)) {
                    continue;
                }
                int start = ((Number) fn.get("start")).intValue();
                int end = ((Number) fn.get("end")).intValue();
                int mask = ((Number) fn.get("mask")).intValue();
                String maskBin = (String) fn.get("mask_bin");
                if (start < 0 || end < start || end >= raw.length || Boolean.TRUE.equals(fn.get("mask_invalid"))) {
                    blockSkippedFns++;
                    skippedFunctions++;
                    continue;
                }

                String liveHex = PsdzNcdDiffService.extractFunctionValueHex(raw, start, end, mask, maskBin);
                if (liveHex == null) {
                    blockSkippedFns++;
                    skippedFunctions++;
                    continue;
                }

                String defHex = (String) fn.get("default_hex");
                Map<String, Object> df = new LinkedHashMap<>(fn);
                df.put("live_hex", liveHex);
                String optName = PsdzNcdDiffService.matchOptionName(fn, liveHex);
                if (optName != null) {
                    df.put("live_option", optName);
                }
                if (defHex != null) {
                    df.put("matches_default", defHex.equalsIgnoreCase(liveHex));
                } else {
                    @SuppressWarnings("unchecked")
                    List<Map<String, Object>> opts = (List<Map<String, Object>>) fn.get("options");
                    if (opts != null && opts.size() == 1 && opts.get(0).get("series_rules") == null) {
                        String onlyVal = (String) opts.get(0).get("value_hex");
                        df.put("matches_default", onlyVal != null && onlyVal.equalsIgnoreCase(liveHex));
                    } else {
                        df.put("matches_default", null);
                    }
                }
                decodedFns.add(df);
                totalDecodedFunctions++;
            }
            boolean isTruncatedBlock = truncatedByLen || blockSkippedFns > 0;
            dg.put("truncated_block", isTruncatedBlock);
            if (isTruncatedBlock) {
                truncatedBlocks.add(didHex);
                dg.put("truncated", true);
                if (blockSkippedFns > 0) {
                    dg.put("skipped_functions", blockSkippedFns);
                }
            }
            dg.put("decoded_functions", decodedFns);
            decodedGroups.add(dg);
        }

        List<String> unrecognizedBlocks = new ArrayList<>();
        for (String k : liveBlocks.keySet()) {
            if (!matchedDids.contains(k)) {
                unrecognizedBlocks.add(k);
            }
        }
        boolean decodeFailed = liveBlocks.isEmpty() || (totalDecodedFunctions == 0 && (!unrecognizedBlocks.isEmpty() || !truncatedBlocks.isEmpty() || skippedFunctions > 0));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", !decodeFailed);
        if (decodeFailed) {
            out.put("error", "No functions could be decoded from provided block(s) (unrecognized=" + unrecognizedBlocks + ", truncated=" + truncatedBlocks + ", skipped_functions=" + skippedFunctions + ").");
        }
        out.put("target", target);
        out.put("caf_id", parsed.get("caf_id"));
        out.put("caf_version", parsed.get("caf_version"));
        out.put("is_trimmed", parsed.get("is_trimmed"));
        out.put("decoded_blocks", decodedGroups.size());
        out.put("unrecognized_blocks", unrecognizedBlocks);
        out.put("truncated_blocks", truncatedBlocks);
        out.put("skipped_functions", skippedFunctions);
        out.put("partial", !unrecognizedBlocks.isEmpty() || !truncatedBlocks.isEmpty() || skippedFunctions > 0);
        out.put("decoded_groups", decodedGroups);
        return out;
    }

    static Map<String, Object> handleDetectCafForSwe(
        String sweSpec,
        String ecuAddrHex,
        String iStep,
        String btldSpec
    ) {
        SGBMID swe = PsdzSessionManager.resolveSgbmId(sweSpec);
        DiagAddress diagAddr = (ecuAddrHex != null && !ecuAddrHex.isBlank())
            ? new DiagAddress(Integer.parseInt(ecuAddrHex.trim().replace("0x", "").replace("0X", ""), 16))
            : null;
        SGBMID btld = (btldSpec != null && !btldSpec.isBlank()) ? PsdzSessionManager.resolveSgbmId(btldSpec) : null;
        String normIstep = (iStep != null && !iStep.isBlank()) ? iStep.trim() : null;

        Map<String, List<SGBMID>> result = PsdzSessionManager.logic.getCAFsForSWE(swe, normIstep, diagAddr, btld);
        Map<String, List<String>> formatted = new LinkedHashMap<>();
        int totalCafs = 0;
        if (result != null) {
            for (Map.Entry<String, List<SGBMID>> e : result.entrySet()) {
                List<String> cafNames = new ArrayList<>();
                if (e.getValue() != null) {
                    for (SGBMID s : e.getValue()) {
                        cafNames.add(s.toFileName("caf"));
                        totalCafs++;
                    }
                }
                formatted.put(e.getKey(), cafNames);
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("swe", swe.toString());
        out.put("ecu_addr", diagAddr != null ? diagAddr.getOffsetAsHex() : null);
        out.put("istep_filter", iStep);
        out.put("btld", btld != null ? btld.toString() : null);
        out.put("total_matching_cafs", totalCafs);
        out.put("cafs_by_istep", formatted);
        return out;
    }

    static Map<String, Object> handleVerifyNcd(JsonObject req) throws Exception {
        String faFile = PsdzPathXmlUtils.reqString(req, "fa_file");
        String cafTarget = PsdzPathXmlUtils.reqString(req, "caf");
        String faXml = PsdzPathXmlUtils.readXmlFileSafely(faFile);
        FA fa = PsdzFaService.loadFaFromXml(faXml);
        PsdzFaService.applyFaMutations(fa, req);
        FP fp = PsdzFaService.generateFpSafe(fa);
        SGBMID sgbmId = PsdzSessionManager.resolveSgbmId(cafTarget);
        Document cafDoc = loadCafDoc(cafTarget);

        NCD ncd = loadNcd(req, sgbmId, cafDoc);
        Map<String, byte[]> blocks = ncdToBlockMap(ncd);
        boolean verified = PsdzSessionManager.logic.verifyNcdAgainstCafAndFp(ncd, PsdzSessionManager.toSgbmIdCto(sgbmId), fp);

        // Also compute factory NCD from FA+FP so caller gets exact factory diff alongside verification
        List<Map<String, Object>> factoryDiffs = new ArrayList<>();
        List<Map<String, Object>> metadataDiffBlocks = new ArrayList<>();
        int configBlocksChecked = 0;
        int metadataBlocksChecked = 0;
        String factoryDiffError = null;
        try {
            NCD[] factoryNcds = PsdzNcdPatcher.generateNoVehicleNcdSafe(new SGBMID[]{sgbmId}, fa, fp);
            if (factoryNcds != null && factoryNcds.length > 0 && factoryNcds[0] != null) {
                if (isAdvancedCodingNcd(ncd) || isAdvancedCodingNcd(factoryNcds[0])) {
                    byte[] facAdv = factoryNcds[0].getUserDataAdvancedCoding();
                    byte[] candAdv = ncd.getUserDataAdvancedCoding();
                    if ((facAdv != null && facAdv.length > 0) || (candAdv != null && candAdv.length > 0)) {
                        configBlocksChecked = 1;
                    }
                    if (!Arrays.equals(facAdv, candAdv)) {
                        Map<String, Object> diff = new LinkedHashMap<>();
                        diff.put("coding_mode", "advanced");
                        diff.put("factory_len", facAdv != null ? facAdv.length : 0);
                        diff.put("candidate_len", candAdv != null ? candAdv.length : 0);
                        factoryDiffs.add(diff);
                    }
                } else if (factoryNcds[0].getUserDataCoding1() != null) {
                    int signAddr = extractCafSignBlockAddress(cafDoc);
                    int tlidAddr = extractCafTlidBlockAddress(cafDoc);
                    String signDidHex = signAddr != 0 ? String.format("0x%04X", signAddr) : null;
                    String tlidDidHex = tlidAddr != 0 ? String.format("0x%04X", tlidAddr) : null;
                    Set<String> seenFactoryDids = new LinkedHashSet<>();
                    for (NCD.Coding1NcdEntry fe : factoryNcds[0].getUserDataCoding1()) {
                        if (fe == null || fe.getUserData() == null) continue;
                        int blkAddr = fe.getBlockAddress();
                        String didHex = String.format("0x%04X", blkAddr);
                        seenFactoryDids.add(didHex);
                        String metaKind = (signAddr != 0 && blkAddr == signAddr) ? "SIGNATURE"
                            : ((tlidAddr != 0 && blkAddr == tlidAddr) ? "TL_ID" : null);
                        if (metaKind != null) {
                            metadataBlocksChecked++;
                        } else {
                            configBlocksChecked++;
                        }
                        byte[] cand = blocks.get(didHex);
                        if (cand == null) {
                            Map<String, Object> diff = new LinkedHashMap<>();
                            diff.put("did_hex", didHex);
                            diff.put("missing_in_candidate", true);
                            diff.put("factory_len", fe.getUserData().length);
                            diff.put("candidate_len", 0);
                            diff.put("factory_hex", PsdzPathXmlUtils.bytesToHex(fe.getUserData()));
                            diff.put("candidate_hex", null);
                            if (metaKind != null) {
                                diff.put("metadata_block", true);
                                diff.put("metadata_kind", metaKind);
                                metadataDiffBlocks.add(diff);
                            } else {
                                factoryDiffs.add(diff);
                            }
                        } else if (!Arrays.equals(cand, fe.getUserData())) {
                            Map<String, Object> diff = new LinkedHashMap<>();
                            diff.put("did_hex", didHex);
                            diff.put("factory_len", fe.getUserData().length);
                            diff.put("candidate_len", cand.length);
                            diff.put("factory_hex", PsdzPathXmlUtils.bytesToHex(fe.getUserData()));
                            diff.put("candidate_hex", PsdzPathXmlUtils.bytesToHex(cand));
                            if (metaKind != null) {
                                diff.put("metadata_block", true);
                                diff.put("metadata_kind", metaKind);
                                metadataDiffBlocks.add(diff);
                            } else {
                                factoryDiffs.add(diff);
                            }
                        }
                    }
                    // Also report extra blocks present only in candidate NCD (separating SIGNATURE / TL_ID metadata from config)
                    for (Map.Entry<String, byte[]> ce : blocks.entrySet()) {
                        String candDid = ce.getKey();
                        if (seenFactoryDids.contains(candDid)) continue;
                        String metaKind = (signDidHex != null && signDidHex.equalsIgnoreCase(candDid)) ? "SIGNATURE"
                            : ((tlidDidHex != null && tlidDidHex.equalsIgnoreCase(candDid)) ? "TL_ID" : null);
                        if (metaKind != null) {
                            metadataBlocksChecked++;
                        } else {
                            configBlocksChecked++;
                        }
                        Map<String, Object> diff = new LinkedHashMap<>();
                        diff.put("did_hex", candDid);
                        diff.put("extra_in_candidate", true);
                        diff.put("factory_len", 0);
                        diff.put("candidate_len", ce.getValue() != null ? ce.getValue().length : 0);
                        diff.put("factory_hex", null);
                        diff.put("candidate_hex", PsdzPathXmlUtils.bytesToHex(ce.getValue()));
                        if (metaKind != null) {
                            diff.put("metadata_block", true);
                            diff.put("metadata_kind", metaKind);
                            metadataDiffBlocks.add(diff);
                        } else {
                            factoryDiffs.add(diff);
                        }
                    }
                }
            } else {
                factoryDiffError = "generateNoVehicleNCD returned empty result";
            }
        } catch (Throwable t) {
            factoryDiffError = PsdzPathXmlUtils.compactErrorMessage(t);
        }

        boolean factoryReferenceOk = (factoryDiffError == null);
        boolean ncdValidFlag = ncd.isValid();
        boolean verifyOk = verified && ncdValidFlag && factoryReferenceOk;
        boolean configEqual = factoryReferenceOk && (configBlocksChecked > 0) && factoryDiffs.isEmpty();
        boolean metadataOnlyDiffs = configEqual && !metadataDiffBlocks.isEmpty();
        String integrityStatus;
        if (!verified) {
            integrityStatus = "rejected";
        } else if (!ncdValidFlag) {
            integrityStatus = "invalid";
        } else if (!factoryReferenceOk) {
            integrityStatus = "unverified";
        } else {
            integrityStatus = "verified";
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", verifyOk);
        out.put("caf", sgbmId.toString());
        out.put("verified_against_caf_and_fp", verified);
        out.put("ncd_valid_flag", ncdValidFlag);
        out.put("factory_reference_ok", factoryReferenceOk);
        out.put("signature_verified", null);
        out.put("obd_crc32", ncd.getOBDCRC32());
        out.put("integrity_status", integrityStatus);
        out.put("blocks_checked", blocks.size());
        out.put("config_blocks_checked", configBlocksChecked);
        out.put("metadata_blocks_checked", metadataBlocksChecked);
        out.put("config_equal", factoryReferenceOk ? configEqual : null);
        out.put("functional_diffs_count", factoryReferenceOk ? factoryDiffs.size() : null);
        out.put("metadata_only_diffs", factoryReferenceOk ? metadataOnlyDiffs : null);
        out.put("metadata_diff_count", factoryReferenceOk ? metadataDiffBlocks.size() : null);
        out.put("metadata_diff_blocks", metadataDiffBlocks);
        out.put("factory_diff_count", factoryReferenceOk ? factoryDiffs.size() : null);
        out.put("factory_diffs", factoryDiffs);
        if (factoryDiffError != null) {
            out.put("factory_diff_error", factoryDiffError);
        }
        if (!verifyOk) {
            out.put("error", !verified
                ? "PSdZ verifyNcdAgainstCafAndFp rejected NCD against CAF/FP"
                : (!ncdValidFlag
                    ? "NCD isValid() flag is false despite CAF/FP verification"
                    : ("Factory NCD comparison failed: " + factoryDiffError)));
        }
        return out;
    }

    static String extractCondOrInterpHex(Element parent, boolean isCoding23) {
        return extractCondOrInterpHex(parent, isCoding23, 2);
    }

    static String extractCondOrInterpHex(Element parent, boolean isCoding23, int unitHexWidth) {
        if (parent == null) return null;
        String uv = extractUnitValsHex(PsdzPathXmlUtils.firstChildElement(parent, "values"), unitHexWidth);
        if (uv != null && !uv.isBlank()) return uv;
        String directVal = PsdzPathXmlUtils.childText(parent, "value");
        if (directVal != null && !directVal.isBlank()) {
            String clean = directVal.trim().replace("0x", "").replace("0X", "").replaceAll("\\s+", "").toUpperCase(Locale.ROOT);
            if (!clean.isEmpty()) return ((clean.length() & 1) != 0) ? ("0" + clean) : clean;
        }
        // Coding 2/3 <defVal> is xsd:hexBinary direct text (e.g. <defVal>23</defVal>) with no child elements
        if (isCoding23 && !PsdzPathXmlUtils.hasChildElements(parent)) {
            String rawTxt = parent.getTextContent();
            if (rawTxt != null && !rawTxt.isBlank()) {
                String clean = rawTxt.trim().replace("0x", "").replace("0X", "").replaceAll("\\s+", "").toUpperCase(Locale.ROOT);
                if (!clean.isEmpty() && clean.matches("^[0-9A-F]+$")) {
                    return ((clean.length() & 1) != 0) ? ("0" + clean) : clean;
                }
            }
        }
        return null;
    }

    static Map<String, Object> extractCafStructure(Document doc, String didFilter) {
        Map<String, Object> res = new LinkedHashMap<>();
        String normFilter = didFilter != null && !didFilter.isBlank() ? PsdzPathXmlUtils.normalizeDidHex(didFilter) : null;

        NodeList identNodes = PsdzPathXmlUtils.elementsByLocalName(doc, "cafIdent");
        if (identNodes != null && identNodes.getLength() > 0 && identNodes.item(0).getNodeType() == Node.ELEMENT_NODE) {
            Element ident = (Element) identNodes.item(0);
            String id = PsdzPathXmlUtils.childText(ident, "id");
            String maj = PsdzPathXmlUtils.childText(ident, "mainVersion");
            String sub = PsdzPathXmlUtils.childText(ident, "subVersion");
            String pat = PsdzPathXmlUtils.childText(ident, "patchVersion");
            res.put("caf_id", id);
            res.put("caf_version", maj + "_" + sub + "_" + pat);
        }

        String cafCodingGen = detectCafCodingGeneration(doc);
        res.put("caf_schema_version", extractCafSchemaVersion(doc));
        res.put("coding_generation", cafCodingGen);

        NodeList sweHeaders = PsdzPathXmlUtils.elementsByLocalName(doc, "sweHeader");
        int unitHexWidth = 2;
        String topMemLayout = "";
        if (sweHeaders != null && sweHeaders.getLength() > 0 && sweHeaders.item(0).getNodeType() == Node.ELEMENT_NODE) {
            Element sh = (Element) sweHeaders.item(0);
            res.put("ncd_sign_address", sh.getAttribute("ncdSignAddress"));
            String memLayout = sh.getAttribute("memoryLayout");
            topMemLayout = memLayout != null ? memLayout : "";
            res.put("memory_layout", topMemLayout);
            if (isWordMemoryLayout(topMemLayout)) {
                unitHexWidth = 4;
            }
        }

        List<Map<String, Object>> datagroups = new ArrayList<>();
        int totalFunctions = 0;
        int dottedNames = 0;
        int readableNames = 0;

        NodeList dgNodes = PsdzPathXmlUtils.elementsByLocalName(doc, "datagroup");
        int dgCount = dgNodes != null ? dgNodes.getLength() : 0;
        for (int i = 0; i < dgCount; i++) {
            Element dg = (Element) dgNodes.item(i);
            String addr = dg.getAttribute("address");
            String didHex = PsdzPathXmlUtils.normalizeDidHex(addr);
            if (normFilter != null && !normFilter.equalsIgnoreCase(didHex)) {
                continue;
            }

            Map<String, Object> gm = new LinkedHashMap<>();
            gm.put("did_hex", didHex);
            gm.put("address", addr);
            gm.put("name", dg.getAttribute("name"));
            gm.put("datagroup_class", dg.getAttribute("datagroupClass"));
            if (!topMemLayout.isBlank()) {
                gm.put("memory_layout", topMemLayout);
            }
            String unitsStr = dg.getAttribute("units");
            Integer parsedUnits = null;
            if (unitsStr != null && !unitsStr.isEmpty()) {
                String cleanUnits = unitsStr.trim().replace("0x", "").replace("0X", "");
                try {
                    parsedUnits = Integer.parseInt(cleanUnits, 16);
                    gm.put("units", parsedUnits);
                    gm.put("units_hex", cleanUnits.toUpperCase(Locale.ROOT));
                } catch (NumberFormatException ignored) {
                    gm.put("units_raw", unitsStr);
                }
            }
            Integer unitBytesForLen = resolveMemoryLayoutUnitBytes(topMemLayout);
            gm.put("byte_length", (parsedUnits != null && parsedUnits >= 0 && unitBytesForLen != null)
                ? (parsedUnits * unitBytesForLen) : null);

            List<Map<String, Object>> fns = new ArrayList<>();
            NodeList children = dg.getChildNodes();
            for (int j = 0; j < children.getLength(); j++) {
                if (children.item(j).getNodeType() != Node.ELEMENT_NODE) continue;
                Element child = (Element) children.item(j);
                if (!"function".equalsIgnoreCase(PsdzPathXmlUtils.localName(child))) continue;

                totalFunctions++;
                String fnName = child.getAttribute("name");
                if (fnName == null || fnName.isBlank() || fnName.equals(".") || fnName.startsWith(".")) {
                    dottedNames++;
                } else {
                    readableNames++;
                }

                Element si = PsdzPathXmlUtils.firstChildElement(child, "storageInfo");
                int start = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si, "start"), -1);
                int end = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si, "end"), start);
                String maskStr = PsdzPathXmlUtils.childText(si, "mask");
                boolean isWordCaf = (unitHexWidth == 4);
                int mask;
                BigInteger maskBi = null;
                boolean maskParsedOk = false;
                boolean maskInvalid = false;
                if (maskStr != null && !maskStr.isBlank()) {
                    try {
                        maskBi = PsdzNcdDiffService.parseMaskBigIntStrict(maskStr);
                        mask = maskBi.intValue();
                        maskParsedOk = true;
                        if (maskBi.signum() <= 0) {
                            maskInvalid = true;
                        }
                    } catch (IllegalArgumentException ignored) {
                        mask = 0;
                        maskInvalid = true;
                    }
                } else {
                    mask = isWordCaf ? 0xFFFF : 0xFF;
                    maskBi = BigInteger.valueOf(mask);
                }
                String sizeKind = PsdzPathXmlUtils.childText(si, "size");

                Element defEl = PsdzPathXmlUtils.firstChildElement(child, "defVal");
                String defHex = extractUnitValsHex(defEl, unitHexWidth);
                if (defHex == null && defEl != null) {
                    String defValTxt = PsdzPathXmlUtils.childText(defEl, "value");
                    if (defValTxt != null && !defValTxt.isBlank()) defHex = defValTxt;
                }

                List<Map<String, Object>> options = new ArrayList<>();
                NodeList fnKids = child.getChildNodes();
                for (int k = 0; k < fnKids.getLength(); k++) {
                    if (fnKids.item(k).getNodeType() != Node.ELEMENT_NODE) continue;
                    Element fk = (Element) fnKids.item(k);
                    if (!"condParam".equalsIgnoreCase(PsdzPathXmlUtils.localName(fk))) continue;

                    Map<String, Object> opt = new LinkedHashMap<>();
                    opt.put("name", PsdzPathXmlUtils.childText(fk, "paramName"));
                    Element valsEl = PsdzPathXmlUtils.firstChildElement(fk, "values");
                    String valHex = extractUnitValsHex(valsEl, unitHexWidth);
                    if (valHex == null && valsEl != null) {
                        String vt = PsdzPathXmlUtils.childText(valsEl, "value");
                        if (vt != null && !vt.isBlank()) valHex = vt;
                    }
                    if (valHex != null) opt.put("value_hex", valHex);

                    Map<String, String> seriesRules = new LinkedHashMap<>();
                    NodeList condKids = fk.getChildNodes();
                    for (int m = 0; m < condKids.getLength(); m++) {
                        if (condKids.item(m).getNodeType() != Node.ELEMENT_NODE) continue;
                        Element ck = (Element) condKids.item(m);
                        if ("bool".equalsIgnoreCase(PsdzPathXmlUtils.localName(ck))) {
                            String ms = ck.getAttribute("mainSeries");
                            if (ms != null && !ms.isEmpty()) {
                                seriesRules.put(ms, ck.getTextContent().trim());
                            }
                        }
                    }
                    if (!seriesRules.isEmpty()) opt.put("series_rules", seriesRules);
                    options.add(opt);
                }

                Map<String, Object> fm = new LinkedHashMap<>();
                fm.put("index", fns.size());
                fm.put("name", fnName);
                fm.put("coding_schema", "coding1");
                String ncdDt1 = child.getAttribute("ncdDataType");
                fm.put("ncd_data_type", (ncdDt1 != null && !ncdDt1.isBlank()) ? ncdDt1.trim() : (isWordCaf ? "WORD" : "BYTE"));
                fm.put("start", start);
                fm.put("end", end);
                fm.put("mask", mask);
                PsdzPathXmlUtils.MaskLayoutInfo mlInfo = PsdzPathXmlUtils.resolveCafMaskLayout(
                    start, end, isWordCaf ? 2 : 1, maskStr, maskBi, false
                );
                fm.put("mask_width_bytes", mlInfo.widthBytes);
                fm.put("mask_repeat_mode", mlInfo.repeatMode);
                fm.put("mask_hex", maskBi != null ? PsdzNcdDiffService.formatMaskHexBig(maskBi, mlInfo.widthHexChars) : PsdzNcdDiffService.formatMaskHex(maskStr, mask));
                if (maskBi != null && !maskInvalid) {
                    fm.put("mask_bin", PsdzNcdDiffService.formatMaskBin(maskBi, mlInfo.widthBits));
                }
                if (maskInvalid) fm.put("mask_invalid", true);
                if (sizeKind != null) fm.put("size", sizeKind);
                if (defHex != null) fm.put("default_hex", defHex);
                fm.put("options", options);
                fns.add(fm);
            }

            gm.put("function_count", fns.size());
            gm.put("functions", fns);
            datagroups.add(gm);
        }

        // Coding 2 / 3 (<group id=... name=...> + <data><function groupId=...>)
        Map<String, String> coding23Groups = new LinkedHashMap<>();
        Map<String, List<Map<String, Object>>> coding23FnsByGroup = new LinkedHashMap<>();
        NodeList allEls = doc.getElementsByTagName("*");
        for (int i = 0; i < allEls.getLength(); i++) {
            if (allEls.item(i).getNodeType() != Node.ELEMENT_NODE) continue;
            Element el = (Element) allEls.item(i);
            if ("group".equalsIgnoreCase(PsdzPathXmlUtils.localName(el))) {
                String gid = el.getAttribute("id");
                String gname = el.getAttribute("name");
                if (gname == null || gname.isBlank()) {
                    gname = el.getTextContent();
                }
                if (gid != null && !gid.isBlank()) {
                    coding23Groups.put(gid.trim(), (gname != null && !gname.isBlank()) ? gname.trim() : gid.trim());
                }
            }
        }
        String rawFilter = (didFilter != null && !didFilter.isBlank()) ? didFilter.trim() : null;
        for (int i = 0; i < allEls.getLength(); i++) {
            if (allEls.item(i).getNodeType() != Node.ELEMENT_NODE) continue;
            Element child = (Element) allEls.item(i);
            if (!"function".equalsIgnoreCase(PsdzPathXmlUtils.localName(child))) continue;
            Node pNode = child.getParentNode();
            if (pNode instanceof Element && "datagroup".equalsIgnoreCase(PsdzPathXmlUtils.localName((Element) pNode))) {
                continue; // already processed in Coding 1 loop above
            }
            String gid = child.getAttribute("groupId");
            if (gid == null || gid.isBlank()) gid = child.getAttribute("id");
            String gKey = (gid != null && !gid.isBlank()) ? gid.trim() : "DATA";
            String gName = coding23Groups.getOrDefault(gKey, gKey);
            String rawFilterBare = rawFilter != null ? rawFilter.replaceFirst("(?i)^0x", "") : null;
            String normGKey = PsdzPathXmlUtils.normalizeDidHex(gKey);
            if (rawFilter != null
                && !rawFilter.equalsIgnoreCase(gKey)
                && !rawFilter.equalsIgnoreCase(gName)
                && (rawFilterBare == null || !rawFilterBare.equalsIgnoreCase(gKey))
                && (normFilter == null || (!normFilter.equalsIgnoreCase(gKey) && (normGKey == null || !normFilter.equalsIgnoreCase(normGKey))))) {
                continue;
            }

            totalFunctions++;
            String fnName = child.getAttribute("name");
            if (fnName == null || fnName.isBlank() || fnName.equals(".") || fnName.startsWith(".")) {
                dottedNames++;
            } else {
                readableNames++;
            }
            List<Map<String, Object>> grpFns = coding23FnsByGroup.computeIfAbsent(gKey, k -> new ArrayList<>());
            Element defEl = PsdzPathXmlUtils.firstChildElement(child, "defVal");
            String defVal = extractUnitValsHex(defEl, unitHexWidth);
            if (defVal == null && defEl != null) {
                String vt = PsdzPathXmlUtils.childText(defEl, "value");
                if (vt != null && !vt.isBlank()) {
                    defVal = vt;
                } else if (!PsdzPathXmlUtils.hasChildElements(defEl)) {
                    String dt = defEl.getTextContent();
                    if (dt != null && !dt.isBlank()) defVal = dt.trim().toUpperCase(Locale.ROOT);
                }
            }
            List<Map<String, Object>> options = new ArrayList<>();
            NodeList fnKids = child.getChildNodes();
            for (int k = 0; k < fnKids.getLength(); k++) {
                if (fnKids.item(k).getNodeType() != Node.ELEMENT_NODE) continue;
                Element fk = (Element) fnKids.item(k);
                if (!"condParam".equalsIgnoreCase(PsdzPathXmlUtils.localName(fk))) continue;
                Map<String, Object> opt = new LinkedHashMap<>();
                opt.put("name", PsdzPathXmlUtils.childText(fk, "paramName"));
                Element valsEl = PsdzPathXmlUtils.firstChildElement(fk, "values");
                String valStr = extractUnitValsHex(valsEl, unitHexWidth);
                if (valStr == null && valsEl != null) {
                    String vt = PsdzPathXmlUtils.childText(valsEl, "value");
                    if (vt != null && !vt.isBlank()) valStr = vt;
                }
                if (valStr == null) {
                    // Coding 2/3 schema: <condParam><paramName>...</paramName><value>HEX</value></condParam>
                    String directV = PsdzPathXmlUtils.childText(fk, "value");
                    if (directV != null && !directV.isBlank()) valStr = directV.trim().toUpperCase(Locale.ROOT);
                }
                if (valStr != null) opt.put("value_hex", valStr);
                options.add(opt);
            }
            Map<String, Object> fm = new LinkedHashMap<>();
            fm.put("index", grpFns.size());
            fm.put("name", fnName);
            String fnId = child.getAttribute("id");
            if (fnId != null && !fnId.isBlank()) fm.put("id", fnId);
            fm.put("group_id", gKey);
            String fnSchema23 = ("coding2".equals(cafCodingGen) || "coding3".equals(cafCodingGen)) ? cafCodingGen : "coding23";
            fm.put("coding_schema", fnSchema23);
            String ncdDataType = child.getAttribute("ncdDataType");
            fm.put("ncd_data_type", (ncdDataType != null && !ncdDataType.isBlank()) ? ncdDataType.trim() : "UNKNOWN");
            String asilCrcRef = child.getAttribute("asilCrcRef");
            if (asilCrcRef != null && !asilCrcRef.isBlank()) fm.put("asil_crc_ref", asilCrcRef.trim());
            Element si23 = PsdzPathXmlUtils.firstChildElement(child, "storageInfo");
            if (si23 != null) {
                int st23 = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si23, "start"), -1);
                if (st23 >= 0) {
                    int en23 = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si23, "end"), st23);
                    fm.put("start", st23);
                    fm.put("end", en23);
                }
                String ms23 = PsdzPathXmlUtils.childText(si23, "mask");
                if (ms23 != null && !ms23.isBlank()) {
                    try {
                        BigInteger bi23 = PsdzNcdDiffService.parseCoding23MaskStrict(ms23);
                        PsdzPathXmlUtils.MaskLayoutInfo ml23 = PsdzPathXmlUtils.resolveCafMaskLayout(
                            0, 0, 1, ms23, bi23, true
                        );
                        fm.put("mask", bi23.intValue());
                        fm.put("mask_width_bytes", ml23.widthBytes);
                        fm.put("mask_repeat_mode", ml23.repeatMode);
                        fm.put("mask_hex", PsdzNcdDiffService.formatMaskHexBig(bi23, ml23.widthHexChars));
                        if (bi23.signum() > 0) {
                            fm.put("mask_bin", PsdzNcdDiffService.formatMaskBin(bi23, ml23.widthBits));
                        } else {
                            fm.put("mask_invalid", true);
                        }
                    } catch (IllegalArgumentException ignored) {
                        fm.put("mask_invalid", true);
                    }
                }
            }
            if (defVal != null) fm.put("default_hex", defVal);
            fm.put("options", options);
            grpFns.add(fm);
        }
        for (Map.Entry<String, List<Map<String, Object>>> ent : coding23FnsByGroup.entrySet()) {
            Map<String, Object> gm = new LinkedHashMap<>();
            gm.put("did_hex", ent.getKey());
            gm.put("address", ent.getKey());
            gm.put("name", coding23Groups.getOrDefault(ent.getKey(), ent.getKey()));
            gm.put("datagroup_class", "CODING23_GROUP");
            gm.put("byte_length", null);
            gm.put("function_count", ent.getValue().size());
            gm.put("functions", ent.getValue());
            datagroups.add(gm);
        }

        res.put("datagroup_count", datagroups.size());
        res.put("function_count", totalFunctions);
        res.put("readable_function_names", readableNames);
        res.put("trimmed_dotted_names", dottedNames);
        res.put("is_trimmed", dottedNames > readableNames);
        res.put("datagroups", datagroups);
        return res;
    }

    static Map<String, byte[]> parseBlocksSpec(String blocksSpec) {
        Map<String, byte[]> map = new LinkedHashMap<>();
        for (String part : blocksSpec.split(",")) {
            String p = part.trim();
            if (p.isEmpty()) continue;
            String[] kv = p.split(":");
            if (kv.length != 2) throw new IllegalArgumentException("Expected DID:HEX, got: " + p);
            String did = PsdzPathXmlUtils.normalizeDidHex(kv[0]);
            byte[] val = PsdzPathXmlUtils.hexToBytes(kv[1].trim());
            byte[] prev = map.get(did);
            if (prev != null && !Arrays.equals(prev, val)) {
                throw new IllegalArgumentException("Duplicate conflicting block DID " + did + " in blocks_spec");
            }
            map.put(did, val);
        }
        return map;
    }

    static Map<String, Object> serializeNcd(NCD ncd) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("valid", ncd.isValid());
        m.put("signed", ncd.isSigned());
        m.put("coding_version", ncd.getCodingVersion());
        m.put("coding_generation", detectNcdCodingGeneration(ncd, null));
        m.put("coding_area", ncd.getCodingArea());
        m.put("obd_crc32", ncd.getOBDCRC32());
        m.put("caf_id_hex", PsdzPathXmlUtils.bytesToHex(ncd.getCafId()));
        m.put("signature_block_address", ncd.getSignatureBlockAddress());
        m.put("tlid_block_address", ncd.getTlidBlockAddress());
        List<Map<String, Object>> blocks = new ArrayList<>();
        if (ncd.getUserDataCoding1() != null) {
            for (NCD.Coding1NcdEntry e : ncd.getUserDataCoding1()) {
                Map<String, Object> bm = new LinkedHashMap<>();
                bm.put("did", e.getBlockAddress());
                bm.put("did_hex", String.format("0x%04X", e.getBlockAddress()));
                bm.put("writable", e.isWritable());
                bm.put("len", e.getUserData() != null ? e.getUserData().length : 0);
                bm.put("hex", PsdzPathXmlUtils.bytesToHex(e.getUserData()));
                blocks.add(bm);
            }
        }
        m.put("coding1_blocks", blocks);
        if (ncd.getUserDataAdvancedCoding() != null && ncd.getUserDataAdvancedCoding().length > 0) {
            m.put("advanced_coding_hex", PsdzPathXmlUtils.bytesToHex(ncd.getUserDataAdvancedCoding()));
        }
        return m;
    }

    private static final int MAX_UNDECLARED_UNITVAL_UNITS = 4096;

    private static int resolveDeclaredSpanUnits(Element container) {
        Node cur = container;
        for (int depth = 0; depth < 3 && cur != null; depth++) {
            if (cur instanceof Element && "function".equalsIgnoreCase(PsdzPathXmlUtils.localName((Element) cur))) {
                Element si = PsdzPathXmlUtils.firstChildElement((Element) cur, "storageInfo");
                if (si == null) return -1;
                int st = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si, "start"), -1);
                int en = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si, "end"), st);
                if (st >= 0 && en >= st) {
                    return (en - st) + 1;
                }
                return -1;
            }
            cur = cur.getParentNode();
        }
        return -1;
    }

    static String extractUnitValsHex(Element container) {
        return extractUnitValsHex(container, 2);
    }

    static String extractUnitValsHex(Element container, int unitHexWidth) {
        return extractUnitValsHex(container, unitHexWidth, resolveDeclaredSpanUnits(container));
    }

    static String extractUnitValsHex(Element container, int unitHexWidth, int maxUnits) {
        if (container == null) return null;
        int w = unitHexWidth >= 4 ? 4 : 2;
        String zeroPad = w == 4 ? "0000" : "00";
        NodeList kids = container.getChildNodes();
        Map<Integer, String> ordered = new HashMap<>();
        int maxPos = -1;
        for (int i = 0; i < kids.getLength(); i++) {
            if (kids.item(i).getNodeType() != Node.ELEMENT_NODE) continue;
            Element e = (Element) kids.item(i);
            if (!"unitVal".equalsIgnoreCase(PsdzPathXmlUtils.localName(e))) continue;
            String posAttr = e.getAttribute("position");
            int pos;
            if (posAttr != null && !posAttr.isBlank()) {
                try {
                    pos = Integer.parseInt(posAttr.trim());
                } catch (NumberFormatException nfe) {
                    throw new IllegalArgumentException("Invalid unitVal position attribute: '" + posAttr + "'", nfe);
                }
            } else {
                pos = maxPos + 1;
            }
            if (pos < 0) {
                throw new IllegalArgumentException("Negative unitVal position is invalid: " + pos);
            }
            if (maxUnits > 0 && pos >= maxUnits) {
                throw new IllegalArgumentException(
                    "unitVal position " + pos + " exceeds declared field width of " + maxUnits + " unit(s)"
                );
            }
            if (maxUnits <= 0 && pos >= MAX_UNDECLARED_UNITVAL_UNITS) {
                throw new IllegalArgumentException(
                    "unitVal position " + pos + " exceeds safety limit of " + MAX_UNDECLARED_UNITVAL_UNITS + " unit(s)"
                );
            }
            String rawHex = e.getTextContent() != null ? e.getTextContent().trim() : "";
            String hex = rawHex.toUpperCase(Locale.ROOT);
            if (hex.startsWith("0X")) hex = hex.substring(2);
            if (hex.isEmpty() || !hex.matches("^[0-9A-F]+$")) {
                throw new IllegalArgumentException(
                    "Invalid hex value in unitVal at position " + pos + ": '" + rawHex + "'"
                );
            }
            if (hex.length() > w) {
                throw new IllegalArgumentException(
                    "unitVal hex '" + rawHex + "' at position " + pos + " exceeds unit width of " + w + " hex digit(s)"
                );
            }
            while (hex.length() < w) hex = "0" + hex;
            String prev = ordered.get(pos);
            if (prev != null && !prev.equals(hex)) {
                throw new IllegalArgumentException(
                    "Conflicting duplicate unitVal at position " + pos + ": '" + prev + "' vs '" + hex + "'"
                );
            }
            ordered.put(pos, hex);
            if (pos > maxPos) maxPos = pos;
        }
        if (maxPos < 0) return null;
        StringBuilder sb = new StringBuilder((maxPos + 1) * w);
        for (int p = 0; p <= maxPos; p++) {
            sb.append(ordered.getOrDefault(p, zeroPad));
        }
        return sb.toString();
    }
}
