import com.bmw.psdz.api.MessageLocalizer;
import com.bmw.psdz.api.OdxDataAccess;
import com.bmw.psdz.api.ServiceLocator;
import com.bmw.psdz.api.data.Baureihe;
import com.bmw.psdz.api.data.Baureihenverbund;
import com.bmw.psdz.api.data.FA;
import com.bmw.psdz.api.data.IStufe;
import com.bmw.psdz.api.data.ProgrammingProtocol;
import com.bmw.psdz.api.data.SGBMID;
import com.bmw.psdz.api.data.SVT;
import com.bmw.psdz.api.data.StandardFA;
import com.bmw.psdz.api.data.StandardSVK;
import com.bmw.psdz.api.data.StandardSVT;
import com.bmw.psdz.api.data.TargetSelector;
import com.bmw.psdz.api.data.VIN;
import com.bmw.psdz.api.data.ecu.DiagAddress;
import com.bmw.psdz.api.data.ecu.ECU;
import com.bmw.psdz.api.data.ecu.ECUDetailInfo;
import com.bmw.psdz.api.data.ecu.ECUIdentifier;
import com.bmw.psdz.api.data.ecu.ECUStatusInfo;
import com.bmw.psdz.api.data.kis.CafdBootloaderMappingCto;
import com.bmw.psdz.api.data.kis.ErrorDetailsCto;
import com.bmw.psdz.api.data.kis.PotentialCafdsResultCto;
import com.bmw.psdz.api.data.svb.Sollverbauung;
import com.bmw.psdz.api.data.svb.SollverbauungGenerateConfig;
import com.bmw.psdz.api.data.svb.SollverbauungMatchWrapper;
import com.bmw.psdz.api.data.tal.Prerequisite;
import com.bmw.psdz.api.data.tal.TA;
import com.bmw.psdz.api.data.tal.TACategories;
import com.bmw.psdz.api.data.tal.TACategory;
import com.bmw.psdz.api.data.tal.TAL;
import com.bmw.psdz.api.data.tal.TALGenerationConfigParams;
import com.bmw.psdz.api.data.tal.TALLine;
import com.bmw.psdz.api.data.tal.talfilter.ActionValues;
import com.bmw.psdz.api.data.tal.talfilter.FilterOptionsForTACategories;
import com.bmw.psdz.api.data.tal.talfilter.TALFilter;
import com.bmw.psdz.api.data.to.SGBMIDCto;
import com.bmw.psdz.api.data.to.ecu.EcuCto;
import com.bmw.psdz.api.localization.LocalizableMessageTo;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;
import java.io.File;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * SVT/TAL loading, inspection, diffing, filtering, and calculation, plus KIS/brref
 * lookups and ODX data inspection.
 */
final class PsdzSvtTalKisService {
    private PsdzSvtTalKisService() {}

    private static volatile Map<String, String> brrefSeriesToMainseries;

    private static final List<TACategories> FILTERABLE_TA_CATEGORIES = buildFilterableTaCategories();

    private static List<TACategories> buildFilterableTaCategories() {
        List<TACategories> list = new ArrayList<>();
        for (TACategories cat : TACategories.values()) {
            if (cat != null && cat != TACategories.UNKNOWN) {
                list.add(cat);
            }
        }
        return Collections.unmodifiableList(list);
    }

    static TAL loadTalFromFile(String talFile) throws Exception {
        String xml = PsdzPathXmlUtils.readXmlFileSafely(talFile);
        PsdzPathXmlUtils.parseXmlSafely(xml); // XXE defense before PSdZ TAL.parseXML
        TAL tal = new TAL();
        tal.parseXML(xml);
        return tal;
    }

    static boolean trySetHeaderVin(SVT svt, String rawVin) {
        if (svt == null || rawVin == null) return false;
        String v = rawVin.trim().toUpperCase(Locale.ROOT);
        if (!StandardFA.isValidVin(v)) return false;
        try {
            svt.setVIN(v);
            return true;
        } catch (IllegalArgumentException ignored) {
            return false;
        }
    }

    static SVT loadSvtFromFile(String svtFile) throws Exception {
        String svtXml = PsdzPathXmlUtils.readXmlFileSafely(svtFile);
        // Reject DOCTYPE / XXE BEFORE invoking PSdZ SVT.parseXML (which uses an unhardened DocumentBuilderFactory)
        Document doc = PsdzPathXmlUtils.parseXmlSafely(svtXml);
        try {
            SVT svt = new SVT();
            svt.parseXML(svtXml);
            return svt;
        } catch (Exception firstErr) {
            // Header.parseFromSVTXML -> Header.setVIN rejects ~91% of real ECE/RoW VINs on US NHTSA mod-11 check digit.
            // Strip vinLong/vin from <header> and retry parsing so ECE/RoW SVT backups load cleanly!
            Element hdr = PsdzPathXmlUtils.findFirstByLocalName(doc.getDocumentElement(), "header");
            if (hdr != null && (hdr.hasAttribute("vinLong") || hdr.hasAttribute("vin"))) {
                hdr.removeAttribute("vinLong");
                hdr.removeAttribute("vin");
                String sanitized = PsdzPathXmlUtils.documentToString(doc);
                SVT svt2 = new SVT();
                svt2.parseXML(sanitized);
                return svt2;
            }
            throw firstErr;
        }
    }

    static List<ECU> getSvtEcuList(SVT svt) {
        if (svt == null) return List.of();
        List<ECU> list = svt.getECUList();
        if (list == null || list.isEmpty()) {
            list = svt.getECUs();
        }
        return list != null ? list : List.of();
    }

    static List<SGBMID> getEcuSgbms(SVT svt, ECU ecu) {
        if (ecu == null) return List.of();
        List<SGBMID> sgbms = svt != null ? svt.getSGBMIDs(ecu) : null;
        if ((sgbms == null || sgbms.isEmpty()) && ecu.getSVK() != null) {
            sgbms = ecu.getSVK().getSGBMIDs();
        }
        return sgbms != null ? sgbms : List.of();
    }

    private static String extractProcessClass(String sgbmStr) {
        if (sgbmStr == null || sgbmStr.isBlank()) return "OTHER";
        String s = sgbmStr.trim().toUpperCase(Locale.ROOT);
        int dash = s.indexOf('-');
        int under = s.indexOf('_');
        int cut = (dash > 0 && under > 0) ? Math.min(dash, under) : Math.max(dash, under);
        if (cut > 0) {
            return s.substring(0, cut);
        }
        return s.length() >= 4 ? s.substring(0, 4) : s;
    }

    private static Map<String, Map<String, List<String>>> diffSgbmsByClass(List<String> listA, List<String> listB) {
        List<String> a = listA != null ? listA : List.of();
        List<String> b = listB != null ? listB : List.of();
        Map<String, List<String>> addedByClass = new LinkedHashMap<>();
        Map<String, List<String>> removedByClass = new LinkedHashMap<>();

        for (String s : b) {
            if (!a.contains(s)) {
                String pc = extractProcessClass(s);
                addedByClass.computeIfAbsent(pc, k -> new ArrayList<>()).add(s);
            }
        }
        for (String s : a) {
            if (!b.contains(s)) {
                String pc = extractProcessClass(s);
                removedByClass.computeIfAbsent(pc, k -> new ArrayList<>()).add(s);
            }
        }

        Set<String> allClasses = new LinkedHashSet<>();
        for (String preferred : new String[]{"HWEL", "BTLD", "FLSL", "SWFL", "SWFK", "CAFD", "IBAD"}) {
            if (addedByClass.containsKey(preferred) || removedByClass.containsKey(preferred)) {
                allClasses.add(preferred);
            }
        }
        allClasses.addAll(addedByClass.keySet());
        allClasses.addAll(removedByClass.keySet());

        Map<String, Map<String, List<String>>> out = new LinkedHashMap<>();
        for (String pc : allClasses) {
            Map<String, List<String>> ch = new LinkedHashMap<>();
            ch.put("added", addedByClass.getOrDefault(pc, List.of()));
            ch.put("removed", removedByClass.getOrDefault(pc, List.of()));
            out.put(pc, ch);
        }
        return out;
    }

    static Map<String, Object> inspectTalObject(TAL tal) {
        Map<String, Object> out = new LinkedHashMap<>();
        List<Map<String, Object>> lineList = new ArrayList<>();
        Map<String, Integer> summaryByCategory = new LinkedHashMap<>();
        boolean anyDme0x12 = false;
        boolean anyDme20x13 = false;
        boolean anyPowertrainOrHv = false;
        boolean anyImmobilizerOrGw = false;
        boolean anySafetyChassis = false;
        boolean anyBlFlash = false;

        List<String> affectedEcus = new ArrayList<>();
        Set<ECUIdentifier> affectedSet = tal.getAffectedECUs();
        if (affectedSet != null) {
            for (ECUIdentifier id : affectedSet) {
                affectedEcus.add(id.toString());
            }
        }

        List<TALLine> lines = tal.getTALLines();
        if (lines != null) {
            for (TALLine line : lines) {
                ECUIdentifier ecuId = line.getECUIdentifier();
                String diagAddrHex = (ecuId != null && ecuId.getDiagAddress() != null)
                    ? PsdzPathXmlUtils.normalizeEcuHex(ecuId.getDiagAddress().getOffsetAsHex()) : null;
                int diagAddrInt = (ecuId != null && ecuId.getDiagAddress() != null)
                    ? ecuId.getDiagAddress().getOffsetAsInt() : -1;
                String baseVariant = ecuId != null ? ecuId.getBaseVariant() : null;

                List<String> categories = new ArrayList<>();
                Set<String> sgbmids = new LinkedHashSet<>();

                collectTalCategory(line.getBLFlash(), "BL_FLASH", categories, sgbmids);
                collectTalCategory(line.getSWDeploy(), "SW_DEPLOY", categories, sgbmids);
                collectTalCategory(line.getCDDeploy(), "CD_DEPLOY", categories, sgbmids);
                collectTalCategory(line.getIBADeploy(), "IBA_DEPLOY", categories, sgbmids);
                collectTalCategory(line.getFSCDeploy(), "FSC_DEPLOY", categories, sgbmids);
                collectTalCategory(line.getFSCBackup(), "FSC_BACKUP", categories, sgbmids);
                collectTalCategory(line.getHWInstall(), "HW_INSTALL", categories, sgbmids);
                collectTalCategory(line.getHWDeinstall(), "HW_DEINSTALL", categories, sgbmids);
                collectTalCategory(line.getIDBackup(), "ID_BACKUP", categories, sgbmids);
                collectTalCategory(line.getIDRestore(), "ID_RESTORE", categories, sgbmids);
                collectTalCategory(line.getHDDUpdate(), "HDD_UPDATE", categories, sgbmids);
                collectTalCategory(line.getGatewayTableDeploy(), "GATEWAY_TABLE_DEPLOY", categories, sgbmids);
                collectTalCategory(line.getSFADeploy(), "SFA_DEPLOY", categories, sgbmids);
                collectTalCategory(line.getEcuActivate(), "ECU_ACTIVATE", categories, sgbmids);
                collectTalCategory(line.getEcuPoll(), "ECU_POLL", categories, sgbmids);
                collectTalCategory(line.getEcuMirrorDeploy(), "ECU_MIRROR_DEPLOY", categories, sgbmids);
                Object smacStart = PsdzPathXmlUtils.invokeOptionalNoArg(line, "getSmacTransferStart");
                if (smacStart instanceof TACategory) collectTalCategory((TACategory) smacStart, "SMAC_TRANSFER_START", categories, sgbmids);
                Object smacStatus = PsdzPathXmlUtils.invokeOptionalNoArg(line, "getSmacTransferStatus");
                if (smacStatus instanceof TACategory) collectTalCategory((TACategory) smacStatus, "SMAC_TRANSFER_STATUS", categories, sgbmids);

                if (categories.isEmpty() && line.getTACategories() != null && line.getTACategories() != TACategories.UNKNOWN) {
                    categories.add(line.getTACategories().name());
                }

                for (String cat : categories) {
                    summaryByCategory.put(cat, summaryByCategory.getOrDefault(cat, 0) + 1);
                }

                List<Integer> prereqs = new ArrayList<>();
                if (line.getPrerequisites() != null) {
                    for (Prerequisite p : line.getPrerequisites()) {
                        prereqs.add(p.getTALLineID());
                    }
                }

                boolean lineHasBlFlash = categories.contains("BL_FLASH");
                boolean lineHasDme0x12 = (diagAddrInt == 0x12);
                boolean lineHasDme20x13 = (diagAddrInt == 0x13);
                boolean linePowertrainOrHv = (diagAddrInt == 0x12 || diagAddrInt == 0x13
                    || diagAddrInt == 0x11 || diagAddrInt == 0x14
                    || diagAddrInt == 0x18 || diagAddrInt == 0x19
                    || diagAddrInt == 0x07 || diagAddrInt == 0x0E);
                boolean lineImmoOrGw = (diagAddrInt == 0x10 || diagAddrInt == 0x40);
                boolean lineSafetyChassis = (diagAddrInt == 0x01 || diagAddrInt == 0x29 || diagAddrInt == 0x30);
                if (lineHasBlFlash) anyBlFlash = true;
                if (lineHasDme0x12) anyDme0x12 = true;
                if (lineHasDme20x13) anyDme20x13 = true;
                if (linePowertrainOrHv) anyPowertrainOrHv = true;
                if (lineImmoOrGw) anyImmobilizerOrGw = true;
                if (lineSafetyChassis) anySafetyChassis = true;

                Map<String, Object> lm = new LinkedHashMap<>();
                lm.put("line_id", line.getID());
                lm.put("diag_addr", diagAddrHex);
                lm.put("base_variant", baseVariant);
                lm.put("categories", categories);
                lm.put("sgbmids", new ArrayList<>(sgbmids));
                lm.put("prerequisites", prereqs);
                lm.put("blacklisted", line.isBlacklisted());
                lm.put("has_bl_flash", lineHasBlFlash);
                lm.put("has_dme_0x12", lineHasDme0x12);
                lm.put("has_dme2_0x13", lineHasDme20x13);
                lm.put("has_powertrain_or_hv", linePowertrainOrHv);
                lm.put("has_immobilizer_or_gw", lineImmoOrGw);
                lm.put("has_safety_chassis", lineSafetyChassis);
                lineList.add(lm);
            }
        }

        out.put("line_count", lineList.size());
        out.put("has_dme_0x12", anyDme0x12);
        out.put("has_dme2_0x13", anyDme20x13);
        out.put("has_powertrain_or_hv", anyPowertrainOrHv);
        out.put("has_immobilizer_or_gw", anyImmobilizerOrGw);
        out.put("has_safety_chassis", anySafetyChassis);
        out.put("has_bl_flash", anyBlFlash);
        out.put("affected_ecus", affectedEcus);
        out.put("summary_by_category", summaryByCategory);
        out.put("lines", lineList);
        return out;
    }

    private static void collectTalCategory(TACategory catObj, String catName, List<String> categories, Set<String> sgbmids) {
        if (catObj == null || catObj.isEmpty()) return;
        categories.add(catName);
        List<TA> tas = catObj.getTAs();
        if (tas != null) {
            for (TA ta : tas) {
                if (ta != null && ta.getSGBMID() != null) {
                    sgbmids.add(ta.getSGBMID().toString());
                }
            }
        }
        List<SGBMID> expected = catObj.getExpectedSGBMIDs();
        if (expected != null) {
            for (SGBMID s : expected) {
                if (s != null) sgbmids.add(s.toString());
            }
        }
    }

    private static List<String> parseStrictEcuHexArray(JsonObject req, String key) {
        List<String> out = new ArrayList<>();
        if (req == null || !req.has(key) || req.get(key).isJsonNull()) return out;
        JsonElement el = req.get(key);
        if (!el.isJsonArray()) {
            throw new IllegalArgumentException(key + " must be a JSON array of ECU hex address strings (got non-array value).");
        }
        for (JsonElement item : el.getAsJsonArray()) {
            if (item == null || item.isJsonNull() || !item.isJsonPrimitive() || !item.getAsJsonPrimitive().isString()) {
                throw new IllegalArgumentException(key + " contains non-string or null ECU entry: " + item);
            }
            String s = item.getAsString().trim();
            if (s.isEmpty()) {
                throw new IllegalArgumentException(key + " contains blank ECU entry.");
            }
            out.add(s);
        }
        return out;
    }

    static TALFilter buildTalFilter(JsonObject req) throws Exception {
        TALFilter filter = new TALFilter();
        String talFilterFile = PsdzPathXmlUtils.optString(req, "tal_filter_file");
        boolean hasFilterFile = talFilterFile != null && !talFilterFile.isBlank();
        boolean codingOnly = PsdzPathXmlUtils.optBool(req, "coding_only", false);
        boolean includeExplicitlyProvided = req != null && req.has("include_ecus_hex") && !req.get("include_ecus_hex").isJsonNull();
        List<String> includeHex = parseStrictEcuHexArray(req, "include_ecus_hex");
        List<String> excludeHex = parseStrictEcuHexArray(req, "exclude_ecus_hex");

        if (includeExplicitlyProvided && includeHex.isEmpty()) {
            throw new IllegalArgumentException(
                "include_ecus_hex was explicitly provided as empty — refusing to fall back to all ECUs (fail-closed)."
            );
        }
        if (hasFilterFile && (codingOnly || !includeHex.isEmpty())) {
            throw new IllegalArgumentException(
                "Cannot combine tal_filter_file with coding_only=true or include_ecus_hex (would silently overwrite rules from tal_filter_file)."
            );
        }
        if (!includeHex.isEmpty() && !excludeHex.isEmpty()) {
            Set<Integer> incSet = new LinkedHashSet<>();
            for (DiagAddress da : parseDiagAddressArray(includeHex)) incSet.add(da.getOffsetAsInt());
            for (DiagAddress da : parseDiagAddressArray(excludeHex)) incSet.remove(da.getOffsetAsInt());
            if (incSet.isEmpty()) {
                throw new IllegalArgumentException(
                    "exclude_ecus_hex eliminates all ECUs specified in include_ecus_hex — resulting TAL filter would target zero ECUs."
                );
            }
        }
        if (hasFilterFile) {
            String xml = PsdzPathXmlUtils.readXmlFileSafely(talFilterFile);
            PsdzPathXmlUtils.parseXmlSafely(xml);
            filter.parseXML(new InputSource(new StringReader(xml)));
        }

        if (codingOnly && includeHex.isEmpty()) {
            List<FilterOptionsForTACategories> opts = new ArrayList<>();
            for (TACategories cat : FILTERABLE_TA_CATEGORIES) {
                ActionValues av = (cat == TACategories.CD_DEPLOY)
                    ? ActionValues.ALLOWED_TO_BE_TREATED
                    : ActionValues.MUST_NOT_BE_TREATED;
                opts.add(new FilterOptionsForTACategories(cat, Collections.emptySet(), av, Collections.emptyList()));
            }
            filter.defineFilterForAllECUs(opts);
        }

        if (!includeHex.isEmpty()) {
            // Block all ECUs first, then allow selected ECUs (respecting codingOnly!)
            List<FilterOptionsForTACategories> blockAll = new ArrayList<>();
            List<FilterOptionsForTACategories> allowSel = new ArrayList<>();
            for (TACategories cat : FILTERABLE_TA_CATEGORIES) {
                blockAll.add(new FilterOptionsForTACategories(cat, Collections.emptySet(), ActionValues.MUST_NOT_BE_TREATED, Collections.emptyList()));
                ActionValues selVal = (!codingOnly || cat == TACategories.CD_DEPLOY)
                    ? ActionValues.ALLOWED_TO_BE_TREATED
                    : ActionValues.MUST_NOT_BE_TREATED;
                allowSel.add(new FilterOptionsForTACategories(cat, Collections.emptySet(), selVal, Collections.emptyList()));
            }
            filter.defineFilterForAllECUs(blockAll);
            filter.defineFilterForSelectedECUs(parseDiagAddressArray(includeHex), allowSel);
        }

        if (!excludeHex.isEmpty()) {
            List<FilterOptionsForTACategories> blockSel = new ArrayList<>();
            for (TACategories cat : FILTERABLE_TA_CATEGORIES) {
                blockSel.add(new FilterOptionsForTACategories(cat, Collections.emptySet(), ActionValues.MUST_NOT_BE_TREATED, Collections.emptyList()));
            }
            filter.defineFilterForSelectedECUs(parseDiagAddressArray(excludeHex), blockSel);
        }

        return filter;
    }

    private static DiagAddress[] parseDiagAddressArray(List<String> hexList) {
        DiagAddress[] arr = new DiagAddress[hexList.size()];
        for (int i = 0; i < hexList.size(); i++) {
            String raw = hexList.get(i);
            String cleaned = raw == null ? "" : raw.trim().replaceFirst("(?i)^0x", "");
            if (cleaned.isEmpty() || !cleaned.matches("^[0-9A-Fa-f]{1,4}$")) {
                throw new IllegalArgumentException("Invalid ECU diagnostic address hex: " + raw);
            }
            int v = Integer.parseInt(cleaned, 16);
            if (v < 0 || v > 0xFF) {
                throw new IllegalArgumentException("ECU diagnostic address out of range (expected 0x00..0xFF): " + raw);
            }
            arr[i] = new DiagAddress(v);
        }
        return arr;
    }

    static Map<String, Object> handleInspectTal(JsonObject req) throws Exception {
        String talFile = PsdzPathXmlUtils.reqString(req, "tal_file");
        TAL tal = loadTalFromFile(talFile);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("tal_file", talFile);
        out.putAll(inspectTalObject(tal));
        return out;
    }

    static Map<String, Object> handleDiffSvt(JsonObject req) throws Exception {
        String svtFileA = PsdzPathXmlUtils.reqString(req, "svt_file_a");
        String svtFileB = PsdzPathXmlUtils.reqString(req, "svt_file_b");
        SVT svtA = loadSvtFromFile(svtFileA);
        SVT svtB = loadSvtFromFile(svtFileB);

        List<String> vinsA = PsdzFaService.extractAllXmlVins(PsdzPathXmlUtils.readXmlFileSafely(svtFileA));
        List<String> vinsB = PsdzFaService.extractAllXmlVins(PsdzPathXmlUtils.readXmlFileSafely(svtFileB));
        String vinA = vinsA.size() == 1 ? vinsA.get(0) : (vinsA.isEmpty() ? "" : String.join(",", vinsA));
        String vinB = vinsB.size() == 1 ? vinsB.get(0) : (vinsB.isEmpty() ? "" : String.join(",", vinsB));
        boolean vinChanged = !Objects.equals(vinA, vinB);

        Map<String, Map<String, Object>> mapA = indexSvtByAddr(svtA);
        Map<String, Map<String, Object>> mapB = indexSvtByAddr(svtB);

        List<Map<String, Object>> addedEcus = new ArrayList<>();
        List<Map<String, Object>> removedEcus = new ArrayList<>();
        List<Map<String, Object>> changedEcus = new ArrayList<>();
        int unchangedCount = 0;

        Set<String> allAddrs = new LinkedHashSet<>();
        allAddrs.addAll(mapA.keySet());
        allAddrs.addAll(mapB.keySet());

        for (String addr : allAddrs) {
            Map<String, Object> ea = mapA.get(addr);
            Map<String, Object> eb = mapB.get(addr);
            if (ea == null && eb != null) {
                addedEcus.add(eb);
            } else if (ea != null && eb == null) {
                removedEcus.add(ea);
            } else if (ea != null && eb != null) {
                @SuppressWarnings("unchecked")
                List<String> sgbmsA = (List<String>) ea.get("sgbmids");
                @SuppressWarnings("unchecked")
                List<String> sgbmsB = (List<String>) eb.get("sgbmids");
                Map<String, Map<String, List<String>>> changesByClass = diffSgbmsByClass(sgbmsA, sgbmsB);
                String bvA = (String) ea.get("base_variant");
                String bvB = (String) eb.get("base_variant");
                boolean bvChanged = (bvA == null ? bvB != null : !bvA.equals(bvB));
                Object svkVerA = ea.get("svk_version");
                Object svkVerB = eb.get("svk_version");
                boolean svkVerChanged = !Objects.equals(svkVerA, svkVerB);
                if (changesByClass.isEmpty() && !bvChanged && !svkVerChanged) {
                    unchangedCount++;
                } else {
                    Map<String, Object> ch = new LinkedHashMap<>();
                    ch.put("diag_addr", addr);
                    ch.put("base_variant", bvB != null ? bvB : bvA);
                    if (bvChanged) {
                        ch.put("base_variant_a", bvA);
                        ch.put("base_variant_b", bvB);
                    }
                    if (svkVerChanged) {
                        ch.put("svk_version_a", svkVerA);
                        ch.put("svk_version_b", svkVerB);
                    }
                    ch.put("changes_by_class", changesByClass);
                    changedEcus.add(ch);
                }
            }
        }

        boolean hasComparedEcus = !(mapA.isEmpty() && mapB.isEmpty());
        String compStatus = !hasComparedEcus
            ? "empty"
            : (addedEcus.isEmpty() && removedEcus.isEmpty() && changedEcus.isEmpty() && !vinChanged ? "identical" : "different");

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("comparison_status", compStatus);
        out.put("has_compared_ecus", hasComparedEcus);
        out.put("vin_a", vinA);
        out.put("vin_b", vinB);
        out.put("vin_changed", vinChanged);
        out.put("ecu_count_a", mapA.size());
        out.put("ecu_count_b", mapB.size());
        out.put("added_ecus", addedEcus);
        out.put("removed_ecus", removedEcus);
        out.put("changed_ecus", changedEcus);
        out.put("unchanged_count", unchangedCount);
        return out;
    }

    private static Object extractEcuSvkVersion(ECU ecu) {
        try {
            Object svk = null;
            for (String svkGetter : new String[] { "getStandardSvk", "getStandardSVK", "getSvk", "getSVK" }) {
                try {
                    java.lang.reflect.Method gm = ecu.getClass().getMethod(svkGetter);
                    svk = gm.invoke(ecu);
                    if (svk != null) break;
                } catch (NoSuchMethodException ignored) {
                }
            }
            if (svk == null) return null;
            for (String mname : new String[] { "getSVKVersion", "getSvkVersion", "getVersion" }) {
                try {
                    java.lang.reflect.Method m = svk.getClass().getMethod(mname);
                    Object v = m.invoke(svk);
                    if (v != null) return v;
                } catch (NoSuchMethodException ignored) {
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static Map<String, Map<String, Object>> indexSvtByAddr(SVT svt) {
        Map<String, Map<String, Object>> indexed = new LinkedHashMap<>();
        for (ECU ecu : getSvtEcuList(svt)) {
            if (ecu.getPrimaryKey() == null || ecu.getPrimaryKey().getDiagAddress() == null) continue;
            String da = PsdzPathXmlUtils.normalizeEcuHex(ecu.getPrimaryKey().getDiagAddress().getOffsetAsHex());
            String bv = ecu.getPrimaryKey().getBaseVariant();
            List<String> ids = new ArrayList<>();
            for (SGBMID s : getEcuSgbms(svt, ecu)) {
                ids.add(s.toString());
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("diag_addr", da);
            row.put("base_variant", bv);
            Object svkVer = extractEcuSvkVersion(ecu);
            if (svkVer != null) {
                row.put("svk_version", svkVer);
            }
            row.put("sgbmids", ids);
            indexed.put(da, row);
        }
        return indexed;
    }

    static Map<String, Object> handleCalculateSvtTal(JsonObject req) throws Exception {
        String faFile = PsdzPathXmlUtils.reqString(req, "fa_file");
        String svtIstFile = PsdzPathXmlUtils.optString(req, "svt_ist_file");
        JsonArray svtIstEcus = req.has("svt_ist_ecus") && req.get("svt_ist_ecus").isJsonArray()
            ? req.getAsJsonArray("svt_ist_ecus") : null;
        String istepShipment = PsdzPathXmlUtils.optString(req, "istep_shipment");
        String istepTarget = PsdzPathXmlUtils.optString(req, "istep_target");
        String project = PsdzPathXmlUtils.optString(req, "project");
        String vehicleInfo = PsdzPathXmlUtils.optString(req, "vehicle_info");
        String vinStr = PsdzPathXmlUtils.optString(req, "vin");
        boolean includeXml = PsdzPathXmlUtils.optBool(req, "include_xml", false);

        FA faIst;
        String faRawVin;
        try {
            String faXml = PsdzPathXmlUtils.readXmlFileSafely(faFile);
            faRawVin = PsdzFaService.extractRawHeaderVin(faXml);
            faIst = PsdzFaService.loadFaFromXml(faXml);
        } catch (Exception e) {
            throw new IllegalArgumentException(
                "Failed to parse FA XML (fa_xml_path='" + faFile + "'): "
                    + e.getClass().getSimpleName() + ": " + e.getMessage(),
                e
            );
        }
        String faSollFile = PsdzPathXmlUtils.optString(req, "fa_soll_file");
        FA fa;
        if (faSollFile != null && !faSollFile.isBlank()) {
            try {
                String faSollXml = PsdzPathXmlUtils.readXmlFileSafely(faSollFile);
                String sollRawVin = PsdzFaService.extractRawHeaderVin(faSollXml);
                if (sollRawVin != null) faRawVin = sollRawVin;
                fa = PsdzFaService.loadFaFromXml(faSollXml);
            } catch (Exception e) {
                throw new IllegalArgumentException(
                    "Failed to parse FA_soll XML (fa_soll_file='" + faSollFile + "'): "
                        + e.getClass().getSimpleName() + ": " + e.getMessage(),
                    e
                );
            }
        } else {
            fa = new FA(faIst);
        }
        PsdzFaService.applyFaMutations(fa, req);

        String[] possibleIsteps = null;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        try {
            possibleIsteps = PsdzSessionManager.logic.getPossibleIStufe(PsdzFaService.ensureNonNullVinClone(fa));
        } catch (Throwable t) {
            out.put("possible_isteps_note", t.getClass().getSimpleName() + ": " + t.getMessage());
        }
        out.put("possible_isteps", possibleIsteps != null ? Arrays.asList(possibleIsteps) : List.of());

        SVT svtIst = null;
        String svtIstSource = null;
        if (svtIstFile != null && !svtIstFile.isBlank()) {
            try {
                svtIst = loadSvtFromFile(svtIstFile);
            } catch (Exception e) {
                throw new IllegalArgumentException(
                    "Failed to parse SVT_ist XML (svt_ist_xml_path='" + svtIstFile + "'): "
                        + e.getClass().getSimpleName() + ": " + e.getMessage()
                        + " (Hint: SVT XML must conform to BMW PSdZ XSD: <svt><standardSVT><ecu>...<ecuStandardSVK>...; use a live VCM/ECU SVT backup.)",
                    e
                );
            }
            svtIstSource = "svt_ist_file";
        } else if (svtIstEcus != null && svtIstEcus.size() > 0) {
            svtIst = buildSvtFromJson(svtIstEcus, vinStr != null && !vinStr.isBlank() ? vinStr : fa.getVIN());
            svtIstSource = "auto_built_from_svk";
        }

        if (svtIst == null) {
            out.put("note", "Provide svt_ist_file, svt_ist_xml, golden_backup_path, or from_live_connection=true to compute SVT_soll, missing SGBMIDs, KIS upgrade summary, and TAL.");
            return out;
        }
        out.put("svt_ist_source", svtIstSource);
        out.put("svt_ist_ecu_count", getSvtEcuList(svtIst).size());
        if (includeXml) {
            out.put("svt_ist_xml", svtIst.getAsXML());
        }

        String ship = istepShipment;
        String targ = istepTarget;
        if ((targ == null || targ.isBlank()) && possibleIsteps != null && possibleIsteps.length > 0) {
            targ = possibleIsteps[possibleIsteps.length - 1];
        }
        if ((ship == null || ship.isBlank()) && possibleIsteps != null && possibleIsteps.length > 0) {
            ship = possibleIsteps[0];
        }
        if (targ == null || targ.isBlank()) {
            targ = inferLatestIstepFromTargets(ship, fa.getEntwicklungsbaureihe());
        }
        if (ship == null || ship.isBlank()) {
            ship = targ;
        }
        if (targ == null || targ.isBlank()) {
            throw new IllegalArgumentException(
                "Could not determine target I-Step automatically; pass istep_target (e.g. 'F056-26-03-540')."
            );
        }

        if ("auto_built_from_svk".equals(svtIstSource)) {
            String verbund = (targ != null && targ.contains("-"))
                ? targ.substring(0, targ.indexOf('-')).trim()
                : mapSeriesToVerbund(fa.getEntwicklungsbaureihe());
            if (verbund != null && !verbund.isBlank()) {
                try {
                    StandardSVT filled = PsdzSessionManager.logic.fillBntnNames(verbund, svtIst);
                    if (filled != null && filled.getECUs() != null && !filled.getECUs().isEmpty()) {
                        svtIst = new SVT(filled);
                    }
                } catch (Throwable ignored) {
                }
            }
        }

        if (ship != null && !ship.isBlank() && !IStufe.isValid(ship)) {
            throw new IllegalArgumentException("Invalid istep_shipment format: '" + ship + "'");
        }
        if (targ != null && !targ.isBlank() && !IStufe.isValid(targ)) {
            throw new IllegalArgumentException("Invalid istep_target format: '" + targ + "'");
        }
        // Validate TAL filter inputs upfront so invalid filter arguments fail-closed (ok=false) instead of being swallowed into tal_error!
        TALFilter prebuiltTalFilter = buildTalFilter(req);

        Sollverbauung svbResult = null;
        SVT svtSoll = null;
        FA faForSvb = PsdzFaService.ensureNonNullVinClone(fa);
        FA faIstForSvb = PsdzFaService.ensureNonNullVinClone(faIst);
        try {
            SollverbauungGenerateConfig svbCfg = new SollverbauungGenerateConfig();
            if (ship != null && IStufe.isValid(ship)) {
                svbCfg.setIStufeShipment(IStufe.valueOf(ship));
            }
            if (targ != null && IStufe.isValid(targ)) {
                svbCfg.setIStufeSoll(IStufe.valueOf(targ));
            }
            svbCfg.setFaultTolerance(true);
            SollverbauungMatchWrapper wrapper =
                PsdzSessionManager.logic.generateSollverbauungGesamtflashWithMatcher(svtIst, faForSvb, svbCfg);
            if (wrapper != null && wrapper.getSollverbauung() != null) {
                svbResult = wrapper.getSollverbauung();
                svtSoll = svbResult.getSVT();
                out.put("svb_matcher_ok", wrapper.isMatch());
            }
        } catch (Throwable svbErr) {
            out.put("svb_gesamtflash_note", svbErr.getClass().getSimpleName() + ": " + svbErr.getMessage());
        }
        if (svtSoll == null || getSvtEcuList(svtSoll).isEmpty()) {
            svbResult = null;
            SVT alt = PsdzSessionManager.logic.generateSVTSoll(faIstForSvb, faForSvb, svtIst, ship, null, targ);
            if (alt != null) {
                svtSoll = alt;
            }
        }
        out.put("istep_shipment", ship);
        out.put("istep_target", targ);
        List<ECU> sollEcuList = getSvtEcuList(svtSoll);
        out.put("svt_soll_ecu_count", sollEcuList.size());
        if (svtSoll == null || sollEcuList.isEmpty()) {
            out.put("ok", false);
            out.put("error", "PSdZ SVT_soll calculation returned empty SVT for target I-Step " + targ);
            return out;
        }

        // Index SVT_ist by diagnostic address (preserving base_variant + SGBMIDs)
        Map<String, List<String>> istByAddr = new LinkedHashMap<>();
        Map<String, String> istBvByAddr = new LinkedHashMap<>();
        for (ECU ecu : getSvtEcuList(svtIst)) {
            if (ecu.getPrimaryKey() == null || ecu.getPrimaryKey().getDiagAddress() == null) continue;
            String da = PsdzPathXmlUtils.normalizeEcuHex(ecu.getPrimaryKey().getDiagAddress().getOffsetAsHex());
            List<String> ids = new ArrayList<>();
            for (SGBMID s : getEcuSgbms(svtIst, ecu)) ids.add(s.toString());
            istByAddr.put(da, ids);
            istBvByAddr.put(da, ecu.getPrimaryKey().getBaseVariant());
        }

        // Summarize SVT_soll ECUs + KIS upgrade diff vs SVT_ist (including REMOVED ECUs & grouped by process class)
        List<Map<String, Object>> sollEcus = new ArrayList<>();
        List<Map<String, Object>> upgradeDiffs = new ArrayList<>();
        Set<String> seenSollAddrs = new LinkedHashSet<>();
        int totalUpdatedSgbms = 0;

        for (ECU ecu : sollEcuList) {
            Map<String, Object> em = new LinkedHashMap<>();
            String da = null;
            String bv = null;
            if (ecu.getPrimaryKey() != null) {
                bv = ecu.getPrimaryKey().getBaseVariant();
                da = ecu.getPrimaryKey().getDiagAddress() != null
                    ? PsdzPathXmlUtils.normalizeEcuHex(ecu.getPrimaryKey().getDiagAddress().getOffsetAsHex()) : null;
                em.put("base_variant", bv);
                em.put("diag_addr", da);
            }
            List<String> ids = new ArrayList<>();
            for (SGBMID s : getEcuSgbms(svtSoll, ecu)) ids.add(s.toString());
            em.put("sgbmids", ids);
            sollEcus.add(em);

            if (da != null) {
                seenSollAddrs.add(da);
                boolean isNewEcu = !istByAddr.containsKey(da);
                List<String> istIds = istByAddr.getOrDefault(da, List.of());
                List<String> added = new ArrayList<>();
                List<String> removed = new ArrayList<>();
                int unchanged = 0;
                for (String sid : ids) {
                    if (istIds.contains(sid)) unchanged++;
                    else added.add(sid);
                }
                for (String iid : istIds) {
                    if (!ids.contains(iid)) removed.add(iid);
                }
                if (!added.isEmpty() || !removed.isEmpty() || isNewEcu) {
                    totalUpdatedSgbms += added.size();
                    Map<String, Object> ud = new LinkedHashMap<>();
                    ud.put("diag_addr", da);
                    ud.put("base_variant", bv);
                    ud.put("status", isNewEcu ? "ADDED" : "UPDATED");
                    ud.put("new_or_updated_sgbmids", added);
                    ud.put("replaced_or_removed_sgbmids", removed);
                    ud.put("changes_by_class", diffSgbmsByClass(istIds, ids));
                    ud.put("unchanged_count", unchanged);
                    upgradeDiffs.add(ud);
                }
            }
        }

        // Also include ECUs present in SVT_ist that were REMOVED in SVT_soll!
        for (Map.Entry<String, List<String>> e : istByAddr.entrySet()) {
            String da = e.getKey();
            if (!seenSollAddrs.contains(da)) {
                List<String> istIds = e.getValue();
                Map<String, Object> ud = new LinkedHashMap<>();
                ud.put("diag_addr", da);
                ud.put("base_variant", istBvByAddr.get(da));
                ud.put("status", "REMOVED");
                ud.put("new_or_updated_sgbmids", List.of());
                ud.put("replaced_or_removed_sgbmids", istIds);
                ud.put("changes_by_class", diffSgbmsByClass(istIds, List.of()));
                ud.put("unchanged_count", 0);
                upgradeDiffs.add(ud);
            }
        }

        out.put("svt_soll_ecus", sollEcus);
        out.put("ecus_with_updates_count", upgradeDiffs.size());
        out.put("total_new_or_updated_sgbmids", totalUpdatedSgbms);
        out.put("kis_upgrade_diff", upgradeDiffs);

        SGBMID[] missing = svtSoll != null ? PsdzSessionManager.logic.getMissingSGBMIDs(svtSoll) : null;
        List<String> missingList = new ArrayList<>();
        if (missing != null) {
            for (SGBMID m : missing) missingList.add(m.toString());
        }
        out.put("missing_sgbmid_count", missingList.size());
        out.put("missing_sgbmids", missingList);

        if (includeXml && svtSoll != null) {
            out.put("svt_soll_xml", svtSoll.getAsXML());
        }

        TargetSelector ts = PsdzSessionManager.resolveTargetSelector(project, vehicleInfo, targ);
        if (ts == null) {
            out.put("tal_error", "Could not resolve TargetSelector for project=" + project + ", vehicle_info=" + vehicleInfo + ", istep=" + targ);
        } else if (svtSoll != null) {
            out.put("target_selector", ts.toString());
            try {
                ensureEcuDetailInfo(svtIst);
                ensureEcuDetailInfo(svtSoll);
                Sollverbauung svb = (svbResult != null && svbResult.getSVT() == svtSoll)
                    ? svbResult
                    : new Sollverbauung(null, null, 0, svtSoll);
                if (svb.getSVT() != null) {
                    ensureEcuDetailInfo(svb.getSVT());
                }
                String candVin = (vinStr != null && !vinStr.isBlank())
                    ? vinStr.trim()
                    : ((fa.getVIN() != null && !fa.getVIN().isBlank()) ? fa.getVIN() : faRawVin);
                VIN vin = PsdzSessionManager.parsePsdzVin(candVin);
                TAL tal = PsdzSessionManager.logic.generateTAL(ts, svtIst, svb, null, prebuiltTalFilter, new TALGenerationConfigParams(), vin);
                if (tal != null) {
                    Map<String, Object> talInfo = inspectTalObject(tal);
                    out.put("tal_line_count", talInfo.get("line_count"));
                    out.put("tal_affected_ecus", talInfo.get("affected_ecus"));
                    out.put("has_dme_0x12", talInfo.get("has_dme_0x12"));
                    out.put("has_dme2_0x13", talInfo.get("has_dme2_0x13"));
                    out.put("has_powertrain_or_hv", talInfo.get("has_powertrain_or_hv"));
                    out.put("has_immobilizer_or_gw", talInfo.get("has_immobilizer_or_gw"));
                    out.put("has_safety_chassis", talInfo.get("has_safety_chassis"));
                    out.put("has_bl_flash", talInfo.get("has_bl_flash"));
                    out.put("tal_summary_by_category", talInfo.get("summary_by_category"));
                    out.put("tal_lines", talInfo.get("lines"));
                    if (includeXml) {
                        out.put("tal_xml", tal.getAsXML());
                    }
                } else {
                    out.put("tal_error", "PSdZ logic.generateTAL returned null");
                }
            } catch (Throwable talErr) {
                out.put("tal_error", talErr.getClass().getSimpleName() + ": " + talErr.getMessage());
            }
        }
        boolean talOk = !out.containsKey("tal_error") && out.containsKey("tal_line_count");
        out.put("tal_ok", talOk);
        if (out.containsKey("tal_error")) {
            out.put("ok", false);
            out.put("partial_ok", svtSoll != null);
            out.put("error", out.get("tal_error"));
        }

        return out;
    }

    static Map<String, Object> handleKisLookup(JsonObject req) throws Exception {
        String action = PsdzPathXmlUtils.reqString(req, "action").trim().toLowerCase(Locale.ROOT);
        String seriesCheck = PsdzPathXmlUtils.optString(req, "series");
        if (seriesCheck != null && !seriesCheck.isBlank() && !seriesCheck.trim().matches("^[A-Za-z][A-Za-z0-9_-]{1,19}$")) {
            throw new IllegalArgumentException("Invalid series identifier: '" + seriesCheck + "'");
        }
        if (req.has("diag_addrs") && req.get("diag_addrs").isJsonArray()) {
            for (JsonElement daEl : req.getAsJsonArray("diag_addrs")) {
                String daStr = daEl != null && !daEl.isJsonNull() ? daEl.getAsString().trim() : "";
                String hexPart = daStr.toLowerCase(Locale.ROOT).startsWith("0x") ? daStr.substring(2) : daStr;
                if (hexPart.isEmpty() || !hexPart.matches("^[0-9A-Fa-f]{1,2}$")) {
                    throw new IllegalArgumentException("Invalid ECU diagnostic hex address in diag_addrs: '" + daStr + "'");
                }
            }
        }
        int limit = PsdzPathXmlUtils.optInt(req, "limit") != null ? PsdzPathXmlUtils.optInt(req, "limit") : 0;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("action", action);

        switch (action) {
            case "list_isteps": {
                String series = PsdzPathXmlUtils.optString(req, "series");
                String verbund = (series != null && !series.isBlank()) ? mapSeriesToVerbund(series) : null;
                out.put("series", series);
                out.put("baureihenverbund", verbund);

                List<String> installed = new ArrayList<>();
                List<String> allInst = PsdzSessionManager.cfg.requestInstalledIStufen();
                if (allInst != null) {
                    for (String is : allInst) {
                        if (verbund == null || verbund.isBlank()
                            || is.toUpperCase(Locale.ROOT).startsWith(verbund.toUpperCase(Locale.ROOT) + "-")
                            || (series != null && is.toUpperCase(Locale.ROOT).startsWith(series.trim().toUpperCase(Locale.ROOT) + "-"))) {
                            installed.add(is);
                        }
                    }
                }
                int installedTotal = installed.size();
                boolean installedTrunc = limit > 0 && installedTotal > limit;
                if (installedTrunc) {
                    installed = installed.subList(0, limit);
                }
                out.put("installed_isteps", installed);
                out.put("installed_isteps_total", installedTotal);

                Set<String> progSet = new LinkedHashSet<>();
                Set<String> recogSet = new LinkedHashSet<>();
                for (String key : new String[]{series, verbund}) {
                    if (key == null || key.isBlank()) continue;
                    String kUp = key.trim().toUpperCase(Locale.ROOT);
                    String k4 = kUp;
                    if (kUp.length() >= 2) {
                        try {
                            String ext = Baureihe.extendTo4Characters(kUp);
                            if (ext != null && !ext.isBlank()) k4 = ext;
                        } catch (Throwable ignored) {}
                    }
                    for (String cand : new String[]{kUp, k4}) {
                        try {
                            String[] p = PsdzSessionManager.cfg.getProgrammierbareIStufenBezeichner(cand);
                            if (p != null) progSet.addAll(Arrays.asList(p));
                        } catch (Throwable ignored) {}
                        try {
                            String[] r = PsdzSessionManager.logic.getErkennbareIStufen(cand);
                            if (r != null) recogSet.addAll(Arrays.asList(r));
                        } catch (Throwable ignored) {}
                    }
                }
                if (series != null && !series.isBlank() && installedTotal == 0 && progSet.isEmpty() && recogSet.isEmpty()) {
                    out.put("ok", false);
                    out.put("error", "Unrecognized BMW series/verbund '" + series + "' (no installed, programmable, or recognizable I-Steps found in KIS).");
                    out.put("programmable_isteps", List.of());
                    out.put("recognizable_isteps", List.of());
                    out.put("programmable_isteps_total", 0);
                    out.put("recognizable_isteps_total", 0);
                    out.put("truncated", false);
                    return out;
                }
                boolean progTrunc = limit > 0 && progSet.size() > limit;
                boolean recogTrunc = limit > 0 && recogSet.size() > limit;
                out.put("programmable_isteps", PsdzPathXmlUtils.applyLimit(new ArrayList<>(progSet), limit));
                out.put("programmable_isteps_total", progSet.size());
                out.put("recognizable_isteps", PsdzPathXmlUtils.applyLimit(new ArrayList<>(recogSet), limit));
                out.put("recognizable_isteps_total", recogSet.size());
                boolean anyTrunc = installedTrunc || progTrunc || recogTrunc;

                String faFile = PsdzPathXmlUtils.optString(req, "fa_file");
                if (faFile != null && !faFile.isBlank()) {
                    FA fa = PsdzFaService.loadFaFromXml(PsdzPathXmlUtils.readXmlFileSafely(faFile));
                    PsdzFaService.applyFaMutations(fa, req);
                    if (series != null && !series.isBlank()) {
                        String faSer = fa.getEntwicklungsbaureihe();
                        String faVerb = (faSer != null && !faSer.isBlank()) ? mapSeriesToVerbund(faSer) : null;
                        if (verbund != null && !verbund.isBlank() && faVerb != null && !faVerb.isBlank()
                            && !verbund.equalsIgnoreCase(faVerb)) {
                            throw new IllegalArgumentException(
                                "Conflicting KIS series '" + series + "' (verbund " + verbund
                                + ") and FA file series '" + faSer + "' (verbund " + faVerb + ")."
                            );
                        }
                    }
                    try {
                        String[] possible = PsdzSessionManager.logic.getPossibleIStufe(PsdzFaService.ensureNonNullVinClone(fa));
                        int possTotal = possible != null ? possible.length : 0;
                        if (limit > 0 && possTotal > limit) anyTrunc = true;
                        out.put("fa_possible_isteps", possible != null ? PsdzPathXmlUtils.applyLimit(Arrays.asList(possible), limit) : List.of());
                        out.put("fa_possible_isteps_total", possTotal);
                    } catch (Throwable t) {
                        out.put("fa_possible_isteps", List.of());
                        out.put("fa_possible_isteps_error", t.getClass().getSimpleName() + ": " + t.getMessage());
                    }
                    try {
                        Set<IStufe> faRecog = PsdzSessionManager.logic.getErkennbareIStufen(PsdzFaService.ensureNonNullVinClone(fa));
                        List<String> faRecogList = new ArrayList<>();
                        if (faRecog != null) for (IStufe s : faRecog) faRecogList.add(s.toString());
                        if (limit > 0 && faRecogList.size() > limit) anyTrunc = true;
                        out.put("fa_recognizable_isteps", PsdzPathXmlUtils.applyLimit(faRecogList, limit));
                        out.put("fa_recognizable_isteps_total", faRecogList.size());
                    } catch (Throwable ignored) {}
                }
                out.put("truncated", anyTrunc);
                return out;
            }
            case "update_horizon": {
                String project = PsdzPathXmlUtils.optString(req, "project");
                String vehicleInfo = PsdzPathXmlUtils.optString(req, "vehicle_info");
                String series = PsdzPathXmlUtils.optString(req, "series");
                String istepTarget = PsdzPathXmlUtils.optString(req, "istep_target");
                if (istepTarget == null || istepTarget.isBlank()) {
                    istepTarget = PsdzPathXmlUtils.optString(req, "istep");
                }
                String istepShipment = PsdzPathXmlUtils.optString(req, "istep_shipment");
                String hint = (istepTarget != null && !istepTarget.isBlank())
                    ? istepTarget
                    : ((istepShipment != null && !istepShipment.isBlank()) ? istepShipment : series);
                TargetSelector ts = PsdzSessionManager.resolveTargetSelector(project, vehicleInfo, hint);
                if (ts == null) {
                    throw new IllegalArgumentException("Could not resolve TargetSelector for project=" + project
                        + ", vehicle_info=" + vehicleInfo + ", series=" + series
                        + ", istep=" + istepTarget + ", istep_shipment=" + istepShipment);
                }

                // Note: PSdZ Logic.getUpdateHorizont(TargetSelector pTs, String pTargetIStufe) returns
                // the list of upgradeable basis/shipment I-Steps for pTargetIStufe.
                String queryIstep = (istepTarget != null && !istepTarget.isBlank())
                    ? istepTarget.trim()
                    : ((istepShipment != null && !istepShipment.isBlank()) ? istepShipment.trim() : null);
                if (queryIstep == null || queryIstep.isBlank()) {
                    queryIstep = inferIstepFromProject(ts.getProject());
                }
                if (queryIstep == null || queryIstep.isBlank()) {
                    throw new IllegalArgumentException("Missing required parameter: istep / istep_target (or istep_shipment)");
                }
                IStufe[] horizon = PsdzSessionManager.logic.getUpdateHorizont(ts, queryIstep);
                // If caller passed an old shipment I-Step as istep_shipment and PSdZ returned empty,
                // automatically query against the TargetSelector's target I-Step and check membership!
                if ((horizon == null || horizon.length == 0) && istepShipment != null && !istepShipment.isBlank()
                    && (istepTarget == null || istepTarget.isBlank())) {
                    String projIstep = inferIstepFromProject(ts.getProject());
                    if (projIstep != null && !projIstep.equalsIgnoreCase(queryIstep)) {
                        IStufe[] alt = PsdzSessionManager.logic.getUpdateHorizont(ts, projIstep);
                        if (alt != null && alt.length > 0) {
                            horizon = alt;
                            queryIstep = projIstep;
                        }
                    }
                }
                // Collect available KIS I-Steps for this series/verbund when horizon is empty or shipment needs context
                List<String> availIsteps = new ArrayList<>();
                if (horizon == null || horizon.length == 0 || (istepShipment != null && !istepShipment.isBlank())) {
                    Set<String> availSet = new LinkedHashSet<>();
                    String vInfoKey = ts.getVehicleInfo();
                    String brvKey = ts.getBaureihenverbund();
                    for (String kCand : new String[]{vInfoKey, brvKey, series, mapSeriesToVerbund(series)}) {
                        if (kCand == null || kCand.isBlank()) continue;
                        String kUp = kCand.trim().toUpperCase(Locale.ROOT);
                        try {
                            String[] pArr = PsdzSessionManager.cfg.getProgrammierbareIStufenBezeichner(kUp);
                            if (pArr != null) availSet.addAll(Arrays.asList(pArr));
                        } catch (Throwable ignored) {}
                        try {
                            String[] rArr = PsdzSessionManager.logic.getErkennbareIStufen(kUp);
                            if (rArr != null) availSet.addAll(Arrays.asList(rArr));
                        } catch (Throwable ignored) {}
                    }
                    availIsteps.addAll(availSet);
                    Collections.sort(availIsteps);
                }
                // If still empty and caller didn't force istepTarget, retry update_horizon against the newest real programmable I-Step
                if ((horizon == null || horizon.length == 0) && (istepTarget == null || istepTarget.isBlank()) && !availIsteps.isEmpty()) {
                    for (int idx = availIsteps.size() - 1; idx >= Math.max(0, availIsteps.size() - 5); idx--) {
                        String candTarget = availIsteps.get(idx);
                        if (candTarget.equalsIgnoreCase(queryIstep)) continue;
                        try {
                            IStufe[] alt2 = PsdzSessionManager.logic.getUpdateHorizont(ts, candTarget);
                            if (alt2 != null && alt2.length > 0) {
                                horizon = alt2;
                                queryIstep = candTarget;
                                break;
                            }
                        } catch (Throwable ignored) {}
                    }
                }
                List<String> list = new ArrayList<>();
                boolean shipmentSupported = false;
                if (horizon != null) {
                    for (IStufe is : horizon) {
                        if (is != null) {
                            String s = is.toString();
                            list.add(s);
                            if (istepShipment != null && s.equalsIgnoreCase(istepShipment.trim())) {
                                shipmentSupported = true;
                            }
                        }
                    }
                }
                int totalCount = list.size();
                list = PsdzPathXmlUtils.applyLimit(list, limit);
                out.put("target_selector", ts.toString());
                out.put("target_istep", queryIstep);
                if (istepShipment != null && !istepShipment.isBlank()) {
                    out.put("istep_shipment", istepShipment.trim());
                    out.put("shipment_in_horizon", shipmentSupported);
                }
                out.put("total_count", totalCount);
                out.put("count", list.size());
                out.put("isteps", list);
                if (totalCount == 0 || (istepShipment != null && !istepShipment.isBlank() && !shipmentSupported)) {
                    out.put("available_istep_count", availIsteps.size());
                    if (!availIsteps.isEmpty()) {
                        out.put("oldest_available_istep", availIsteps.get(0));
                        out.put("newest_available_istep", availIsteps.get(availIsteps.size() - 1));
                        int fromIdx = Math.max(0, availIsteps.size() - 5);
                        out.put("sample_available_isteps", new ArrayList<>(availIsteps.subList(fromIdx, availIsteps.size())));
                    }
                    out.put(
                        "hint",
                        totalCount == 0
                            ? "PSdZ returned an empty update horizon for target_istep='" + queryIstep
                                + "'. Check sample_available_isteps or call action='list_isteps' for exact installed KIS I-Steps."
                            : "istep_shipment='" + istepShipment.trim() + "' is not in the update horizon for target_istep='" + queryIstep
                                + "'. Verify shipment I-Step format against oldest_available_istep..newest_available_istep."
                    );
                }
                return out;
            }
            case "istep_swes": {
                String istepStr = PsdzPathXmlUtils.reqString(req, "istep").trim();
                IStufe iStufe = IStufe.valueOf(istepStr);
                List<EcuCto> allEcus = PsdzSessionManager.logic.getAllSWEsForOneIStufe(iStufe);
                Set<String> addrFilter = PsdzPathXmlUtils.normalizeHexFilterSet(PsdzPathXmlUtils.optStringList(req, "diag_addrs"));
                List<Map<String, Object>> ecusOut = new ArrayList<>();
                int totalMatched = 0;
                if (allEcus != null) {
                    for (EcuCto ecu : allEcus) {
                        String da = ecu.getPrimaryDiagAddress() != null
                            ? PsdzPathXmlUtils.normalizeEcuHex(ecu.getPrimaryDiagAddress().getOffsetAsHex())
                            : (ecu.getPrimaryKey() != null && ecu.getPrimaryKey().getDiagAddress() != null
                                ? PsdzPathXmlUtils.normalizeEcuHex(ecu.getPrimaryKey().getDiagAddress().getOffsetAsHex()) : null);
                        if (!addrFilter.isEmpty() && (da == null || !addrFilter.contains(da))) continue;
                        totalMatched++;
                        if (limit > 0 && ecusOut.size() >= limit) continue;

                        Map<String, Object> row = new LinkedHashMap<>();
                        row.put("diag_addr", da);
                        row.put("base_variant", ecu.getBaseVariant());
                        row.put("bntn_name", ecu.getBNTNName());
                        row.put("ecu_variant", ecu.getEcuVariant());
                        row.put("btld", ecu.getBtld() != null ? ecu.getBtld().toString() : null);
                        List<String> sgbms = new ArrayList<>();
                        if (ecu.getSVK() != null && ecu.getSVK().getSGBMIDs() != null) {
                            for (SGBMIDCto s : ecu.getSVK().getSGBMIDs()) {
                                sgbms.add(s.toString());
                            }
                        }
                        row.put("sgbmids", sgbms);
                        ecusOut.add(row);
                    }
                }
                out.put("istep", istepStr);
                out.put("total_ecu_count", totalMatched);
                out.put("returned_ecu_count", ecusOut.size());
                out.put("ecus", ecusOut);
                return out;
            }
            case "potential_cafds": {
                String faFile = PsdzPathXmlUtils.reqString(req, "fa_file");
                FA fa = PsdzFaService.loadFaFromXml(PsdzPathXmlUtils.readXmlFileSafely(faFile));
                PsdzFaService.applyFaMutations(fa, req);
                String istep = PsdzPathXmlUtils.optString(req, "istep");
                if (istep == null || istep.isBlank()) {
                    istep = inferLatestIstepFromTargets(null, fa.getEntwicklungsbaureihe());
                }
                if (istep == null || istep.isBlank()) {
                    throw new IllegalArgumentException("Could not infer istep; pass istep explicitly");
                }
                PotentialCafdsResultCto res = PsdzSessionManager.logic.calculatePotentialCAFDs(istep.trim(), new FA[]{PsdzFaService.ensureNonNullVinClone(fa)});
                List<Map<String, Object>> mappings = new ArrayList<>();
                List<Map<String, Object>> errors = new ArrayList<>();
                int totalCafds = 0;
                if (res != null) {
                    if (res.getFaCafdsPairs() != null) {
                        for (CafdBootloaderMappingCto[] arr : res.getFaCafdsPairs().values()) {
                            if (arr == null) continue;
                            for (CafdBootloaderMappingCto m : arr) {
                                if (m == null) continue;
                                List<String> cafds = new ArrayList<>();
                                if (m.getCafds() != null) {
                                    for (SGBMID c : m.getCafds()) {
                                        if (c != null) {
                                            cafds.add(c.toFileName("caf"));
                                            totalCafds++;
                                        }
                                    }
                                }
                                if (limit > 0 && mappings.size() >= limit) continue;
                                Map<String, Object> row = new LinkedHashMap<>();
                                row.put("btld", m.getBootloader() != null ? m.getBootloader().toString() : null);
                                row.put("cafds", cafds);
                                mappings.add(row);
                            }
                        }
                    }
                    if (res.getFaErrorPairs() != null) {
                        for (ErrorDetailsCto err : res.getFaErrorPairs().values()) {
                            if (err == null) continue;
                            Map<String, Object> em = new LinkedHashMap<>();
                            em.put("error_code", err.getErrorCode());
                            em.put("error_text", err.getErrorText());
                            errors.add(em);
                        }
                    }
                }
                boolean cafdOk = (res != null) && (!mappings.isEmpty() || errors.isEmpty());
                out.put("ok", cafdOk);
                out.put("partial_errors", !errors.isEmpty());
                if (!cafdOk) {
                    out.put("error", res == null ? "PSdZ calculatePotentialCafds returned null" : ("PSdZ calculatePotentialCafds returned errors: " + PsdzPathXmlUtils.GSON.toJson(errors)));
                }
                out.put("istep", istep.trim());
                out.put("mapping_count", mappings.size());
                out.put("total_cafd_count", totalCafds);
                out.put("mappings", mappings);
                out.put("errors", errors);
                return out;
            }
            case "potential_swes": {
                String faFile = PsdzPathXmlUtils.reqString(req, "fa_file");
                FA fa = PsdzFaService.loadFaFromXml(PsdzPathXmlUtils.readXmlFileSafely(faFile));
                PsdzFaService.applyFaMutations(fa, req);
                String istep = PsdzPathXmlUtils.optString(req, "istep");
                if (istep == null || istep.isBlank()) {
                    istep = inferLatestIstepFromTargets(null, fa.getEntwicklungsbaureihe());
                }
                if (istep == null || istep.isBlank()) {
                    throw new IllegalArgumentException("Could not infer istep; pass istep explicitly");
                }
                List<String> diagAddrsRaw = PsdzPathXmlUtils.optStringList(req, "diag_addrs");
                Object res;
                try {
                    if (!diagAddrsRaw.isEmpty()) {
                        if (!PsdzPathXmlUtils.hasMethod(PsdzSessionManager.logic, "calculatePotentialSoftwareUnits", String.class, FA.class, Set.class)) {
                            throw new UnsupportedOperationException("potential_swes (calculatePotentialSoftwareUnits) requires E-Sys 24+/25+ PSdZ API.");
                        }
                        Set<DiagAddress> addrSet = new LinkedHashSet<>(Arrays.asList(parseDiagAddressArray(diagAddrsRaw)));
                        res = PsdzPathXmlUtils.invokeMethod(
                            PsdzSessionManager.logic,
                            "calculatePotentialSoftwareUnits",
                            new Class<?>[] { String.class, FA.class, Set.class },
                            istep.trim(), PsdzFaService.ensureNonNullVinClone(fa), addrSet
                        );
                    } else {
                        if (!PsdzPathXmlUtils.hasMethod(PsdzSessionManager.logic, "calculatePotentialSoftwareUnits", String.class, FA.class)) {
                            throw new UnsupportedOperationException("potential_swes (calculatePotentialSoftwareUnits) requires E-Sys 24+/25+ PSdZ API.");
                        }
                        res = PsdzPathXmlUtils.invokeMethod(
                            PsdzSessionManager.logic,
                            "calculatePotentialSoftwareUnits",
                            new Class<?>[] { String.class, FA.class },
                            istep.trim(), PsdzFaService.ensureNonNullVinClone(fa)
                        );
                    }
                } catch (Exception e) {
                    throw e;
                } catch (Error e) {
                    throw e;
                } catch (Throwable t) {
                    throw new IllegalStateException("calculatePotentialSoftwareUnits failed: " + PsdzPathXmlUtils.compactErrorMessage(t), t);
                }

                List<Map<String, Object>> ecusOut = new ArrayList<>();
                List<String> errors = new ArrayList<>();
                MessageLocalizer localizer = PsdzSessionManager.tryLocateLocalizer();
                if (res != null) {
                    Object unitsObj = PsdzPathXmlUtils.invokeOptionalNoArg(res, "getPotentialSoftwareUnits");
                    if (unitsObj instanceof Map<?, ?>) {
                        for (Map.Entry<?, ?> e : ((Map<?, ?>) unitsObj).entrySet()) {
                            if (limit > 0 && ecusOut.size() >= limit) break;
                            DiagAddress da = (e.getKey() instanceof DiagAddress) ? (DiagAddress) e.getKey() : null;
                            Map<String, Object> ecuRow = new LinkedHashMap<>();
                            ecuRow.put("diag_addr", da != null ? PsdzPathXmlUtils.normalizeEcuHex(da.getOffsetAsHex()) : null);
                            List<Map<String, Object>> variants = new ArrayList<>();
                            if (e.getValue() instanceof Iterable<?>) {
                                for (Object bntn : (Iterable<?>) e.getValue()) {
                                    if (bntn == null) continue;
                                    Map<String, Object> vr = new LinkedHashMap<>();
                                    vr.put("bntn_name", PsdzPathXmlUtils.invokeOptionalNoArg(bntn, "getBntnName"));
                                    Map<String, List<String>> perSnr = new LinkedHashMap<>();
                                    Object perSnrObj = PsdzPathXmlUtils.invokeOptionalNoArg(bntn, "getPotentialSoftwareUnitsPerSnr");
                                    if (perSnrObj instanceof Map<?, ?>) {
                                        for (Map.Entry<?, ?> se : ((Map<?, ?>) perSnrObj).entrySet()) {
                                            List<String> sList = new ArrayList<>();
                                            if (se.getValue() instanceof Iterable<?>) {
                                                for (Object s : (Iterable<?>) se.getValue()) {
                                                    if (s != null) sList.add(s.toString());
                                                }
                                            }
                                            perSnr.put(se.getKey() != null ? se.getKey().toString() : null, sList);
                                        }
                                    }
                                    vr.put("snr_sgbmids", perSnr);
                                    variants.add(vr);
                                }
                            }
                            ecuRow.put("variants", variants);
                            ecusOut.add(ecuRow);
                        }
                    }
                    Object errObjs = PsdzPathXmlUtils.invokeOptionalNoArg(res, "getErrorMessages", "getFailures");
                    if (errObjs instanceof Iterable<?>) {
                        for (Object msg : (Iterable<?>) errObjs) {
                            if (msg instanceof LocalizableMessageTo) {
                                errors.add(PsdzSessionManager.localizeMessage(localizer, (LocalizableMessageTo) msg));
                            } else if (msg != null) {
                                Object errTxt = PsdzPathXmlUtils.invokeOptionalNoArg(msg, "getErrorMessage");
                                errors.add(errTxt != null ? errTxt.toString() : msg.toString());
                            }
                        }
                    }
                }
                boolean sweOk = (res != null) && (!ecusOut.isEmpty() || errors.isEmpty());
                out.put("ok", sweOk);
                out.put("partial_errors", !errors.isEmpty());
                if (!sweOk) {
                    out.put("error", res == null ? "PSdZ calculatePotentialSoftwareUnits returned null" : ("PSdZ calculatePotentialSoftwareUnits returned errors: " + String.join("; ", errors)));
                }
                out.put("istep", istep.trim());
                out.put("ecu_count", ecusOut.size());
                out.put("ecus", ecusOut);
                out.put("errors", errors);
                return out;
            }
            case "check_missing_swes": {
                String svtFile = PsdzPathXmlUtils.reqString(req, "svt_file");
                SVT svt = loadSvtFromFile(svtFile);
                SGBMID[] missing = PsdzSessionManager.logic.getMissingSGBMIDs(svt);
                List<String> missingList = new ArrayList<>();
                Map<String, List<String>> byClass = new LinkedHashMap<>();
                if (missing != null) {
                    for (SGBMID s : missing) {
                        if (s == null) continue;
                        String str = s.toString();
                        missingList.add(str);
                        String pc = s.getProcessClassAsString() != null ? s.getProcessClassAsString() : extractProcessClass(str);
                        byClass.computeIfAbsent(pc, k -> new ArrayList<>()).add(str);
                    }
                }
                out.put("svt_file", svtFile);
                out.put("missing_count", missingList.size());
                out.put("missing_sgbmids", PsdzPathXmlUtils.applyLimit(missingList, limit));
                out.put("missing_by_class", byClass);
                return out;
            }
            default:
                throw new IllegalArgumentException("Unsupported kis_lookup action: " + action
                    + " (expected: list_isteps | update_horizon | istep_swes | potential_cafds | potential_swes | check_missing_swes)");
        }
    }

    private static SVT buildSvtFromJson(JsonArray ecusArr, String vinStr) {
        SVT svt = new SVT();
        svt.setVersion(1);
        svt.setCreatedBy("bmw-ai-bridge-esys");
        if (vinStr != null && !vinStr.isBlank()) {
            trySetHeaderVin(svt, vinStr);
        }
        for (JsonElement el : ecusArr) {
            if (!el.isJsonObject()) continue;
            JsonObject eo = el.getAsJsonObject();
            String addrStr = PsdzPathXmlUtils.optString(eo, "diag_addr");
            if (addrStr == null || addrStr.isBlank()) continue;
            int addrInt = Integer.parseInt(addrStr.trim().replace("0x", "").replace("0X", ""), 16);
            if (addrInt < 0 || addrInt > 0xFF) {
                throw new IllegalArgumentException("ECU diagnostic address out of range (expected 0x00..0xFF): " + addrStr);
            }
            String baseVariant = PsdzPathXmlUtils.optString(eo, "base_variant");
            if (baseVariant == null || baseVariant.isBlank() || baseVariant.startsWith("ECU_0x") || baseVariant.startsWith("ECU_0X")) {
                baseVariant = inferDefaultBaseVariant(addrInt);
            }
            DiagAddress da = new DiagAddress(addrInt);
            ECUIdentifier ecuId = new ECUIdentifier(da, baseVariant.trim());
            ECU ecu = new ECU(ecuId);
            ecu.setBaseVariant(baseVariant.trim());
            ecu.setDetailInfo(new ECUDetailInfo((byte) (
                ECUDetailInfo.ISO14229_MASK
                | ECUDetailInfo.FLASH_MASK
                | ECUDetailInfo.CODING_MASK
            )));
            ecu.setStatusInfo(new ECUStatusInfo((byte) (
                ECUStatusInfo.IDENTIY_RESPONSE_MASK
                | ECUStatusInfo.SVKREAD_MASK
            )));

            StandardSVK svk = new StandardSVK();
            svk.setSVKVersion((byte) 1);
            if (eo.has("sgbmids") && eo.get("sgbmids").isJsonArray()) {
                for (JsonElement se : eo.getAsJsonArray("sgbmids")) {
                    if (!se.isJsonPrimitive()) continue;
                    String raw = se.getAsString().trim();
                    if (raw.isEmpty() || raw.toUpperCase(Locale.ROOT).startsWith("UNKN")) continue;
                    SGBMID s = PsdzSessionManager.resolveSgbmId(raw);
                    if (s == null) {
                        throw new IllegalArgumentException("Failed to resolve SGBMID '" + raw + "' for ECU " + addrStr);
                    }
                    svk.add(s);
                }
            }
            ecu.setSVK(svk);
            svt.addECU(ecu, false, false);
        }
        return svt;
    }

    private static void ensureEcuDetailInfo(SVT svt) {
        if (svt == null) return;
        ECUDetailInfo defaultDetail = new ECUDetailInfo((byte) (
            ECUDetailInfo.ISO14229_MASK
            | ECUDetailInfo.FLASH_MASK
            | ECUDetailInfo.CODING_MASK
        ));
        ECUStatusInfo defaultStatus = new ECUStatusInfo((byte) (
            ECUStatusInfo.IDENTIY_RESPONSE_MASK
            | ECUStatusInfo.SVKREAD_MASK
        ));
        List<ECU> all = new ArrayList<>();
        if (svt.getECUList() != null) all.addAll(svt.getECUList());
        if (svt.getECUs() != null) all.addAll(svt.getECUs());
        for (ECU ecu : all) {
            if (ecu == null) continue;
            if (ecu.getDetailInfo() == null) ecu.setDetailInfo(defaultDetail);
            if (ecu.getStatusInfo() == null) ecu.setStatusInfo(defaultStatus);
        }
    }

    private static String inferDefaultBaseVariant(int addr) {
        switch (addr) {
            case 0x01: return "ACSM";
            case 0x06: return "ICAM";
            case 0x07: return "SME";
            case 0x0D: return "HKFM";
            case 0x0E: return "CCU";
            case 0x10: return "BDC_GW";
            case 0x11: return "EME";
            case 0x12: return "DME";
            case 0x13: return "DME2";
            case 0x14: return "EME2";
            case 0x18: return "EGS";
            case 0x19: return "VTG";
            case 0x29: return "DSC";
            case 0x2C: return "PMA";
            case 0x30: return "EPS";
            case 0x40: return "BDC_BODY";
            case 0x43:
            case 0x44: return "FLE";
            case 0x56: return "FZD";
            case 0x5D: return "KAFAS";
            case 0x60: return "KOMBI";
            case 0x61: return "ATM";
            case 0x63: return "HU";
            case 0x67: return "ZBE";
            case 0x6D: return "SM";
            case 0x78: return "IHKA";
            default: return String.format("ECU_%02X", addr);
        }
    }

    private static Map<String, String> loadBrrefMapping() {
        Map<String, String> cached = brrefSeriesToMainseries;
        if (cached != null) return cached;
        Map<String, String> map = new HashMap<>();
        try {
            File root = (PsdzSessionManager.cfg != null) ? PsdzSessionManager.cfg.getRootDirectory() : null;
            if (root != null) {
                File[] candidates = new File[] {
                    new File(root, "mapping/brref.xml"),
                    new File(root, "psdzdata/mapping/brref.xml")
                };
                File brref = null;
                for (File c : candidates) {
                    if (c.exists() && c.isFile()) {
                        brref = c;
                        break;
                    }
                }
                if (brref != null) {
                    Document doc = PsdzPathXmlUtils.parseXmlSafely(PsdzPathXmlUtils.readXmlFileSafely(brref.getAbsolutePath()));
                    NodeList msList = doc.getElementsByTagNameNS("*", "mainSeries");
                    for (int i = 0; i < msList.getLength(); i++) {
                        if (msList.item(i).getNodeType() != Node.ELEMENT_NODE) continue;
                        Element msEl = (Element) msList.item(i);
                        String msName = msEl.getAttribute("name");
                        if (msName == null || msName.isBlank()) continue;
                        String msNorm = msName.trim().toUpperCase(Locale.ROOT);
                        map.put(msNorm, msNorm);
                        NodeList kids = msEl.getChildNodes();
                        for (int j = 0; j < kids.getLength(); j++) {
                            if (kids.item(j).getNodeType() != Node.ELEMENT_NODE) continue;
                            Element sEl = (Element) kids.item(j);
                            if (!"series".equalsIgnoreCase(PsdzPathXmlUtils.localName(sEl))) continue;
                            String sText = sEl.getTextContent();
                            if (sText == null || sText.isBlank()) continue;
                            String sNorm = sText.trim().toUpperCase(Locale.ROOT);
                            map.put(sNorm, msNorm);
                            // Also index compact 3-char form (e.g. G020 -> G20, F048 -> F48, U011 -> U11)
                            if (sNorm.length() == 4 && sNorm.charAt(1) == '0' && Character.isLetter(sNorm.charAt(0))) {
                                map.put(sNorm.charAt(0) + sNorm.substring(2), msNorm);
                            }
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        if (!map.isEmpty()) {
            brrefSeriesToMainseries = Collections.unmodifiableMap(map);
            return brrefSeriesToMainseries;
        }
        return map;
    }

    static String mapSeriesToVerbund(String series) {
        if (series == null || series.isBlank()) return null;
        String raw = series.trim().toUpperCase(Locale.ROOT);
        String ext = raw;
        try {
            String extended = Baureihe.extendTo4Characters(raw);
            if (extended != null && !extended.isBlank()) {
                ext = extended.trim().toUpperCase(Locale.ROOT);
            }
        } catch (Throwable ignored) {
        }

        // 1. Dynamic PSdZ Configuration lookup (try both 4-char extended and raw form)
        if (PsdzSessionManager.cfg != null && PsdzSessionManager.cfg.isRootDirectorySet()) {
            for (String cand : new String[] { ext, raw }) {
                if (cand == null || cand.isBlank()) continue;
                try {
                    if (Baureihe.isValid(cand)) {
                        Baureihenverbund bv = PsdzSessionManager.cfg.requestBaureihenverbund(Baureihe.valueOf(cand));
                        if (bv != null && bv.toString() != null && !bv.toString().isBlank()) {
                            return bv.toString().trim().toUpperCase(Locale.ROOT);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
        }

        // 2. Official PSdZData mapping/brref.xml lookup (covers all 23+ BMW/MINI/RR/Motorrad/Neue Klasse mainseries)
        Map<String, String> brref = loadBrrefMapping();
        if (brref.containsKey(ext)) return brref.get(ext);
        if (brref.containsKey(raw)) return brref.get(raw);

        // 3. Universal static fallback map across all BMW Group verbunde
        switch (ext) {
            // F001
            case "F001": case "F002": case "F003": case "F004": case "F007":
            case "RR04": case "RR05": case "RR06":
                return "F001";
            // F010
            case "F005": case "F006": case "F010": case "F011": case "F012": case "F013": case "F018":
                return "F010";
            // F020
            case "F020": case "F021": case "F022": case "F023": case "F030": case "F031": case "F032":
            case "F033": case "F034": case "F035": case "F036": case "F080": case "F082": case "F083":
            case "F087": case "F088":
                return "F020";
            // F025
            case "F015": case "F016": case "F025": case "F026": case "F085": case "F086":
                return "F025";
            // F056 (UKL1/UKL2/FAAR)
            case "F039": case "F040": case "F044": case "F045": case "F046": case "F047":
            case "F048": case "F049": case "F052": case "F054": case "F055": case "F056":
            case "F057": case "F060":
                return "F056";
            // S15A (G30/G11/G01/G02/F90/etc.)
            case "G001": case "G002": case "G011": case "G012": case "G013": case "G030":
            case "G031": case "G032": case "G038": case "F090": case "F097": case "F098":
            case "RR11": case "RR12": case "RR31":
                return "S15A";
            // S15C (G08/etc.)
            case "G008":
                return "S15C";
            // S18A (G20/G22/G05/G06/G07/G26/G29/G42/G80/G82/G87/F40/F44)
            case "G005": case "G006": case "G007": case "G014": case "G015": case "G016":
            case "G018": case "G020": case "G021": case "G022": case "G023": case "G024":
            case "G026": case "G028": case "G029": case "G042": case "G080": case "G081":
            case "G082": case "G083": case "G087": case "F091": case "F092": case "F093":
            case "F095": case "F096":
                return "S18A";
            // G045 / G065 / G070 / U006 / I001 / I020 / J001 / RR21 / NA00 / NA05
            case "G045": case "G048":
                return "G045";
            case "G065": case "G066": case "G067":
                return "G065";
            case "G060": case "G061": case "G068": case "G070": case "G073": case "G090": case "G099":
                return "G070";
            case "U006": case "U010": case "U011": case "U012": case "U025":
            case "F065": case "F066": case "F067": case "F070": case "F074":
                return "U006";
            case "I001": case "I012": case "I015":
                return "I001";
            case "I020":
                return "I020";
            case "J001": case "J005":
                return "J001";
            case "RR21": case "RR22": case "RR25":
                return "RR21";
            case "NA00": case "NA01": case "NA02": case "NA03": case "NA0": case "NA1":
                return "NA00";
            case "NA05": case "NA06": case "NA07": case "NA5":
                return "NA05";
            // E-series / R-series
            case "E081": case "E082": case "E084": case "E086": case "E087": case "E088":
            case "E089": case "E090": case "E091": case "E092": case "E093":
                return "E89X";
            case "E060": case "E061": case "E063": case "E064":
                return "E060";
            case "E065": case "E066": case "E067": case "E068":
                return "E065";
            case "E070": case "E071": case "E072":
                return "E070";
            case "R055": case "R056": case "R057": case "R058": case "R059": case "R060": case "R061":
                return "R056";
            default:
                return ext;
        }
    }

    private static String inferIstepFromProject(String proj) {
        if (proj == null || proj.isBlank()) return null;
        String[] parts = proj.trim().split("_");
        if (parts.length >= 4 && parts[1].matches("\\d{2}") && parts[2].matches("\\d{2}") && parts[3].matches("\\d{3}")) {
            return parts[0] + "-" + parts[1] + "-" + parts[2] + "-" + parts[3];
        }
        return null;
    }

    private static String inferLatestIstepFromTargets(String shipHint, String series) {
        TargetSelector[] all = PsdzSessionManager.connFactory != null ? PsdzSessionManager.connFactory.getTargetSelectors() : null;
        if (all == null || all.length == 0) return null;
        String verbund = null;
        if (shipHint != null && shipHint.contains("-")) {
            verbund = shipHint.substring(0, shipHint.indexOf('-')).trim().toUpperCase(Locale.ROOT);
        }
        if (verbund == null || verbund.isBlank()) {
            verbund = mapSeriesToVerbund(series);
        }
        String best = null;
        for (TargetSelector ts : all) {
            if (ts == null) continue;
            String proj = ts.getProject();
            if (proj == null) continue;
            String projUp = proj.toUpperCase(Locale.ROOT);
            String tsBv = ts.getBaureihenverbund() != null ? ts.getBaureihenverbund().toUpperCase(Locale.ROOT) : "";
            if (verbund != null && !projUp.startsWith(verbund + "_") && !tsBv.equals(verbund)) continue;
            String[] parts = proj.split("_");
            if (parts.length >= 4 && parts[1].matches("\\d{2}") && parts[2].matches("\\d{2}") && parts[3].matches("\\d{3}")) {
                String cand = parts[0] + "-" + parts[1] + "-" + parts[2] + "-" + parts[3];
                if (best == null || cand.compareTo(best) > 0) {
                    best = cand;
                }
            }
        }
        return best;
    }

    static Map<String, Object> handleOdxInspect(JsonObject req) throws Exception {
        String project = PsdzPathXmlUtils.optString(req, "project");
        String vehicleInfo = PsdzPathXmlUtils.optString(req, "vehicle_info");
        String series = PsdzPathXmlUtils.optString(req, "series");
        String istepHint = PsdzPathXmlUtils.optString(req, "istep_hint");
        if ((project == null || project.isBlank()) && (vehicleInfo == null || vehicleInfo.isBlank()) && series != null && !series.isBlank()) {
            project = mapSeriesToVerbund(series);
            if (project == null || project.isBlank()) project = series.trim().toUpperCase(Locale.ROOT);
        }
        TargetSelector ts = PsdzSessionManager.resolveTargetSelector(project, vehicleInfo, istepHint);
        if (ts == null) {
            throw new IllegalArgumentException(
                "Could not resolve PSdZ TargetSelector for project='" + project + "', vehicle_info='" + vehicleInfo + "', series='" + series + "'"
            );
        }

        OdxDataAccess odx = ServiceLocator.locate(OdxDataAccess.class);
        Map<String, Object> out = new LinkedHashMap<>();
        boolean anyData = false;
        out.put("project", ts.getProject());
        out.put("vehicle_info", ts.getVehicleInfo());
        out.put("baureihenverbund", ts.getBaureihenverbund());

        try {
            DiagAddress vcmAddr = odx.getVcmDiagAddress(ts);
            out.put("vcm_diag_addr", vcmAddr != null ? PsdzPathXmlUtils.normalizeEcuHex(vcmAddr.getOffsetAsHex()) : null);
            if (vcmAddr != null) anyData = true;
        } catch (Throwable t) {
            out.put("vcm_diag_addr_error", PsdzPathXmlUtils.compactErrorMessage(t));
        }

        if (req.has("application_number") && !req.get("application_number").isJsonNull()) {
            String rawApp = req.get("application_number").getAsString().trim();
            int appNo = (rawApp.startsWith("0x") || rawApp.startsWith("0X"))
                ? Integer.parseInt(rawApp.substring(2), 16)
                : Integer.parseInt(rawApp);
            try {
                ProgrammingProtocol pp = odx.getProgrammingProtocolForApplicationNumber(ts, appNo);
                out.put("application_number", appNo);
                out.put("application_programming_protocol", PsdzPathXmlUtils.enumName(pp));
                if (pp != null) anyData = true;
            } catch (Throwable t) {
                out.put("application_programming_protocol_error", PsdzPathXmlUtils.compactErrorMessage(t));
            }
        }

        String svtFile = PsdzPathXmlUtils.optString(req, "svt_file");
        if (svtFile != null && !svtFile.isBlank()) {
            SVT svt = loadSvtFromFile(svtFile);
            try {
                List<DiagAddress> hvAddrs = odx.getDiagAddressesForHighVoltageSupportEcus(ts, svt);
                List<String> hvHex = new ArrayList<>();
                if (hvAddrs != null) {
                    for (DiagAddress da : hvAddrs) {
                        if (da != null) hvHex.add(PsdzPathXmlUtils.normalizeEcuHex(da.getOffsetAsHex()));
                    }
                }
                out.put("high_voltage_support_ecus", hvHex);
                if (!hvHex.isEmpty()) anyData = true;
            } catch (Throwable t) {
                out.put("high_voltage_support_ecus_error", PsdzPathXmlUtils.compactErrorMessage(t));
            }

            Map<String, Object> protoMap = new LinkedHashMap<>();
            for (ProgrammingProtocol proto : ProgrammingProtocol.values()) {
                try {
                    List<DiagAddress> addrs = odx.getDiagAddressesForProgrammingProtocol(proto, ts, svt);
                    List<String> hx = new ArrayList<>();
                    if (addrs != null) {
                        for (DiagAddress da : addrs) {
                            if (da != null) hx.add(PsdzPathXmlUtils.normalizeEcuHex(da.getOffsetAsHex()));
                        }
                    }
                    protoMap.put(proto.name(), hx);
                    if (!hx.isEmpty()) anyData = true;
                } catch (Throwable t) {
                    protoMap.put(proto.name() + "_error", PsdzPathXmlUtils.compactErrorMessage(t));
                }
            }
            out.put("programming_protocols", protoMap);
        }
        out.put("ok", anyData);
        if (!anyData) {
            out.put("error", "All OdxDataAccess queries failed or returned empty data");
        }
        return out;
    }

    static List<Map<String, Object>> summarizeSvt(SVT svt) {
        List<Map<String, Object>> list = new ArrayList<>();
        for (ECU ecu : getSvtEcuList(svt)) {
            Map<String, Object> row = new LinkedHashMap<>();
            ECUIdentifier id = ecu.getPrimaryKey();
            row.put("diag_addr", id != null && id.getDiagAddress() != null
                ? PsdzPathXmlUtils.normalizeEcuHex(id.getDiagAddress().getOffsetAsHex()) : null);
            row.put("base_variant", id != null ? id.getBaseVariant() : null);
            List<String> sgbmids = new ArrayList<>();
            for (SGBMID s : getEcuSgbms(svt, ecu)) {
                sgbmids.add(s.toString());
            }
            row.put("sgbmids", sgbmids);
            list.add(row);
        }
        return list;
    }
}
