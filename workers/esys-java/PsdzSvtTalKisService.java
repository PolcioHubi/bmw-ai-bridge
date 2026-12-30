import com.bmw.psdz.api.OdxDataAccess;
import com.bmw.psdz.api.ServiceLocator;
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
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.xml.sax.InputSource;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * SVT/TAL loading, inspection, diffing, filtering, and calculation, plus ODX data inspection.
 * KIS/brref lookups are modularized in {@link PsdzKisService}.
 */
final class PsdzSvtTalKisService {
    private PsdzSvtTalKisService() {}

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

    static String extractProcessClass(String sgbmStr) {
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

    static DiagAddress[] parseDiagAddressArray(List<String> hexList) {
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

        Map<String, Object> diff = diffSvtRowLists(extractSvtRows(svtA), extractSvtRows(svtB));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> addedEcus = (List<Map<String, Object>>) diff.get("added_ecus");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> removedEcus = (List<Map<String, Object>>) diff.get("removed_ecus");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> changedEcus = (List<Map<String, Object>>) diff.get("changed_ecus");
        boolean hasComparedEcus = Boolean.TRUE.equals(diff.get("has_compared_ecus"));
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
        out.put("ecu_count_a", diff.get("ecu_count_a"));
        out.put("ecu_count_b", diff.get("ecu_count_b"));
        out.put("duplicate_diag_addresses", diff.get("duplicate_diag_addresses"));
        out.put("ambiguous_diag_addresses", diff.get("ambiguous_diag_addresses"));
        out.put("has_duplicate_diag_addresses", diff.get("has_duplicate_diag_addresses"));
        out.put("added_ecus", addedEcus);
        out.put("removed_ecus", removedEcus);
        out.put("changed_ecus", changedEcus);
        out.put("metadata_changed_ecus", diff.get("metadata_changed_ecus"));
        out.put("software_changed_count", diff.get("software_changed_count"));
        out.put("metadata_changed_count", diff.get("metadata_changed_count"));
        out.put("unchanged_count", diff.get("unchanged_count"));
        return out;
    }

    private static final class SvtIndexResult {
        final Map<String, Map<String, Object>> byKey = new LinkedHashMap<>();
        final Map<String, List<String>> keysByAddr = new LinkedHashMap<>();
        final Set<String> duplicateAddrs = new LinkedHashSet<>();
        final Map<String, String> baseKeys = new LinkedHashMap<>();
    }

    private static List<Object> svtIdentity(SvtIndexResult idx, String key) {
        Map<String, Object> row = idx.byKey.get(key);
        Object ids = row.get("sgbmids");
        Set<?> software = ids instanceof List ? new LinkedHashSet<>((List<?>) ids) : Set.of();
        return java.util.Arrays.asList(idx.baseKeys.get(key), row.get("base_variant"), row.get("svk_version"), software);
    }

    /** Pairs the rows of one address: equal rows first, then rows of the same ECU, then rows without a partner (null). */
    private static List<String[]> pairSvtRows(SvtIndexResult idxA, SvtIndexResult idxB, List<String> keysA, List<String> keysB) {
        List<String[]> pairs = new ArrayList<>();
        if (keysA.size() <= 1 && keysB.size() <= 1) {
            pairs.add(new String[] { keysA.isEmpty() ? null : keysA.get(0), keysB.isEmpty() ? null : keysB.get(0) });
            return pairs;
        }
        // Occurrence suffixes (#1, #2) are local to each snapshot, so they must never decide about a pair.
        Map<List<Object>, java.util.Deque<String>> exact = new LinkedHashMap<>();
        for (String key : keysB) {
            exact.computeIfAbsent(svtIdentity(idxB, key), k -> new java.util.ArrayDeque<>()).add(key);
        }
        List<String> unmatchedA = new ArrayList<>();
        Set<String> unmatchedB = new LinkedHashSet<>(keysB);
        for (String key : keysA) {
            java.util.Deque<String> matches = exact.get(svtIdentity(idxA, key));
            if (matches == null || matches.isEmpty()) {
                unmatchedA.add(key);
            } else {
                String match = matches.remove();
                unmatchedB.remove(match);
                pairs.add(new String[] { key, match });
            }
        }
        Map<String, java.util.Deque<String>> remaining = new LinkedHashMap<>();
        for (String key : unmatchedB) {
            remaining.computeIfAbsent(idxB.baseKeys.get(key), k -> new java.util.ArrayDeque<>()).add(key);
        }
        for (String key : unmatchedA) {
            java.util.Deque<String> matches = remaining.get(idxA.baseKeys.get(key));
            String match = matches == null ? null : matches.poll();
            if (match != null) unmatchedB.remove(match);
            pairs.add(new String[] { key, match });
        }
        for (String key : unmatchedB) pairs.add(new String[] { null, key });
        return pairs;
    }

    private static String extractOptionalEcuName(ECU ecu) {
        if (ecu == null) return null;
        for (String mname : new String[] { "getEcuName", "getECUName", "getBNTNName", "getBntnName", "getName" }) {
            try {
                java.lang.reflect.Method m = ecu.getClass().getMethod(mname);
                Object v = m.invoke(ecu);
                if (v instanceof String && !((String) v).isBlank()) {
                    return ((String) v).trim();
                }
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    private static void addTaggedSgbmids(List<String> ids, String tag, Object svk) {
        Object list = PsdzPathXmlUtils.invokeOptionalNoArg(svk, "getSGBMIDs");
        if (list instanceof Iterable<?>) {
            for (Object s : (Iterable<?>) list) ids.add(tag + ":" + s);
        }
    }

    /** ECUs of an SVT followed by the smart actuators, which PSdZ keeps inside their master ECU. */
    private static List<ECU> withSmartActuators(SVT svt) {
        List<ECU> top = getSvtEcuList(svt);
        List<ECU> all = new ArrayList<>(top);
        Set<Object> known = new LinkedHashSet<>();
        for (ECU ecu : top) known.add(ecu.getPrimaryKey());
        for (ECU ecu : top) {
            Object nested = PsdzPathXmlUtils.invokeOptionalNoArg(ecu, "getSmartActuatorECUs");
            if (!(nested instanceof Iterable<?>)) continue;
            for (Object a : (Iterable<?>) nested) {
                if (a instanceof ECU && known.add(((ECU) a).getPrimaryKey())) all.add((ECU) a);
            }
        }
        return all;
    }

    static List<Map<String, Object>> extractSvtRows(SVT svt) {
        List<Map<String, Object>> rows = new ArrayList<>();
        for (ECU ecu : withSmartActuators(svt)) {
            if (ecu.getPrimaryKey() == null || ecu.getPrimaryKey().getDiagAddress() == null) continue;
            String da = PsdzPathXmlUtils.normalizeEcuHex(ecu.getPrimaryKey().getDiagAddress().getOffsetAsHex());
            String bv = ecu.getPrimaryKey().getBaseVariant();
            String ecuName = extractOptionalEcuName(ecu);
            List<String> ids = new ArrayList<>();
            for (SGBMID s : getEcuSgbms(svt, ecu)) {
                ids.add(s.toString());
            }
            // Software that differs only here is still different software.
            addTaggedSgbmids(ids, "SMACMASTER", PsdzPathXmlUtils.invokeOptionalNoArg(ecu, "getSmAcMasterSVK"));
            Object pdx = PsdzPathXmlUtils.invokeOptionalNoArg(ecu, "getPdxInfos");
            if (Boolean.TRUE.equals(PsdzPathXmlUtils.invokeOptionalNoArg(pdx, "isMirrorProtocolSupported"))) {
                addTaggedSgbmids(ids, "MIRROR", PsdzPathXmlUtils.invokeOptionalNoArg(ecu, "getMirrorSVK"));
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("diag_addr", da);
            row.put("base_variant", bv);
            if (ecuName != null) {
                row.put("ecu_name", ecuName);
            }
            Object svkVer = extractEcuSvkVersion(ecu);
            if (svkVer != null) {
                row.put("svk_version", svkVer);
            }
            row.put("sgbmids", ids);
            rows.add(row);
        }
        return rows;
    }

    private static SvtIndexResult indexSvtRows(List<Map<String, Object>> rows) {
        SvtIndexResult idx = new SvtIndexResult();
        Map<String, Integer> baseKeyCounts = new LinkedHashMap<>();
        if (rows == null) return idx;
        for (Map<String, Object> rawRow : rows) {
            if (rawRow == null) continue;
            Object daObj = rawRow.get("diag_addr");
            if (daObj == null) continue;
            String da = PsdzPathXmlUtils.normalizeEcuHex(daObj.toString());
            if (da == null || da.isBlank()) continue;
            String bv = rawRow.get("base_variant") != null ? rawRow.get("base_variant").toString().trim() : "";
            String ecuName = rawRow.get("ecu_name") != null ? rawRow.get("ecu_name").toString().trim() : "";
            String baseKey = da + "|" + bv.toUpperCase(Locale.ROOT)
                + (ecuName.isEmpty() ? "" : ("|" + ecuName.toUpperCase(Locale.ROOT)));
            int dupIdx = baseKeyCounts.getOrDefault(baseKey, 0);
            baseKeyCounts.put(baseKey, dupIdx + 1);
            String fullKey = dupIdx == 0 ? baseKey : (baseKey + "#" + dupIdx);

            List<String> addrKeys = idx.keysByAddr.computeIfAbsent(da, k -> new ArrayList<>());
            int ecuAddrIndex = addrKeys.size();
            addrKeys.add(fullKey);
            if (addrKeys.size() > 1) {
                idx.duplicateAddrs.add(da);
            }

            Map<String, Object> copy = new LinkedHashMap<>(rawRow);
            copy.put("diag_addr", da);
            copy.put("ecu_key", fullKey);
            copy.put("ecu_index", ecuAddrIndex);
            idx.byKey.put(fullKey, copy);
            idx.baseKeys.put(fullKey, baseKey);
        }
        return idx;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> diffSvtRowLists(
            List<Map<String, Object>> rowsA,
            List<Map<String, Object>> rowsB) {
        SvtIndexResult idxA = indexSvtRows(rowsA);
        SvtIndexResult idxB = indexSvtRows(rowsB);

        List<Map<String, Object>> addedEcus = new ArrayList<>();
        List<Map<String, Object>> removedEcus = new ArrayList<>();
        List<Map<String, Object>> changedEcus = new ArrayList<>();
        List<Map<String, Object>> metadataChangedEcus = new ArrayList<>();
        int unchangedCount = 0;
        int softwareChangedCount = 0;
        int metadataChangedCount = 0;

        Set<String> dupAddrs = new LinkedHashSet<>();
        dupAddrs.addAll(idxA.duplicateAddrs);
        dupAddrs.addAll(idxB.duplicateAddrs);

        Set<String> allAddrs = new LinkedHashSet<>();
        allAddrs.addAll(idxA.keysByAddr.keySet());
        allAddrs.addAll(idxB.keysByAddr.keySet());

        for (String addr : allAddrs) {
            List<String> keysA = idxA.keysByAddr.getOrDefault(addr, List.of());
            List<String> keysB = idxB.keysByAddr.getOrDefault(addr, List.of());
            for (String[] pair : pairSvtRows(idxA, idxB, keysA, keysB)) {
                Map<String, Object> ea = pair[0] != null ? idxA.byKey.get(pair[0]) : null;
                Map<String, Object> eb = pair[1] != null ? idxB.byKey.get(pair[1]) : null;
                int rc = compareSvtEcuPair(addr, ea, eb, addedEcus, removedEcus, changedEcus, metadataChangedEcus);
                if (rc == 0) unchangedCount++;
                else {
                    if ((rc & 1) != 0) softwareChangedCount++;
                    if ((rc & 2) != 0) metadataChangedCount++;
                }
            }
        }

        List<String> dupList = new ArrayList<>(dupAddrs);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("has_compared_ecus", !(idxA.byKey.isEmpty() && idxB.byKey.isEmpty()));
        out.put("ecu_count_a", idxA.byKey.size());
        out.put("ecu_count_b", idxB.byKey.size());
        out.put("duplicate_diag_addresses", dupList);
        out.put("ambiguous_diag_addresses", dupList);
        out.put("has_duplicate_diag_addresses", !dupList.isEmpty());
        out.put("added_ecus", addedEcus);
        out.put("removed_ecus", removedEcus);
        out.put("changed_ecus", changedEcus);
        out.put("metadata_changed_ecus", metadataChangedEcus);
        out.put("software_changed_count", softwareChangedCount);
        out.put("metadata_changed_count", metadataChangedCount);
        out.put("unchanged_count", unchangedCount);
        return out;
    }

    /** Returns bitmask: 0=unchanged, 1=sgbmid changed, 2=metadata changed, 4=added/removed. */
    @SuppressWarnings("unchecked")
    private static int compareSvtEcuPair(
            String addr,
            Map<String, Object> ea,
            Map<String, Object> eb,
            List<Map<String, Object>> addedEcus,
            List<Map<String, Object>> removedEcus,
            List<Map<String, Object>> changedEcus,
            List<Map<String, Object>> metadataChangedEcus) {
        if (ea == null && eb != null) {
            addedEcus.add(eb);
            return 4;
        }
        if (ea != null && eb == null) {
            removedEcus.add(ea);
            return 4;
        }
        if (ea == null) {
            return 0;
        }
        List<String> sgbmsA = (List<String>) ea.get("sgbmids");
        List<String> sgbmsB = (List<String>) eb.get("sgbmids");
        Map<String, Map<String, List<String>>> changesByClass = diffSgbmsByClass(sgbmsA, sgbmsB);
        String bvA = (String) ea.get("base_variant");
        String bvB = (String) eb.get("base_variant");
        boolean bvChanged = !Objects.equals(bvA, bvB);
        Object svkVerA = ea.get("svk_version");
        Object svkVerB = eb.get("svk_version");
        boolean svkVerChanged = !Objects.equals(svkVerA, svkVerB);
        boolean sgbmidChanged = !changesByClass.isEmpty();
        boolean metadataChanged = bvChanged || svkVerChanged;
        if (!sgbmidChanged && !metadataChanged) {
            return 0;
        }
        Map<String, Object> ch = new LinkedHashMap<>();
        ch.put("ecu_key", eb.get("ecu_key") != null ? eb.get("ecu_key") : ea.get("ecu_key"));
        ch.put("diag_addr", addr);
        ch.put("base_variant", bvB != null ? bvB : bvA);
        ch.put("sgbmid_changed", sgbmidChanged);
        ch.put("metadata_changed", metadataChanged);
        if (metadataChanged) {
            Map<String, Object> meta = new LinkedHashMap<>();
            if (bvChanged) {
                ch.put("base_variant_a", bvA);
                ch.put("base_variant_b", bvB);
                meta.put("base_variant_a", bvA);
                meta.put("base_variant_b", bvB);
            }
            if (svkVerChanged) {
                ch.put("svk_version_a", svkVerA);
                ch.put("svk_version_b", svkVerB);
                meta.put("svk_version_a", svkVerA);
                meta.put("svk_version_b", svkVerB);
            }
            ch.put("metadata_changes", meta);
            metadataChangedEcus.add(ch);
        }
        ch.put("changes_by_class", changesByClass);
        changedEcus.add(ch);
        return (sgbmidChanged ? 1 : 0) | (metadataChanged ? 2 : 0);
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
        // An I-Step that was not requested is a guess from the FA, never the value stored in this car.
        String targSource = "requested";
        String shipSource = "requested";
        if ((targ == null || targ.isBlank()) && possibleIsteps != null && possibleIsteps.length > 0) {
            targ = possibleIsteps[possibleIsteps.length - 1];
            targSource = "assumed_latest_possible_for_fa";
        }
        if ((ship == null || ship.isBlank()) && possibleIsteps != null && possibleIsteps.length > 0) {
            ship = possibleIsteps[0];
            shipSource = "assumed_oldest_possible_for_fa";
        }
        if (targ == null || targ.isBlank()) {
            targ = PsdzKisService.inferLatestIstepFromTargets(ship, fa.getEntwicklungsbaureihe());
            targSource = "assumed_latest_installed_for_series";
        }
        if (ship == null || ship.isBlank()) {
            ship = targ;
            shipSource = "assumed_same_as_target";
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
        // Validate TAL filter inputs and TargetSelector upfront so conflicts fail-closed BEFORE generating TAL (P1-33)
        TALFilter prebuiltTalFilter = buildTalFilter(req);
        TargetSelector resolvedTs = PsdzSessionManager.resolveTargetSelector(project, vehicleInfo, targ);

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
        out.put("istep_shipment_source", shipSource);
        out.put("istep_target", targ);
        out.put("istep_target_source", targSource);
        List<ECU> sollEcuList = getSvtEcuList(svtSoll);
        out.put("svt_soll_ecu_count", sollEcuList.size());
        if (svtSoll == null || sollEcuList.isEmpty()) {
            out.put("ok", false);
            out.put("error", "PSdZ SVT_soll calculation returned empty SVT for target I-Step " + targ + " and shipment I-Step " + ship
                + ("requested".equals(shipSource) ? "." : ". The shipment I-Step was assumed. Read it from the car and pass istep_shipment."));
            return out;
        }

        // P1-29: Index SVT_ist and SVT_soll by full composite ECU key (never overwrite duplicate diag_addr entries)
        List<Map<String, Object>> istRows = extractSvtRows(svtIst);
        List<Map<String, Object>> sollRows = extractSvtRows(svtSoll);
        SvtIndexResult idxIst = indexSvtRows(istRows);
        SvtIndexResult idxSoll = indexSvtRows(sollRows);

        Set<String> dupAddrs = new LinkedHashSet<>();
        dupAddrs.addAll(idxIst.duplicateAddrs);
        dupAddrs.addAll(idxSoll.duplicateAddrs);
        List<String> dupAddrList = new ArrayList<>(dupAddrs);

        List<Map<String, Object>> sollEcus = new ArrayList<>();
        for (Map<String, Object> sr : sollRows) {
            Map<String, Object> em = new LinkedHashMap<>();
            em.put("base_variant", sr.get("base_variant"));
            em.put("diag_addr", sr.get("diag_addr"));
            if (sr.containsKey("svk_version")) {
                em.put("svk_version", sr.get("svk_version"));
            }
            em.put("sgbmids", sr.get("sgbmids"));
            sollEcus.add(em);
        }

        List<Map<String, Object>> upgradeDiffs = new ArrayList<>();
        List<Map<String, Object>> metadataDiffs = new ArrayList<>();
        int totalUpdatedSgbms = 0;
        int softwareUpdateEcuCount = 0;

        Set<String> allAddrs = new LinkedHashSet<>();
        allAddrs.addAll(idxSoll.keysByAddr.keySet());
        allAddrs.addAll(idxIst.keysByAddr.keySet());

        for (String addr : allAddrs) {
            List<String> istKeys = idxIst.keysByAddr.getOrDefault(addr, List.of());
            List<String> sollKeys = idxSoll.keysByAddr.getOrDefault(addr, List.of());
            for (String[] pair : pairSvtRows(idxIst, idxSoll, istKeys, sollKeys)) {
                Map<String, Object> ea = pair[0] != null ? idxIst.byKey.get(pair[0]) : null;
                Map<String, Object> eb = pair[1] != null ? idxSoll.byKey.get(pair[1]) : null;
                if (ea == null && eb != null) {
                    @SuppressWarnings("unchecked")
                    List<String> sollIds = (List<String>) eb.getOrDefault("sgbmids", List.of());
                    totalUpdatedSgbms += sollIds.size();
                    softwareUpdateEcuCount++;
                    Map<String, Object> ud = new LinkedHashMap<>();
                    ud.put("ecu_key", eb.get("ecu_key"));
                    ud.put("diag_addr", addr);
                    ud.put("base_variant", eb.get("base_variant"));
                    ud.put("status", "ADDED");
                    ud.put("sgbmid_changed", true);
                    ud.put("metadata_changed", false);
                    ud.put("new_or_updated_sgbmids", new ArrayList<>(sollIds));
                    ud.put("replaced_or_removed_sgbmids", List.of());
                    ud.put("changes_by_class", diffSgbmsByClass(List.of(), sollIds));
                    ud.put("unchanged_count", 0);
                    upgradeDiffs.add(ud);
                } else if (ea != null && eb == null) {
                    @SuppressWarnings("unchecked")
                    List<String> istIds = (List<String>) ea.getOrDefault("sgbmids", List.of());
                    softwareUpdateEcuCount++;
                    Map<String, Object> ud = new LinkedHashMap<>();
                    ud.put("ecu_key", ea.get("ecu_key"));
                    ud.put("diag_addr", addr);
                    ud.put("base_variant", ea.get("base_variant"));
                    ud.put("status", "REMOVED");
                    ud.put("sgbmid_changed", true);
                    ud.put("metadata_changed", false);
                    ud.put("new_or_updated_sgbmids", List.of());
                    ud.put("replaced_or_removed_sgbmids", new ArrayList<>(istIds));
                    ud.put("changes_by_class", diffSgbmsByClass(istIds, List.of()));
                    ud.put("unchanged_count", 0);
                    upgradeDiffs.add(ud);
                } else if (ea != null && eb != null) {
                    @SuppressWarnings("unchecked")
                    List<String> istIds = (List<String>) ea.getOrDefault("sgbmids", List.of());
                    @SuppressWarnings("unchecked")
                    List<String> sollIds = (List<String>) eb.getOrDefault("sgbmids", List.of());
                    List<String> added = new ArrayList<>();
                    List<String> removed = new ArrayList<>();
                    int unchanged = 0;
                    for (String sid : sollIds) {
                        if (istIds.contains(sid)) unchanged++;
                        else added.add(sid);
                    }
                    for (String iid : istIds) {
                        if (!sollIds.contains(iid)) removed.add(iid);
                    }
                    String bvA = (String) ea.get("base_variant");
                    String bvB = (String) eb.get("base_variant");
                    boolean bvChanged = !Objects.equals(bvA, bvB);
                    Object svkA = ea.get("svk_version");
                    Object svkB = eb.get("svk_version");
                    boolean svkChanged = !Objects.equals(svkA, svkB);
                    boolean sgbmidChanged = !added.isEmpty() || !removed.isEmpty();
                    boolean metadataChanged = bvChanged || svkChanged;
                    if (sgbmidChanged || metadataChanged) {
                        if (sgbmidChanged) {
                            totalUpdatedSgbms += added.size();
                            softwareUpdateEcuCount++;
                        }
                        Map<String, Object> ud = new LinkedHashMap<>();
                        ud.put("ecu_key", eb.get("ecu_key"));
                        ud.put("diag_addr", addr);
                        ud.put("base_variant", bvB != null ? bvB : bvA);
                        ud.put("status", sgbmidChanged ? "UPDATED" : "METADATA_CHANGED");
                        ud.put("sgbmid_changed", sgbmidChanged);
                        ud.put("metadata_changed", metadataChanged);
                        if (metadataChanged) {
                            Map<String, Object> meta = new LinkedHashMap<>();
                            if (bvChanged) {
                                meta.put("base_variant_a", bvA);
                                meta.put("base_variant_b", bvB);
                            }
                            if (svkChanged) {
                                meta.put("svk_version_a", svkA);
                                meta.put("svk_version_b", svkB);
                            }
                            ud.put("metadata_changes", meta);
                            metadataDiffs.add(ud);
                        }
                        ud.put("new_or_updated_sgbmids", added);
                        ud.put("replaced_or_removed_sgbmids", removed);
                        ud.put("changes_by_class", diffSgbmsByClass(istIds, sollIds));
                        ud.put("unchanged_count", unchanged);
                        upgradeDiffs.add(ud);
                    }
                }
            }
        }

        out.put("svt_soll_ecus", sollEcus);
        out.put("duplicate_diag_addresses", dupAddrList);
        out.put("ambiguous_diag_addresses", dupAddrList);
        out.put("has_duplicate_diag_addresses", !dupAddrList.isEmpty());
        out.put("ecus_with_updates_count", upgradeDiffs.size());
        out.put("ecus_with_software_updates_count", softwareUpdateEcuCount);
        out.put("ecus_with_metadata_changes_count", metadataDiffs.size());
        out.put("total_new_or_updated_sgbmids", totalUpdatedSgbms);
        out.put("kis_upgrade_diff", upgradeDiffs);
        out.put("kis_metadata_diff", metadataDiffs);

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

        TargetSelector ts = resolvedTs;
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
        return PsdzKisService.handleKisLookup(req);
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

    static String mapSeriesToVerbund(String series) {
        return PsdzKisService.mapSeriesToVerbund(series);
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
