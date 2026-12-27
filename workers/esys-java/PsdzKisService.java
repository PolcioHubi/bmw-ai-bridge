import com.bmw.psdz.api.MessageLocalizer;
import com.bmw.psdz.api.data.Baureihe;
import com.bmw.psdz.api.data.Baureihenverbund;
import com.bmw.psdz.api.data.FA;
import com.bmw.psdz.api.data.IStufe;
import com.bmw.psdz.api.data.SGBMID;
import com.bmw.psdz.api.data.SVT;
import com.bmw.psdz.api.data.TargetSelector;
import com.bmw.psdz.api.data.ecu.DiagAddress;
import com.bmw.psdz.api.data.kis.CafdBootloaderMappingCto;
import com.bmw.psdz.api.data.kis.ErrorDetailsCto;
import com.bmw.psdz.api.data.kis.PotentialCafdsResultCto;
import com.bmw.psdz.api.data.to.SGBMIDCto;
import com.bmw.psdz.api.data.to.ecu.EcuCto;
import com.bmw.psdz.api.localization.LocalizableMessageTo;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * KIS/brref lookups, I-Step discovery, update horizon, potential CAFD/SWE calculation,
 * and missing SWE checks.
 */
final class PsdzKisService {
    private PsdzKisService() {}

    private static volatile Map<String, String> brrefSeriesToMainseries;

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
            case "potential_cafds":
                return handlePotentialCafds(req, out, limit);
            case "potential_swes":
                return handlePotentialSwes(req, out, limit);
            case "check_missing_swes":
                return handleCheckMissingSwes(req, out, limit);
            default:
                throw new IllegalArgumentException("Unsupported kis_lookup action: " + action
                    + " (expected: list_isteps | update_horizon | istep_swes | potential_cafds | potential_swes | check_missing_swes)");
        }
    }

    private static Map<String, Object> handlePotentialCafds(JsonObject req, Map<String, Object> out, int limit) throws Exception {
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
        int totalMappings = 0;
        int totalCafds = 0;
        int returnedCafds = 0;
        if (res != null) {
            if (res.getFaCafdsPairs() != null) {
                for (CafdBootloaderMappingCto[] arr : res.getFaCafdsPairs().values()) {
                    if (arr == null) continue;
                    for (CafdBootloaderMappingCto m : arr) {
                        if (m == null) continue;
                        totalMappings++;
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
                        returnedCafds += cafds.size();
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
        boolean truncated = limit > 0 && totalMappings > limit;
        boolean cafdOk = (res != null) && (!mappings.isEmpty() || errors.isEmpty());
        out.put("ok", cafdOk);
        out.put("partial_errors", !errors.isEmpty());
        if (!cafdOk) {
            out.put("error", res == null ? "PSdZ calculatePotentialCafds returned null" : ("PSdZ calculatePotentialCafds returned errors: " + PsdzPathXmlUtils.GSON.toJson(errors)));
        }
        out.put("istep", istep.trim());
        out.put("total_mappings", totalMappings);
        out.put("mapping_count", mappings.size());
        out.put("returned_count", mappings.size());
        out.put("limit", limit);
        out.put("truncated", truncated);
        out.put("total_cafd_count", totalCafds);
        out.put("returned_cafd_count", returnedCafds);
        out.put("mappings", mappings);
        out.put("errors", errors);
        return out;
    }

    private static Map<String, Object> handlePotentialSwes(JsonObject req, Map<String, Object> out, int limit) throws Exception {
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
                Set<DiagAddress> addrSet = new LinkedHashSet<>(Arrays.asList(PsdzSvtTalKisService.parseDiagAddressArray(diagAddrsRaw)));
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
        int totalEcus = 0;
        MessageLocalizer localizer = PsdzSessionManager.tryLocateLocalizer();
        if (res != null) {
            Object unitsObj = PsdzPathXmlUtils.invokeOptionalNoArg(res, "getPotentialSoftwareUnits");
            if (unitsObj instanceof Map<?, ?>) {
                Map<?, ?> unitsMap = (Map<?, ?>) unitsObj;
                totalEcus = unitsMap.size();
                for (Map.Entry<?, ?> e : unitsMap.entrySet()) {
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
        boolean truncated = limit > 0 && totalEcus > limit;
        boolean sweOk = (res != null) && (!ecusOut.isEmpty() || errors.isEmpty());
        out.put("ok", sweOk);
        out.put("partial_errors", !errors.isEmpty());
        if (!sweOk) {
            out.put("error", res == null ? "PSdZ calculatePotentialSoftwareUnits returned null" : ("PSdZ calculatePotentialSoftwareUnits returned errors: " + String.join("; ", errors)));
        }
        out.put("istep", istep.trim());
        out.put("total_ecus", totalEcus);
        out.put("ecu_count", ecusOut.size());
        out.put("returned_count", ecusOut.size());
        out.put("limit", limit);
        out.put("truncated", truncated);
        out.put("ecus", ecusOut);
        out.put("errors", errors);
        return out;
    }

    static Map<String, Object> paginateMissingSwes(List<String> allSgbms, List<String> allClasses, int limit) {
        int totalMissing = allSgbms != null ? allSgbms.size() : 0;
        boolean truncated = limit > 0 && totalMissing > limit;
        int pageSize = truncated ? limit : totalMissing;
        List<String> pagedSgbms = new ArrayList<>(pageSize);
        Map<String, List<String>> pagedByClass = new LinkedHashMap<>();
        for (int i = 0; i < pageSize; i++) {
            String str = allSgbms.get(i);
            String pc = (allClasses != null && i < allClasses.size() && allClasses.get(i) != null && !allClasses.get(i).isBlank())
                ? allClasses.get(i)
                : PsdzSvtTalKisService.extractProcessClass(str);
            pagedSgbms.add(str);
            pagedByClass.computeIfAbsent(pc, k -> new ArrayList<>()).add(str);
        }
        Map<String, Object> page = new LinkedHashMap<>();
        page.put("total_missing", totalMissing);
        page.put("missing_count", totalMissing);
        page.put("returned_count", pagedSgbms.size());
        page.put("limit", limit);
        page.put("truncated", truncated);
        page.put("missing_sgbmids", pagedSgbms);
        page.put("missing_by_class", pagedByClass);
        return page;
    }

    private static Map<String, Object> handleCheckMissingSwes(JsonObject req, Map<String, Object> out, int limit) throws Exception {
        String svtFile = PsdzPathXmlUtils.reqString(req, "svt_file");
        SVT svt = PsdzSvtTalKisService.loadSvtFromFile(svtFile);
        SGBMID[] missing = PsdzSessionManager.logic.getMissingSGBMIDs(svt);
        List<String> allSgbms = new ArrayList<>();
        List<String> allClasses = new ArrayList<>();
        if (missing != null) {
            for (SGBMID s : missing) {
                if (s == null) continue;
                String str = s.toString();
                allSgbms.add(str);
                String pc = s.getProcessClassAsString() != null ? s.getProcessClassAsString() : PsdzSvtTalKisService.extractProcessClass(str);
                allClasses.add(pc);
            }
        }
        out.put("svt_file", svtFile);
        out.putAll(paginateMissingSwes(allSgbms, allClasses, limit));
        return out;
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

    static String inferLatestIstepFromTargets(String shipHint, String series) {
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
}
