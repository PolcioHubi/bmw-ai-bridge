import com.bmw.psdz.api.Connection;
import com.bmw.psdz.api.ConnectionFactory;
import com.bmw.psdz.api.Idr;
import com.bmw.psdz.api.MessageLocalizer;
import com.bmw.psdz.api.Programming;
import com.bmw.psdz.api.SecurityManagement;
import com.bmw.psdz.api.ServiceLocator;
import com.bmw.psdz.api.VCM;
import com.bmw.psdz.api.VehicleId;
import com.bmw.psdz.api.data.BatHafSwitch1StatusCto;
import com.bmw.psdz.api.data.FA;
import com.bmw.psdz.api.data.GWSZ;
import com.bmw.psdz.api.data.IStufenTriple;
import com.bmw.psdz.api.data.ProcessClass;
import com.bmw.psdz.api.data.ProgrammingPreConditionCto;
import com.bmw.psdz.api.data.SGBMID;
import com.bmw.psdz.api.data.SVT;
import com.bmw.psdz.api.data.StandardFA;
import com.bmw.psdz.api.data.StandardSVT;
import com.bmw.psdz.api.data.TargetSelector;
import com.bmw.psdz.api.data.caf.NCD;
import com.bmw.psdz.api.data.certificate.GenericFailureResponse;
import com.bmw.psdz.api.data.ecu.DiagAddress;
import com.bmw.psdz.api.data.ecu.ECU;
import com.bmw.psdz.api.data.ecu.ECUContextInfo;
import com.bmw.psdz.api.data.ecu.ECUContextItem;
import com.bmw.psdz.api.data.ecu.ECUIdentifier;
import com.bmw.psdz.api.data.msm.FsCSMPropertyStatus;
import com.bmw.psdz.api.data.msm.MSMResultF11;
import com.bmw.psdz.api.data.swt.SWTAction;
import com.bmw.psdz.api.data.tal.TAL;
import com.bmw.psdz.api.data.tal.talfilter.TALFilter;
import com.bmw.psdz.api.data.to.GenericPsdzResult;
import com.bmw.psdz.api.data.to.ecu.DiagAddressCto;
import com.bmw.psdz.api.data.to.ecu.ECUIdentifierCto;
import com.bmw.psdz.api.data.versions.SVTVersion;
import com.bmw.psdz.api.exceptions.PSdZResourceException;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import org.w3c.dom.Document;
import org.w3c.dom.NamedNodeMap;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Read-only live vehicle diagnostic handlers ({@code live_discover_vehicles}, {@code live_read_vcm},
 * {@code live_read_ncds}, {@code live_ecu_health}) and IDR individual data backup/restore TAL generation
 * ({@code idr_tal}).
 */
final class PsdzLiveVehicleService {
    /** PSdZ message ids: no battery ECU with the S1 switch in the SVT, and ECU jobs older than the function needs. */
    static final int NO_BATTERY_ECU_WITH_SWITCH = 2254;
    static final int ECU_JOBS_TOO_OLD = 1971;

    private PsdzLiveVehicleService() {}

    /**
     * Read-only discovery of BMW vehicles reachable via E-Sys PSdZ ConnectionFactory (ENET/ICOM).
     * When {@code smart_vehicle_finder} is explicitly provided in {@code req}, reflects
     * {@code ConnectionFactory.requestAvailableVehicles(boolean)} (PSdZ 25.10 / 26.10+) with clean
     * fallback to 0-arg {@code requestAvailableVehicles()} on PSdZ 23.10.
     */
    static Map<String, Object> handleLiveDiscoverVehicles() throws Exception {
        return handleLiveDiscoverVehicles(null);
    }

    static Map<String, Object> handleLiveDiscoverVehicles(JsonObject req) throws Exception {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        boolean hasSmartFinder = req != null
            && req.has("smart_vehicle_finder")
            && !req.get("smart_vehicle_finder").isJsonNull();
        Boolean smartFinder = hasSmartFinder
            ? Boolean.valueOf(PsdzPathXmlUtils.optBool(req, "smart_vehicle_finder", false))
            : null;
        if (smartFinder != null) {
            out.put("smart_vehicle_finder", smartFinder);
        }

        List<Map<String, Object>> found = new ArrayList<>();
        ConnectionFactory cf = PsdzSessionManager.connFactory;
        if (cf != null) {
            VehicleId[] vids;
            if (smartFinder != null) {
                if (PsdzPathXmlUtils.hasMethod(cf, "requestAvailableVehicles", boolean.class)) {
                    try {
                        Object resObj = PsdzPathXmlUtils.invokeMethod(
                            cf, "requestAvailableVehicles", new Class<?>[] { boolean.class }, smartFinder.booleanValue()
                        );
                        vids = (resObj instanceof VehicleId[]) ? (VehicleId[]) resObj : null;
                    } catch (Exception e) {
                        throw e;
                    } catch (Error e) {
                        throw e;
                    } catch (Throwable t) {
                        throw new IllegalStateException(
                            "Failed to invoke ConnectionFactory.requestAvailableVehicles(boolean): " + t.getMessage(), t
                        );
                    }
                } else {
                    out.put("smart_vehicle_finder_fallback", true);
                    vids = cf.requestAvailableVehicles();
                }
            } else {
                vids = cf.requestAvailableVehicles();
            }
            if (vids != null) {
                for (VehicleId v : vids) {
                    if (v == null) continue;
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("id", v.getId());
                    row.put("url", v.getURL());
                    row.put("diag_address", v.getDiagAddressString());
                    row.put("inet_address", v.getInetAddress() != null ? v.getInetAddress().getHostAddress() : null);
                    row.put("summary", v.getAsString());
                    found.add(row);
                }
            }
        }
        out.put("count", found.size());
        out.put("vehicles", found);
        return out;
    }

    private static Map<String, Object> formatVcmStatusInfo(Object st) {
        Map<String, Object> vm = new LinkedHashMap<>();
        if (st == null) return vm;
        vm.put("version", PsdzPathXmlUtils.invokeOptionalNoArg(st, "getVersionStatusList"));
        Object tsObj = PsdzPathXmlUtils.invokeOptionalNoArg(st, "getTimeStamp");
        vm.put("timestamp", tsObj instanceof java.util.Date
            ? PsdzPathXmlUtils.formatDateIso((java.util.Date) tsObj) : null);
        vm.put("fa_status", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(st, "getFaStatus")));
        vm.put("fa_signature_status", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(st, "getFaSignatureStatus")));
        vm.put("fp_status", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(st, "getFpStatus")));
        vm.put("fp_signature_status", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(st, "getFpSignatureStatus")));
        vm.put("istep_triple_status", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(st, "getIStufenTripleStatus")));
        vm.put("istep_triple_signature_status", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(st, "getIStufenTripleSignatureStatus")));
        vm.put("soll_svt_status", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(st, "getSollSvtStatus")));
        vm.put("soll_svt_signature_status", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(st, "getSollSvtSignatureStatus")));
        vm.put("vin_status", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(st, "getVinStatus")));
        vm.put("vpc_status", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(st, "getVpcStatus")));
        Object tempFa = PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(st, "getTempFaStatus"));
        if (tempFa != null) vm.put("temp_fa_status", tempFa);
        Object tempFp = PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(st, "getTempFpStatus"));
        if (tempFp != null) vm.put("temp_fp_status", tempFp);
        Object tempIstep = PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(st, "getTempIStufenTripleStatus"));
        if (tempIstep != null) vm.put("temp_istep_triple_status", tempIstep);
        Object tempSollSvt = PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(st, "getTempSollSvtStatus"));
        if (tempSollSvt != null) vm.put("temp_soll_svt_status", tempSollSvt);
        Object tempVpc = PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(st, "getTempVpcStatus"));
        if (tempVpc != null) vm.put("temp_vpc_status", tempVpc);
        return vm;
    }

    private static Map<String, Object> formatVcmVersionsInfo(Object ver) {
        Map<String, Object> vm = new LinkedHashMap<>();
        if (ver == null) return vm;
        vm.put("component", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(ver, "getVCMComponent")));
        vm.put("requirement_specification", PsdzPathXmlUtils.invokeOptionalNoArg(ver, "getRequirementSpecification"));
        vm.put("supported_version_fa", PsdzPathXmlUtils.invokeOptionalNoArg(ver, "getSupportedVersionFA"));
        vm.put("supported_version_fp", PsdzPathXmlUtils.invokeOptionalNoArg(ver, "getmSupportedVersionFP", "getSupportedVersionFP"));
        vm.put("supported_version_vpc", PsdzPathXmlUtils.invokeOptionalNoArg(ver, "getSupportedVersionVPC"));
        vm.put("supported_version_ilevel_triple", PsdzPathXmlUtils.invokeOptionalNoArg(ver, "getSupportedVersionILevelTriple"));
        vm.put("supported_version_svt_soll", PsdzPathXmlUtils.invokeOptionalNoArg(ver, "getSupportedVersionSVTSoll"));
        return vm;
    }

    private static boolean hasMeaningfulVcmStatus(Map<?, ?> m) {
        if (m == null || m.isEmpty()) return false;
        for (Map.Entry<?, ?> e : m.entrySet()) {
            Object k = e.getKey();
            Object v = e.getValue();
            if (v == null) continue;
            if ("version".equals(k)) {
                if (v instanceof Number && ((Number) v).longValue() > 0L) return true;
                continue;
            }
            if (!(v instanceof String) || !((String) v).isBlank()) return true;
        }
        return false;
    }

    private static boolean hasMeaningfulVcmVersions(Map<?, ?> m) {
        if (m == null || m.isEmpty()) return false;
        for (Map.Entry<?, ?> e : m.entrySet()) {
            Object v = e.getValue();
            if (v == null) continue;
            if (v instanceof Number) {
                if (((Number) v).longValue() > 0L) return true;
            } else if (!(v instanceof String) || !((String) v).isBlank()) {
                return true;
            }
        }
        return false;
    }

    /**
     * Strictly read-only official E-Sys PSdZ Live Bridge: connects over ENET or ICOM,
     * reads VIN, I-Step triple, FA (official FA.xml), SVT from VCM and/or live ECUs, optional SWT/FSC status,
     * and optional VPC from VCM (PSdZ 25.10 / 26.10+), then always closes the PSdZ connection cleanly in a finally block.
     */
    static Map<String, Object> handleLiveReadVcm(JsonObject req) throws Exception {
        boolean readEcuSvt = PsdzPathXmlUtils.optBool(req, "read_ecu_svt", true);
        boolean includeSwt = PsdzPathXmlUtils.optBool(req, "include_swt", false);
        boolean includeXml = PsdzPathXmlUtils.optBool(req, "include_xml", true);
        String rawTarget = PsdzPathXmlUtils.optString(req, "target");
        if (rawTarget == null || rawTarget.isBlank()) {
            rawTarget = PsdzPathXmlUtils.optString(req, "vcm_target");
        }
        boolean targetWantsVpc = rawTarget != null
            && ("VPC".equalsIgnoreCase(rawTarget.trim()) || "VCP".equalsIgnoreCase(rawTarget.trim()));
        boolean includeVpc = PsdzPathXmlUtils.optBool(req, "include_vpc", false) || targetWantsVpc;

        PsdzSessionManager.LiveConnContext ctx = PsdzSessionManager.openPsdzConnection(req);
        Connection conn = ctx.conn;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("read_only", true);
        out.put("gateway_uri", ctx.gatewayUri);
        out.put("interface", ctx.iface);
        Exception primaryErr = null;
        try {
            String reqVin = PsdzPathXmlUtils.optString(req, "vin");
            String verifiedLiveVin = null;
            if (reqVin != null && !reqVin.isBlank()) {
                verifiedLiveVin = PsdzSessionManager.verifyLiveVinMatches(conn, reqVin, true);
            }
            TargetSelector activeTs = conn.getTargetSelector();
            if (activeTs != null) {
                out.put("project", activeTs.getProject());
                out.put("vehicle_info", activeTs.getVehicleInfo());
                out.put("baureihenverbund", activeTs.getBaureihenverbund());
            }

            VCM vcm = ServiceLocator.locate(VCM.class);
            com.bmw.psdz.api.ECU ecuSvc = ServiceLocator.locate(com.bmw.psdz.api.ECU.class);
            MessageLocalizer localizer = PsdzSessionManager.tryLocateLocalizer();

            // 1. VIN from VCM master
            String vin = null;
            try {
                GenericPsdzResult<GenericFailureResponse<String>> vinRes = vcm.requestVINFromMaster(conn);
                if (vinRes != null && vinRes.getResultObject() != null) {
                    String rawVin = vinRes.getResultObject().getResultObject();
                    if (PsdzSessionManager.isUsableRealVin(rawVin)) {
                        vin = rawVin.trim().toUpperCase(Locale.ROOT);
                    }
                    List<Map<String, Object>> fails = PsdzSessionManager.formatEcuFailures(vinRes.getResultObject().getFailures(), localizer);
                    if (!fails.isEmpty()) out.put("vin_failures", fails);
                }
            } catch (Throwable t) {
                out.put("vin_error", t.getMessage());
            }
            PsdzFaService.requireConsistentVin(verifiedLiveVin, vin);
            if (vin == null && PsdzSessionManager.isUsableRealVin(verifiedLiveVin)) {
                vin = verifiedLiveVin.trim().toUpperCase(Locale.ROOT);
            }
            out.put("vin", vin);

            // 2. I-Step Triple from VCM
            try {
                GenericPsdzResult<GenericFailureResponse<IStufenTriple>> isRes = vcm.requestIStufen(conn);
                if (isRes != null && isRes.getResultObject() != null) {
                    List<Map<String, Object>> fails = PsdzSessionManager.formatEcuFailures(isRes.getResultObject().getFailures(), localizer);
                    if (!fails.isEmpty()) out.put("istep_failures", fails);
                    if (isRes.getResultObject().getResultObject() != null) {
                        IStufenTriple tr = isRes.getResultObject().getResultObject();
                        Map<String, Object> triple = new LinkedHashMap<>();
                        triple.put("shipment", tr.getIStufeShipment());
                        triple.put("last", tr.getIStufeLast());
                        triple.put("current", tr.getIStufeCurrent());
                        out.put("istep_triple", triple);
                    }
                }
            } catch (Throwable t) {
                out.put("istep_error", t.getMessage());
            }

            // 3. FA from VCM (official FA.xml + structured summary)
            try {
                GenericPsdzResult<GenericFailureResponse<StandardFA>> faRes = vcm.requestFA(conn);
                if (faRes != null && faRes.getResultObject() != null) {
                    List<Map<String, Object>> fails = PsdzSessionManager.formatEcuFailures(faRes.getResultObject().getFailures(), localizer);
                    if (!fails.isEmpty()) out.put("fa_failures", fails);
                    if (faRes.getResultObject().getResultObject() != null) {
                        StandardFA sfaObj = PsdzFaService.requireCompleteFa(faRes.getResultObject().getResultObject());
                        String sfaVin = PsdzSessionManager.isUsableRealVin(sfaObj.getVIN()) ? sfaObj.getVIN().trim().toUpperCase(Locale.ROOT) : null;
                        String effLiveVin = PsdzSessionManager.isUsableRealVin(vin) ? vin : sfaVin;
                        if (vin == null && PsdzSessionManager.isUsableRealVin(effLiveVin)) {
                            vin = effLiveVin;
                            out.put("vin", vin);
                        }
                        FA fa = PsdzFaService.standardFaToFa(sfaObj, effLiveVin);
                        out.put("fa", PsdzFaService.summarizeFa(fa, effLiveVin));
                        if (includeXml) {
                            out.put("fa_xml", PsdzFaService.serializeFaXmlWithVin(fa, effLiveVin));
                        }
                    }
                }
            } catch (PsdzFaService.VinConflict conflict) {
                throw conflict;
            } catch (Throwable t) {
                out.put("fa_error", t.getMessage());
            }

            // 4. SVT from VCM
            try {
                GenericPsdzResult<GenericFailureResponse<StandardSVT>> svtRes = vcm.requestSVT(conn, SVTVersion.SVT_IST);
                if (svtRes != null && svtRes.getResultObject() != null) {
                    List<Map<String, Object>> fails = PsdzSessionManager.formatEcuFailures(svtRes.getResultObject().getFailures(), localizer);
                    if (!fails.isEmpty()) out.put("vcm_svt_failures", fails);
                    if (svtRes.getResultObject().getResultObject() != null) {
                        StandardSVT stdSvt = svtRes.getResultObject().getResultObject();
                        SVT svtObj = new SVT(stdSvt);
                        out.put("vcm_svt_ecus", PsdzSvtTalKisService.summarizeSvt(svtObj));
                        if (includeXml) {
                            out.put("vcm_svt_xml", svtObj.getAsXML());
                        }
                    }
                }
            } catch (Throwable t) {
                out.put("vcm_svt_error", t.getMessage());
            }

            // 5. Optional direct ECU SVT_ist
            if (readEcuSvt) {
                try {
                    StandardSVT ecuStdSvt = ecuSvc.requestSVT(conn);
                    if (ecuStdSvt != null) {
                        SVT ecuSvt = new SVT(ecuStdSvt);
                        out.put("ecu_svt_ecus", PsdzSvtTalKisService.summarizeSvt(ecuSvt));
                        if (includeXml) {
                            out.put("ecu_svt_xml", ecuSvt.getAsXML());
                        }
                    }
                } catch (Throwable t) {
                    out.put("ecu_svt_error", t.getMessage());
                }
            }

            // 6. Optional read-only SWT/FSC status (structured + optional XML)
            if (includeSwt) {
                try {
                    Programming prog = ServiceLocator.locate(Programming.class);
                    SWTAction swt = prog.requestSWTStatus(conn, false);
                    if (swt != null) {
                        List<Map<String, Object>> swtEntries = PsdzSecurityService.parseSwtAction(swt);
                        out.put("swt_ecu_count", swt.getSWTECUs() != null ? swt.getSWTECUs().size() : 0);
                        out.put("swt_entry_count", swtEntries.size());
                        out.put("swt_entries", swtEntries);
                        out.put("swt_non_responded_ecus", PsdzSecurityService.swtNonResponders(swt));
                        if (includeXml) {
                            out.put("swt_xml", swt.getAsXML());
                        }
                    }
                } catch (Throwable t) {
                    out.put("swt_error", t.getMessage());
                }
            }

            // 7. Optional read-only VPC from VCM (PSdZ 25.10 / 26.10+; cleanly noted unsupported on 23.10)
            boolean hasVpc = false;
            if (includeVpc) {
                try {
                    if (!PsdzPathXmlUtils.hasMethod(vcm, "requestVpcFromVcm", Connection.class)) {
                        Map<String, Object> vpcUnsupported = new LinkedHashMap<>();
                        vpcUnsupported.put("supported", false);
                        vpcUnsupported.put("note", "VCM.requestVpcFromVcm is not available in this PSdZ version (requires E-Sys 25.10 / 26.10+)");
                        out.put("vpc", vpcUnsupported);
                    } else {
                        Object vpcRes = PsdzPathXmlUtils.invokeMethod(
                            vcm, "requestVpcFromVcm", new Class<?>[] { Connection.class }, conn
                        );
                        Object vpcInner = PsdzPathXmlUtils.invokeOptionalNoArg(vpcRes, "getResultObject");
                        if (vpcInner != null) {
                            List<Map<String, Object>> fails = PsdzSessionManager.formatEcuFailuresRaw(
                                PsdzPathXmlUtils.invokeOptionalNoArg(vpcInner, "getFailures"), localizer
                            );
                            if (!fails.isEmpty()) {
                                out.put("vpc_failures", fails);
                            }
                            Object vpcObj = PsdzPathXmlUtils.invokeOptionalNoArg(vpcInner, "getResultObject");
                            if (vpcObj != null) {
                                Map<String, Object> vpcMap = new LinkedHashMap<>();
                                vpcMap.put("supported", true);
                                Object verObj = PsdzPathXmlUtils.invokeOptionalNoArg(vpcObj, "getVpcVersion");
                                Object crcObj = PsdzPathXmlUtils.invokeOptionalNoArg(vpcObj, "getVpcCrc");
                                vpcMap.put("vpc_version", verObj);
                                byte[] crcBytes = (crcObj instanceof byte[]) ? (byte[]) crcObj : null;
                                if (crcBytes != null) {
                                    vpcMap.put("vpc_crc_hex", PsdzPathXmlUtils.bytesToHex(crcBytes));
                                    vpcMap.put("vpc_crc_len", crcBytes.length);
                                } else {
                                    vpcMap.put("vpc_crc_hex", null);
                                }
                                if ((verObj instanceof Number && ((Number) verObj).longValue() > 0L)
                                        || (crcBytes != null && crcBytes.length > 0)) {
                                    hasVpc = true;
                                }
                                out.put("vpc", vpcMap);
                            }
                        }
                    }
                } catch (Throwable t) {
                    out.put("vpc_error", t.getMessage());
                }
            }

            boolean hasVcmSvt = out.get("vcm_svt_ecus") instanceof List && !((List<?>) out.get("vcm_svt_ecus")).isEmpty();
            boolean hasEcuSvt = out.get("ecu_svt_ecus") instanceof List && !((List<?>) out.get("ecu_svt_ecus")).isEmpty();
            boolean anySuccess = PsdzSessionManager.isUsableRealVin(vin)
                || out.containsKey("istep_triple")
                || out.containsKey("fa")
                || hasVcmSvt
                || hasEcuSvt
                || hasVpc;
            out.put("ok", anySuccess);
            if (!anySuccess) {
                out.put("error", "All VCM/ECU read requests failed or returned empty data");
            }
        } catch (Exception ex) {
            primaryErr = ex;
        } finally {
            CloseResult closeRes = closeOwnedConnection(conn, true);
            if (primaryErr != null) {
                out = buildOwnedConnectionErrorResponse(out, primaryErr, closeRes);
            } else {
                closeRes.applyTo(out);
            }
        }
        return out;
    }

    static final class CloseResult {
        final boolean attempted;
        final boolean ok;
        final String state;
        final String error;

        CloseResult(boolean attempted, boolean ok, String state, String error) {
            this.attempted = attempted;
            this.ok = ok;
            this.state = state;
            this.error = error;
        }

        void applyTo(Map<String, Object> out) {
            if (out == null || !attempted) {
                return;
            }
            out.put("connection_close_ok", ok);
            out.put("connection_close_state", state);
            if (error != null && !error.isEmpty()) {
                out.put("connection_close_error", error);
            }
        }
    }

    /**
     * Unified close helper for worker-owned PSdZ connections (#05).
     * NEVER closes a borrowed/reused session ({@code owned == false}).
     * Never swallows {@code conn.close()} exceptions: returns structured status so callers
     * preserve the primary operation result/error while surfacing close failure/unknown state.
     */
    static CloseResult closeOwnedConnection(Connection conn, boolean owned) {
        if (!owned) {
            return new CloseResult(false, true, "not_owned", null);
        }
        if (conn == null) {
            return new CloseResult(false, true, "closed", null);
        }
        try {
            conn.close();
            return new CloseResult(true, true, "closed", null);
        } catch (Throwable t) {
            String msg = PsdzPathXmlUtils.compactErrorMessage(t);
            if (msg == null || msg.isBlank()) {
                msg = t.getClass().getSimpleName();
            }
            return new CloseResult(true, false, "unknown", msg);
        }
    }

    static Map<String, Object> buildOwnedConnectionErrorResponse(
            Map<String, Object> baseOut,
            Throwable primaryError,
            CloseResult closeResult) {
        Map<String, Object> out = (baseOut != null) ? baseOut : new LinkedHashMap<>();
        out.put("ok", false);
        if (primaryError instanceof PsdzFaService.VinConflict) {
            out.put("vin_conflict", true);
            out.put("error_code", "ERR_VIN_CONFLICT");
            out.remove("vin");
            out.remove("fa");
            out.remove("fa_xml");
        }
        String msg = primaryError != null
            ? (primaryError.getClass().getSimpleName() + ": " + primaryError.getMessage())
            : "Unknown PSdZ operation error";
        out.put("error", msg);
        if (closeResult != null) {
            closeResult.applyTo(out);
        }
        return out;
    }

    private static final Object LIVE_CHANNEL_LOCK = new Object();
    private static volatile boolean liveChannelActive = false;
    private static volatile String activeReusableSessionId = null;
    private static volatile Connection activeReusableConn = null;
    private static volatile String activeReusableGatewayUri = null;
    private static volatile String activeReusableIface = null;

    static void registerReusableSession(String sessionId, Connection conn, String gatewayUri, String iface) {
        synchronized (LIVE_CHANNEL_LOCK) {
            activeReusableSessionId = sessionId;
            activeReusableConn = conn;
            activeReusableGatewayUri = gatewayUri;
            activeReusableIface = iface;
            liveChannelActive = (conn != null);
        }
    }

    static void clearReusableSession(String sessionId) {
        synchronized (LIVE_CHANNEL_LOCK) {
            if (sessionId == null || sessionId.equals(activeReusableSessionId)) {
                activeReusableSessionId = null;
                activeReusableConn = null;
                activeReusableGatewayUri = null;
                activeReusableIface = null;
                liveChannelActive = false;
            }
        }
    }

    static boolean isSingleChannelActive() {
        return liveChannelActive || activeReusableConn != null;
    }

    static Map<String, Object> handleLiveReadNcds(JsonObject req) throws Exception {
        String outDirPath = PsdzPathXmlUtils.reqString(req, "out_dir");
        boolean useServer = PsdzPathXmlUtils.optBool(req, "use_server", false);
        boolean allowSecondConnection = PsdzPathXmlUtils.optBool(req, "allow_second_connection", false);
        boolean singleChannelOnly = PsdzPathXmlUtils.optBool(req, "single_channel_only", false);
        String requestedSessionId = PsdzPathXmlUtils.optString(req, "session_id");

        outDirPath = PsdzPathXmlUtils.validateSafePath(outDirPath, true);
        File outDir = new File(outDirPath);
        if (outDir.exists()) {
            if (!outDir.isDirectory()) {
                throw new IllegalArgumentException("out_dir exists but is not a directory: " + outDirPath);
            }
        } else if (!outDir.mkdirs()) {
            throw new IllegalArgumentException("Could not create out_dir: " + outDirPath);
        }

        // P1-16: Never silently open a competing second PSdZ connection when Batch Server (use_server)
        // or another single-channel session is already active.
        if (useServer && !allowSecondConnection) {
            Map<String, Object> conflict = new LinkedHashMap<>();
            conflict.put("ok", false);
            conflict.put("read_only", true);
            conflict.put("single_channel_conflict", true);
            conflict.put("single_channel_active", true);
            conflict.put("use_server_active", true);
            conflict.put("session_reused", false);
            conflict.put("connection_opened", false);
            conflict.put("out_dir", outDir.getAbsolutePath());
            conflict.put(
                "error",
                "Refusing to open a competing second PSdZ connection while E-Sys Batch Server session (use_server=true) is active. Read back NCDs within the existing session or disable use_server."
            );
            return conflict;
        }

        Connection reusedConn = null;
        String reusedUri = null;
        String reusedIface = null;
        boolean acquiredNewSlot = false;
        synchronized (LIVE_CHANNEL_LOCK) {
            if (requestedSessionId != null && !requestedSessionId.isBlank()) {
                if (activeReusableConn != null && requestedSessionId.equals(activeReusableSessionId)) {
                    reusedConn = activeReusableConn;
                    reusedUri = activeReusableGatewayUri;
                    reusedIface = activeReusableIface;
                } else if (!allowSecondConnection) {
                    Map<String, Object> conflict = new LinkedHashMap<>();
                    conflict.put("ok", false);
                    conflict.put("read_only", true);
                    conflict.put("single_channel_conflict", true);
                    conflict.put("single_channel_active", liveChannelActive || activeReusableConn != null);
                    conflict.put("session_reused", false);
                    conflict.put("connection_opened", false);
                    conflict.put("out_dir", outDir.getAbsolutePath());
                    conflict.put(
                        "error",
                        "Requested session_id '" + requestedSessionId + "' is not active in PSdZ worker; refusing to open a competing second PSdZ connection."
                    );
                    return conflict;
                }
            }
            if (reusedConn == null) {
                if ((liveChannelActive || activeReusableConn != null) && (singleChannelOnly || !allowSecondConnection)) {
                    Map<String, Object> conflict = new LinkedHashMap<>();
                    conflict.put("ok", false);
                    conflict.put("read_only", true);
                    conflict.put("single_channel_conflict", true);
                    conflict.put("single_channel_active", true);
                    conflict.put("session_reused", false);
                    conflict.put("connection_opened", false);
                    conflict.put("out_dir", outDir.getAbsolutePath());
                    conflict.put(
                        "error",
                        "A single-channel PSdZ connection is already active; refusing to open a competing second connection."
                    );
                    return conflict;
                }
                liveChannelActive = true;
                acquiredNewSlot = true;
            }
        }

        if (reusedConn != null) {
            // Borrowed/reused session: NEVER close reusedConn (#05).
            return readNcdsOnConnection(reusedConn, reusedUri, reusedIface, req, outDir, true);
        }

        Connection conn = null;
        Map<String, Object> out = null;
        Exception primaryErr = null;
        try {
            PsdzSessionManager.LiveConnContext ctx = PsdzSessionManager.openPsdzConnection(req);
            conn = ctx.conn;
            out = readNcdsOnConnection(conn, ctx.gatewayUri, ctx.iface, req, outDir, false);
        } catch (Exception ex) {
            primaryErr = ex;
        } finally {
            CloseResult closeRes = closeOwnedConnection(conn, true);
            boolean closeFailed = closeRes.attempted && !closeRes.ok;
            // NEVER clear liveChannelActive if conn.close() threw an exception (#05).
            if (acquiredNewSlot && !closeFailed) {
                synchronized (LIVE_CHANNEL_LOCK) {
                    liveChannelActive = (activeReusableConn != null);
                }
            }
            if (primaryErr != null) {
                if (conn != null || closeRes.attempted) {
                    out = buildOwnedConnectionErrorResponse(out, primaryErr, closeRes);
                    if (closeFailed) {
                        out.put("single_channel_active", true);
                    }
                }
            } else if (out != null) {
                closeRes.applyTo(out);
                if (closeFailed) {
                    out.put("single_channel_active", true);
                }
            }
        }
        if (primaryErr != null && out == null) {
            throw primaryErr;
        }
        return out;
    }

    static Map<String, Object> readNcdsOnConnection(
            Connection conn,
            String gatewayUri,
            String iface,
            JsonObject req,
            File outDir,
            boolean sessionReused) throws Exception {
        String svtFile = PsdzPathXmlUtils.optString(req, "svt_file");
        Set<String> ecuFilter = PsdzPathXmlUtils.normalizeHexFilterSet(PsdzPathXmlUtils.optStringList(req, "ecu_addrs"));
        com.bmw.psdz.api.ECU ecuSvc = ServiceLocator.locate(com.bmw.psdz.api.ECU.class);
        VCM vcm = ServiceLocator.locate(VCM.class);

        // Verify connected vehicle VIN matches requested VIN symmetrically before saving any live NCDs!
        String requestedVin = PsdzPathXmlUtils.optString(req, "vin");
        String liveVin = PsdzSessionManager.verifyLiveVinMatches(conn, requestedVin, true);

        SVT svt = (svtFile != null && !svtFile.isBlank())
            ? PsdzSvtTalKisService.loadSvtFromFile(svtFile)
            : PsdzSessionManager.fetchLiveSvtWithFallback(conn, ecuSvc, vcm, null);
        if (svt == null) {
            throw new IllegalStateException("Could not obtain SVT from vehicle or svt_file");
        }

        List<Map<String, Object>> savedNcds = new ArrayList<>();
        List<Map<String, Object>> errors = new ArrayList<>();
        Set<String> seenIdentities = new java.util.HashSet<>();
        Set<String> seenNamesLower = new java.util.HashSet<>();
        Set<String> seenPathsLower = new java.util.HashSet<>();

        for (ECU ecu : PsdzSvtTalKisService.getSvtEcuList(svt)) {
            ECUIdentifier ecuId = ecu.getPrimaryKey();
            if (ecuId == null || ecuId.getDiagAddress() == null) continue;
            String daHex = PsdzPathXmlUtils.normalizeEcuHex(ecuId.getDiagAddress().getOffsetAsHex());
            if (!ecuFilter.isEmpty() && !ecuFilter.contains(daHex)) continue;
            String baseVariant = ecuId.getBaseVariant() != null ? ecuId.getBaseVariant() : "UNKNOWN";
            String safeBv = baseVariant.replaceAll("[^A-Za-z0-9_.-]", "_");

            for (SGBMID s : PsdzSvtTalKisService.getEcuSgbms(svt, ecu)) {
                if (s == null || s.getProcessClass() != ProcessClass.PC_CAFD) continue;
                String cafdStr = s.toString();
                String identityKey = daHex.toLowerCase(Locale.ROOT) + "|" + cafdStr.toLowerCase(Locale.ROOT);
                String fileName = String.format("ECU_%02X_%s_%s.ncd",
                    ecuId.getDiagAddress().getOffsetAsInt(), safeBv, s.toFileName("caf"));
                File outFile = new File(outDir, fileName);
                String nameKey = fileName.toLowerCase(Locale.ROOT);
                String pathKey = outFile.getAbsolutePath().replace('\\', '/').toLowerCase(Locale.ROOT);

                if (seenIdentities.contains(identityKey)) {
                    Map<String, Object> err = new LinkedHashMap<>();
                    err.put("diag_addr", daHex);
                    err.put("base_variant", baseVariant);
                    err.put("cafd", cafdStr);
                    err.put("error_code", "ERR_NCD_IDENTITY_DUPLICATE");
                    err.put("error", "Duplicate NCD identity (" + daHex + ", " + cafdStr + "); refusing to overwrite existing backup file '" + fileName + "'");
                    errors.add(err);
                    continue;
                }
                if (seenNamesLower.contains(nameKey) || seenPathsLower.contains(pathKey) || outFile.exists()) {
                    Map<String, Object> err = new LinkedHashMap<>();
                    err.put("diag_addr", daHex);
                    err.put("base_variant", baseVariant);
                    err.put("cafd", cafdStr);
                    err.put("error_code", "ERR_NCD_PATH_COLLISION");
                    err.put("error", "Case-insensitive NCD filename/path collision for '" + fileName + "'; refusing to overwrite existing backup file");
                    errors.add(err);
                    continue;
                }
                try {
                    NCD ncd = ecuSvc.requestNCD(conn, ecuId, s);
                    if (ncd == null) {
                        Map<String, Object> err = new LinkedHashMap<>();
                        err.put("diag_addr", daHex);
                        err.put("base_variant", baseVariant);
                        err.put("cafd", cafdStr);
                        err.put("error", "ecuSvc.requestNCD returned null");
                        errors.add(err);
                        continue;
                    }
                    PsdzNcdBlocks.verifyNcdIdentityForExport(ncd, s, "requestNCD");
                    PsdzCafdInspector.writeNcdToFileExclusive(ncd, outFile.getAbsolutePath());
                    seenIdentities.add(identityKey);
                    seenNamesLower.add(nameKey);
                    seenPathsLower.add(pathKey);

                    Map<String, Object> saved = new LinkedHashMap<>();
                    saved.put("diag_addr", daHex);
                    saved.put("base_variant", baseVariant);
                    saved.put("cafd", cafdStr);
                    saved.put("embedded_caf_id_hex", PsdzPathXmlUtils.bytesToHex(ncd.getCafId()));
                    saved.put("embedded_version_present", ncd.getCafId().length >= 7);
                    saved.put("path", outFile.getAbsolutePath());
                    saved.put("size_bytes", outFile.length());
                    savedNcds.add(saved);
                } catch (Throwable t) {
                    Map<String, Object> err = new LinkedHashMap<>();
                    err.put("diag_addr", daHex);
                    err.put("base_variant", baseVariant);
                    err.put("cafd", cafdStr);
                    err.put("error", t.getClass().getSimpleName() + ": " + t.getMessage());
                    errors.add(err);
                }
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        // ok=true ONLY when at least one NCD was actually saved AND zero errors occurred (partial_ok tracks partial success)
        boolean allOk = !savedNcds.isEmpty() && errors.isEmpty();
        out.put("ok", allOk);
        out.put("partial_ok", !savedNcds.isEmpty() && !errors.isEmpty());
        if (!allOk) {
            out.put("error", savedNcds.isEmpty()
                ? (errors.isEmpty() ? "No matching CAFD/NCD entries found for requested ECU filter" : "Failed to read any NCD from vehicle")
                : ("Partial NCD read: " + savedNcds.size() + " succeeded, " + errors.size() + " failed"));
        }
        out.put("read_only", true);
        out.put("session_reused", sessionReused);
        out.put("connection_opened", !sessionReused);
        out.put("single_channel_active", sessionReused);
        out.put("vin", liveVin);
        out.put("gateway_uri", gatewayUri);
        out.put("interface", iface);
        out.put("out_dir", outDir.getAbsolutePath());
        out.put("count", savedNcds.size());
        out.put("saved_ncds", savedNcds);
        out.put("errors", errors);
        return out;
    }

    /**
     * Adds the VCM backup FA. A backup of another car is a finding, for example after an ECU was replaced, so it is
     * reported under its own VIN instead of ending the whole health read.
     */
    static void putBackupFa(Map<String, Object> vcmBackup, StandardFA backupFa, String reqVin) {
        String faVin = PsdzSessionManager.isUsableRealVin(backupFa.getVIN())
            ? backupFa.getVIN().trim().toUpperCase(Locale.ROOT) : null;
        String backupVin = (String) vcmBackup.get("vin");
        String ownVin = faVin != null ? faVin : backupVin;
        FA fa = PsdzFaService.standardFaToFa(backupFa, ownVin);
        vcmBackup.put("fa", PsdzFaService.summarizeFa(fa, ownVin));
        if (PsdzFaService.vinsConflict(reqVin, faVin) || PsdzFaService.vinsConflict(backupVin, faVin)) {
            vcmBackup.put("fa_vin_mismatch", true);
        }
    }

    /** PSdZ reports a part or a function that this car does not have as an exception. That is not a failed read. */
    static boolean isNotPresent(Throwable t) {
        if (!(t instanceof PSdZResourceException)) return false;
        int id = ((PSdZResourceException) t).getMessageId();
        return id == NO_BATTERY_ECU_WITH_SWITCH || id == ECU_JOBS_TOO_OLD;
    }

    static Map<String, Object> handleLiveEcuHealth(JsonObject req) throws Exception {
        PsdzSessionManager.LiveConnContext ctx = PsdzSessionManager.openPsdzConnection(req);
        Connection conn = ctx.conn;
        Map<String, Object> out = new LinkedHashMap<>();
        Map<String, String> errors = new LinkedHashMap<>();
        Map<String, String> notAvailable = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("read_only", true);
        out.put("gateway_uri", ctx.gatewayUri);
        out.put("interface", ctx.iface);
        Exception primaryErr = null;
        try {
            String reqVin = PsdzPathXmlUtils.optString(req, "vin");
            if (reqVin != null && !reqVin.isBlank()) {
                PsdzSessionManager.verifyLiveVinMatches(conn, reqVin, true);
            }
            TargetSelector activeTs = conn.getTargetSelector();
            if (activeTs != null) {
                out.put("project", activeTs.getProject());
                out.put("vehicle_info", activeTs.getVehicleInfo());
                out.put("baureihenverbund", activeTs.getBaureihenverbund());
            }

            VCM vcm = ServiceLocator.locate(VCM.class);
            com.bmw.psdz.api.ECU ecuSvc = ServiceLocator.locate(com.bmw.psdz.api.ECU.class);
            Programming prog = ServiceLocator.locate(Programming.class);
            MessageLocalizer localizer = PsdzSessionManager.tryLocateLocalizer();

            // Base SVT + ECU identifier list for subsequent health calls
            SVT svtObj = PsdzSessionManager.fetchLiveSvtWithFallback(conn, ecuSvc, vcm, errors);
            List<ECUIdentifier> ecuIds = new ArrayList<>();
            Set<ECUIdentifierCto> ecuIdCtos = new LinkedHashSet<>();
            if (svtObj != null) {
                for (ECU ecu : PsdzSvtTalKisService.getSvtEcuList(svtObj)) {
                    if (ecu.getPrimaryKey() != null) {
                        ECUIdentifier eid = ecu.getPrimaryKey();
                        ecuIds.add(eid);
                        if (eid.getDiagAddress() != null) {
                            ecuIdCtos.add(new ECUIdentifierCto(
                                new DiagAddressCto(eid.getDiagAddress().getOffsetAsInt()),
                                eid.getBaseVariant()
                            ));
                        }
                    }
                }
            }
            out.put("ecu_count", ecuIds.size());

            // 1. ECU Context Info (programming counters, dates, serial numbers, flash cycles)
            try {
                List<Map<String, Object>> ctxList = new ArrayList<>();
                if (!ecuIds.isEmpty()) {
                    List<ECUContextInfo> infos = ecuSvc.requestContextInfoFromVehicle(conn, ecuIds, ECUContextItem.FULL_CONTEXTINFO);
                    if (infos != null) {
                        for (ECUContextInfo ci : infos) {
                            if (ci == null) continue;
                            Map<String, Object> m = new LinkedHashMap<>();
                            ECUIdentifier eid = ci.getECUID();
                            m.put("diag_addr", eid != null && eid.getDiagAddress() != null
                                ? PsdzPathXmlUtils.normalizeEcuHex(eid.getDiagAddress().getOffsetAsHex()) : null);
                            m.put("base_variant", eid != null ? eid.getBaseVariant() : null);
                            m.put("prog_counter", ci.getProgCounter());
                            m.put("performed_flash_cycles", ci.getPerformedFlashCycles());
                            m.put("remaining_flash_cycles", ci.getRemainingFlashCycles());
                            m.put("supplier_id", ci.getSupplierId());
                            m.put("manufacturing_date", PsdzPathXmlUtils.formatDateIso(ci.getManufacturingDate()));
                            m.put("last_programming_date", PsdzPathXmlUtils.formatDateIso(ci.getLastProgrammingDate()));
                            m.put("serial_number_hex", PsdzPathXmlUtils.bytesToHex(ci.getSerialNumber()));
                            m.put("sgbd_id_hex", PsdzPathXmlUtils.bytesToHex(ci.getSGBDID()));
                            m.put("fingerprint_hex", PsdzPathXmlUtils.bytesToHex(ci.getFingerPrint()));
                            ctxList.add(m);
                        }
                    }
                }
                out.put("ecu_context", ctxList);
            } catch (Throwable t) {
                errors.put("ecu_context", t.getClass().getSimpleName() + ": " + t.getMessage());
            }

            // 2. Odometer (GWSZ)
            try {
                GWSZ gwsz = ecuSvc.requestGWSZ(conn);
                if (gwsz != null) {
                    Map<String, Object> odo = new LinkedHashMap<>();
                    odo.put("ram_km", gwsz.getGWSZAbsRAM());
                    odo.put("eeprom_km", gwsz.getGWSZAbsEEPROM());
                    odo.put("offset_km", gwsz.getGWSZOffset());
                    odo.put("kombi_display_km", gwsz.getGWSZKombiDisplay());
                    out.put("odometer", odo);
                } else {
                    errors.put("odometer", "requestGWSZ returned no odometer data");
                }
            } catch (Throwable t) {
                errors.put("odometer", t.getClass().getSimpleName() + ": " + t.getMessage());
            }

            // 3. VCM Status Info (E-Sys 24+/25+/26+; cleanly skipped when absent on E-Sys 23.10)
            try {
                if (PsdzPathXmlUtils.hasMethod(vcm, "requestVCMStatusInfo", Connection.class)) {
                    Object stRes = PsdzPathXmlUtils.invokeMethod(
                        vcm, "requestVCMStatusInfo", new Class<?>[] { Connection.class }, conn
                    );
                    Object stResInner = PsdzPathXmlUtils.invokeOptionalNoArg(stRes, "getResultObject");
                    if (stResInner != null) {
                        List<Map<String, Object>> fails = PsdzSessionManager.formatEcuFailuresRaw(
                            PsdzPathXmlUtils.invokeOptionalNoArg(stResInner, "getFailures"), localizer
                        );
                        if (!fails.isEmpty()) {
                            out.put("vcm_status_failures", fails);
                            errors.put("vcm_status_failures", fails.size() + " ECU failure(s)");
                        }
                        Object st = PsdzPathXmlUtils.invokeOptionalNoArg(stResInner, "getResultObject");
                        if (st != null) {
                            Map<String, Object> vm = formatVcmStatusInfo(st);
                            if (hasMeaningfulVcmStatus(vm)) {
                                out.put("vcm_status", vm);
                            }
                        }
                    }
                }
            } catch (Throwable t) {
                errors.put("vcm_status", t.getClass().getSimpleName() + ": " + t.getMessage());
            }

            // 4. VCM Backup (Backup FA, Backup I-Step Triple, Backup VIN)
            Map<String, Object> vcmBackup = new LinkedHashMap<>();
            try {
                GenericPsdzResult<GenericFailureResponse<String>> bVin = vcm.requestVINFromBackup(conn);
                if (bVin != null && bVin.getResultObject() != null) {
                    List<Map<String, Object>> fails = PsdzSessionManager.formatEcuFailures(bVin.getResultObject().getFailures(), localizer);
                    if (!fails.isEmpty()) {
                        vcmBackup.put("vin_failures", fails);
                        errors.put("vcm_backup_vin_failures", fails.size() + " ECU failure(s)");
                    }
                    String rawBackupVin = bVin.getResultObject().getResultObject();
                    if (PsdzSessionManager.isUsableRealVin(rawBackupVin)) {
                        vcmBackup.put("vin", rawBackupVin.trim().toUpperCase(Locale.ROOT));
                    }
                }
            } catch (Throwable t) {
                errors.put("vcm_backup_vin", t.getClass().getSimpleName() + ": " + t.getMessage());
            }
            if (PsdzFaService.vinsConflict(reqVin, (String) vcmBackup.get("vin"))) {
                vcmBackup.put("vin_mismatch", true);
            }
            try {
                GenericPsdzResult<GenericFailureResponse<IStufenTriple>> bIs = vcm.requestIStufenFromBackup(conn);
                if (bIs != null && bIs.getResultObject() != null) {
                    List<Map<String, Object>> fails = PsdzSessionManager.formatEcuFailures(bIs.getResultObject().getFailures(), localizer);
                    if (!fails.isEmpty()) {
                        vcmBackup.put("istep_failures", fails);
                        errors.put("vcm_backup_istep_failures", fails.size() + " ECU failure(s)");
                    }
                    if (bIs.getResultObject().getResultObject() != null) {
                        IStufenTriple tr = bIs.getResultObject().getResultObject();
                        Map<String, Object> triple = new LinkedHashMap<>();
                        triple.put("shipment", tr.getIStufeShipment());
                        triple.put("last", tr.getIStufeLast());
                        triple.put("current", tr.getIStufeCurrent());
                        vcmBackup.put("istep_triple", triple);
                    }
                }
            } catch (Throwable t) {
                errors.put("vcm_backup_istep", t.getClass().getSimpleName() + ": " + t.getMessage());
            }
            try {
                GenericPsdzResult<GenericFailureResponse<StandardFA>> bFa = vcm.requestFAFromBackup(conn);
                if (bFa != null && bFa.getResultObject() != null) {
                    List<Map<String, Object>> fails = PsdzSessionManager.formatEcuFailures(bFa.getResultObject().getFailures(), localizer);
                    if (!fails.isEmpty()) {
                        vcmBackup.put("fa_failures", fails);
                        errors.put("vcm_backup_fa_failures", fails.size() + " ECU failure(s)");
                    }
                    if (bFa.getResultObject().getResultObject() != null) {
                        putBackupFa(vcmBackup, PsdzFaService.requireCompleteFa(bFa.getResultObject().getResultObject()), reqVin);
                    }
                }
            } catch (Throwable t) {
                errors.put("vcm_backup_fa", t.getClass().getSimpleName() + ": " + t.getMessage());
            }
            try {
                if (PsdzPathXmlUtils.hasMethod(vcm, "requestVCMBStatusInfoFromBackup", Connection.class)) {
                    Object bStRes = PsdzPathXmlUtils.invokeMethod(
                        vcm, "requestVCMBStatusInfoFromBackup", new Class<?>[] { Connection.class }, conn
                    );
                    Object bStInner = PsdzPathXmlUtils.invokeOptionalNoArg(bStRes, "getResultObject");
                    if (bStInner != null) {
                        List<Map<String, Object>> fails = PsdzSessionManager.formatEcuFailuresRaw(
                            PsdzPathXmlUtils.invokeOptionalNoArg(bStInner, "getFailures"), localizer
                        );
                        if (!fails.isEmpty()) {
                            vcmBackup.put("status_failures", fails);
                            errors.put("vcm_backup_status_failures", fails.size() + " ECU failure(s)");
                        }
                        Object bSt = PsdzPathXmlUtils.invokeOptionalNoArg(bStInner, "getResultObject");
                        if (bSt != null) {
                            Map<String, Object> bvm = formatVcmStatusInfo(bSt);
                            if (hasMeaningfulVcmStatus(bvm)) {
                                vcmBackup.put("status", bvm);
                            }
                        }
                    }
                }
            } catch (Throwable t) {
                errors.put("vcm_backup_status", t.getClass().getSimpleName() + ": " + t.getMessage());
            }
            try {
                if (PsdzPathXmlUtils.hasMethod(vcm, "requestVCMVersionsInfoFromBackup", Connection.class)) {
                    Object bVerRes = PsdzPathXmlUtils.invokeMethod(
                        vcm, "requestVCMVersionsInfoFromBackup", new Class<?>[] { Connection.class }, conn
                    );
                    Object bVerInner = PsdzPathXmlUtils.invokeOptionalNoArg(bVerRes, "getResultObject");
                    if (bVerInner != null) {
                        List<Map<String, Object>> fails = PsdzSessionManager.formatEcuFailuresRaw(
                            PsdzPathXmlUtils.invokeOptionalNoArg(bVerInner, "getFailures"), localizer
                        );
                        if (!fails.isEmpty()) {
                            vcmBackup.put("versions_failures", fails);
                            errors.put("vcm_backup_versions_failures", fails.size() + " ECU failure(s)");
                        }
                        Object bVer = PsdzPathXmlUtils.invokeOptionalNoArg(bVerInner, "getResultObject");
                        if (bVer != null) {
                            Map<String, Object> bvm = formatVcmVersionsInfo(bVer);
                            if (hasMeaningfulVcmVersions(bvm)) {
                                vcmBackup.put("versions", bvm);
                            }
                        }
                    }
                }
            } catch (Throwable t) {
                errors.put("vcm_backup_versions", t.getClass().getSimpleName() + ": " + t.getMessage());
            }
            out.put("vcm_backup", vcmBackup);

            // 5. Programming PreConditions
            try {
                List<Map<String, Object>> precondList = new ArrayList<>();
                if (!ecuIds.isEmpty()) {
                    Map<ECUIdentifier, List<ProgrammingPreConditionCto>> preRes = prog.checkProgrammingPreConditions(conn, ecuIds);
                    if (preRes != null) {
                        for (Map.Entry<ECUIdentifier, List<ProgrammingPreConditionCto>> e : preRes.entrySet()) {
                            List<Map<String, Object>> items = new ArrayList<>();
                            if (e.getValue() != null) {
                                for (ProgrammingPreConditionCto pc : e.getValue()) {
                                    if (pc == null) continue;
                                    Map<String, Object> pm = new LinkedHashMap<>();
                                    pm.put("id", pc.getPreConditionId());
                                    pm.put("message", PsdzSessionManager.localizeMessage(localizer, pc.getLocalizableMessageTo()));
                                    items.add(pm);
                                }
                            }
                            if (!items.isEmpty()) {
                                Map<String, Object> er = new LinkedHashMap<>();
                                er.put("diag_addr", e.getKey() != null && e.getKey().getDiagAddress() != null
                                    ? PsdzPathXmlUtils.normalizeEcuHex(e.getKey().getDiagAddress().getOffsetAsHex()) : null);
                                er.put("base_variant", e.getKey() != null ? e.getKey().getBaseVariant() : null);
                                er.put("preconditions", items);
                                precondList.add(er);
                            }
                        }
                    }
                }
                out.put("programming_preconditions", precondList);
            } catch (Throwable t) {
                errors.put("programming_preconditions", t.getClass().getSimpleName() + ": " + t.getMessage());
            }

            // 6. Battery / HAF Switch 1 Status
            try {
                if (svtObj != null) {
                    GenericPsdzResult<BatHafSwitch1StatusCto> batRes = prog.requestBatHafSwitch1Status(conn, svtObj);
                    if (batRes != null && batRes.getResultObject() != null) {
                        BatHafSwitch1StatusCto bs = batRes.getResultObject();
                        List<Map<String, Object>> batFails = PsdzSessionManager.formatEcuFailures(bs.getFailures(), localizer);
                        Map<String, Object> bm = new LinkedHashMap<>();
                        bm.put("status", bs.getBatHafSwitch1Status());
                        bm.put("failures", batFails);
                        out.put("bat_haf_switch1", bm);
                        if (!batFails.isEmpty()) {
                            errors.put("bat_haf_switch1_failures", batFails.size() + " ECU failure(s)");
                        }
                    }
                }
            } catch (Throwable t) {
                (isNotPresent(t) ? notAvailable : errors).put("bat_haf_switch1", t.getClass().getSimpleName() + ": " + t.getMessage());
            }

            // 7. MSM F11 Status
            try {
                MSMResultF11 msm = prog.msm_F11_readStatus(conn);
                if (msm != null) {
                    Map<String, Object> mm = new LinkedHashMap<>();
                    mm.put("msm_version", msm.getMsmVersion() != null ? msm.getMsmVersion().toString() : null);
                    mm.put("certificate_present", msm.isMsmCertificatePresent());
                    mm.put("tsl_state", msm.getMsmTslState() != null ? msm.getMsmTslState().toString() : null);
                    Map<String, Object> propsMap = new LinkedHashMap<>();
                    if (msm.getFsCSMPropertyStatus() != null) {
                        for (Map.Entry<DiagAddress, FsCSMPropertyStatus> e : msm.getFsCSMPropertyStatus().entrySet()) {
                            if (e.getKey() == null || e.getValue() == null) continue;
                            Map<String, Object> pm = new LinkedHashMap<>();
                            pm.put("kk", e.getValue().isKK());
                            pm.put("vk", e.getValue().isVK());
                            propsMap.put(PsdzPathXmlUtils.normalizeEcuHex(e.getKey().getOffsetAsHex()), pm);
                        }
                    }
                    mm.put("csm_property_status", propsMap);
                    out.put("msm_status", mm);
                }
            } catch (Throwable t) {
                errors.put("msm_status", t.getClass().getSimpleName() + ": " + t.getMessage());
            }

            // 8. SecOC State
            try {
                if (svtObj != null && !ecuIdCtos.isEmpty()) {
                    SecurityManagement secMgmt = ServiceLocator.locate(SecurityManagement.class);
                    if (secMgmt != null && PsdzPathXmlUtils.hasMethod(secMgmt, "readSecOcState", Connection.class, SVT.class, Set.class)) {
                        Object secRes = PsdzPathXmlUtils.invokeMethod(
                            secMgmt, "readSecOcState",
                            new Class<?>[] { Connection.class, SVT.class, Set.class },
                            conn, svtObj, ecuIdCtos
                        );
                        Object sr = PsdzPathXmlUtils.invokeOptionalNoArg(secRes, "getResultObject");
                        if (sr != null) {
                            List<Map<String, Object>> secList = new ArrayList<>();
                            Object mapObj = PsdzPathXmlUtils.invokeOptionalNoArg(sr, "getSecOcStateMap");
                            if (mapObj instanceof Map<?, ?>) {
                                for (Map.Entry<?, ?> e : ((Map<?, ?>) mapObj).entrySet()) {
                                    ECUIdentifierCto cid = (e.getKey() instanceof ECUIdentifierCto) ? (ECUIdentifierCto) e.getKey() : null;
                                    Object st = e.getValue();
                                    if (st == null) continue;
                                    Map<String, Object> sm = new LinkedHashMap<>();
                                    sm.put("diag_addr", cid != null && cid.getDiagAddress() != null
                                        ? PsdzPathXmlUtils.normalizeEcuHex(cid.getDiagAddress().getOffsetAsHex()) : null);
                                    sm.put("base_variant", cid != null ? cid.getBaseVariant() : null);
                                    sm.put("secoc_status", PsdzPathXmlUtils.readSecOcStatus(st));
                                    sm.put("lcs_one_status", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(st, "getLcsOneCurrentStatus")));
                                    Object kp = PsdzPathXmlUtils.invokeOptionalNoArg(st, "getKeypackStatus");
                                    sm.put("keypack_status_hex", kp instanceof byte[] ? PsdzPathXmlUtils.bytesToHex((byte[]) kp) : null);
                                    Object kpt = PsdzPathXmlUtils.invokeOptionalNoArg(st, "getKeypackCreationTimeStatus");
                                    sm.put("keypack_creation_time_hex", kpt instanceof byte[] ? PsdzPathXmlUtils.bytesToHex((byte[]) kpt) : null);
                                    Object rs = PsdzPathXmlUtils.invokeOptionalNoArg(st, "getResponseStatus");
                                    sm.put("response_status_hex", rs instanceof byte[] ? PsdzPathXmlUtils.bytesToHex((byte[]) rs) : null);
                                    sm.put("unknown_status", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(st, "getEcuUnknownStatus")));
                                    secList.add(sm);
                                }
                            }
                            List<Map<String, Object>> secFailures = PsdzSessionManager.formatEcuFailuresRaw(
                                PsdzPathXmlUtils.invokeOptionalNoArg(sr, "getFailures"), localizer
                            );
                            Map<String, Object> secOut = new LinkedHashMap<>();
                            secOut.put("ecus", secList);
                            secOut.put("failures", secFailures);
                            out.put("secoc_state", secOut);
                            if (!secFailures.isEmpty() && secList.isEmpty()) {
                                // PSdZ asks every ECU and reports the same failure for an ECU that does not know SecOC.
                                notAvailable.put("secoc_state", "No ECU returned a SecOC state (" + secFailures.size() + " asked)");
                            } else if (!secFailures.isEmpty()) {
                                errors.put("secoc_state_failures", secFailures.size() + " ECU failure(s)");
                            }
                        }
                    } else if (secMgmt != null) {
                        notAvailable.put("secoc_state", "readSecOcState is not supported in installed E-Sys version.");
                    }
                }
            } catch (Throwable t) {
                errors.put("secoc_state", t.getClass().getSimpleName() + ": " + t.getMessage());
            }

            // 9. SWT/FSC Status (structured)
            try {
                SWTAction swt = prog.requestSWTStatus(conn, false);
                if (swt != null) {
                    List<Map<String, Object>> swtEntries = PsdzSecurityService.parseSwtAction(swt);
                    Map<String, Object> swtOut = new LinkedHashMap<>();
                    swtOut.put("ecu_count", swt.getSWTECUs() != null ? swt.getSWTECUs().size() : 0);
                    swtOut.put("entry_count", swtEntries.size());
                    swtOut.put("entries", swtEntries);
                    List<Map<String, Object>> silent = PsdzSecurityService.swtNonResponders(swt);
                    swtOut.put("non_responded_ecus", silent);
                    if (!silent.isEmpty()) errors.put("swt_status_non_responded", silent.size() + " ECU(s) did not answer");
                    out.put("swt_status", swtOut);
                }
            } catch (Throwable t) {
                errors.put("swt_status", t.getClass().getSimpleName() + ": " + t.getMessage());
            }

            boolean hasEcuContext = out.get("ecu_context") instanceof List && !((List<?>) out.get("ecu_context")).isEmpty();
            boolean hasSecocData = false;
            if (out.get("secoc_state") instanceof Map) {
                Object secEcus = ((Map<?, ?>) out.get("secoc_state")).get("ecus");
                hasSecocData = secEcus instanceof List && !((List<?>) secEcus).isEmpty();
            }
            boolean hasBatHafData = false;
            if (out.get("bat_haf_switch1") instanceof Map) {
                hasBatHafData = ((Map<?, ?>) out.get("bat_haf_switch1")).get("status") != null;
            }
            boolean hasSwtData = false;
            if (out.get("swt_status") instanceof Map) {
                Object swtEntriesObj = ((Map<?, ?>) out.get("swt_status")).get("entries");
                hasSwtData = swtEntriesObj instanceof List && !((List<?>) swtEntriesObj).isEmpty();
            }
            boolean hasBackupVin = vcmBackup.get("vin") instanceof String
                && PsdzSessionManager.isUsableRealVin((String) vcmBackup.get("vin"));
            boolean hasBackupStatus = vcmBackup.get("status") instanceof Map
                && hasMeaningfulVcmStatus((Map<?, ?>) vcmBackup.get("status"));
            boolean hasBackupVersions = vcmBackup.get("versions") instanceof Map
                && hasMeaningfulVcmVersions((Map<?, ?>) vcmBackup.get("versions"));
            boolean anyData = hasEcuContext
                || out.containsKey("odometer")
                || out.containsKey("vcm_status")
                || hasBackupVin
                || vcmBackup.containsKey("fa")
                || vcmBackup.containsKey("istep_triple")
                || hasBackupStatus
                || hasBackupVersions
                || out.containsKey("msm_status")
                || hasSecocData
                || hasBatHafData
                || hasSwtData;
            boolean svtOk = svtObj != null && !ecuIds.isEmpty();
            boolean healthOk = svtOk && anyData;
            out.put("svt_ok", svtOk);
            if (!notAvailable.isEmpty()) out.put("sections_not_available", notAvailable);
            out.put("partial_errors", !errors.isEmpty());
            out.put("ok", healthOk);
            if (!healthOk) {
                out.put("error", !svtOk
                    ? "Live ECU health failed to read SVT from ECU or VCM (partial data only)"
                    : "All live ECU health queries failed or returned empty data");
            }
            out.put("errors", errors);
        } catch (Exception ex) {
            primaryErr = ex;
        } finally {
            CloseResult closeRes = closeOwnedConnection(conn, true);
            if (primaryErr != null) {
                out = buildOwnedConnectionErrorResponse(out, primaryErr, closeRes);
            } else {
                closeRes.applyTo(out);
            }
        }
        return out;
    }

    private static final String[] IDR_MANIFEST_NAMES = new String[] {
        "idr_manifest.json",
        "idr_backup_manifest.json",
        "golden_manifest.json",
    };
    private static final Set<String> IDR_MANIFEST_NAMES_LOWER = Set.of(
        "idr_manifest.json",
        "idr_backup_manifest.json",
        "golden_manifest.json"
    );
    private static final int IDR_MAX_SCAN_FILES = 5000;
    private static final int IDR_MAX_XML_SCAN = 2000;

    private static boolean isValidVin17(String raw) {
        if (raw == null) return false;
        String v = raw.trim().toUpperCase(Locale.ROOT);
        return v.matches("^[A-HJ-NPR-Z0-9]{17}$") && !v.matches("^(.)\\1{16}$");
    }

    private static String sha256FileHex(java.nio.file.Path path) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (InputStream in = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) {
                md.update(buf, 0, n);
            }
        }
        return PsdzPathXmlUtils.bytesToHex(md.digest()).toLowerCase(Locale.ROOT);
    }

    private static java.nio.file.Path resolveManifestEntryInsideDir(
        java.nio.file.Path backupDirReal,
        String rawEntry,
        boolean allowSnapshotBasenameFallback
    ) throws Exception {
        if (rawEntry == null || rawEntry.isBlank()
            || rawEntry.indexOf('\0') >= 0 || rawEntry.indexOf('\r') >= 0 || rawEntry.indexOf('\n') >= 0) {
            return null;
        }
        java.nio.file.Path rawP = java.nio.file.Paths.get(rawEntry.trim());
        List<java.nio.file.Path> candidates = new ArrayList<>();
        if (rawP.isAbsolute()) {
            candidates.add(rawP.normalize());
            if (allowSnapshotBasenameFallback && rawP.getFileName() != null) {
                if (rawP.getParent() != null && rawP.getParent().getFileName() != null
                    && "ncds".equalsIgnoreCase(rawP.getParent().getFileName().toString())) {
                    candidates.add(backupDirReal.resolve("ncds").resolve(rawP.getFileName()).normalize());
                }
                candidates.add(backupDirReal.resolve(rawP.getFileName()).normalize());
            }
        } else {
            candidates.add(backupDirReal.resolve(rawP).normalize());
        }
        for (java.nio.file.Path cand : candidates) {
            if (!cand.startsWith(backupDirReal)) {
                continue;
            }
            if (!Files.exists(cand, LinkOption.NOFOLLOW_LINKS)) {
                continue;
            }
            // Verify no intermediate segment is a symlink or redirecting reparse point
            java.nio.file.Path rel = backupDirReal.relativize(cand);
            java.nio.file.Path cur = backupDirReal;
            boolean unsafe = false;
            for (java.nio.file.Path seg : rel) {
                cur = cur.resolve(seg).normalize();
                BasicFileAttributes attrs = Files.readAttributes(cur, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (attrs.isSymbolicLink() || (attrs.isOther() && PsdzPathXmlUtils.isRedirectingReparsePoint(cur, cur, attrs))) {
                    unsafe = true;
                    break;
                }
            }
            if (unsafe) {
                return null;
            }
            BasicFileAttributes leafAttrs = Files.readAttributes(cand, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (!leafAttrs.isRegularFile() || leafAttrs.size() <= 0L) {
                return null;
            }
            return cand;
        }
        return null;
    }

    private static Set<String> extractVinsFromXmlFile(java.nio.file.Path xmlPath) {
        Set<String> vins = new LinkedHashSet<>();
        try {
            String xmlText = PsdzPathXmlUtils.readXmlFileSafely(xmlPath.toAbsolutePath().toString());
            Document doc = PsdzPathXmlUtils.parseXmlSafely(xmlText);
            NodeList all = doc.getElementsByTagName("*");
            for (int i = 0; i < all.getLength(); i++) {
                Node node = all.item(i);
                if (node == null) continue;
                String local = node.getLocalName() != null ? node.getLocalName() : node.getNodeName();
                if (local != null) {
                    int colon = local.indexOf(':');
                    if (colon >= 0) local = local.substring(colon + 1);
                    String llow = local.toLowerCase(Locale.ROOT);
                    if ("vin".equals(llow) || "vinlong".equals(llow) || "vin17".equals(llow)
                        || "vehicleidentificationnumber".equals(llow)) {
                        String txt = node.getTextContent();
                        if (isValidVin17(txt)) {
                            vins.add(txt.trim().toUpperCase(Locale.ROOT));
                        }
                    }
                }
                NamedNodeMap attrs = node.getAttributes();
                if (attrs != null) {
                    for (int j = 0; j < attrs.getLength(); j++) {
                        Node a = attrs.item(j);
                        if (a == null) continue;
                        String an = a.getNodeName();
                        if (an != null) {
                            int colon = an.indexOf(':');
                            if (colon >= 0) an = an.substring(colon + 1);
                            String alow = an.toLowerCase(Locale.ROOT);
                            if ("vin".equals(alow) || "vinlong".equals(alow) || "vin17".equals(alow)
                                || "vehicleidentificationnumber".equals(alow)) {
                                String av = a.getNodeValue();
                                if (isValidVin17(av)) {
                                    vins.add(av.trim().toUpperCase(Locale.ROOT));
                                }
                            }
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
            // Non-FA/SVT XML or unparseable XML — handled fail-closed by manifest requirement
        }
        return vins;
    }

    static void validateIdrDirForRestore(java.nio.file.Path backupDirReal, String verifiedLiveVin, String backupDirStr) throws Exception {
        String boundDirVin = null;
        for (String manName : IDR_MANIFEST_NAMES) {
            java.nio.file.Path mfPath = backupDirReal.resolve(manName);
            if (!Files.exists(mfPath, LinkOption.NOFOLLOW_LINKS)) {
                continue;
            }
            BasicFileAttributes mattrs = Files.readAttributes(mfPath, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            java.nio.file.Path expectedMfReal = backupDirReal.resolve(manName).normalize();
            if (mattrs.isSymbolicLink() || mattrs.isDirectory()
                || (mattrs.isOther() && PsdzPathXmlUtils.isRedirectingReparsePoint(mfPath, expectedMfReal, mattrs))) {
                throw new SecurityException("Refusing symlink/non-regular IDR manifest file: " + manName);
            }
            if (mattrs.size() > 1024L * 1024L) {
                throw new SecurityException("IDR manifest file exceeds 1 MiB safety limit: " + manName);
            }
            byte[] rawBytes;
            try (InputStream in = Files.newInputStream(mfPath, LinkOption.NOFOLLOW_LINKS)) {
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int total = 0;
                int maxBytes = 1024 * 1024;
                int n;
                while ((n = in.read(buf, 0, Math.min(buf.length, (maxBytes + 1) - total))) != -1) {
                    total += n;
                    if (total > maxBytes) {
                        throw new SecurityException("IDR manifest file exceeds 1 MiB safety limit: " + manName);
                    }
                    baos.write(buf, 0, n);
                }
                rawBytes = baos.toByteArray();
            }
            String txt = new String(rawBytes, StandardCharsets.UTF_8);
            JsonElement mel = PsdzPathXmlUtils.parseJsonCompat(txt);
            if (mel == null || !mel.isJsonObject()) {
                throw new SecurityException("IDR manifest '" + manName + "' must be a JSON object.");
            }
            JsonObject mo = mel.getAsJsonObject();
            if (mo == null || !mo.has("vin") || mo.get("vin").isJsonNull()
                || !mo.get("vin").isJsonPrimitive() || !mo.get("vin").getAsJsonPrimitive().isString()) {
                throw new SecurityException("IDR manifest '" + manName + "' has missing or malformed 'vin' field.");
            }
            String mv = mo.get("vin").getAsString().trim().toUpperCase(Locale.ROOT);
            if (!isValidVin17(mv)) {
                throw new SecurityException("IDR manifest '" + manName + "' contains invalid 17-char VIN '" + mv + "'.");
            }
            if (!mv.equals(verifiedLiveVin)) {
                throw new SecurityException(
                    "IDR backup manifest VIN '" + mv + "' does NOT match live vehicle VIN '" + verifiedLiveVin + "' (refusing cross-VIN restore_live)"
                );
            }
            if (mo.has("ok") && mo.get("ok").isJsonPrimitive() && mo.get("ok").getAsJsonPrimitive().isBoolean()
                && !mo.get("ok").getAsBoolean()) {
                throw new SecurityException("IDR manifest '" + manName + "' is marked ok=false.");
            }
            if (mo.has("status") && !mo.get("status").isJsonNull()) {
                if (!mo.get("status").isJsonPrimitive() || !mo.get("status").getAsJsonPrimitive().isString()) {
                    throw new SecurityException("IDR manifest '" + manName + "' has malformed 'status' field.");
                }
                String st = mo.get("status").getAsString().trim().toLowerCase(Locale.ROOT);
                if (!"completed".equals(st)) {
                    throw new SecurityException(
                        "IDR manifest '" + manName + "' has status='" + st + "' (requires 'completed' with actual backup data files; TAL-planned directories cannot be restored)."
                    );
                }
            }
            boolean isGolden = "golden_manifest.json".equalsIgnoreCase(manName);
            Map<String, String> filesDictMap = new LinkedHashMap<>();
            if (mo.has("files")) {
                JsonElement fe = mo.get("files");
                if (fe != null && fe.isJsonArray()) {
                    JsonArray arr = fe.getAsJsonArray();
                    if (arr.size() == 0) {
                        throw new SecurityException("IDR manifest '" + manName + "' records 0 backup files.");
                    }
                    for (JsonElement item : arr) {
                        if (item == null || !item.isJsonPrimitive() || !item.getAsJsonPrimitive().isString()) {
                            throw new SecurityException("IDR manifest '" + manName + "' contains invalid file entry.");
                        }
                        java.nio.file.Path resolved = resolveManifestEntryInsideDir(backupDirReal, item.getAsString(), false);
                        if (resolved == null) {
                            throw new SecurityException("IDR manifest '" + manName + "' references missing or empty backup file '" + item.getAsString() + "'.");
                        }
                    }
                } else if (fe != null && fe.isJsonObject()) {
                    JsonObject fo = fe.getAsJsonObject();
                    if (fo.size() == 0) {
                        throw new SecurityException("IDR manifest '" + manName + "' records 0 backup files.");
                    }
                    for (Map.Entry<String, JsonElement> e : fo.entrySet()) {
                        if (e.getValue() == null || !e.getValue().isJsonPrimitive() || !e.getValue().getAsJsonPrimitive().isString()) {
                            continue;
                        }
                        String rawVal = e.getValue().getAsString();
                        filesDictMap.put(e.getKey(), rawVal);
                        java.nio.file.Path resolved = resolveManifestEntryInsideDir(backupDirReal, rawVal, isGolden);
                        if (resolved == null) {
                            throw new SecurityException("IDR manifest '" + manName + "' references missing or empty backup file '" + e.getKey() + "'.");
                        }
                    }
                } else {
                    throw new SecurityException("IDR manifest '" + manName + "' has malformed 'files' field.");
                }
            }
            if (mo.has("sha256")) {
                JsonElement se = mo.get("sha256");
                if (se == null || !se.isJsonObject() || se.getAsJsonObject().size() == 0) {
                    throw new SecurityException("IDR manifest '" + manName + "' has empty or malformed 'sha256' map.");
                }
                for (Map.Entry<String, JsonElement> e : se.getAsJsonObject().entrySet()) {
                    if (e.getValue() == null || !e.getValue().isJsonPrimitive() || !e.getValue().getAsJsonPrimitive().isString()) {
                        throw new SecurityException("IDR manifest '" + manName + "' has invalid SHA-256 entry for '" + e.getKey() + "'.");
                    }
                    String expSha = e.getValue().getAsString().trim().toLowerCase(Locale.ROOT);
                    if (!expSha.matches("^[0-9a-f]{64}$")) {
                        throw new SecurityException("IDR manifest '" + manName + "' has malformed SHA-256 digest for '" + e.getKey() + "'.");
                    }
                    String refPath = filesDictMap.getOrDefault(e.getKey(), e.getKey());
                    java.nio.file.Path resolved = resolveManifestEntryInsideDir(backupDirReal, refPath, isGolden);
                    if (resolved == null) {
                        throw new SecurityException("IDR manifest '" + manName + "' SHA-256 target '" + e.getKey() + "' is missing or empty.");
                    }
                    String actualSha = sha256FileHex(resolved);
                    if (!actualSha.equals(expSha)) {
                        throw new SecurityException("IDR manifest '" + manName + "' SHA-256 mismatch for '" + e.getKey() + "'.");
                    }
                }
            }
            boundDirVin = mv;
        }

        // Walk backup directory (NOFOLLOW_LINKS): reject symlinks, reject conflicting/foreign VINs in XML files, and require non-empty data files!
        final int[] dataFiles = new int[] { 0 };
        final int[] xmlCount = new int[] { 0 };
        final int[] nonManifestDataFiles = new int[] { 0 };
        final List<String> foreignXmlVins = new ArrayList<>();
        Files.walkFileTree(backupDirReal, new SimpleFileVisitor<java.nio.file.Path>() {
            @Override
            public FileVisitResult preVisitDirectory(java.nio.file.Path dir, BasicFileAttributes attrs) throws IOException {
                if (!dir.equals(backupDirReal)) {
                    if (attrs.isSymbolicLink() || (attrs.isOther() && PsdzPathXmlUtils.isRedirectingReparsePoint(dir, dir, attrs))) {
                        throw new SecurityException("Refusing symlink/junction inside IDR backup directory: " + dir);
                    }
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(java.nio.file.Path file, BasicFileAttributes attrs) throws IOException {
                if (attrs.isSymbolicLink() || (attrs.isOther() && PsdzPathXmlUtils.isRedirectingReparsePoint(file, file, attrs))) {
                    throw new SecurityException("Refusing symlink/non-regular file inside IDR backup directory: " + file);
                }
                String fn = file.getFileName() != null ? file.getFileName().toString() : "";
                // Same definition of a data file as Python's _walk_idr_backup_dir: a set it accepted at backup must pass here.
                if (backupDirReal.equals(file.getParent()) && IDR_MANIFEST_NAMES_LOWER.contains(fn.toLowerCase(Locale.ROOT))) {
                    return FileVisitResult.CONTINUE;
                }
                dataFiles[0]++;
                if (dataFiles[0] > IDR_MAX_SCAN_FILES) {
                    throw new SecurityException("IDR backup directory '" + backupDirStr + "' contains >" + IDR_MAX_SCAN_FILES + " data files; refusing unverified directory.");
                }
                if (attrs.isRegularFile() && attrs.size() > 0L) {
                    nonManifestDataFiles[0]++;
                }
                if (fn.toLowerCase(Locale.ROOT).endsWith(".xml")) {
                    xmlCount[0]++;
                    if (xmlCount[0] > IDR_MAX_XML_SCAN) {
                        throw new SecurityException("IDR backup directory '" + backupDirStr + "' contains >" + IDR_MAX_XML_SCAN + " XML files; refusing unverified directory.");
                    }
                    for (String xv : extractVinsFromXmlFile(file)) {
                        if (!xv.equals(verifiedLiveVin) && !foreignXmlVins.contains(xv)) {
                            foreignXmlVins.add(xv);
                        }
                    }
                }
                return FileVisitResult.CONTINUE;
            }
        });

        if (!foreignXmlVins.isEmpty()) {
            throw new SecurityException(
                "IDR backup directory '" + backupDirStr + "' contains XML bound to foreign VIN(s) " + foreignXmlVins + " != live vehicle VIN '" + verifiedLiveVin + "'"
            );
        }
        if (boundDirVin == null) {
            throw new SecurityException(
                "IDR backup directory '" + backupDirStr + "' lacks a valid manifest (idr_manifest.json / idr_backup_manifest.json / golden_manifest.json) matching '" + verifiedLiveVin + "'"
            );
        }
        if (nonManifestDataFiles[0] <= 0) {
            throw new SecurityException(
                "IDR backup directory '" + backupDirStr + "' contains no non-empty backup data files; refusing restore_live."
            );
        }
    }

    @SuppressWarnings("deprecation")
    static Map<String, Object> handleIdrTal(JsonObject req) throws Exception {
        String mode = PsdzPathXmlUtils.optString(req, "mode");
        if (mode == null || mode.isBlank()) mode = "restore_offline";
        String m = mode.trim().toLowerCase(Locale.ROOT);
        if (!"restore_offline".equals(m) && !"backup_live".equals(m) && !"restore_live".equals(m)) {
            throw new IllegalArgumentException("Unknown idr_tal mode '" + mode + "'. Valid: restore_offline, backup_live, restore_live");
        }

        String talFile = PsdzPathXmlUtils.reqString(req, "tal_file");
        String backupDirStr = PsdzPathXmlUtils.validateSafePath(PsdzPathXmlUtils.reqString(req, "backup_dir"), true);
        PsdzPathXmlUtils.validateSafePath(talFile, false);
        PsdzPathXmlUtils.assertPathUnderAllowedWriteRoots(backupDirStr, true);
        File backupDir = new File(backupDirStr);
        boolean isRestoreMode = "restore_offline".equals(m) || "restore_live".equals(m);
        if (isRestoreMode) {
            if (!backupDir.exists() || !backupDir.isDirectory()) {
                throw new IllegalArgumentException("IDR restore backup_dir does not exist or is not a directory: " + backupDirStr);
            }
        } else if (backupDir.exists()) {
            if (!backupDir.isDirectory()) {
                throw new IllegalArgumentException("backup_dir exists but is not a directory: " + backupDirStr);
            }
        } else if (!backupDir.mkdirs()) {
            throw new IllegalArgumentException("Could not create backup_dir: " + backupDirStr);
        }

        TAL baseTal = PsdzSvtTalKisService.loadTalFromFile(talFile);
        TALFilter filter = PsdzSvtTalKisService.buildTalFilter(req);
        Idr idr = ServiceLocator.locate(Idr.class);

        TAL outTal = null;
        String verifiedVinOut = null;
        CloseResult liveCloseRes = null;
        if ("restore_offline".equals(m)) {
            outTal = idr.generateIDRestoreTAL(backupDir, baseTal, filter);
        } else {
            PsdzSessionManager.LiveConnContext ctx = PsdzSessionManager.openPsdzConnection(req);
            Connection conn = ctx.conn;
            Exception primaryErr = null;
            try {
                String verifiedLiveVin = PsdzSessionManager.verifyLiveVinMatches(conn, PsdzPathXmlUtils.optString(req, "vin"), true);
                if (verifiedLiveVin == null || !StandardFA.isValidVin(verifiedLiveVin) || verifiedLiveVin.matches("^(.)\\1{16}$")) {
                    throw new SecurityException("Live IDR operation '" + m + "' requires a verified valid 17-char vehicle VIN (got '" + verifiedLiveVin + "').");
                }
                verifiedVinOut = verifiedLiveVin;
                // Reject foreign BMW Group VINs anywhere in path components (all BMW Group WMI prefixes, not only 'W'!)
                String normPath = backupDir.getCanonicalPath().toUpperCase(Locale.ROOT);
                java.util.regex.Matcher vm = java.util.regex.Pattern.compile(
                    "(?<![A-Z0-9])(?:WBA|WBS|WBY|WBX|WMW|WB1|WB3|WB4|5UX|5YM|5UM|3MW|4US|LBV|SCA|SLA|MMF)[A-HJ-NPR-Z0-9]{14}(?![A-Z0-9])"
                ).matcher(normPath);
                while (vm.find()) {
                    String tok = vm.group();
                    if (!tok.equals(verifiedLiveVin)) {
                        throw new SecurityException(
                            "IDR backup directory path contains foreign BMW VIN '" + tok + "' != live vehicle VIN '" + verifiedLiveVin + "'"
                        );
                    }
                }
                java.nio.file.Path backupDirReal = backupDir.toPath().toRealPath();
                if ("restore_live".equals(m)) {
                    validateIdrDirForRestore(backupDirReal, verifiedLiveVin, backupDirStr);
                } else if ("backup_live".equals(m)) {
                    // Prevent overwriting or re-attributing any existing IDR backup or manifest!
                    String[] existingEntries = backupDir.list();
                    if (existingEntries == null || existingEntries.length > 0) {
                        throw new SecurityException(
                            "Refusing backup_live into non-empty directory '" + backupDirStr + "' (use a fresh empty directory reserved for this plan)."
                        );
                    }
                }
                outTal = "backup_live".equals(m)
                    ? idr.generateIDBackupTAL(conn, backupDir, baseTal, filter)
                    : idr.generateIDRestoreTAL(conn, backupDir, baseTal, filter);
            } catch (Exception ex) {
                primaryErr = ex;
            } finally {
                liveCloseRes = closeOwnedConnection(conn, true);
            }
            if (primaryErr != null) {
                Map<String, Object> errOut = new LinkedHashMap<>();
                errOut.put("mode", m);
                errOut.put("backup_dir", backupDir.getAbsolutePath());
                if (verifiedVinOut != null) errOut.put("verified_vin", verifiedVinOut);
                return buildOwnedConnectionErrorResponse(errOut, primaryErr, liveCloseRes);
            }
        }

        try {
            if (outTal == null) {
                throw new IllegalStateException("PSdZ Idr returned null TAL for mode=" + m);
            }
            String xml = outTal.getAsXML();
            if (xml == null || xml.isBlank()) {
                throw new IllegalStateException("PSdZ Idr produced TAL with null/empty XML for mode=" + m);
            }
            // NOTE: Python (single atomic manifest owner) publishes idr_manifest.json with exact status ('tal_planned' vs 'completed') and SHA-256 file inventory.
            String outTalFile = PsdzPathXmlUtils.optString(req, "out_tal_file");
            if (outTalFile != null && !outTalFile.isBlank()) {
                PsdzPathXmlUtils.writeStringAtomically(new File(outTalFile), xml);
            }

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true);
            out.put("mode", m);
            out.put("backup_dir", backupDir.getAbsolutePath());
            if (verifiedVinOut != null) out.put("verified_vin", verifiedVinOut);
            if (outTalFile != null && !outTalFile.isBlank()) out.put("out_tal_file", outTalFile);
            out.putAll(PsdzSvtTalKisService.inspectTalObject(outTal));
            if (PsdzPathXmlUtils.optBool(req, "include_xml", false) && xml != null) {
                out.put("tal_xml", xml);
            }
            if (liveCloseRes != null) {
                liveCloseRes.applyTo(out);
            }
            return out;
        } catch (Exception ex) {
            if (liveCloseRes != null) {
                Map<String, Object> errOut = new LinkedHashMap<>();
                errOut.put("mode", m);
                errOut.put("backup_dir", backupDir.getAbsolutePath());
                if (verifiedVinOut != null) errOut.put("verified_vin", verifiedVinOut);
                return buildOwnedConnectionErrorResponse(errOut, ex, liveCloseRes);
            }
            throw ex;
        }
    }
}
