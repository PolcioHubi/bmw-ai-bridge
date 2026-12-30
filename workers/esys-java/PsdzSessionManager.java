import com.bmw.psdz.api.Configuration;
import com.bmw.psdz.api.Connection;
import com.bmw.psdz.api.ConnectionFactory;
import com.bmw.psdz.api.Connections;
import com.bmw.psdz.api.Logic;
import com.bmw.psdz.api.MessageLocalizer;
import com.bmw.psdz.api.SecureCoding;
import com.bmw.psdz.api.Service;
import com.bmw.psdz.api.ServiceLocator;
import com.bmw.psdz.api.VCM;
import com.bmw.psdz.api.VehicleId;
import com.bmw.psdz.api.data.ProcessClass;
import com.bmw.psdz.api.data.SGBMID;
import com.bmw.psdz.api.data.SVT;
import com.bmw.psdz.api.data.StandardFA;
import com.bmw.psdz.api.data.StandardSVT;
import com.bmw.psdz.api.data.TargetSelector;
import com.bmw.psdz.api.data.VIN;
import com.bmw.psdz.api.data.VersionInfo;
import com.bmw.psdz.api.data.certificate.EcuFailureResponseCto;
import com.bmw.psdz.api.data.certificate.GenericFailureResponse;
import com.bmw.psdz.api.data.ecu.ECU;
import com.bmw.psdz.api.data.to.GenericPsdzResult;
import com.bmw.psdz.api.data.to.ProcessClassCto;
import com.bmw.psdz.api.data.to.SGBMIDCto;
import com.bmw.psdz.api.data.to.ecu.ECUIdentifierCto;
import com.bmw.psdz.api.data.versions.SVTVersion;
import com.bmw.psdz.api.localization.LocalizableMessageTo;
import com.google.gson.JsonObject;
import java.io.File;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;

/**
 * PSdZ {@code Configuration} / {@code ServiceLocator} initialization and teardown,
 * ENET/DoIP/ICOM vehicle discovery, live connection setup with Auth Service 0x29 / gateway
 * unlock controls, symmetric 17-character VIN verification, and target selector resolution.
 */
final class PsdzSessionManager {
    private PsdzSessionManager() {}

    static Configuration cfg;

    static Logic logic;

    static ConnectionFactory connFactory;

    static SecureCoding secureCoding;

    static SVT fetchLiveSvtWithFallback(
            Connection conn,
            com.bmw.psdz.api.ECU ecuSvc,
            VCM vcm,
            Map<String, String> errors) {
        SVT svtObj = null;
        try {
            com.bmw.psdz.api.ECU effEcu = ecuSvc != null ? ecuSvc : ServiceLocator.locate(com.bmw.psdz.api.ECU.class);
            StandardSVT stdSvt = effEcu.requestSVT(conn);
            if (stdSvt != null) svtObj = new SVT(stdSvt);
        } catch (Throwable t) {
            if (errors != null) errors.put("svt_ecu", PsdzPathXmlUtils.compactErrorMessage(t));
        }
        if (svtObj == null || PsdzSvtTalKisService.getSvtEcuList(svtObj).isEmpty()) {
            try {
                VCM effVcm = vcm != null ? vcm : ServiceLocator.locate(VCM.class);
                GenericPsdzResult<GenericFailureResponse<StandardSVT>> vcmSvt = effVcm.requestSVT(conn, SVTVersion.SVT_IST);
                if (vcmSvt != null && vcmSvt.getResultObject() != null) {
                    StandardSVT vcmStd = vcmSvt.getResultObject().getResultObject();
                    if (vcmStd != null) {
                        SVT vcmCandidate = new SVT(vcmStd);
                        if (svtObj == null || !PsdzSvtTalKisService.getSvtEcuList(vcmCandidate).isEmpty()) {
                            svtObj = vcmCandidate;
                        }
                    }
                    if ((svtObj == null || PsdzSvtTalKisService.getSvtEcuList(svtObj).isEmpty()) && errors != null) {
                        List<Map<String, Object>> fails = formatEcuFailures(vcmSvt.getResultObject().getFailures(), tryLocateLocalizer());
                        if (!fails.isEmpty()) {
                            errors.put("svt_vcm", PsdzPathXmlUtils.GSON.toJson(fails));
                        }
                    }
                }
            } catch (Throwable t) {
                if (errors != null) errors.put("svt_vcm", PsdzPathXmlUtils.compactErrorMessage(t));
            }
        }
        return svtObj;
    }

    private static boolean vinsMatchSymmetrically(String a, String b) {
        if (a == null || b == null) return false;
        String va = a.trim().toUpperCase(Locale.ROOT);
        String vb = b.trim().toUpperCase(Locale.ROOT);
        // Require full 17-char exact VIN match (never treat a 7-char serial suffix as identifying the same vehicle!)
        return va.length() == 17 && vb.length() == 17 && va.equals(vb);
    }

    static boolean isUsableRealVin(String raw) {
        if (raw == null || raw.isBlank()) return false;
        String clean = raw.trim().toUpperCase(Locale.ROOT);
        return StandardFA.isValidVin(clean)
            && clean.matches("^[A-HJ-NPR-Z0-9]{17}$")
            && !clean.matches("^(.)\\1{16}$");
    }

    static String verifyLiveVinMatches(Connection conn, String requestedVin, boolean requireVinIfRequested) throws Exception {
        VCM vcm = ServiceLocator.locate(VCM.class);
        MessageLocalizer localizer = tryLocateLocalizer();
        String liveVin = null;
        List<String> vinErrs = new ArrayList<>();
        try {
            GenericPsdzResult<GenericFailureResponse<String>> vinRes = vcm.requestVINFromMaster(conn);
            if (vinRes != null && vinRes.getResultObject() != null) {
                String raw = vinRes.getResultObject().getResultObject();
                if (raw != null && !raw.isBlank()) {
                    String cand = raw.trim().toUpperCase(Locale.ROOT);
                    if (isUsableRealVin(cand)) {
                        liveVin = cand;
                    } else {
                        vinErrs.add("vcm_vin: invalid placeholder/corrupt VIN '" + cand + "'");
                    }
                } else {
                    List<Map<String, Object>> fails = formatEcuFailures(vinRes.getResultObject().getFailures(), localizer);
                    if (!fails.isEmpty()) {
                        vinErrs.add("vcm_vin: " + PsdzPathXmlUtils.GSON.toJson(fails));
                    }
                }
            }
        } catch (Throwable t) {
            vinErrs.add("vcm_vin: " + PsdzPathXmlUtils.compactErrorMessage(t));
        }
        if (!isUsableRealVin(liveVin)) {
            try {
                GenericPsdzResult<GenericFailureResponse<StandardFA>> faRes = vcm.requestFA(conn);
                if (faRes != null && faRes.getResultObject() != null) {
                    StandardFA faObj = faRes.getResultObject().getResultObject();
                    if (faObj != null) {
                        PsdzFaService.requireCompleteFa(faObj);
                        String faVin = faObj.getVIN();
                        if (faVin != null && !faVin.isBlank()) {
                            String candFa = faVin.trim().toUpperCase(Locale.ROOT);
                            if (isUsableRealVin(candFa)) {
                                liveVin = candFa;
                            } else {
                                vinErrs.add("vcm_fa: invalid placeholder/corrupt VIN '" + candFa + "'");
                            }
                        }
                    } else {
                        List<Map<String, Object>> fails = formatEcuFailures(faRes.getResultObject().getFailures(), localizer);
                        if (!fails.isEmpty()) {
                            vinErrs.add("vcm_fa: " + PsdzPathXmlUtils.GSON.toJson(fails));
                        }
                    }
                }
            } catch (Throwable t) {
                vinErrs.add("vcm_fa: " + PsdzPathXmlUtils.compactErrorMessage(t));
            }
        }
        if (requestedVin != null && !requestedVin.isBlank()) {
            String want = requestedVin.trim().toUpperCase(Locale.ROOT);
            if (liveVin == null || liveVin.isBlank()) {
                if (requireVinIfRequested) {
                    String detail = !vinErrs.isEmpty() ? (" (" + String.join("; ", vinErrs) + ")") : "";
                    throw new IllegalStateException("Could not verify live vehicle VIN from VCM master for requested VIN '" + want + "'" + detail + ".");
                }
                return liveVin;
            }
            if (!vinsMatchSymmetrically(liveVin, want)) {
                throw new IllegalArgumentException("Connected vehicle VIN '" + liveVin + "' does NOT match requested VIN '" + want + "' — refusing operation.");
            }
        }
        return liveVin;
    }

    static void initPsdz(
        String psdzRoot,
        String dealerId,
        String plantId,
        String testerSerial,
        String testerUsageCode,
        String programmingUseCase
    ) throws Exception {
        // Validate CLI identity arguments BEFORE initializing PSdZ services
        if (dealerId != null && !dealerId.isBlank() && !dealerId.trim().matches("^[0-9]{1,6}$")) {
            throw new IllegalArgumentException("Invalid --dealer-id: " + dealerId);
        }
        if (plantId != null && !plantId.isBlank() && !plantId.trim().toUpperCase(Locale.ROOT).matches("^[A-Z0-9]{1,6}$")) {
            throw new IllegalArgumentException("Invalid --plant-id: " + plantId);
        }
        if (testerSerial != null && !testerSerial.isBlank() && !testerSerial.trim().matches("^[0-9]{1,10}$")) {
            throw new IllegalArgumentException("Invalid --tester-serial: " + testerSerial);
        }
        if (testerUsageCode != null && !testerUsageCode.isBlank() && !testerUsageCode.trim().toUpperCase(Locale.ROOT).matches("^[A-Z]$")) {
            throw new IllegalArgumentException("Invalid --tester-usage-code: " + testerUsageCode);
        }
        if (programmingUseCase != null && !programmingUseCase.isBlank()) {
            String v = programmingUseCase.trim().toUpperCase(Locale.ROOT);
            if (!v.equals("DEVELOPMENT") && !v.equals("SERVICE") && !v.equals("PLANT") && !v.equals("AFTERMARKET")) {
                throw new IllegalArgumentException("Invalid --programming-use-case: " + v);
            }
        }

        cfg = ServiceLocator.locate(Configuration.class);
        cfg.setCallerApplication("bmw-ai-bridge-esys");
        if (psdzRoot != null && !psdzRoot.isBlank()) {
            File rootDir = new File(psdzRoot).getAbsoluteFile();
            if (rootDir.getName().equalsIgnoreCase("psdzdata") && new File(rootDir, "mapping").isDirectory()) {
                rootDir = rootDir.getParentFile();
            }
            if (rootDir == null || !rootDir.exists() || !rootDir.isDirectory()) {
                throw new IllegalArgumentException("PSdZ root directory does not exist: " + psdzRoot);
            }
            cfg.setRootDirectory(rootDir);
        }
        // Only apply PSdZ identity properties when explicitly provided by validated configuration
        boolean hasIdentityOverrides =
            (dealerId != null && !dealerId.isBlank())
            || (plantId != null && !plantId.isBlank())
            || (testerSerial != null && !testerSerial.isBlank())
            || (testerUsageCode != null && !testerUsageCode.isBlank())
            || (programmingUseCase != null && !programmingUseCase.isBlank());
        if (hasIdentityOverrides) {
            Properties props = cfg.getPSdZProperties();
            if (props == null) props = new Properties();
            if (dealerId != null && !dealerId.isBlank()) props.setProperty("DealerID", dealerId.trim());
            if (plantId != null && !plantId.isBlank()) props.setProperty("PlantID", plantId.trim().toUpperCase(Locale.ROOT));
            if (testerSerial != null && !testerSerial.isBlank()) props.setProperty("ProgrammierGeraeteSeriennummer", testerSerial.trim());
            if (testerUsageCode != null && !testerUsageCode.isBlank()) props.setProperty("Testereinsatzkennung", testerUsageCode.trim().toUpperCase(Locale.ROOT));
            if (programmingUseCase != null && !programmingUseCase.isBlank()) props.setProperty("ProgrammingSequenceUseCase", programmingUseCase.trim().toUpperCase(Locale.ROOT));
            cfg.setPSdZProperties(props);
        }
        logic = ServiceLocator.locate(Logic.class);
        connFactory = ServiceLocator.locate(ConnectionFactory.class);
        try {
            secureCoding = ServiceLocator.locate(SecureCoding.class);
        } catch (Throwable t) {
            System.err.println("PsdzBridge warn locate SecureCoding: " + t.getMessage());
        }
    }

    static Map<String, Object> handleInfo() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        VersionInfo vi = cfg.getVersion();
        out.put("psdz_version", vi != null ? vi.requestPSdZVersion() : null);
        out.put("psdz_api_version", vi != null ? vi.requestPSdZApiVersion() : null);
        out.put("mcd_version", vi != null ? vi.requestMCDVersion() : null);
        out.put("root_dir_set", cfg.isRootDirectorySet());
        out.put("root_dir", cfg.getRootDirectory() != null ? cfg.getRootDirectory().getAbsolutePath() : null);
        out.put("secure_coding_available", secureCoding != null);
        if (cfg.isRootDirectorySet()) {
            String[] ms = cfg.requestMainseries();
            out.put("mainseries_count", ms != null ? ms.length : 0);
            Set<SGBMID> cafds = cfg.requestSWEsForProcessClass(ProcessClass.PC_CAFD);
            out.put("cafd_count", cafds != null ? cafds.size() : 0);
            TargetSelector[] targets = connFactory != null ? connFactory.getTargetSelectors() : null;
            out.put("target_selector_count", targets != null ? targets.length : 0);
        }
        return out;
    }

    static Map<String, Object> handleListTargets() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        List<Map<String, Object>> list = new ArrayList<>();
        TargetSelector[] selectors = connFactory != null ? connFactory.getTargetSelectors() : null;
        if (selectors != null) {
            for (TargetSelector ts : selectors) {
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("project", ts.getProject());
                item.put("vehicle_info", ts.getVehicleInfo());
                item.put("baureihenverbund", ts.getBaureihenverbund());
                item.put("direct", ts.isDirect());
                list.add(item);
            }
        }
        out.put("count", list.size());
        out.put("targets", list);
        return out;
    }

    static SGBMID resolveSgbmId(String target) {
        String name = new File(target).getName().trim();
        String lower = name.toLowerCase(Locale.ROOT);
        if (lower.matches("^.+\\.[a-z0-9]{2,6}\\.[0-9]{3}_[0-9]{3}_[0-9]{3}$")
            || lower.contains(".caf.") || lower.contains(".swfl.") || lower.contains(".btld.")
            || lower.contains(".hwel.") || lower.contains(".hwap.") || lower.contains(".hwdl.")
            || lower.contains(".swfk.") || lower.contains(".flsl.") || lower.contains(".blup.")
            || lower.contains(".flup.") || lower.contains(".ibad.") || lower.contains(".fafp.")
            || lower.contains(".gwtb.") || lower.contains(".tlrt.") || lower.contains(".entd.")
            || lower.contains(".navd.") || lower.contains(".swfs.") || lower.contains(".sfa.")
            || lower.contains(".swup.") || lower.contains(".fcfa.")) {
            return SGBMID.fromFileName(name);
        }
        // Support klartext format `CAFD-000017BE-005.016.064`, `SWFL-00001F5B-085.010.005`, or 3-char `SFA-00001234-001.002.003`
        String normalized = name.toUpperCase(Locale.ROOT);
        if (normalized.matches("^[A-Z0-9]{3,4}-[0-9A-F]{8}-[0-9]{3}\\.[0-9]{3}\\.[0-9]{3}$")) {
            String[] parts = normalized.split("-");
            String[] ver = parts[2].split("\\.");
            ProcessClass pc = ProcessClass.parse(parts[0]);
            long id = Long.parseLong(parts[1], 16);
            return new SGBMID(pc, id, Integer.parseInt(ver[0]), Integer.parseInt(ver[1]), Integer.parseInt(ver[2]));
        }
        if (normalized.matches("^[A-Z0-9]{3,4}_[0-9A-F]{8}_[0-9]{3}_[0-9]{3}_[0-9]{3}$")) {
            String[] parts = normalized.split("_");
            ProcessClass pc = ProcessClass.parse(parts[0]);
            long id = Long.parseLong(parts[1], 16);
            return new SGBMID(pc, id, Integer.parseInt(parts[2]), Integer.parseInt(parts[3]), Integer.parseInt(parts[4]));
        }
        return SGBMID.valueOf(name);
    }

    static SGBMIDCto toSgbmIdCto(SGBMID s) {
        ProcessClassCto pc = ProcessClassCto.parse(s.getProcessClassAsString());
        return new SGBMIDCto(pc, s.getIDAsLong(), s.getMainVersionAsInt(), s.getSubVersionAsInt(), s.getPatchVersionAsInt());
    }

    static final class LiveConnContext {
        Connection conn;
        String gatewayUri;
        String iface;
    }

    static LiveConnContext openPsdzConnection(JsonObject req) throws Exception {
        boolean wantAuth29 = PsdzPathXmlUtils.optBool(req, "perform_auth_service29", PsdzPathXmlUtils.optBool(req, "perform_auth29", false))
            || PsdzPathXmlUtils.optBool(req, "unlock_gateway", false);
        return openPsdzConnection(req, wantAuth29);
    }

    static LiveConnContext openPsdzConnection(JsonObject req, boolean enableAuth29) throws Exception {
        String ifaceRaw = PsdzPathXmlUtils.optString(req, "interface");
        String normIface = (ifaceRaw == null || ifaceRaw.isBlank()) ? "ETHERNET" : ifaceRaw.trim().toUpperCase(Locale.ROOT);
        Set<String> allowedIcom = Set.of("ICOM", "ICOM_ENET", "ICOM_DIRECT", "ICOM_P", "ICOM_VCPI", "ICOM_DCAN", "ICOM_D", "ICOM_DOIP");
        Set<String> allowedEnet = Set.of("ETHERNET", "ENET", "DOIP", "ENET_LOCAL", "ENET_DIRECT", "ENET_HSFZ");
        boolean isIcom = allowedIcom.contains(normIface);
        boolean isIcomDcan = "ICOM_DCAN".equals(normIface) || "ICOM_D".equals(normIface);
        boolean isEnet = allowedEnet.contains(normIface);
        if (!isIcom && !isEnet) {
            throw new IllegalArgumentException(
                "Unsupported PSdZ interface '" + ifaceRaw + "'. Supported: ETHERNET, ENET, DOIP, ENET_LOCAL, ENET_DIRECT, ENET_HSFZ, ICOM, ICOM_ENET, ICOM_DIRECT, ICOM_P, ICOM_VCPI, ICOM_DCAN, ICOM_D, ICOM_DOIP"
            );
        }
        int defaultPort = isIcomDcan ? 52410
            : ("ICOM_VCPI".equals(normIface) ? 6801
            : ("ICOM_DOIP".equals(normIface) ? 50162
            : ("DOIP".equals(normIface) ? 13400
            : (isIcom ? 50160 : 6801))));

        String rawUri = PsdzPathXmlUtils.optString(req, "gateway_uri");
        if (rawUri == null || rawUri.isBlank()) {
            rawUri = PsdzPathXmlUtils.optString(req, "enet_ip");
        }
        String requestedVin = PsdzPathXmlUtils.optString(req, "vin");
        if (enableAuth29 && !isUsableRealVin(requestedVin)) {
            throw new IllegalArgumentException(
                "perform_auth_service29=true / unlock_gateway=true requires an explicit valid 17-character vin before opening a live PSdZ connection."
            );
        }
        if (rawUri == null || rawUri.isBlank()) {
            String discoveryError = null;
            try {
                VehicleId[] vids = connFactory != null ? connFactory.requestAvailableVehicles() : null;
                if (vids != null && vids.length > 0) {
                    VehicleId picked = null;
                    if (requestedVin != null && !requestedVin.isBlank()) {
                        String wantVin = requestedVin.trim().toUpperCase(Locale.ROOT);
                        for (VehicleId v : vids) {
                            if (v == null || v.getURL() == null) continue;
                            String idStr = v.getId() != null ? v.getId().trim().toUpperCase(Locale.ROOT) : "";
                            if (vinsMatchSymmetrically(idStr, wantVin)) {
                                picked = v;
                                break;
                            }
                        }
                        if (picked == null) {
                            discoveryError = "Requested VIN '" + requestedVin + "' did not match any discovered vehicle (" + vids.length + " discovered). Refusing to connect to a different vehicle.";
                        }
                    } else {
                        Map<String, VehicleId> distinctByUrl = new LinkedHashMap<>();
                        for (VehicleId v : vids) {
                            if (v != null && v.getURL() != null) {
                                String uKey = v.getURL().toString().trim().toLowerCase(Locale.ROOT);
                                if (!uKey.isEmpty()) distinctByUrl.putIfAbsent(uKey, v);
                            }
                        }
                        if (distinctByUrl.size() > 1) {
                            discoveryError = "Ambiguous multi-vehicle discovery (" + distinctByUrl.size() + " distinct vehicles found). Pass explicit gateway_uri/enet_ip or vin to select the intended vehicle.";
                        } else if (distinctByUrl.size() == 1) {
                            picked = distinctByUrl.values().iterator().next();
                        }
                    }
                    if (picked != null && picked.getURL() != null) {
                        rawUri = picked.getURL().toString();
                    }
                }
            } catch (Throwable ignored) {}
            if (discoveryError != null) {
                throw new IllegalArgumentException(discoveryError);
            }
            if (rawUri == null || rawUri.isBlank()) {
                throw new IllegalArgumentException(
                    "No " + (isIcom ? "ICOM" : "ENET") + " vehicle discovered; pass gateway_uri / enet_ip"
                );
            }
        }
        String project = PsdzPathXmlUtils.optString(req, "project");
        String vehicleInfo = PsdzPathXmlUtils.optString(req, "vehicle_info");
        String istepHint = PsdzPathXmlUtils.optString(req, "istep_hint");
        boolean tlsAllowed = PsdzPathXmlUtils.optBool(req, "tls_allowed", true);
        TargetSelector ts = resolveTargetSelector(project, vehicleInfo, istepHint);

        rawUri = rawUri.trim();
        if (!rawUri.contains("://")) {
            rawUri = "tcp://" + rawUri;
        }

        URI uri = new URI(rawUri);
        // Leave port omitted ONLY for generic ICOM with explicit TargetSelector so PSdZ IComBuilder auto-detects
        // HSFZ (50160) vs DoIP/DoIP-TLS (50162/50163) from ODX. Otherwise always apply defaultPort when omitted
        // (including when caller passed "tcp://<ip>" without ":port").
        boolean omitPortForIcomOdx = isIcom && !isIcomDcan
            && !"ICOM_VCPI".equals(normIface) && !"ICOM_DOIP".equals(normIface) && ts != null;
        if (uri.getPort() == -1 && !omitPortForIcomOdx && uri.getHost() != null && !uri.getHost().isBlank()) {
            uri = new URI(
                uri.getScheme(),
                uri.getUserInfo(),
                uri.getHost(),
                defaultPort,
                uri.getPath(),
                uri.getQuery(),
                uri.getFragment()
            );
            rawUri = uri.toString();
        }
        Connections.Builder builder;
        if (isIcom) {
            Connections.IComBuilder icomBuilder = Connections.buildICom(uri);
            if (isIcomDcan) {
                icomBuilder.setLinkPropertiesToDCan();
            }
            builder = icomBuilder;
        } else {
            builder = Connections.buildEthernet(uri);
        }
        if (PsdzPathXmlUtils.hasMethod(builder, "tlsAllowed", boolean.class)) {
            try {
                PsdzPathXmlUtils.invokeMethod(builder, "tlsAllowed", new Class<?>[] { boolean.class }, tlsAllowed);
            } catch (Exception e) {
                throw e;
            } catch (Error e) {
                throw e;
            } catch (Throwable t) {
                throw new IllegalStateException("Failed to configure tlsAllowed on PSdZ Connections.Builder", t);
            }
        }
        VIN psdzVin = parsePsdzVin(requestedVin);
        if (psdzVin != null && psdzVin != VIN.EMPTY_VIN) {
            builder.vin(psdzVin);
        }

        if (ts != null) {
            if (ts.getProject() != null) builder.project(ts.getProject());
            if (ts.getVehicleInfo() != null) builder.vehicleInfoSpec(ts.getVehicleInfo());
        }

        LiveConnContext ctx = new LiveConnContext();
        ctx.gatewayUri = rawUri;
        ctx.iface = normIface;
        // E-Sys 23+/25+ PSdZ enforces Auth Service 0x29 callback handler unless suppressed for non-SecOC29 / standard ENET sessions
        try {
            Class<? extends Service> secDiagCls = Class.forName("com.bmw.psdz.api.SecureDiagnostics").asSubclass(Service.class);
            Object secDiag = ServiceLocator.locate(secDiagCls);
            if (secDiag != null) {
                PsdzPathXmlUtils.invokeMethod(secDiag, "suppressTlsAndAuthService29", new Class<?>[] { boolean.class }, !enableAuth29);
            } else if (enableAuth29) {
                throw new IllegalStateException("PSdZ SecureDiagnostics service is unavailable; cannot perform Auth Service 0x29 / gateway unlock.");
            }
        } catch (ClassNotFoundException cnfe) {
            if (enableAuth29) {
                throw new IllegalStateException("PSdZ SecureDiagnostics API is not available in installed E-Sys version (requires E-Sys 23+).", cnfe);
            }
        } catch (Throwable t) {
            if (enableAuth29) {
                throw (t instanceof Exception) ? (Exception) t : new IllegalStateException("Failed to configure Auth Service 0x29: " + PsdzPathXmlUtils.compactErrorMessage(t), t);
            }
        }
        ctx.conn = (ts != null) ? builder.open() : builder.openAndIdentify();
        return ctx;
    }

    static String formatEcuCtoAddr(ECUIdentifierCto cid) {
        return (cid != null && cid.getDiagAddress() != null)
            ? PsdzPathXmlUtils.normalizeEcuHex(cid.getDiagAddress().getOffsetAsHex())
            : null;
    }

    static VIN parsePsdzVin(String rawVin) {
        if (rawVin == null || rawVin.isBlank()) return VIN.EMPTY_VIN;
        String clean = rawVin.trim().toUpperCase(Locale.ROOT);
        if (clean.matches("^[A-HJ-NPR-Z0-9]{17}$") || clean.matches("^[A-HJ-NPR-Z0-9]{7}$")) {
            return new VIN(clean);
        }
        return VIN.EMPTY_VIN;
    }

    static List<Map<String, Object>> formatEcuFailuresRaw(Object rawFailures, MessageLocalizer localizer) {
        if (!(rawFailures instanceof Set<?>)) {
            return new ArrayList<>();
        }
        Set<EcuFailureResponseCto> typed = new LinkedHashSet<>();
        for (Object item : (Set<?>) rawFailures) {
            if (item instanceof EcuFailureResponseCto) {
                typed.add((EcuFailureResponseCto) item);
            }
        }
        return formatEcuFailures(typed, localizer);
    }

    static List<Map<String, Object>> formatEcuFailures(Set<EcuFailureResponseCto> failures, MessageLocalizer localizer) {
        List<Map<String, Object>> list = new ArrayList<>();
        if (failures == null) return list;
        for (EcuFailureResponseCto f : failures) {
            if (f == null) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            ECUIdentifierCto cid = f.getEcu();
            m.put("diag_addr", cid != null && cid.getDiagAddress() != null
                ? PsdzPathXmlUtils.normalizeEcuHex(cid.getDiagAddress().getOffsetAsHex()) : null);
            m.put("base_variant", cid != null ? cid.getBaseVariant() : null);
            String msg = f.getPSdZCodesMessage();
            if ((msg == null || msg.isBlank()) && f.getCause() != null) {
                msg = localizeMessage(localizer, f.getCause());
            }
            m.put("cause", msg);
            list.add(m);
        }
        return list;
    }

    static MessageLocalizer tryLocateLocalizer() {
        try {
            return ServiceLocator.locate(MessageLocalizer.class);
        } catch (Throwable ignored) {
            return null;
        }
    }

    static String localizeMessage(MessageLocalizer localizer, LocalizableMessageTo msg) {
        if (msg == null) return null;
        if (localizer != null) {
            try {
                String txt = localizer.getLocalizedMessage("en", msg);
                if (txt != null && !txt.isBlank()) return txt;
            } catch (Throwable ignored) {}
        }
        return msg.toString();
    }

    static TargetSelector resolveTargetSelector(String project, String vehicleInfo, String istepHint) throws Exception {
        TargetSelector[] all = connFactory != null ? connFactory.getTargetSelectors() : null;
        return resolveTargetSelectorFromArray(all, project, vehicleInfo, istepHint);
    }

    private static boolean isFullProjectName(String p, TargetSelector[] all) {
        if (p == null || p.isBlank()) return false;
        if (p.contains("_")) return true;
        if (all != null) {
            for (TargetSelector ts : all) {
                if (ts != null && ts.getProject() != null && p.equalsIgnoreCase(ts.getProject())) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean matchesSeriesOrVerbund(TargetSelector ts, String candUp) {
        if (ts == null || candUp == null || candUp.isBlank()) return false;
        String projUp = ts.getProject() != null ? ts.getProject().toUpperCase(Locale.ROOT) : "";
        if (projUp.equals(candUp) || projUp.startsWith(candUp + "_")) return true;
        if (ts.getVehicleInfo() != null && (ts.getVehicleInfo().equalsIgnoreCase(candUp)
                || ts.getVehicleInfo().equalsIgnoreCase(candUp + "_DIRECT"))) {
            return true;
        }
        return ts.getBaureihenverbund() != null && ts.getBaureihenverbund().equalsIgnoreCase(candUp);
    }

    private static TargetSelector pickBestTargetSelector(List<TargetSelector> pool, boolean wantDirect) {
        TargetSelector bestPref = null;
        TargetSelector bestAny = null;
        for (TargetSelector ts : pool) {
            if (ts == null) continue;
            if (bestAny == null || compareTargetSelectors(ts, bestAny) > 0) {
                bestAny = ts;
            }
            if (ts.isDirect() == wantDirect && (bestPref == null || compareTargetSelectors(ts, bestPref) > 0)) {
                bestPref = ts;
            }
        }
        return bestPref != null ? bestPref : bestAny;
    }

    static TargetSelector resolveTargetSelectorFromArray(
            TargetSelector[] all,
            String project,
            String vehicleInfo,
            String istepHint) {
        String p = (project != null) ? project.trim() : "";
        String v = (vehicleInfo != null) ? vehicleInfo.trim() : "";
        String hint = (istepHint != null) ? istepHint.trim() : "";

        if (p.isEmpty() && v.isEmpty() && hint.isEmpty()) {
            return null;
        }

        if (all == null || all.length == 0) {
            if (!p.isEmpty() && !v.isEmpty()) {
                return new TargetSelector(p, v);
            }
            return null;
        }

        List<TargetSelector> candidates = new ArrayList<>();
        for (TargetSelector ts : all) {
            if (ts != null) candidates.add(ts);
        }
        if (candidates.isEmpty()) {
            return (!p.isEmpty() && !v.isEmpty()) ? new TargetSelector(p, v) : null;
        }

        boolean wantDirect = v.toUpperCase(Locale.ROOT).endsWith("_DIRECT");
        boolean explicitFullProject = !p.isEmpty() && isFullProjectName(p, all);

        // P1-33 Step 1: Narrow candidates by explicit project FIRST (distinguishing full project vs series shorthand).
        if (!p.isEmpty()) {
            List<TargetSelector> projFiltered = new ArrayList<>();
            if (explicitFullProject) {
                for (TargetSelector ts : candidates) {
                    if (ts.getProject() != null && p.equalsIgnoreCase(ts.getProject())) {
                        projFiltered.add(ts);
                    }
                }
            } else {
                String pUp = p.toUpperCase(Locale.ROOT);
                String verbund = PsdzSvtTalKisService.mapSeriesToVerbund(p);
                String verbUp = (verbund != null && !verbund.isBlank()) ? verbund.trim().toUpperCase(Locale.ROOT) : null;
                for (TargetSelector ts : candidates) {
                    if (matchesSeriesOrVerbund(ts, pUp) || (verbUp != null && matchesSeriesOrVerbund(ts, verbUp))) {
                        projFiltered.add(ts);
                    }
                }
            }
            if (projFiltered.isEmpty()) {
                throw new IllegalArgumentException(
                    "TargetSelector selection failed: explicit project='" + p
                        + "' (full_project=" + explicitFullProject + ", vehicle_info='" + v
                        + "', istep_hint='" + hint + "') matched no installed PSdZ target selector."
                );
            }
            candidates = projFiltered;
        }

        // P1-33 Step 2: Narrow candidates by explicit vehicle_info next.
        if (!v.isEmpty()) {
            List<TargetSelector> vExact = new ArrayList<>();
            for (TargetSelector ts : candidates) {
                if (ts.getVehicleInfo() != null && v.equalsIgnoreCase(ts.getVehicleInfo())) {
                    vExact.add(ts);
                }
            }
            if (!vExact.isEmpty()) {
                candidates = vExact;
            } else if (!p.isEmpty()) {
                throw new IllegalArgumentException(
                    "TargetSelector selection failed: explicit project='" + p
                        + "' combined with vehicle_info='" + v
                        + "' (istep_hint='" + hint + "') matched no installed PSdZ target selector."
                );
            } else {
                String vBase = v.replaceAll("(?i)_DIRECT$", "").trim().toUpperCase(Locale.ROOT);
                String vVerb = PsdzSvtTalKisService.mapSeriesToVerbund(vBase);
                String vVerbUp = (vVerb != null && !vVerb.isBlank()) ? vVerb.trim().toUpperCase(Locale.ROOT) : null;
                List<TargetSelector> vPrefix = new ArrayList<>();
                for (TargetSelector ts : candidates) {
                    if (matchesSeriesOrVerbund(ts, vBase) || (vVerbUp != null && matchesSeriesOrVerbund(ts, vVerbUp))) {
                        vPrefix.add(ts);
                    }
                }
                if (vPrefix.isEmpty()) {
                    return null;
                }
                candidates = vPrefix;
            }
        }

        // P1-33 Step 3: Apply I-Step hint ONLY within the narrowed candidate set; fail explicitly on conflict!
        if (!hint.isEmpty()) {
            String hintProj = hint.replace('-', '_').toUpperCase(Locale.ROOT);
            String hintSeriesRaw = hint.contains("-")
                ? hint.substring(0, hint.indexOf('-')).trim()
                : (hint.contains("_") ? hint.substring(0, hint.indexOf('_')).trim() : hint);
            String hintSeriesUp = hintSeriesRaw.toUpperCase(Locale.ROOT);
            String hintVerb = PsdzSvtTalKisService.mapSeriesToVerbund(hintSeriesRaw);
            String hintVerbUp = (hintVerb != null && !hintVerb.isBlank()) ? hintVerb.trim().toUpperCase(Locale.ROOT) : null;
            boolean hintLooksLikeFullIstep = hint.contains("-") || hint.contains("_");

            List<TargetSelector> hintExact = new ArrayList<>();
            for (TargetSelector ts : candidates) {
                String projUp = ts.getProject() != null ? ts.getProject().toUpperCase(Locale.ROOT) : "";
                if (projUp.equals(hintProj) || projUp.startsWith(hintProj + "_")) {
                    hintExact.add(ts);
                }
            }
            if (!hintExact.isEmpty()) {
                return pickBestTargetSelector(hintExact, wantDirect);
            }

            // Explicit full project vs conflicting I-Step hint -> explicit error BEFORE TAL/ODX/connection
            if (explicitFullProject && hintLooksLikeFullIstep) {
                throw new IllegalArgumentException(
                    "TargetSelector conflict: explicit project='" + p
                        + "' conflicts with istep_hint='" + hint
                        + "' (vehicle_info='" + v + "'). Pass a matching project/istep_target or omit project to use automatic I-Step selection."
                );
            }

            // Narrow by hint series/verbund within existing candidates
            List<TargetSelector> hintSeriesMatches = new ArrayList<>();
            for (TargetSelector ts : candidates) {
                if (matchesSeriesOrVerbund(ts, hintSeriesUp) || (hintVerbUp != null && matchesSeriesOrVerbund(ts, hintVerbUp))) {
                    hintSeriesMatches.add(ts);
                }
            }
            if (!hintSeriesMatches.isEmpty()) {
                return pickBestTargetSelector(hintSeriesMatches, wantDirect);
            }
            if (!p.isEmpty() || !v.isEmpty()) {
                throw new IllegalArgumentException(
                    "TargetSelector conflict: explicit selection project='" + p
                        + "', vehicle_info='" + v + "' conflicts with istep_hint='" + hint + "'."
                );
            }
            return null;
        }

        return pickBestTargetSelector(candidates, wantDirect);
    }

    private static int compareTargetSelectors(TargetSelector a, TargetSelector b) {
        String pa = a != null && a.getProject() != null ? a.getProject() : "";
        String pb = b != null && b.getProject() != null ? b.getProject() : "";
        int cmp = pa.compareToIgnoreCase(pb);
        if (cmp != 0) return cmp;
        String va = a != null && a.getVehicleInfo() != null ? a.getVehicleInfo() : "";
        String vb = b != null && b.getVehicleInfo() != null ? b.getVehicleInfo() : "";
        return va.compareToIgnoreCase(vb);
    }

    static void shutdownPsdz() {
        try {
            if (cfg != null) {
                cfg.shutdownPsdz();
            }
        } catch (Throwable ignored) {
        }
    }
}
