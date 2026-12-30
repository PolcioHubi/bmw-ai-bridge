import com.bmw.psdz.api.Connection;
import com.bmw.psdz.api.Kds;
import com.bmw.psdz.api.Logic;
import com.bmw.psdz.api.MessageLocalizer;
import com.bmw.psdz.api.ProgrammingTokenManagement;
import com.bmw.psdz.api.SecureCoding;
import com.bmw.psdz.api.SecureEcuModesAndFeatureActivation;
import com.bmw.psdz.api.SecurityManagement;
import com.bmw.psdz.api.Service;
import com.bmw.psdz.api.ServiceLocator;
import com.bmw.psdz.api.data.SVT;
import com.bmw.psdz.api.data.VIN;
import com.bmw.psdz.api.data.ecu.ECU;
import com.bmw.psdz.api.data.ecu.ECUIdentifier;
import com.bmw.psdz.api.data.kds.KdsClientsForRefurbishResultCto;
import com.bmw.psdz.api.data.kds.KdsFailureResponseCto;
import com.bmw.psdz.api.data.kds.KdsIdCto;
import com.bmw.psdz.api.data.kds.KdsQuickCheckResultCto;
import com.bmw.psdz.api.data.kds.PerformQuickKdsCheckResultCto;
import com.bmw.psdz.api.data.securemodeandactivation.EcuUidCto;
import com.bmw.psdz.api.data.securemodeandactivation.ReadEcuUidResultCto;
import com.bmw.psdz.api.data.securemodeandactivation.ReadSecureEcuModeResultCto;
import com.bmw.psdz.api.data.securemodeandactivation.SecureEcuModeEto;
import com.bmw.psdz.api.data.swt.SWTAction;
import com.bmw.psdz.api.data.swt.SWTApplication;
import com.bmw.psdz.api.data.swt.SWTApplicationID;
import com.bmw.psdz.api.data.swt.SWTECU;
import com.bmw.psdz.api.data.tal.TAL;
import com.bmw.psdz.api.data.to.DiscoverFeatureStatusResultCto;
import com.bmw.psdz.api.data.to.FeatureStatusTo;
import com.bmw.psdz.api.data.to.GenericPsdzResult;
import com.bmw.psdz.api.data.to.ProgrammingTokenCto;
import com.bmw.psdz.api.data.to.ecu.DiagAddressCto;
import com.bmw.psdz.api.data.to.ecu.ECUIdentifierCto;
import com.google.gson.JsonObject;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Live BMW security diagnostics ({@code live_secure_diagnostics} — SecOC, IPsec, MACsec, ACL,
 * SFA, certificates, ECU UID/mode), SWT/FSC status parsing, KDS refurbishment/quick checks,
 * and offline/live programming token requests.
 */
final class PsdzSecurityService {
    private PsdzSecurityService() {}

    /** ECUs that did not answer the FSC request. They have no entry in {@link #parseSwtAction}, so they are listed apart. */
    static List<Map<String, Object>> swtNonResponders(SWTAction swt) {
        List<Map<String, Object>> rows = new ArrayList<>();
        if (swt == null || swt.getNonRespondedECUs() == null) return rows;
        for (ECUIdentifier id : swt.getNonRespondedECUs()) {
            if (id == null) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("diag_addr", id.getDiagAddress() != null
                ? PsdzPathXmlUtils.normalizeEcuHex(id.getDiagAddress().getOffsetAsHex()) : null);
            row.put("base_variant", id.getBaseVariant());
            rows.add(row);
        }
        return rows;
    }

    static List<Map<String, Object>> parseSwtAction(SWTAction swt) {
        List<Map<String, Object>> entries = new ArrayList<>();
        if (swt == null || swt.getSWTECUs() == null) return entries;
        for (SWTECU swtEcu : swt.getSWTECUs()) {
            if (swtEcu == null) continue;
            ECUIdentifier ecuId = swtEcu.getECUIdentifier();
            String ecuDiagAddr = (ecuId != null && ecuId.getDiagAddress() != null)
                ? PsdzPathXmlUtils.normalizeEcuHex(ecuId.getDiagAddress().getOffsetAsHex()) : null;
            String baseVariant = ecuId != null ? ecuId.getBaseVariant() : null;
            String rootCertStatus = swtEcu.getRootCertStatus() != null ? swtEcu.getRootCertStatus().toString() : null;
            String ecuSwSigStatus = swtEcu.getSWSigStatus() != null ? swtEcu.getSWSigStatus().toString() : null;

            List<SWTApplication> apps = swtEcu.getSWTApplications();
            if (apps == null || apps.isEmpty()) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("diag_addr", ecuDiagAddr);
                row.put("base_variant", baseVariant);
                row.put("app_nr", null);
                row.put("upgrade_idx", null);
                row.put("swt_type", null);
                row.put("fsc_status", null);
                row.put("fsc_cert_status", null);
                row.put("root_cert_status", rootCertStatus);
                row.put("sw_sig_status", ecuSwSigStatus);
                entries.add(row);
                continue;
            }
            for (SWTApplication app : apps) {
                if (app == null) continue;
                SWTApplicationID appId = app.getSWTApplicationID();
                String appDiag = app.getDiagnoseAddr() != null
                    ? PsdzPathXmlUtils.normalizeEcuHex(app.getDiagnoseAddr().getOffsetAsHex()) : ecuDiagAddr;
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("diag_addr", appDiag);
                row.put("base_variant", baseVariant);
                row.put("app_nr", appId != null ? String.format("0x%04X", appId.getApplicationNumber()) : null);
                row.put("upgrade_idx", appId != null ? String.format("0x%04X", appId.getUpgradeIndex()) : null);
                row.put("swt_type", app.getSWTType() != null ? app.getSWTType().toString() : null);
                row.put("fsc_status", app.getFSCSStatus() != null ? app.getFSCSStatus().toString() : null);
                row.put("fsc_cert_status", app.getFSCSCertStatus() != null ? app.getFSCSCertStatus().toString() : null);
                row.put("root_cert_status", rootCertStatus);
                row.put("sw_sig_status", app.getSWSigStatus() != null ? app.getSWSigStatus().toString() : ecuSwSigStatus);
                row.put("action_type", app.getSWTActionType() != null ? app.getSWTActionType().toString() : null);
                row.put("backup_possible", app.isBackupPossible());
                entries.add(row);
            }
        }
        return entries;
    }

    private static final Set<String> VALID_SECURE_DIAG_SECTIONS = Set.of(
        "secoc", "ipsec", "macsec", "acl", "features", "token_import", "ecu_uid", "cert_ca", "cert_crl", "ecu_mode", "sfa", "ncd_qual"
    );

    /**
     * Runs one state-changing PSdZ SecureDiagnostics call and records what is known about its outcome.
     * PSdZ sends the certificate up to three times and hides the cause of a failed attempt, so once the call has started
     * only the missing certificate callback proves that nothing was sent. Every other failure is UNKNOWN.
     */
    static boolean runSecurityStep(
            Object secDiag, String method, Connection conn, String step, String errorKey, String label,
            Map<String, Object> out, Map<String, String> errors) {
        Class<?>[] signature = new Class<?>[] { Connection.class };
        if (!PsdzPathXmlUtils.hasMethod(secDiag, method, signature)) {
            errors.put(errorKey, "Requires E-Sys 24+/25+ PSdZ SecureDiagnostics API (method not available in installed E-Sys version).");
            return false;
        }
        try {
            PsdzPathXmlUtils.invokeMethod(secDiag, method, signature, conn);
        } catch (Throwable t) {
            String msg = PsdzPathXmlUtils.compactErrorMessage(t);
            String full = String.valueOf(t.getMessage()).toLowerCase(Locale.ROOT);
            // The challenge callback has the same wording but is reached only after the certificate was sent.
            if (full.contains("callback handler must not be null") && !full.contains("challenge")) {
                errors.put(errorKey, label + " requires a registered BMW Service 0x29 client certificate callback handler "
                    + "(not configured in headless PSdZ worker). PSdZ: " + msg);
                return false;
            }
            errors.put(errorKey, msg);
            out.put("unresolved", true);
            out.put("execution_state", "UNKNOWN");
            out.put("error_code", "ERR_EXECUTION_STATE_UNKNOWN");
            out.put("unresolved_step", step);
            out.put("do_not_retry_vehicle_operation", true);
            return false;
        }
        List<Object> done = new ArrayList<>();
        if (out.get("completed_steps") instanceof List<?>) done.addAll((List<?>) out.get("completed_steps"));
        done.add(step);
        out.put("completed_steps", done);
        return true;
    }

    static Map<String, Object> handleLiveSecureDiagnostics(JsonObject req) throws Exception {
        List<String> reqSections = PsdzPathXmlUtils.optStringList(req, "sections");
        Set<String> sections = new LinkedHashSet<>();
        if (reqSections.isEmpty() || reqSections.stream().anyMatch(s -> "all".equalsIgnoreCase(s))) {
            sections.addAll(Arrays.asList("secoc", "ipsec", "macsec", "acl", "features", "token_import", "ecu_uid", "cert_ca", "cert_crl", "ecu_mode", "sfa"));
        } else {
            List<String> unknown = new ArrayList<>();
            for (String s : reqSections) {
                String norm = s.trim().toLowerCase(Locale.ROOT);
                if (!VALID_SECURE_DIAG_SECTIONS.contains(norm)) {
                    unknown.add(s);
                } else {
                    sections.add(norm);
                }
            }
            if (!unknown.isEmpty()) {
                throw new IllegalArgumentException(
                    "Unknown secure_diagnostics sections: " + unknown + ". Valid: all, " + String.join(", ", VALID_SECURE_DIAG_SECTIONS)
                );
            }
        }

        // Optional official PSdZ Service 29 / Gateway unlock check (uses only installed legal certificates)
        boolean performAuth29 = PsdzPathXmlUtils.optBool(req, "perform_auth_service29", PsdzPathXmlUtils.optBool(req, "perform_auth29", true));
        boolean doUnlockGw = PsdzPathXmlUtils.optBool(req, "unlock_gateway", false);
        // Verify explicit 17-char VIN is provided BEFORE opening any live vehicle connection for Auth29 / gateway unlock!
        String reqVin = PsdzPathXmlUtils.optString(req, "vin");
        if ((performAuth29 || doUnlockGw) && (reqVin == null || reqVin.isBlank())) {
            throw new IllegalArgumentException(
                "perform_auth_service29=true / unlock_gateway=true requires explicit 17-character vin for live VIN verification "
                + "(pass vin=... or set perform_auth_service29=false for passive read-only status)"
            );
        }

        PsdzSessionManager.LiveConnContext ctx = PsdzSessionManager.openPsdzConnection(req, performAuth29 || doUnlockGw);
        Connection conn = ctx.conn;
        Map<String, Object> out = new LinkedHashMap<>();
        Map<String, String> errors = new LinkedHashMap<>();
        out.put("gateway_uri", ctx.gatewayUri);
        out.put("interface", ctx.iface);
        Throwable primaryErr = null;

        try {
            MessageLocalizer localizer = PsdzSessionManager.tryLocateLocalizer();
            Set<String> addrFilter = PsdzPathXmlUtils.normalizeHexFilterSet(PsdzPathXmlUtils.optStringList(req, "diag_addrs"));
            out.put("sections", new ArrayList<>(sections));

            if (performAuth29 || doUnlockGw || (reqVin != null && !reqVin.isBlank())) {
                String verifiedLiveVin = PsdzSessionManager.verifyLiveVinMatches(conn, reqVin, true);
                if (verifiedLiveVin != null && !verifiedLiveVin.isBlank()) {
                    out.put("vin", verifiedLiveVin);
                }
            }
            boolean authOk = true;
            boolean unlockOk = !doUnlockGw;
            if (performAuth29 || doUnlockGw) {
                Object secDiag;
                try {
                    Class<? extends Service> secDiagCls = Class.forName("com.bmw.psdz.api.SecureDiagnostics").asSubclass(Service.class);
                    secDiag = ServiceLocator.locate(secDiagCls);
                } catch (ClassNotFoundException cnfe) {
                    throw new IllegalStateException("PSdZ SecureDiagnostics API is not available in installed E-Sys version (requires E-Sys 23+).", cnfe);
                }
                if (secDiag == null) {
                    throw new IllegalStateException("PSdZ SecureDiagnostics service is unavailable.");
                }
                if (performAuth29) {
                    authOk = runSecurityStep(
                        secDiag, "checkAndPerformAuthService29IfNeeded", conn, "auth_service29",
                        "secure_diagnostics_auth", "Auth Service 0x29", out, errors
                    );
                    if (authOk) out.put("auth_service29_checked", true);
                }
                if (doUnlockGw && authOk) {
                    unlockOk = runSecurityStep(
                        secDiag, "unlockGateway", conn, "unlock_gateway",
                        "secure_diagnostics_unlock", "Gateway unlock via Auth Service 0x29", out, errors
                    );
                    if (unlockOk) out.put("gateway_unlock_requested", true);
                }
                if (!authOk || !unlockOk) {
                    out.put("auth_ok", authOk);
                    if (doUnlockGw) out.put("unlock_ok", unlockOk);
                    out.put("partial_errors", !errors.isEmpty());
                    out.put("ok", false);
                    out.put("error", "Secure diagnostics authentication/unlock failed: "
                        + errors.getOrDefault("secure_diagnostics_auth", errors.getOrDefault("secure_diagnostics_unlock", "unknown error")));
                    out.put("errors", errors);
                    return out;
                }
            }

            // Read SVT (ECU -> VCM fallback) to obtain ECUIdentifierCto set & ECUIdentifier map
            SVT svtObj = PsdzSessionManager.fetchLiveSvtWithFallback(conn, null, null, errors);
            Set<ECUIdentifierCto> ecuIdCtos = new LinkedHashSet<>();
            Map<String, ECUIdentifier> ecuIdsByKey = new LinkedHashMap<>();
            if (svtObj != null) {
                for (ECU ecu : PsdzSvtTalKisService.getSvtEcuList(svtObj)) {
                    ECUIdentifier pk = ecu.getPrimaryKey();
                    if (pk == null || pk.getDiagAddress() == null) continue;
                    String da = PsdzPathXmlUtils.normalizeEcuHex(pk.getDiagAddress().getOffsetAsHex());
                    if (!addrFilter.isEmpty() && (da == null || !addrFilter.contains(da))) continue;
                    ecuIdCtos.add(new ECUIdentifierCto(
                        new DiagAddressCto(pk.getDiagAddress().getOffsetAsInt()),
                        pk.getBaseVariant()
                    ));
                    ecuIdsByKey.putIfAbsent((da != null ? da : "") + ":" + String.valueOf(pk.getBaseVariant()), pk);
                }
            }
            out.put("ecu_count", ecuIdCtos.size());

            SecurityManagement secMgmt = null;
            try {
                secMgmt = ServiceLocator.locate(SecurityManagement.class);
            } catch (Throwable t) {
                errors.put("security_management_service", PsdzPathXmlUtils.compactErrorMessage(t));
            }
            SecureEcuModesAndFeatureActivation sfaSvc = null;
            try {
                sfaSvc = ServiceLocator.locate(SecureEcuModesAndFeatureActivation.class);
            } catch (Throwable t) {
                errors.put("sfa_service", PsdzPathXmlUtils.compactErrorMessage(t));
            }

            boolean anyData = false;

            if (sections.contains("secoc") && secMgmt != null && svtObj != null && !ecuIdCtos.isEmpty()) {
                Map<String, Object> secocOut = new LinkedHashMap<>();
                try {
                    if (PsdzPathXmlUtils.hasMethod(secMgmt, "readSecOcState", Connection.class, SVT.class, Set.class)) {
                        Object r = PsdzPathXmlUtils.invokeMethod(
                            secMgmt, "readSecOcState",
                            new Class<?>[] { Connection.class, SVT.class, Set.class },
                            conn, svtObj, ecuIdCtos
                        );
                        Object resObj = PsdzPathXmlUtils.invokeOptionalNoArg(r, "getResultObject");
                        if (resObj != null) {
                            List<Map<String, Object>> list = new ArrayList<>();
                            Object mapObj = PsdzPathXmlUtils.invokeOptionalNoArg(resObj, "getSecOcStateMap");
                            if (mapObj instanceof Map<?, ?>) {
                                for (Map.Entry<?, ?> e : ((Map<?, ?>) mapObj).entrySet()) {
                                    Object st = e.getValue();
                                    if (st == null) continue;
                                    ECUIdentifierCto cid = (e.getKey() instanceof ECUIdentifierCto) ? (ECUIdentifierCto) e.getKey() : null;
                                    Map<String, Object> m = new LinkedHashMap<>();
                                    m.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(cid));
                                    m.put("base_variant", cid != null ? cid.getBaseVariant() : null);
                                    m.put("secoc_status", PsdzPathXmlUtils.readSecOcStatus(st));
                                    m.put("lcs_one_status", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(st, "getLcsOneCurrentStatus")));
                                    Object kp = PsdzPathXmlUtils.invokeOptionalNoArg(st, "getKeypackStatus");
                                    m.put("keypack_status_hex", kp instanceof byte[] ? PsdzPathXmlUtils.bytesToHex((byte[]) kp) : null);
                                    list.add(m);
                                }
                            }
                            List<Map<String, Object>> stFail = PsdzSessionManager.formatEcuFailuresRaw(
                                PsdzPathXmlUtils.invokeOptionalNoArg(resObj, "getFailures"), localizer
                            );
                            secocOut.put("state", list);
                            secocOut.put("state_failures", stFail);
                            if (!stFail.isEmpty()) {
                                errors.put("secoc_state_failures", stFail.size() + " ECU failure(s)");
                            }
                            if (!list.isEmpty()) {
                                anyData = true;
                            }
                        }
                    } else {
                        errors.put("secoc_state", "readSecOcState is not supported in installed E-Sys version.");
                    }
                } catch (Throwable t) {
                    errors.put("secoc_state", PsdzPathXmlUtils.compactErrorMessage(t));
                }
                try {
                    if (PsdzPathXmlUtils.hasMethod(secMgmt, "readSecOcDetails", Connection.class, SVT.class, Set.class)) {
                        Object d = PsdzPathXmlUtils.invokeMethod(
                            secMgmt,
                            "readSecOcDetails",
                            new Class<?>[] { Connection.class, SVT.class, Set.class },
                            conn, svtObj, ecuIdCtos
                        );
                        Object dRes = PsdzPathXmlUtils.invokeOptionalNoArg(d, "getResultObject");
                        if (dRes != null) {
                            List<Map<String, Object>> dlist = new ArrayList<>();
                            Object mapObj = PsdzPathXmlUtils.invokeOptionalNoArg(dRes, "getSecOcDetailsMap");
                            if (mapObj instanceof Map<?, ?>) {
                                for (Map.Entry<?, ?> e : ((Map<?, ?>) mapObj).entrySet()) {
                                    Object v = e.getValue();
                                    if (v == null) continue;
                                    ECUIdentifierCto cid = (e.getKey() instanceof ECUIdentifierCto)
                                        ? (ECUIdentifierCto) e.getKey() : null;
                                    Map<String, Object> m = new LinkedHashMap<>();
                                    m.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(cid));
                                    m.put("base_variant", cid != null ? cid.getBaseVariant() : null);
                                    m.put("lcs_one_nvm", PsdzPathXmlUtils.invokeOptionalNoArg(v, "getLcsOneValueStoredInNVM"));
                                    m.put("lcs_one_lifecycle", PsdzPathXmlUtils.invokeOptionalNoArg(v, "getLcsOneValueUsedForThisLifeCycle"));
                                    m.put("rx_counter_path", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(v, "getUsedCounterReceivingPath")));
                                    m.put("tx_counter_path", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(v, "getUsedCounterSendingPath")));
                                    dlist.add(m);
                                }
                            }
                            List<Map<String, Object>> detFail = PsdzSessionManager.formatEcuFailuresRaw(
                                PsdzPathXmlUtils.invokeOptionalNoArg(dRes, "getFailures"), localizer
                            );
                            secocOut.put("details", dlist);
                            secocOut.put("details_failures", detFail);
                            if (!detFail.isEmpty()) {
                                errors.put("secoc_details_failures", detFail.size() + " ECU failure(s)");
                            }
                            if (!dlist.isEmpty()) {
                                anyData = true;
                            }
                        }
                    } else {
                        errors.put("secoc_details", "readSecOcDetails is not supported in installed E-Sys version.");
                    }
                } catch (Throwable t) {
                    errors.put("secoc_details", PsdzPathXmlUtils.compactErrorMessage(t));
                }
                if (!secocOut.isEmpty()) out.put("secoc", secocOut);
            }

            if (sections.contains("ipsec") && secMgmt != null && svtObj != null && !ecuIdCtos.isEmpty()) {
                try {
                    if (PsdzPathXmlUtils.hasMethod(secMgmt, "readIpSecStateECUs", Connection.class, SVT.class, Set.class)) {
                        Object r = PsdzPathXmlUtils.invokeMethod(
                            secMgmt, "readIpSecStateECUs",
                            new Class<?>[] { Connection.class, SVT.class, Set.class },
                            conn, svtObj, ecuIdCtos
                        );
                        Object resObj = PsdzPathXmlUtils.invokeOptionalNoArg(r, "getResultObject");
                        if (resObj != null) {
                            List<Map<String, Object>> list = new ArrayList<>();
                            Object mapObj = PsdzPathXmlUtils.invokeOptionalNoArg(resObj, "getIpSecSuccessEcus");
                            if (mapObj instanceof Map<?, ?>) {
                                for (Map.Entry<?, ?> e : ((Map<?, ?>) mapObj).entrySet()) {
                                    ECUIdentifierCto cid = (e.getKey() instanceof ECUIdentifierCto) ? (ECUIdentifierCto) e.getKey() : null;
                                    Map<String, Object> m = new LinkedHashMap<>();
                                    m.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(cid));
                                    m.put("base_variant", cid != null ? cid.getBaseVariant() : null);
                                    m.put("ipsec_state", PsdzPathXmlUtils.enumName(e.getValue()));
                                    list.add(m);
                                }
                            }
                            List<Map<String, Object>> ipFail = PsdzSessionManager.formatEcuFailuresRaw(
                                PsdzPathXmlUtils.invokeOptionalNoArg(resObj, "getEcuSecFailureEcus"), localizer
                            );
                            Map<String, Object> ipOut = new LinkedHashMap<>();
                            ipOut.put("ecus", list);
                            ipOut.put("failures", ipFail);
                            out.put("ipsec", ipOut);
                            if (!ipFail.isEmpty()) {
                                errors.put("ipsec_failures", ipFail.size() + " ECU failure(s)");
                            }
                            if (!list.isEmpty()) {
                                anyData = true;
                            }
                        }
                    } else {
                        errors.put("ipsec", "readIpSecStateECUs is not supported in installed E-Sys version.");
                    }
                } catch (Throwable t) {
                    errors.put("ipsec", PsdzPathXmlUtils.compactErrorMessage(t));
                }
            }

            if (sections.contains("macsec") && secMgmt != null && !ecuIdCtos.isEmpty()) {
                try {
                    if (PsdzPathXmlUtils.hasMethod(secMgmt, "readMACsecStateECUs", Connection.class, Set.class)) {
                        Object r = PsdzPathXmlUtils.invokeMethod(
                            secMgmt, "readMACsecStateECUs",
                            new Class<?>[] { Connection.class, Set.class },
                            conn, ecuIdCtos
                        );
                        Object resObj = PsdzPathXmlUtils.invokeOptionalNoArg(r, "getResultObject");
                        if (resObj != null) {
                            List<Map<String, Object>> list = new ArrayList<>();
                            Object mapObj = PsdzPathXmlUtils.invokeOptionalNoArg(resObj, "getMACsecSuccessEcus");
                            if (mapObj instanceof Map<?, ?>) {
                                for (Map.Entry<?, ?> e : ((Map<?, ?>) mapObj).entrySet()) {
                                    ECUIdentifierCto cid = (e.getKey() instanceof ECUIdentifierCto) ? (ECUIdentifierCto) e.getKey() : null;
                                    Map<String, Object> m = new LinkedHashMap<>();
                                    m.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(cid));
                                    m.put("base_variant", cid != null ? cid.getBaseVariant() : null);
                                    m.put("macsec_state", PsdzPathXmlUtils.enumName(e.getValue()));
                                    list.add(m);
                                }
                            }
                            List<Map<String, Object>> mcFail = PsdzSessionManager.formatEcuFailuresRaw(
                                PsdzPathXmlUtils.invokeOptionalNoArg(resObj, "getEcuSecFailureEcus"), localizer
                            );
                            Map<String, Object> mcOut = new LinkedHashMap<>();
                            mcOut.put("ecus", list);
                            mcOut.put("failures", mcFail);
                            out.put("macsec", mcOut);
                            if (!mcFail.isEmpty()) {
                                errors.put("macsec_failures", mcFail.size() + " ECU failure(s)");
                            }
                            if (!list.isEmpty()) {
                                anyData = true;
                            }
                        }
                    } else {
                        errors.put("macsec", "readMACsecStateECUs is not supported in installed E-Sys version.");
                    }
                } catch (Throwable t) {
                    errors.put("macsec", PsdzPathXmlUtils.compactErrorMessage(t));
                }
            }

            if (sections.contains("acl") && secMgmt != null && svtObj != null && !ecuIdCtos.isEmpty()) {
                try {
                    Object rawAcl = null;
                    if (PsdzPathXmlUtils.hasMethod(secMgmt, "readAclStateECUs", Connection.class, Set.class, SVT.class)) {
                        rawAcl = PsdzPathXmlUtils.invokeMethod(
                            secMgmt,
                            "readAclStateECUs",
                            new Class<?>[] { Connection.class, Set.class, SVT.class },
                            conn, ecuIdCtos, svtObj
                        );
                    } else if (PsdzPathXmlUtils.hasMethod(secMgmt, "readAclStateECUs", Connection.class, Set.class)) {
                        rawAcl = PsdzPathXmlUtils.invokeMethod(
                            secMgmt,
                            "readAclStateECUs",
                            new Class<?>[] { Connection.class, Set.class },
                            conn, ecuIdCtos
                        );
                    } else {
                        errors.put("acl", "readAclStateECUs is not supported in installed E-Sys version.");
                    }
                    Object aclRes = PsdzPathXmlUtils.invokeOptionalNoArg(rawAcl, "getResultObject");
                    if (aclRes != null) {
                        List<Map<String, Object>> list = new ArrayList<>();
                        Object mapObj = PsdzPathXmlUtils.invokeOptionalNoArg(aclRes, "getAclSuccessEcus");
                        if (mapObj instanceof Map<?, ?>) {
                            for (Map.Entry<?, ?> e : ((Map<?, ?>) mapObj).entrySet()) {
                                ECUIdentifierCto cid = (e.getKey() instanceof ECUIdentifierCto) ? (ECUIdentifierCto) e.getKey() : null;
                                Map<String, Object> m = new LinkedHashMap<>();
                                m.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(cid));
                                m.put("base_variant", cid != null ? cid.getBaseVariant() : null);
                                m.put("acl_state", PsdzPathXmlUtils.enumName(e.getValue()));
                                list.add(m);
                            }
                        }
                        List<Map<String, Object>> aclFail = PsdzSessionManager.formatEcuFailuresRaw(
                            PsdzPathXmlUtils.invokeOptionalNoArg(aclRes, "getEcuSecFailureEcus"), localizer
                        );
                        Map<String, Object> aclOut = new LinkedHashMap<>();
                        aclOut.put("ecus", list);
                        aclOut.put("failures", aclFail);
                        out.put("acl", aclOut);
                        if (!aclFail.isEmpty()) {
                            errors.put("acl_failures", aclFail.size() + " ECU failure(s)");
                        }
                        if (!list.isEmpty()) {
                            anyData = true;
                        }
                    }
                } catch (Throwable t) {
                    errors.put("acl", PsdzPathXmlUtils.compactErrorMessage(t));
                }
            }

            if (sections.contains("features") && secMgmt != null && svtObj != null && !ecuIdCtos.isEmpty()) {
                try {
                    if (PsdzPathXmlUtils.hasMethod(secMgmt, "readEcuBasicSecurityFeatures", Connection.class, SVT.class, Set.class)) {
                        Object r = PsdzPathXmlUtils.invokeMethod(
                            secMgmt, "readEcuBasicSecurityFeatures",
                            new Class<?>[] { Connection.class, SVT.class, Set.class },
                            conn, svtObj, ecuIdCtos
                        );
                        Object resObj = PsdzPathXmlUtils.invokeOptionalNoArg(r, "getResultObject");
                        if (resObj != null) {
                            List<Map<String, Object>> list = new ArrayList<>();
                            Object mapObj = PsdzPathXmlUtils.invokeOptionalNoArg(resObj, "getSecurityFeatures");
                            if (mapObj instanceof Map<?, ?>) {
                                for (Map.Entry<?, ?> e : ((Map<?, ?>) mapObj).entrySet()) {
                                    Object f = e.getValue();
                                    if (f == null) continue;
                                    ECUIdentifierCto cid = (e.getKey() instanceof ECUIdentifierCto) ? (ECUIdentifierCto) e.getKey() : null;
                                    Map<String, Object> m = new LinkedHashMap<>();
                                    m.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(cid));
                                    m.put("base_variant", cid != null ? cid.getBaseVariant() : null);
                                    m.put("secure_token", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(f, "getSecureTokenFeature")));
                                    m.put("cert", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(f, "getCertFeature")));
                                    m.put("csr_keylist", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(f, "getCsrKeylistFeature")));
                                    m.put("secoc", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(f, "getSecOcFeature")));
                                    m.put("ipsec", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(f, "getIpSecFeature")));
                                    m.put("macsec", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(f, "getMacSecFeature")));
                                    m.put("eap", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(f, "getEapFeature")));
                                    list.add(m);
                                }
                            }
                            List<Map<String, Object>> featFail = PsdzSessionManager.formatEcuFailuresRaw(
                                PsdzPathXmlUtils.invokeOptionalNoArg(resObj, "getFailures"), localizer
                            );
                            Map<String, Object> featOut = new LinkedHashMap<>();
                            featOut.put("ecus", list);
                            featOut.put("failures", featFail);
                            out.put("basic_security_features", featOut);
                            if (!featFail.isEmpty()) {
                                errors.put("features_failures", featFail.size() + " ECU failure(s)");
                            }
                            if (!list.isEmpty()) {
                                anyData = true;
                            }
                        }
                    } else {
                        errors.put("features", "readEcuBasicSecurityFeatures is not supported in installed E-Sys version.");
                    }
                } catch (Throwable t) {
                    errors.put("features", PsdzPathXmlUtils.compactErrorMessage(t));
                }
            }

            if (sections.contains("token_import") && secMgmt != null && svtObj != null && !ecuIdCtos.isEmpty()) {
                try {
                    if (PsdzPathXmlUtils.hasMethod(secMgmt, "readEcuSecureTokenImportStatus", Connection.class, SVT.class, Set.class)) {
                        Object r = PsdzPathXmlUtils.invokeMethod(
                            secMgmt, "readEcuSecureTokenImportStatus",
                            new Class<?>[] { Connection.class, SVT.class, Set.class },
                            conn, svtObj, ecuIdCtos
                        );
                        Object resObj = PsdzPathXmlUtils.invokeOptionalNoArg(r, "getResultObject");
                        if (resObj != null) {
                            List<Map<String, Object>> list = new ArrayList<>();
                            Object mapObj = PsdzPathXmlUtils.invokeOptionalNoArg(resObj, "getImportStatus");
                            if (mapObj instanceof Map<?, ?>) {
                                for (Map.Entry<?, ?> e : ((Map<?, ?>) mapObj).entrySet()) {
                                    ECUIdentifierCto cid = (e.getKey() instanceof ECUIdentifierCto)
                                        ? (ECUIdentifierCto) e.getKey() : null;
                                    Map<String, Object> m = new LinkedHashMap<>();
                                    m.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(cid));
                                    m.put("base_variant", cid != null ? cid.getBaseVariant() : null);
                                    m.put("import_status", PsdzPathXmlUtils.enumName(e.getValue()));
                                    list.add(m);
                                }
                            }
                            List<Map<String, Object>> tiFail = PsdzSessionManager.formatEcuFailuresRaw(
                                PsdzPathXmlUtils.invokeOptionalNoArg(resObj, "getFailures"), localizer
                            );
                            Map<String, Object> tiOut = new LinkedHashMap<>();
                            tiOut.put("ecus", list);
                            tiOut.put("failures", tiFail);
                            out.put("token_import_status", tiOut);
                            if (!tiFail.isEmpty()) {
                                errors.put("token_import_failures", tiFail.size() + " ECU failure(s)");
                            }
                            if (!list.isEmpty()) {
                                anyData = true;
                            }
                        }
                    } else {
                        errors.put("token_import", "readEcuSecureTokenImportStatus is not supported in installed E-Sys version.");
                    }
                } catch (Throwable t) {
                    errors.put("token_import", PsdzPathXmlUtils.compactErrorMessage(t));
                }
            }

            if (sections.contains("ecu_uid") && secMgmt != null && svtObj != null && !ecuIdCtos.isEmpty()) {
                try {
                    GenericPsdzResult<ReadEcuUidResultCto> r = secMgmt.readEcuUid(conn, ecuIdCtos, svtObj);
                    if (r != null && r.getResultObject() != null) {
                        List<Map<String, Object>> list = new ArrayList<>();
                        if (r.getResultObject().getEcuUids() != null) {
                            for (Map.Entry<ECUIdentifierCto, EcuUidCto> e : r.getResultObject().getEcuUids().entrySet()) {
                                Map<String, Object> m = new LinkedHashMap<>();
                                m.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(e.getKey()));
                                m.put("base_variant", e.getKey() != null ? e.getKey().getBaseVariant() : null);
                                m.put("ecu_uid", e.getValue() != null ? e.getValue().getEcuUid() : null);
                                list.add(m);
                            }
                        }
                        List<Map<String, Object>> uidFail = PsdzSessionManager.formatEcuFailures(r.getResultObject().getEcuFailureResponse(), localizer);
                        Map<String, Object> uidOut = new LinkedHashMap<>();
                        uidOut.put("ecus", list);
                        uidOut.put("failures", uidFail);
                        out.put("ecu_uids", uidOut);
                        if (!uidFail.isEmpty()) {
                            errors.put("ecu_uid_failures", uidFail.size() + " ECU failure(s)");
                        }
                        if (!list.isEmpty()) {
                            anyData = true;
                        }
                    }
                } catch (Throwable t) {
                    errors.put("ecu_uid", PsdzPathXmlUtils.compactErrorMessage(t));
                }
            }

            if (sections.contains("cert_ca") && secMgmt != null && svtObj != null && !ecuIdCtos.isEmpty()) {
                try {
                    if (PsdzPathXmlUtils.hasMethod(secMgmt, "ecuCertReadCAStatus", Connection.class, SVT.class, Set.class)) {
                        Object r = PsdzPathXmlUtils.invokeMethod(
                            secMgmt,
                            "ecuCertReadCAStatus",
                            new Class<?>[] { Connection.class, SVT.class, Set.class },
                            conn, svtObj, ecuIdCtos
                        );
                        Object rObj = PsdzPathXmlUtils.invokeOptionalNoArg(r, "getResultObject");
                        if (rObj != null) {
                            List<Map<String, Object>> list = new ArrayList<>();
                            Object mapObj = PsdzPathXmlUtils.invokeOptionalNoArg(rObj, "getCertCaDataMap");
                            if (mapObj instanceof Map<?, ?>) {
                                for (Map.Entry<?, ?> e : ((Map<?, ?>) mapObj).entrySet()) {
                                    List<Map<String, Object>> certs = new ArrayList<>();
                                    if (e.getValue() instanceof Iterable<?>) {
                                        for (Object c : (Iterable<?>) e.getValue()) {
                                            if (c == null) continue;
                                            Map<String, Object> cm = new LinkedHashMap<>();
                                            cm.put("cn", PsdzPathXmlUtils.invokeOptionalNoArg(c, "getCACertOneCn"));
                                            Object fp = PsdzPathXmlUtils.invokeOptionalNoArg(c, "getCACertOneFingerprint");
                                            cm.put("fingerprint_hex", fp instanceof byte[] ? PsdzPathXmlUtils.bytesToHex((byte[]) fp) : null);
                                            certs.add(cm);
                                        }
                                    }
                                    ECUIdentifierCto cid = (e.getKey() instanceof ECUIdentifierCto)
                                        ? (ECUIdentifierCto) e.getKey() : null;
                                    Map<String, Object> m = new LinkedHashMap<>();
                                    m.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(cid));
                                    m.put("base_variant", cid != null ? cid.getBaseVariant() : null);
                                    m.put("ca_certs", certs);
                                    list.add(m);
                                }
                            }
                            List<Map<String, Object>> caFail = PsdzSessionManager.formatEcuFailuresRaw(
                                PsdzPathXmlUtils.invokeOptionalNoArg(rObj, "getFailures"), localizer
                            );
                            Map<String, Object> caOut = new LinkedHashMap<>();
                            caOut.put("ecus", list);
                            caOut.put("failures", caFail);
                            out.put("cert_ca_status", caOut);
                            if (!caFail.isEmpty()) {
                                errors.put("cert_ca_failures", caFail.size() + " ECU failure(s)");
                            }
                            if (!list.isEmpty()) {
                                anyData = true;
                            }
                        }
                    } else {
                        errors.put("cert_ca", "ecuCertReadCAStatus is not supported in installed E-Sys version.");
                    }
                } catch (Throwable t) {
                    errors.put("cert_ca", PsdzPathXmlUtils.compactErrorMessage(t));
                }
            }

            if (sections.contains("cert_crl") && secMgmt != null && svtObj != null && !ecuIdCtos.isEmpty()) {
                try {
                    if (PsdzPathXmlUtils.hasMethod(secMgmt, "ecuCertReadCrlStatus", Connection.class, SVT.class, Set.class)) {
                        Object r = PsdzPathXmlUtils.invokeMethod(
                            secMgmt,
                            "ecuCertReadCrlStatus",
                            new Class<?>[] { Connection.class, SVT.class, Set.class },
                            conn, svtObj, ecuIdCtos
                        );
                        Object rObj = PsdzPathXmlUtils.invokeOptionalNoArg(r, "getResultObject");
                        if (rObj != null) {
                            List<Map<String, Object>> list = new ArrayList<>();
                            Object mapObj = PsdzPathXmlUtils.invokeOptionalNoArg(rObj, "getCertCRLDataMap", "getCertCrlDataMap");
                            if (mapObj instanceof Map<?, ?>) {
                                for (Map.Entry<?, ?> e : ((Map<?, ?>) mapObj).entrySet()) {
                                    List<Map<String, Object>> crls = new ArrayList<>();
                                    if (e.getValue() instanceof Iterable<?>) {
                                        for (Object c : (Iterable<?>) e.getValue()) {
                                            if (c == null) continue;
                                            Map<String, Object> cm = new LinkedHashMap<>();
                                            cm.put("issuer_cn", PsdzPathXmlUtils.invokeOptionalNoArg(c, "getCrlIssuerCn"));
                                            Object fp = PsdzPathXmlUtils.invokeOptionalNoArg(c, "getCrlFingerprint");
                                            cm.put("fingerprint_hex", fp instanceof byte[] ? PsdzPathXmlUtils.bytesToHex((byte[]) fp) : null);
                                            Object iss = PsdzPathXmlUtils.invokeOptionalNoArg(c, "getCrlIssueTimestamp");
                                            cm.put("issue_timestamp_hex", iss instanceof byte[] ? PsdzPathXmlUtils.bytesToHex((byte[]) iss) : null);
                                            Object exp = PsdzPathXmlUtils.invokeOptionalNoArg(c, "getCrlExpiryTimestamp");
                                            cm.put("expiry_timestamp_hex", exp instanceof byte[] ? PsdzPathXmlUtils.bytesToHex((byte[]) exp) : null);
                                            crls.add(cm);
                                        }
                                    }
                                    ECUIdentifierCto cid = (e.getKey() instanceof ECUIdentifierCto)
                                        ? (ECUIdentifierCto) e.getKey() : null;
                                    Map<String, Object> m = new LinkedHashMap<>();
                                    m.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(cid));
                                    m.put("base_variant", cid != null ? cid.getBaseVariant() : null);
                                    m.put("crls", crls);
                                    list.add(m);
                                }
                            }
                            List<Map<String, Object>> crlFail = PsdzSessionManager.formatEcuFailuresRaw(
                                PsdzPathXmlUtils.invokeOptionalNoArg(rObj, "getFailures"), localizer
                            );
                            Map<String, Object> crlOut = new LinkedHashMap<>();
                            crlOut.put("ecus", list);
                            crlOut.put("failures", crlFail);
                            out.put("cert_crl_status", crlOut);
                            if (!crlFail.isEmpty()) {
                                errors.put("cert_crl_failures", crlFail.size() + " ECU failure(s)");
                            }
                            if (!list.isEmpty()) {
                                anyData = true;
                            }
                        }
                    } else {
                        errors.put("cert_crl", "ecuCertReadCrlStatus requires E-Sys 25.10+ (method not supported in installed E-Sys version).");
                    }
                } catch (Throwable t) {
                    errors.put("cert_crl", PsdzPathXmlUtils.compactErrorMessage(t));
                }
            }

            if (sections.contains("ecu_mode") && sfaSvc != null && svtObj != null && !ecuIdCtos.isEmpty()) {
                try {
                    GenericPsdzResult<ReadSecureEcuModeResultCto> r = sfaSvc.readSecureEcuMode(conn, ecuIdCtos, svtObj);
                    if (r != null && r.getResultObject() != null) {
                        List<Map<String, Object>> list = new ArrayList<>();
                        if (r.getResultObject().getSecureEcuModes() != null) {
                            for (Map.Entry<ECUIdentifierCto, SecureEcuModeEto> e : r.getResultObject().getSecureEcuModes().entrySet()) {
                                Map<String, Object> m = new LinkedHashMap<>();
                                m.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(e.getKey()));
                                m.put("base_variant", e.getKey() != null ? e.getKey().getBaseVariant() : null);
                                m.put("secure_ecu_mode", PsdzPathXmlUtils.enumName(e.getValue()));
                                list.add(m);
                            }
                        }
                        List<Map<String, Object>> modeFail = PsdzSessionManager.formatEcuFailures(r.getResultObject().getEcuFailureResponse(), localizer);
                        Map<String, Object> modeOut = new LinkedHashMap<>();
                        modeOut.put("ecus", list);
                        modeOut.put("failures", modeFail);
                        out.put("secure_ecu_modes", modeOut);
                        if (!modeFail.isEmpty()) {
                            errors.put("ecu_mode_failures", modeFail.size() + " ECU failure(s)");
                        }
                        if (!list.isEmpty()) {
                            anyData = true;
                        }
                    }
                } catch (Throwable t) {
                    errors.put("ecu_mode", PsdzPathXmlUtils.compactErrorMessage(t));
                }
            }

            if (sections.contains("sfa") && sfaSvc != null && svtObj != null) {
                try {
                    GenericPsdzResult<DiscoverFeatureStatusResultCto> r = sfaSvc.discoverAllFeatureStatus(conn, svtObj);
                    if (r != null && r.getResultObject() != null) {
                        List<Map<String, Object>> flist = new ArrayList<>();
                        if (r.getResultObject().getFeatureStatusSet() != null) {
                            for (FeatureStatusTo fs : r.getResultObject().getFeatureStatusSet()) {
                                if (fs == null) continue;
                                String da = fs.getDiagAddress() != null ? PsdzPathXmlUtils.normalizeEcuHex(fs.getDiagAddress().getOffsetAsHex()) : null;
                                if (!addrFilter.isEmpty() && (da == null || !addrFilter.contains(da))) continue;
                                Map<String, Object> m = new LinkedHashMap<>();
                                m.put("diag_addr", da);
                                m.put("feature_id", fs.getFeatureId() != null ? fs.getFeatureId().toString() : null);
                                m.put("feature_status", PsdzPathXmlUtils.enumName(fs.getFeatureStatus()));
                                m.put("validation_status", PsdzPathXmlUtils.enumName(fs.getValidationStatus()));
                                flist.add(m);
                            }
                        }
                        Map<String, Object> sfaOut = new LinkedHashMap<>();
                        sfaOut.put("feature_count", flist.size());
                        sfaOut.put("features", flist);
                        boolean sfaFailed = r.getResultObject().getFailure() != null && !r.getResultObject().getFailure().isBlank();
                        if (sfaFailed) {
                            sfaOut.put("failure", r.getResultObject().getFailure());
                            errors.put("sfa_failure", r.getResultObject().getFailure());
                        }
                        out.put("sfa_features", sfaOut);
                        if (!flist.isEmpty() || (!sfaFailed && sections.size() == 1)) {
                            anyData = true;
                        }
                    }
                } catch (Throwable t) {
                    errors.put("sfa", PsdzPathXmlUtils.compactErrorMessage(t));
                }
            }

            if (sections.contains("ncd_qual")) {
                try {
                    SecureCoding scSvc = PsdzSessionManager.secureCoding;
                    if (scSvc == null) {
                        scSvc = ServiceLocator.locate(SecureCoding.class);
                    }
                    if (scSvc == null) {
                        errors.put("ncd_qual", "PSdZ SecureCoding service is unavailable.");
                    } else if (!PsdzPathXmlUtils.hasMethod(scSvc, "readNcdQualificationInfo", Connection.class, ECUIdentifier.class)) {
                        errors.put("ncd_qual", "readNcdQualificationInfo requires E-Sys 26.10+ (method not supported in installed E-Sys version).");
                    } else if (!ecuIdsByKey.isEmpty()) {
                        List<Map<String, Object>> ncdList = new ArrayList<>();
                        List<Map<String, Object>> ncdFail = new ArrayList<>();
                        for (ECUIdentifier ecuId : ecuIdsByKey.values()) {
                            String da = ecuId.getDiagAddress() != null
                                ? PsdzPathXmlUtils.normalizeEcuHex(ecuId.getDiagAddress().getOffsetAsHex()) : null;
                            try {
                                Object info = PsdzPathXmlUtils.invokeMethod(
                                    scSvc,
                                    "readNcdQualificationInfo",
                                    new Class<?>[] { Connection.class, ECUIdentifier.class },
                                    conn, ecuId
                                );
                                if (info == null) continue;
                                Map<String, Object> m = new LinkedHashMap<>();
                                m.put("diag_addr", da);
                                m.put("base_variant", ecuId.getBaseVariant());
                                m.put("vin_received", PsdzPathXmlUtils.invokeOptionalNoArg(info, "isVinReceived"));
                                m.put("vpc_received", PsdzPathXmlUtils.invokeOptionalNoArg(info, "isVpcReceived"));
                                Object ab = PsdzPathXmlUtils.invokeOptionalNoArg(info, "getAnalysisByte");
                                m.put("analysis_byte", ab);
                                if (ab instanceof Number) {
                                    m.put("analysis_byte_hex", String.format("0x%02X", ((Number) ab).intValue() & 0xFF));
                                }
                                m.put("ncd_state", PsdzPathXmlUtils.invokeOptionalNoArg(info, "getNcdState"));
                                ncdList.add(m);
                            } catch (Throwable perEcuErr) {
                                Map<String, Object> fm = new LinkedHashMap<>();
                                fm.put("diag_addr", da);
                                fm.put("base_variant", ecuId.getBaseVariant());
                                fm.put("error", PsdzPathXmlUtils.compactErrorMessage(perEcuErr));
                                ncdFail.add(fm);
                            }
                        }
                        Map<String, Object> ncdOut = new LinkedHashMap<>();
                        ncdOut.put("ecus", ncdList);
                        ncdOut.put("failures", ncdFail);
                        out.put("ncd_qualification", ncdOut);
                        if (!ncdFail.isEmpty()) {
                            errors.put("ncd_qual_failures", ncdFail.size() + " ECU failure(s)");
                        }
                        if (!ncdList.isEmpty()) {
                            anyData = true;
                        }
                    }
                } catch (Throwable t) {
                    errors.put("ncd_qual", PsdzPathXmlUtils.compactErrorMessage(t));
                }
            }

            boolean overallOk = (anyData || (doUnlockGw && unlockOk)) && authOk && unlockOk;
            out.put("auth_ok", authOk);
            if (doUnlockGw) {
                out.put("unlock_ok", unlockOk);
            }
            out.put("partial_errors", !errors.isEmpty());
            out.put("ok", overallOk);
            if (!overallOk) {
                if (!authOk || !unlockOk) {
                    out.put("error", "Secure diagnostics authentication/unlock failed: "
                        + errors.getOrDefault("secure_diagnostics_auth", "unknown error"));
                } else {
                    out.put("error", "No secure diagnostic section data returned from vehicle");
                }
            }
            out.put("errors", errors);
        } catch (Throwable ex) {
            // Keep the completed steps in the reply: without them a later read error looks like a failed unlock.
            if (ex instanceof Error && !out.containsKey("completed_steps")) throw (Error) ex;
            primaryErr = ex;
        } finally {
            PsdzLiveVehicleService.CloseResult closeRes = PsdzLiveVehicleService.closeOwnedConnection(conn, true);
            if (primaryErr != null) {
                out = PsdzLiveVehicleService.buildOwnedConnectionErrorResponse(out, primaryErr, closeRes);
                if (out.containsKey("completed_steps")) {
                    out.put("do_not_retry_vehicle_operation", true);
                    out.put("error", "Completed: " + out.get("completed_steps") + ". The status read after it failed: " + out.get("error"));
                }
            } else {
                closeRes.applyTo(out);
            }
        }
        return out;
    }

    static Map<String, Object> handleLiveKdsCheck(JsonObject req) throws Exception {
        int rawRetries = PsdzPathXmlUtils.optInt(req, "retries") != null ? PsdzPathXmlUtils.optInt(req, "retries") : 1;
        int retries = Math.max(0, Math.min(rawRetries, 10));
        int rawTimeout = PsdzPathXmlUtils.optInt(req, "timeout_ms") != null ? PsdzPathXmlUtils.optInt(req, "timeout_ms") : 10000;
        int timeoutMs = Math.max(1000, Math.min(rawTimeout, 120000));
        boolean sp25 = PsdzPathXmlUtils.optBool(req, "sp25", false);
        boolean quickCheck = PsdzPathXmlUtils.optBool(req, "quick_check", true);
        boolean readKdsData = PsdzPathXmlUtils.optBool(req, "read_kds_data", false);

        KdsIdCto explicitKid = null;
        String explicitKdsId = PsdzPathXmlUtils.optString(req, "kds_id");
        if (explicitKdsId != null && !explicitKdsId.isBlank()) {
            String clean = explicitKdsId.trim();
            int v = (clean.startsWith("0x") || clean.startsWith("0X"))
                ? Integer.parseInt(clean.substring(2), 16)
                : Integer.parseInt(clean);
            explicitKid = new KdsIdCto(v);
        }

        PsdzSessionManager.LiveConnContext ctx = PsdzSessionManager.openPsdzConnection(req);
        Connection conn = ctx.conn;
        Map<String, Object> out = new LinkedHashMap<>();
        Map<String, String> errors = new LinkedHashMap<>();
        out.put("read_only", true);
        out.put("gateway_uri", ctx.gatewayUri);
        out.put("interface", ctx.iface);
        Exception primaryErr = null;
        try {
            String reqVin = PsdzPathXmlUtils.optString(req, "vin");
            if (reqVin != null && !reqVin.isBlank()) {
                PsdzSessionManager.verifyLiveVinMatches(conn, reqVin, true);
            }
            Kds kds = ServiceLocator.locate(Kds.class);
            MessageLocalizer localizer = PsdzSessionManager.tryLocateLocalizer();

            Map<Integer, KdsIdCto> dedupIds = new LinkedHashMap<>();
            List<Map<String, Object>> refurbishClients = new ArrayList<>();
            boolean refurbishSucceeded = false;
            try {
                KdsClientsForRefurbishResultCto refRes = kds.getKdsClientsForRefurbish(conn, retries, timeoutMs);
                if (refRes != null) {
                    if (refRes.getKdsIds() != null) {
                        for (KdsIdCto kid : refRes.getKdsIds()) {
                            if (kid == null) continue;
                            dedupIds.putIfAbsent(kid.getValue(), kid);
                            Map<String, Object> m = new LinkedHashMap<>();
                            m.put("kds_id", kid.getValue());
                            m.put("kds_id_hex", kid.getAsHexString());
                            refurbishClients.add(m);
                        }
                    }
                    KdsFailureResponseCto fail = refRes.getKdsFailureResponse();
                    if (fail != null) {
                        String failMsg = PsdzSessionManager.localizeMessage(localizer, fail.getCause());
                        out.put("refurbish_failure", failMsg);
                        errors.put("refurbish_failure", (failMsg != null && !failMsg.isBlank()) ? failMsg : "KDS refurbish failure");
                    } else {
                        refurbishSucceeded = true;
                    }
                }
            } catch (Throwable t) {
                errors.put("get_kds_clients_for_refurbish", PsdzPathXmlUtils.compactErrorMessage(t));
            }
            out.put("refurbish_clients", refurbishClients);

            if (explicitKid != null) {
                dedupIds.putIfAbsent(explicitKid.getValue(), explicitKid);
            }

            List<Map<String, Object>> quickResults = new ArrayList<>();
            if (quickCheck && !dedupIds.isEmpty()) {
                for (KdsIdCto kid : dedupIds.values()) {
                    try {
                        PerformQuickKdsCheckResultCto qr;
                        if (sp25) {
                            Class<?>[] boxedSig = new Class<?>[] { Connection.class, KdsIdCto.class, Integer.class, Integer.class };
                            Class<?>[] primSig = new Class<?>[] { Connection.class, KdsIdCto.class, int.class, int.class };
                            Class<?>[] useSig = PsdzPathXmlUtils.hasMethod(kds, "performQuickKdsCheckSP25", boxedSig)
                                ? boxedSig
                                : (PsdzPathXmlUtils.hasMethod(kds, "performQuickKdsCheckSP25", primSig) ? primSig : null);
                            if (useSig == null) {
                                throw new UnsupportedOperationException("performQuickKdsCheckSP25 requires E-Sys 25+");
                            }
                            Object rawQr = PsdzPathXmlUtils.invokeMethod(
                                kds,
                                "performQuickKdsCheckSP25",
                                useSig,
                                conn, kid, Integer.valueOf(retries), Integer.valueOf(timeoutMs)
                            );
                            qr = (rawQr instanceof PerformQuickKdsCheckResultCto) ? (PerformQuickKdsCheckResultCto) rawQr : null;
                        } else {
                            qr = kds.performQuickKdsCheck(conn, kid, retries, timeoutMs);
                        }
                        if (qr == null) continue;
                        Map<String, Object> qm = new LinkedHashMap<>();
                        qm.put("kds_id", kid.getValue());
                        qm.put("kds_id_hex", kid.getAsHexString());
                        qm.put("action_status", PsdzPathXmlUtils.enumName(qr.getKdsActionStatus()));
                        qm.put("action_error_code", PsdzPathXmlUtils.invokeOptionalNoArg(qr, "getActionErrorCode"));
                        if (qr.getKdsFailureResponse() != null) {
                            String qFailMsg = PsdzSessionManager.localizeMessage(localizer, qr.getKdsFailureResponse().getCause());
                            qm.put("failure", qFailMsg);
                            errors.put("quick_check_" + kid.getAsHexString(), (qFailMsg != null && !qFailMsg.isBlank()) ? qFailMsg : "KDS quick check failure");
                        }
                        List<Map<String, Object>> sub = new ArrayList<>();
                        if (qr.getKdsQuickCheckResults() != null) {
                            for (KdsQuickCheckResultCto s : qr.getKdsQuickCheckResults()) {
                                if (s == null) continue;
                                Map<String, Object> sm = new LinkedHashMap<>();
                                sm.put("kds_id", s.getKdsId() != null ? s.getKdsId().getValue() : null);
                                sm.put("kds_id_hex", s.getKdsId() != null ? s.getKdsId().getAsHexString() : null);
                                sm.put("result", PsdzPathXmlUtils.enumName(s.getQuickCheckResult()));
                                sub.add(sm);
                            }
                        }
                        qm.put("quick_check_results", sub);
                        quickResults.add(qm);
                    } catch (Throwable t) {
                        errors.put("quick_check_" + kid.getAsHexString(), PsdzPathXmlUtils.compactErrorMessage(t));
                    }
                }
            }
            out.put("quick_checks", quickResults);
            boolean anyQuickSucceeded = false;
            boolean explicitQuickSucceeded = false;
            for (Map<String, Object> qm : quickResults) {
                String qErrKey = "quick_check_" + String.valueOf(qm.get("kds_id_hex"));
                if (qm.containsKey("failure")) {
                    Object failObj = qm.get("failure");
                    String failStr = failObj != null ? failObj.toString().trim() : "";
                    errors.putIfAbsent(qErrKey, !failStr.isEmpty() ? failStr : "KDS quick check failure");
                    continue;
                }
                Object errCodeObj = qm.get("action_error_code");
                if (errCodeObj instanceof Number && ((Number) errCodeObj).longValue() != 0L) {
                    errors.putIfAbsent(qErrKey, "action_error_code=" + errCodeObj);
                    continue;
                }
                if (errCodeObj instanceof String && !((String) errCodeObj).isBlank() && !"0".equals(((String) errCodeObj).trim())) {
                    errors.putIfAbsent(qErrKey, "action_error_code=" + ((String) errCodeObj).trim());
                    continue;
                }
                if (!isKdsActionComplete(qm.get("action_status"))) {
                    errors.putIfAbsent(qErrKey, "action_status=" + qm.get("action_status"));
                    continue;
                }
                Object qcrObj = qm.get("quick_check_results");
                if (!(qcrObj instanceof List) || ((List<?>) qcrObj).isEmpty()) {
                    continue;
                }
                anyQuickSucceeded = true;
                if (explicitKid != null && qm.get("kds_id") instanceof Number
                    && ((Number) qm.get("kds_id")).intValue() == explicitKid.getValue()) {
                    explicitQuickSucceeded = true;
                }
            }
            List<Map<String, Object>> kdsDataResults = new ArrayList<>();
            boolean anyKdsDataSucceeded = false;
            boolean explicitKdsDataSucceeded = false;
            boolean kdsDataUnsupported = false;
            if (readKdsData) {
                String kdsDataMethod = sp25 ? "requestKdsDataSP25" : "requestKdsDataSP21";
                Class<?>[] boxedSig = new Class<?>[] { Connection.class, KdsIdCto.class, Integer.class, Integer.class };
                Class<?>[] primSig = new Class<?>[] { Connection.class, KdsIdCto.class, int.class, int.class };
                Class<?>[] useSig = PsdzPathXmlUtils.hasMethod(kds, kdsDataMethod, boxedSig)
                    ? boxedSig
                    : (PsdzPathXmlUtils.hasMethod(kds, kdsDataMethod, primSig) ? primSig : null);
                if (useSig == null) {
                    kdsDataUnsupported = true;
                    errors.put("kds_data", kdsDataMethod + " requires E-Sys 25.10+ (method not supported in installed E-Sys version).");
                } else if (!dedupIds.isEmpty()) {
                    for (KdsIdCto kid : dedupIds.values()) {
                        try {
                            Object rawList = PsdzPathXmlUtils.invokeMethod(
                                kds,
                                kdsDataMethod,
                                useSig,
                                conn, kid, Integer.valueOf(retries), Integer.valueOf(timeoutMs)
                            );
                            if (rawList instanceof Iterable<?>) {
                                for (Object rec : (Iterable<?>) rawList) {
                                    if (rec == null) continue;
                                    Map<String, Object> dm = formatKdsDataRecord(rec, kid, sp25, localizer, errors);
                                    kdsDataResults.add(dm);
                                    if (!dm.containsKey("failure")) {
                                        anyKdsDataSucceeded = true;
                                        if (explicitKid != null && dm.get("kds_id") instanceof Number
                                            && ((Number) dm.get("kds_id")).intValue() == explicitKid.getValue()) {
                                            explicitKdsDataSucceeded = true;
                                        }
                                    }
                                }
                            }
                        } catch (Throwable t) {
                            errors.put("kds_data_" + kid.getAsHexString(), PsdzPathXmlUtils.compactErrorMessage(t));
                        }
                    }
                }
                out.put("kds_data_variant", sp25 ? "SP25" : "SP21");
                out.put("kds_data", kdsDataResults);
            }

            boolean kdsOk;
            if (quickCheck && explicitKid != null) {
                kdsOk = explicitQuickSucceeded || (readKdsData && explicitKdsDataSucceeded);
            } else if (quickCheck && !dedupIds.isEmpty()) {
                kdsOk = anyQuickSucceeded || (readKdsData && anyKdsDataSucceeded);
            } else if (readKdsData && kdsDataUnsupported) {
                kdsOk = false;
            } else if (readKdsData && explicitKid != null) {
                kdsOk = explicitKdsDataSucceeded;
            } else if (readKdsData && !dedupIds.isEmpty()) {
                kdsOk = anyKdsDataSucceeded;
            } else {
                kdsOk = refurbishSucceeded || anyQuickSucceeded;
            }
            out.put("partial_errors", !errors.isEmpty());
            out.put("ok", kdsOk);
            if (!kdsOk) {
                out.put("error", (quickCheck && explicitKid != null)
                    ? ("Explicit KDS quick check failed for kds_id=" + explicitKid.getAsHexString())
                    : "KDS check returned no valid data");
            }
            out.put("errors", errors);
        } catch (Exception ex) {
            primaryErr = ex;
        } finally {
            PsdzLiveVehicleService.CloseResult closeRes = PsdzLiveVehicleService.closeOwnedConnection(conn, true);
            if (primaryErr != null) {
                out = PsdzLiveVehicleService.buildOwnedConnectionErrorResponse(out, primaryErr, closeRes);
            } else {
                closeRes.applyTo(out);
            }
        }
        return out;
    }

    static Map<String, Object> handleLiveProgrammingTokenRequest(JsonObject req) throws Exception {
        String mode = PsdzPathXmlUtils.optString(req, "mode");
        if (mode == null || mode.isBlank()) mode = "programming_tokens";
        String m = mode.trim().toLowerCase(Locale.ROOT);
        if (!"protection_token_offline".equals(m) && !"programming_tokens".equals(m)) {
            throw new IllegalArgumentException("Unknown mode '" + mode + "'. Valid: programming_tokens, protection_token_offline");
        }
        String outFileStr = PsdzPathXmlUtils.validateSafePath(PsdzPathXmlUtils.reqString(req, "out_file"), true);
        PsdzPathXmlUtils.assertPathUnderAllowedWriteRoots(outFileStr, true);
        File outFile = new File(outFileStr).getAbsoluteFile();
        File parentDir = outFile.getParentFile();

        ProgrammingTokenManagement ptm = ServiceLocator.locate(ProgrammingTokenManagement.class);
        if (ptm == null) {
            throw new IllegalStateException("PSdZ ProgrammingTokenManagement service is unavailable.");
        }
        MessageLocalizer localizer = PsdzSessionManager.tryLocateLocalizer();

        if ("protection_token_offline".equals(m)) {
            List<String> rawUids = PsdzPathXmlUtils.optStringList(req, "ecu_uids");
            if (rawUids.isEmpty()) {
                throw new IllegalArgumentException("ecu_uids (list of ECU UID hex strings) is required for mode='protection_token_offline'");
            }
            List<EcuUidCto> uidCtos = new ArrayList<>();
            for (String u : rawUids) {
                uidCtos.add(new EcuUidCto(u.trim()));
            }
            if (parentDir != null && !parentDir.exists() && !parentDir.mkdirs() && !parentDir.isDirectory()) {
                throw new IOException("Failed to create parent directory: " + parentDir.getAbsolutePath());
            }
            File tmpOut = new File(parentDir, "." + outFile.getName() + "." + UUID.randomUUID().toString().replace("-", "").substring(0, 8) + ".tmp");
            boolean wroteFresh = false;
            try {
                if (!PsdzPathXmlUtils.hasMethod(ptm, "requestProgrammingProtectionTokenOffline", List.class, File.class)) {
                    throw new UnsupportedOperationException("requestProgrammingProtectionTokenOffline is not supported in installed E-Sys version (requires E-Sys 23+).");
                }
                try {
                    PsdzPathXmlUtils.invokeMethod(
                        ptm, "requestProgrammingProtectionTokenOffline",
                        new Class<?>[] { List.class, File.class },
                        uidCtos, tmpOut
                    );
                } catch (Throwable t) {
                    if (t instanceof Exception) throw (Exception) t;
                    if (t instanceof Error) throw (Error) t;
                    throw new RuntimeException(t);
                }
                if (tmpOut.exists() && tmpOut.isFile() && tmpOut.length() > 0) {
                    PsdzPathXmlUtils.moveFileAtomically(tmpOut, outFile);
                    wroteFresh = true;
                }
            } finally {
                try { Files.deleteIfExists(tmpOut.toPath()); } catch (Throwable ignored) {}
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", wroteFresh);
            if (!wroteFresh) out.put("error", "Programming protection token request completed but fresh non-empty output file was not written");
            out.put("mode", m);
            out.put("ecu_uid_count", uidCtos.size());
            out.put("out_file", outFile.getAbsolutePath());
            out.put("exists", outFile.exists());
            out.put("wrote_fresh_file", wroteFresh);
            return out;
        }

        String vinStr = PsdzPathXmlUtils.reqString(req, "vin");
        VIN vinObj = PsdzSessionManager.parsePsdzVin(vinStr);
        if (vinObj == null || vinObj == VIN.EMPTY_VIN) {
            throw new IllegalArgumentException("Invalid VIN for programming_tokens request: '" + vinStr + "'");
        }
        String talFile = PsdzPathXmlUtils.reqString(req, "tal_file");
        String svtIstFile = PsdzPathXmlUtils.reqString(req, "svt_ist_file");
        String svtSollFile = PsdzPathXmlUtils.reqString(req, "svt_soll_file");

        TAL tal = PsdzSvtTalKisService.loadTalFromFile(talFile);
        SVT svtIst = PsdzSvtTalKisService.loadSvtFromFile(svtIstFile);
        SVT svtSoll = PsdzSvtTalKisService.loadSvtFromFile(svtSollFile);
        if (parentDir != null && !parentDir.exists() && !parentDir.mkdirs() && !parentDir.isDirectory()) {
            throw new IOException("Failed to create parent directory: " + parentDir.getAbsolutePath());
        }

        if (!PsdzPathXmlUtils.hasMethod(ptm, "requestProgrammingTokensOfflineWithGenericResult", Connection.class, VIN.class, TAL.class, SVT.class, SVT.class, File.class)) {
            throw new UnsupportedOperationException("requestProgrammingTokensOfflineWithGenericResult is not supported in installed E-Sys version (requires E-Sys 23+).");
        }

        PsdzSessionManager.LiveConnContext ctx = PsdzSessionManager.openPsdzConnection(req);
        Connection conn = ctx.conn;
        File tmpOut = new File(parentDir, "." + outFile.getName() + "." + UUID.randomUUID().toString().replace("-", "").substring(0, 8) + ".tmp");
        Map<String, Object> out = null;
        Exception primaryErr = null;
        try {
            PsdzSessionManager.verifyLiveVinMatches(conn, vinStr, true);
            Object res;
            try {
                res = PsdzPathXmlUtils.invokeMethod(
                    ptm, "requestProgrammingTokensOfflineWithGenericResult",
                    new Class<?>[] { Connection.class, VIN.class, TAL.class, SVT.class, SVT.class, File.class },
                    conn, vinObj, tal, svtIst, svtSoll, tmpOut
                );
            } catch (Throwable t) {
                if (t instanceof Exception) throw (Exception) t;
                if (t instanceof Error) throw (Error) t;
                throw new RuntimeException(t);
            }
            boolean wroteFresh = false;
            if (tmpOut.exists() && tmpOut.isFile() && tmpOut.length() > 0) {
                PsdzPathXmlUtils.moveFileAtomically(tmpOut, outFile);
                wroteFresh = true;
            }
            List<Map<String, Object>> tokList = new ArrayList<>();
            List<Map<String, Object>> failList = new ArrayList<>();
            Object ptr = PsdzPathXmlUtils.invokeOptionalNoArg(res, "getResultObject");
            if (ptr != null) {
                Object toksObj = PsdzPathXmlUtils.invokeOptionalNoArg(ptr, "getTokens");
                if (toksObj instanceof Iterable<?>) {
                    for (Object o : (Iterable<?>) toksObj) {
                        if (!(o instanceof ProgrammingTokenCto)) continue;
                        ProgrammingTokenCto tk = (ProgrammingTokenCto) o;
                        Map<String, Object> tm = new LinkedHashMap<>();
                        tm.put("token_version", tk.getTokenVersion());
                        tm.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(tk.getECUIdentifierCto()));
                        tm.put("base_variant", tk.getECUIdentifierCto() != null ? tk.getECUIdentifierCto().getBaseVariant() : null);
                        tm.put("ecu_uid", tk.getEcuUidCto() != null ? tk.getEcuUidCto().getEcuUid() : null);
                        tm.put("is_signed", tk.isIsSigned());
                        tokList.add(tm);
                    }
                }
                failList = PsdzSessionManager.formatEcuFailuresRaw(
                    PsdzPathXmlUtils.invokeOptionalNoArg(ptr, "getFailures"), localizer
                );
            }
            boolean hasResult = ptr != null;
            boolean ok = hasResult && failList.isEmpty() && (!tokList.isEmpty() || wroteFresh);
            boolean partialOk = hasResult && !failList.isEmpty() && (!tokList.isEmpty() || wroteFresh);
            out = new LinkedHashMap<>();
            out.put("ok", ok);
            out.put("partial_ok", partialOk);
            if (!ok) {
                out.put("error", partialOk
                    ? "Programming token request partially failed (" + failList.size() + " ECU failure(s))"
                    : "Programming token request returned no tokens/file or failed");
            }
            out.put("mode", m);
            out.put("gateway_uri", ctx.gatewayUri);
            out.put("out_file", outFile.getAbsolutePath());
            out.put("exists", outFile.exists());
            out.put("wrote_fresh_file", wroteFresh);
            out.put("token_count", tokList.size());
            out.put("tokens", tokList);
            out.put("failures", failList);
        } catch (Exception ex) {
            primaryErr = ex;
        } finally {
            try { Files.deleteIfExists(tmpOut.toPath()); } catch (Throwable ignored) {}
            PsdzLiveVehicleService.CloseResult closeRes = PsdzLiveVehicleService.closeOwnedConnection(conn, true);
            if (primaryErr != null) {
                Map<String, Object> errBase = new LinkedHashMap<>();
                errBase.put("mode", m);
                errBase.put("gateway_uri", ctx.gatewayUri);
                errBase.put("out_file", outFile.getAbsolutePath());
                out = PsdzLiveVehicleService.buildOwnedConnectionErrorResponse(errBase, primaryErr, closeRes);
            } else if (out != null) {
                closeRes.applyTo(out);
            }
        }
        return out;
    }

    /** PSdZ also reports IN_PROGRESS, PARTIAL and FORBIDDEN here, so only SUCCESS counts as a finished check. */
    static boolean isKdsActionComplete(Object actionStatus) {
        return actionStatus != null && "SUCCESS".equalsIgnoreCase(actionStatus.toString().trim());
    }

    private static Map<String, Object> formatKdsDataRecord(
        Object rec,
        KdsIdCto fallbackKid,
        boolean sp25,
        MessageLocalizer localizer,
        Map<String, String> errors
    ) {
        Map<String, Object> dm = new LinkedHashMap<>();
        Object kidObj = PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getKdsId");
        KdsIdCto recKid = (kidObj instanceof KdsIdCto) ? (KdsIdCto) kidObj : fallbackKid;
        dm.put("kds_id", recKid != null ? recKid.getValue() : null);
        dm.put("kds_id_hex", recKid != null ? recKid.getAsHexString() : null);
        dm.put("index", PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getIndex"));
        dm.put("result_state", PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getResultState"));
        Object verObj = PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getVersionHex");
        dm.put("version_hex", verObj instanceof Number ? String.format("0x%X", ((Number) verObj).longValue()) : verObj);
        dm.put("individualization", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getIndividualization")));
        dm.put("pairing", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getPairing")));
        dm.put("verification", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getVerification")));
        dm.put("reaction", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getReaction")));
        dm.put("group_reaction", PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getGroupReaction"));
        dm.put("verification_freq", PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getVerificationFreq"));
        dm.put("debouncing_counter", PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getDebouncingCounter"));
        dm.put("last_err_code", PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getLastErrCode"));
        Object uidBytes = PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getEcuUid");
        dm.put("ecu_uid_hex", uidBytes instanceof byte[] ? PsdzPathXmlUtils.bytesToHex((byte[]) uidBytes) : null);
        Object vinBytes = PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getVin17");
        if (vinBytes instanceof byte[]) {
            byte[] vb = (byte[]) vinBytes;
            dm.put("vin17_hex", PsdzPathXmlUtils.bytesToHex(vb));
            String ascii = new String(vb, StandardCharsets.US_ASCII).trim();
            if (ascii.matches("^[A-HJ-NPR-Z0-9]{17}$")) {
                dm.put("vin17", ascii);
            }
        } else {
            dm.put("vin17_hex", null);
        }
        if (sp25) {
            dm.put("locking", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getLocking")));
            Object featId = PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getLastTokenFeatureId");
            dm.put("last_token_feature_id_hex", featId instanceof byte[] ? PsdzPathXmlUtils.bytesToHex((byte[]) featId) : null);
            Object ts = PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getLastTokenTimestamp");
            dm.put("last_token_timestamp_hex", ts instanceof byte[] ? PsdzPathXmlUtils.bytesToHex((byte[]) ts) : null);
        } else {
            dm.put("operation_mode", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getOperationMode")));
            dm.put("dh_key", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getDhKey")));
            dm.put("platform_integrity", PsdzPathXmlUtils.enumName(PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getPlatformIntegrity")));
            Object uData = PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getUserData");
            dm.put("user_data_hex", uData instanceof byte[] ? PsdzPathXmlUtils.bytesToHex((byte[]) uData) : null);
        }
        Object failObj = PsdzPathXmlUtils.invokeOptionalNoArg(rec, "getKdsFailureResponse");
        if (failObj instanceof KdsFailureResponseCto) {
            String fMsg = PsdzSessionManager.localizeMessage(localizer, ((KdsFailureResponseCto) failObj).getCause());
            dm.put("failure", fMsg);
            String errKey = "kds_data_" + (recKid != null ? recKid.getAsHexString() : "unknown");
            errors.putIfAbsent(errKey, (fMsg != null && !fMsg.isBlank()) ? fMsg : "KDS data request failure");
        }
        return dm;
    }

    static Map<String, Object> handleProgrammingProtection(JsonObject req) throws Exception {
        String talFile = PsdzPathXmlUtils.reqString(req, "tal_file");
        String svtFile = PsdzPathXmlUtils.reqString(req, "svt_file");
        boolean rsuTestMode = PsdzPathXmlUtils.optBool(req, "rsu_test_mode", false);

        TAL tal = PsdzSvtTalKisService.loadTalFromFile(talFile);
        SVT svt = PsdzSvtTalKisService.loadSvtFromFile(svtFile);

        Logic logicSvc = PsdzSessionManager.logic != null ? PsdzSessionManager.logic : ServiceLocator.locate(Logic.class);
        if (logicSvc == null) {
            throw new IllegalStateException("PSdZ Logic service is unavailable.");
        }

        Object rawResult;
        boolean has3Arg = PsdzPathXmlUtils.hasMethod(
            logicSvc, "generateSweListForProgrammingProtection", TAL.class, SVT.class, boolean.class
        );
        try {
            if (has3Arg) {
                rawResult = PsdzPathXmlUtils.invokeMethod(
                    logicSvc,
                    "generateSweListForProgrammingProtection",
                    new Class<?>[] { TAL.class, SVT.class, boolean.class },
                    tal, svt, Boolean.valueOf(rsuTestMode)
                );
            } else if (rsuTestMode) {
                throw new UnsupportedOperationException(
                    "Logic.generateSweListForProgrammingProtection(TAL, SVT, boolean) requires E-Sys 26.10+ (rsu_test_mode is not supported in installed E-Sys version)."
                );
            } else if (PsdzPathXmlUtils.hasMethod(logicSvc, "generateSweListForProgrammingProtection", TAL.class, SVT.class)) {
                rawResult = PsdzPathXmlUtils.invokeMethod(
                    logicSvc,
                    "generateSweListForProgrammingProtection",
                    new Class<?>[] { TAL.class, SVT.class },
                    tal, svt
                );
            } else {
                throw new UnsupportedOperationException(
                    "Logic.generateSweListForProgrammingProtection requires E-Sys 26.10+ (method not supported in installed E-Sys version)."
                );
            }
        } catch (UnsupportedOperationException uoe) {
            throw uoe;
        } catch (Exception ex) {
            throw ex;
        } catch (Throwable t) {
            throw new RuntimeException(PsdzPathXmlUtils.compactErrorMessage(t), t);
        }

        if (rawResult == null) {
            throw new IllegalStateException("Logic.generateSweListForProgrammingProtection returned null");
        }

        List<Map<String, Object>> ecuList = new ArrayList<>();
        List<String> sweList = new ArrayList<>();
        byte[] sweBytes = null;
        Object ecusObj = PsdzPathXmlUtils.invokeOptionalNoArg(rawResult, "getProgrammingProtectionEcus");
        if (ecusObj instanceof Iterable<?>) {
            for (Object item : (Iterable<?>) ecusObj) {
                if (item == null) continue;
                ECUIdentifierCto cid = (item instanceof ECUIdentifierCto) ? (ECUIdentifierCto) item : null;
                Map<String, Object> em = new LinkedHashMap<>();
                em.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(cid));
                em.put("base_variant", cid != null ? cid.getBaseVariant() : item.toString());
                ecuList.add(em);
            }
        }
        Object swesObj = PsdzPathXmlUtils.invokeOptionalNoArg(rawResult, "getSWEList");
        if (swesObj instanceof Iterable<?>) {
            for (Object s : (Iterable<?>) swesObj) {
                if (s != null) {
                    sweList.add(s.toString());
                }
            }
        }
        Object bytesObj = PsdzPathXmlUtils.invokeOptionalNoArg(rawResult, "getSWEListAsBytes");
        if (bytesObj instanceof byte[]) {
            sweBytes = (byte[]) bytesObj;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("tal_file", talFile);
        out.put("svt_file", svtFile);
        out.put("rsu_test_mode", rsuTestMode);
        out.put("rsu_test_mode_supported", has3Arg);
        out.put("programming_protection_required", !ecuList.isEmpty() || !sweList.isEmpty());
        out.put("ecu_count", ecuList.size());
        out.put("ecus", ecuList);
        out.put("swe_count", sweList.size());
        out.put("swe_list", sweList);
        out.put("swe_list_byte_length", sweBytes != null ? sweBytes.length : 0);
        if (sweBytes != null) {
            out.put("swe_list_hex", PsdzPathXmlUtils.bytesToHex(sweBytes));
        }
        return out;
    }

    private static List<Map<String, List<String>>> normalizeFileSearchEntries(
        Object rawList,
        Map<String, List<String>> mergedById
    ) {
        List<Map<String, List<String>>> out = new ArrayList<>();
        if (!(rawList instanceof Iterable<?>)) return out;
        for (Object item : (Iterable<?>) rawList) {
            if (!(item instanceof Map<?, ?>)) continue;
            Map<String, List<String>> entryMap = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : ((Map<?, ?>) item).entrySet()) {
                String key = e.getKey() != null ? e.getKey().toString() : "";
                List<String> vals = new ArrayList<>();
                if (e.getValue() instanceof Iterable<?>) {
                    for (Object v : (Iterable<?>) e.getValue()) {
                        if (v != null) vals.add(v.toString());
                    }
                } else if (e.getValue() != null) {
                    vals.add(e.getValue().toString());
                }
                entryMap.put(key, vals);
                if (mergedById != null && !vals.isEmpty()) {
                    mergedById.computeIfAbsent(key, k -> new ArrayList<>()).addAll(vals);
                }
            }
            if (!entryMap.isEmpty()) {
                out.add(entryMap);
            }
        }
        return out;
    }

    private static final Pattern SWE_TECH_ID_CANONICAL =
        Pattern.compile("^[a-z0-9]{3,4}-[0-9a-f]{8}\\.[0-9]{3}\\.[0-9]{3}\\.[0-9]{3}$");
    private static final Pattern SWE_TECH_ID_FLEXIBLE =
        Pattern.compile("^([a-z0-9]{3,4})[-_]([0-9a-f]{8})(?:[-_.]|\\.[a-z0-9]{1,8}\\.)([0-9]{3})[._]([0-9]{3})[._]([0-9]{3})$");

    private static String normalizeSweTechnicalId(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("technical_ids entries must be non-empty SWE technical ID strings");
        }
        String s = raw.trim().toLowerCase(Locale.ROOT);
        if (s.contains("..") || s.indexOf('/') >= 0 || s.indexOf('\\') >= 0 || s.indexOf(':') >= 0) {
            throw new IllegalArgumentException("Invalid SWE technical ID (path characters not allowed): '" + raw + "'");
        }
        String normalized;
        if (SWE_TECH_ID_CANONICAL.matcher(s).matches()) {
            normalized = s;
        } else {
            Matcher m = SWE_TECH_ID_FLEXIBLE.matcher(s);
            if (!m.matches()) {
                throw new IllegalArgumentException(
                    "Invalid SWE technical ID '" + raw + "'. Expected <prefix>-<8hex>.<3d>.<3d>.<3d> or standard SGBMID/SWE filename form."
                );
            }
            normalized = m.group(1) + "-" + m.group(2) + "." + m.group(3) + "." + m.group(4) + "." + m.group(5);
        }
        if (!SWE_TECH_ID_CANONICAL.matcher(normalized).matches()) {
            throw new IllegalArgumentException("Normalized SWE technical ID failed strict validation: '" + raw + "'");
        }
        return normalized;
    }

    static Map<String, Object> handleFindSweFiles(JsonObject req) throws Exception {
        List<String> technicalIds = PsdzPathXmlUtils.optStringList(req, "technical_ids");
        if (technicalIds.isEmpty()) {
            throw new IllegalArgumentException("technical_ids (non-empty list of SWE technical ID strings) is required");
        }
        List<String> normalizedIds = new ArrayList<>(technicalIds.size());
        for (String tid : technicalIds) {
            normalizedIds.add(normalizeSweTechnicalId(tid));
        }

        String basePath = PsdzPathXmlUtils.optString(req, "base_path");
        String resolvedBasePath;
        if (basePath == null || basePath.isBlank()) {
            if (PsdzSessionManager.cfg == null || PsdzSessionManager.cfg.getRootDirectory() == null) {
                throw new IllegalStateException("PSdZ root directory is not configured and base_path was not provided.");
            }
            Path root = PsdzSessionManager.cfg.getRootDirectory().toPath().toRealPath();
            if (!Files.isDirectory(root.resolve("swe")) && Files.isDirectory(root.resolve("psdzdata").resolve("swe"))) {
                root = root.resolve("psdzdata").toRealPath();
            }
            resolvedBasePath = root.toString();
        } else {
            String safeBase = PsdzPathXmlUtils.validateSafePath(basePath, false);
            Path rawPath;
            try {
                rawPath = Path.of(safeBase);
            } catch (java.nio.file.InvalidPathException ipe) {
                throw new IllegalArgumentException("Invalid base_path: " + basePath, ipe);
            }
            for (Path seg : rawPath) {
                if ("..".equals(seg.toString())) {
                    throw new IllegalArgumentException("Path traversal ('..') is not allowed in base_path: " + basePath);
                }
            }
            Path realPath;
            try {
                realPath = rawPath.toRealPath();
            } catch (IOException ioe) {
                throw new IllegalArgumentException("base_path does not exist or cannot be resolved: " + basePath, ioe);
            }
            if (!Files.isDirectory(realPath)) {
                throw new IllegalArgumentException("base_path is not a directory: " + basePath);
            }
            resolvedBasePath = realPath.toString();
        }

        Class<?> fileSearchCls;
        try {
            fileSearchCls = Class.forName("com.bmw.psdz.api.filesearch.FileSearch");
        } catch (ClassNotFoundException cnfe) {
            throw new UnsupportedOperationException(
                "PSdZ FileSearch service requires E-Sys 26.10+ (com.bmw.psdz.api.filesearch.FileSearch not available in installed E-Sys version)."
            );
        }
        if (!Service.class.isAssignableFrom(fileSearchCls)) {
            throw new UnsupportedOperationException("PSdZ FileSearch class does not implement com.bmw.psdz.api.Service.");
        }
        Service fileSearchSvc = ServiceLocator.locate(fileSearchCls.asSubclass(Service.class));
        if (fileSearchSvc == null || !PsdzPathXmlUtils.hasMethod(fileSearchSvc, "requestSweFilePaths", String.class, List.class)) {
            throw new UnsupportedOperationException(
                "FileSearch.requestSweFilePaths requires E-Sys 26.10+ (method not supported in installed E-Sys version)."
            );
        }

        Object rawRes;
        try {
            rawRes = PsdzPathXmlUtils.invokeMethod(
                fileSearchSvc,
                "requestSweFilePaths",
                new Class<?>[] { String.class, List.class },
                resolvedBasePath, normalizedIds
            );
        } catch (Exception ex) {
            throw ex;
        } catch (Throwable t) {
            throw new RuntimeException(PsdzPathXmlUtils.compactErrorMessage(t), t);
        }

        Map<String, List<String>> filesById = new LinkedHashMap<>();
        List<Map<String, List<String>>> matches = normalizeFileSearchEntries(
            PsdzPathXmlUtils.invokeOptionalNoArg(rawRes, "getTechnicalIdsFilePath"),
            filesById
        );
        List<Map<String, List<String>>> searchErrors = normalizeFileSearchEntries(
            PsdzPathXmlUtils.invokeOptionalNoArg(rawRes, "getErrorMap"),
            null
        );

        boolean allOk = rawRes != null && !filesById.isEmpty() && searchErrors.isEmpty();
        boolean partialOk = rawRes != null && !filesById.isEmpty() && !searchErrors.isEmpty();

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", allOk);
        out.put("partial_ok", partialOk);
        if (!allOk) {
            String errMsg;
            if (rawRes == null) {
                errMsg = "FileSearch.requestSweFilePaths returned null";
            } else if (!searchErrors.isEmpty()) {
                errMsg = partialOk
                    ? ("SWE file search partially succeeded with " + searchErrors.size() + " error(s)")
                    : ("SWE file search failed with " + searchErrors.size() + " error(s)");
            } else {
                errMsg = "No SWE files found for requested technical_ids";
            }
            out.put("error", errMsg);
        }
        out.put("base_path", resolvedBasePath);
        out.put("requested_count", normalizedIds.size());
        out.put("found_count", filesById.size());
        out.put("matches", matches);
        out.put("files_by_id", filesById);
        out.put("error_count", searchErrors.size());
        out.put("errors", searchErrors);
        return out;
    }
}
