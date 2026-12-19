import com.bmw.psdz.api.Connection;
import com.bmw.psdz.api.Kds;
import com.bmw.psdz.api.MessageLocalizer;
import com.bmw.psdz.api.ProgrammingTokenManagement;
import com.bmw.psdz.api.SecureDiagnostics;
import com.bmw.psdz.api.SecureEcuModesAndFeatureActivation;
import com.bmw.psdz.api.SecurityManagement;
import com.bmw.psdz.api.ServiceLocator;
import com.bmw.psdz.api.data.SVT;
import com.bmw.psdz.api.data.VIN;
import com.bmw.psdz.api.data.certificate.AclEcuStateCodeEto;
import com.bmw.psdz.api.data.certificate.AclEcuStateResultCto;
import com.bmw.psdz.api.data.certificate.BasicSecurityFeaturesCto;
import com.bmw.psdz.api.data.certificate.BasicSecurityFeaturesResultCto;
import com.bmw.psdz.api.data.certificate.IpSecStateCodeEto;
import com.bmw.psdz.api.data.certificate.IpSecStateResultCto;
import com.bmw.psdz.api.data.certificate.MACsecEcuStateCodeEto;
import com.bmw.psdz.api.data.certificate.MACsecEcuStateResultCto;
import com.bmw.psdz.api.data.certificate.SecOcStateCto;
import com.bmw.psdz.api.data.certificate.SecOcStateResultCto;
import com.bmw.psdz.api.data.certificate.SecureTokenImportStatusCto;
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
import com.bmw.psdz.api.data.to.ProgrammingTokensResultCto;
import com.bmw.psdz.api.data.to.ecu.DiagAddressCto;
import com.bmw.psdz.api.data.to.ecu.ECUIdentifierCto;
import com.google.gson.JsonObject;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Live BMW security diagnostics ({@code live_secure_diagnostics} — SecOC, IPsec, MACsec, ACL,
 * SFA, certificates, ECU UID/mode), SWT/FSC status parsing, KDS refurbishment/quick checks,
 * and offline/live programming token requests.
 */
final class PsdzSecurityService {
    private PsdzSecurityService() {}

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
        "secoc", "ipsec", "macsec", "acl", "features", "token_import", "ecu_uid", "cert_ca", "ecu_mode", "sfa"
    );

    static Map<String, Object> handleLiveSecureDiagnostics(JsonObject req) throws Exception {
        List<String> reqSections = PsdzPathXmlUtils.optStringList(req, "sections");
        Set<String> sections = new LinkedHashSet<>();
        if (reqSections.isEmpty() || reqSections.stream().anyMatch(s -> "all".equalsIgnoreCase(s))) {
            sections.addAll(Arrays.asList("secoc", "ipsec", "macsec", "acl", "features", "token_import", "ecu_uid", "cert_ca", "ecu_mode", "sfa"));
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
                SecureDiagnostics secDiag = ServiceLocator.locate(SecureDiagnostics.class);
                if (secDiag == null) {
                    throw new IllegalStateException("PSdZ SecureDiagnostics service is unavailable.");
                }
                if (performAuth29) {
                    try {
                        PsdzPathXmlUtils.invokeMethod(
                            secDiag, "checkAndPerformAuthService29IfNeeded", new Class<?>[] { Connection.class }, conn
                        );
                        out.put("auth_service29_checked", true);
                    } catch (NoSuchMethodException nsme) {
                        authOk = false;
                        errors.put(
                            "secure_diagnostics_auth",
                            "Requires E-Sys 24+/25+ PSdZ SecureDiagnostics API (method not available in installed E-Sys version)."
                        );
                    } catch (Throwable t) {
                        authOk = false;
                        String msg = PsdzPathXmlUtils.compactErrorMessage(t);
                        if (msg.toLowerCase(Locale.ROOT).contains("callback handler must not be null")) {
                            msg = "Auth Service 0x29 requires a registered BMW Service 0x29 client certificate callback handler (not configured in headless PSdZ worker). PSdZ: " + msg;
                        }
                        errors.put("secure_diagnostics_auth", msg);
                    }
                }
                if (doUnlockGw && authOk) {
                    try {
                        PsdzPathXmlUtils.invokeMethod(
                            secDiag, "unlockGateway", new Class<?>[] { Connection.class }, conn
                        );
                        out.put("gateway_unlock_requested", true);
                        unlockOk = true;
                    } catch (NoSuchMethodException nsme) {
                        unlockOk = false;
                        errors.put(
                            "secure_diagnostics_unlock",
                            "Requires E-Sys 24+/25+ PSdZ SecureDiagnostics API (method not available in installed E-Sys version)."
                        );
                    } catch (Throwable t) {
                        unlockOk = false;
                        String msg = PsdzPathXmlUtils.compactErrorMessage(t);
                        if (msg.toLowerCase(Locale.ROOT).contains("callback handler must not be null")) {
                            msg = "Gateway unlock via Auth Service 0x29 requires a registered BMW Service 0x29 client certificate callback handler (not configured in headless PSdZ worker). PSdZ: " + msg;
                        }
                        errors.put("secure_diagnostics_unlock", msg);
                    }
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

            // Read SVT (ECU -> VCM fallback) to obtain ECUIdentifierCto set
            SVT svtObj = PsdzSessionManager.fetchLiveSvtWithFallback(conn, null, null, errors);
            Set<ECUIdentifierCto> ecuIdCtos = new LinkedHashSet<>();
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
                    GenericPsdzResult<SecOcStateResultCto> r = secMgmt.readSecOcState(conn, svtObj, ecuIdCtos);
                    if (r != null && r.getResultObject() != null) {
                        List<Map<String, Object>> list = new ArrayList<>();
                        if (r.getResultObject().getSecOcStateMap() != null) {
                            for (Map.Entry<ECUIdentifierCto, SecOcStateCto> e : r.getResultObject().getSecOcStateMap().entrySet()) {
                                if (e.getValue() == null) continue;
                                Map<String, Object> m = new LinkedHashMap<>();
                                m.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(e.getKey()));
                                m.put("base_variant", e.getKey() != null ? e.getKey().getBaseVariant() : null);
                                m.put("secoc_status", PsdzPathXmlUtils.readSecOcStatus(e.getValue()));
                                m.put("lcs_one_status", PsdzPathXmlUtils.enumName(e.getValue().getLcsOneCurrentStatus()));
                                m.put("keypack_status_hex", PsdzPathXmlUtils.bytesToHex(e.getValue().getKeypackStatus()));
                                list.add(m);
                            }
                        }
                        List<Map<String, Object>> stFail = PsdzSessionManager.formatEcuFailures(r.getResultObject().getFailures(), localizer);
                        secocOut.put("state", list);
                        secocOut.put("state_failures", stFail);
                        if (!stFail.isEmpty()) {
                            errors.put("secoc_state_failures", stFail.size() + " ECU failure(s)");
                        }
                        if (!list.isEmpty()) {
                            anyData = true;
                        }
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
                    GenericPsdzResult<IpSecStateResultCto> r = secMgmt.readIpSecStateECUs(conn, svtObj, ecuIdCtos);
                    if (r != null && r.getResultObject() != null) {
                        List<Map<String, Object>> list = new ArrayList<>();
                        if (r.getResultObject().getIpSecSuccessEcus() != null) {
                            for (Map.Entry<ECUIdentifierCto, IpSecStateCodeEto> e : r.getResultObject().getIpSecSuccessEcus().entrySet()) {
                                Map<String, Object> m = new LinkedHashMap<>();
                                m.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(e.getKey()));
                                m.put("base_variant", e.getKey() != null ? e.getKey().getBaseVariant() : null);
                                m.put("ipsec_state", PsdzPathXmlUtils.enumName(e.getValue()));
                                list.add(m);
                            }
                        }
                        List<Map<String, Object>> ipFail = PsdzSessionManager.formatEcuFailures(r.getResultObject().getEcuSecFailureEcus(), localizer);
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
                } catch (Throwable t) {
                    errors.put("ipsec", PsdzPathXmlUtils.compactErrorMessage(t));
                }
            }

            if (sections.contains("macsec") && secMgmt != null && !ecuIdCtos.isEmpty()) {
                try {
                    GenericPsdzResult<MACsecEcuStateResultCto> r = secMgmt.readMACsecStateECUs(conn, ecuIdCtos);
                    if (r != null && r.getResultObject() != null) {
                        List<Map<String, Object>> list = new ArrayList<>();
                        if (r.getResultObject().getMACsecSuccessEcus() != null) {
                            for (Map.Entry<ECUIdentifierCto, MACsecEcuStateCodeEto> e : r.getResultObject().getMACsecSuccessEcus().entrySet()) {
                                Map<String, Object> m = new LinkedHashMap<>();
                                m.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(e.getKey()));
                                m.put("base_variant", e.getKey() != null ? e.getKey().getBaseVariant() : null);
                                m.put("macsec_state", PsdzPathXmlUtils.enumName(e.getValue()));
                                list.add(m);
                            }
                        }
                        List<Map<String, Object>> mcFail = PsdzSessionManager.formatEcuFailures(r.getResultObject().getEcuSecFailureEcus(), localizer);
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
                } catch (Throwable t) {
                    errors.put("macsec", PsdzPathXmlUtils.compactErrorMessage(t));
                }
            }

            if (sections.contains("acl") && secMgmt != null && svtObj != null && !ecuIdCtos.isEmpty()) {
                try {
                    Object rawAcl;
                    if (PsdzPathXmlUtils.hasMethod(secMgmt, "readAclStateECUs", Connection.class, Set.class, SVT.class)) {
                        rawAcl = PsdzPathXmlUtils.invokeMethod(
                            secMgmt,
                            "readAclStateECUs",
                            new Class<?>[] { Connection.class, Set.class, SVT.class },
                            conn, ecuIdCtos, svtObj
                        );
                    } else {
                        rawAcl = PsdzPathXmlUtils.invokeMethod(
                            secMgmt,
                            "readAclStateECUs",
                            new Class<?>[] { Connection.class, Set.class },
                            conn, ecuIdCtos
                        );
                    }
                    Object aclResObj = (rawAcl instanceof GenericPsdzResult<?>)
                        ? ((GenericPsdzResult<?>) rawAcl).getResultObject() : null;
                    AclEcuStateResultCto aclRes = (aclResObj instanceof AclEcuStateResultCto)
                        ? (AclEcuStateResultCto) aclResObj : null;
                    if (aclRes != null) {
                        List<Map<String, Object>> list = new ArrayList<>();
                        if (aclRes.getAclSuccessEcus() != null) {
                            for (Map.Entry<ECUIdentifierCto, AclEcuStateCodeEto> e : aclRes.getAclSuccessEcus().entrySet()) {
                                Map<String, Object> m = new LinkedHashMap<>();
                                m.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(e.getKey()));
                                m.put("base_variant", e.getKey() != null ? e.getKey().getBaseVariant() : null);
                                m.put("acl_state", PsdzPathXmlUtils.enumName(e.getValue()));
                                list.add(m);
                            }
                        }
                        List<Map<String, Object>> aclFail = PsdzSessionManager.formatEcuFailures(aclRes.getEcuSecFailureEcus(), localizer);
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
                    GenericPsdzResult<BasicSecurityFeaturesResultCto> r = secMgmt.readEcuBasicSecurityFeatures(conn, svtObj, ecuIdCtos);
                    if (r != null && r.getResultObject() != null) {
                        List<Map<String, Object>> list = new ArrayList<>();
                        if (r.getResultObject().getSecurityFeatures() != null) {
                            for (Map.Entry<ECUIdentifierCto, BasicSecurityFeaturesCto> e : r.getResultObject().getSecurityFeatures().entrySet()) {
                                BasicSecurityFeaturesCto f = e.getValue();
                                if (f == null) continue;
                                Map<String, Object> m = new LinkedHashMap<>();
                                m.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(e.getKey()));
                                m.put("base_variant", e.getKey() != null ? e.getKey().getBaseVariant() : null);
                                m.put("secure_token", PsdzPathXmlUtils.enumName(f.getSecureTokenFeature()));
                                m.put("cert", PsdzPathXmlUtils.enumName(f.getCertFeature()));
                                m.put("csr_keylist", PsdzPathXmlUtils.enumName(f.getCsrKeylistFeature()));
                                m.put("secoc", PsdzPathXmlUtils.enumName(f.getSecOcFeature()));
                                m.put("ipsec", PsdzPathXmlUtils.enumName(f.getIpSecFeature()));
                                m.put("macsec", PsdzPathXmlUtils.enumName(f.getMacSecFeature()));
                                m.put("eap", PsdzPathXmlUtils.enumName(f.getEapFeature()));
                                list.add(m);
                            }
                        }
                        List<Map<String, Object>> featFail = PsdzSessionManager.formatEcuFailures(r.getResultObject().getFailures(), localizer);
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
                } catch (Throwable t) {
                    errors.put("features", PsdzPathXmlUtils.compactErrorMessage(t));
                }
            }

            if (sections.contains("token_import") && secMgmt != null && svtObj != null && !ecuIdCtos.isEmpty()) {
                try {
                    GenericPsdzResult<SecureTokenImportStatusCto> r = secMgmt.readEcuSecureTokenImportStatus(conn, svtObj, ecuIdCtos);
                    if (r != null && r.getResultObject() != null) {
                        List<Map<String, Object>> list = new ArrayList<>();
                        if (r.getResultObject().getImportStatus() != null) {
                            for (Map.Entry<?, ?> e : r.getResultObject().getImportStatus().entrySet()) {
                                ECUIdentifierCto cid = (e.getKey() instanceof ECUIdentifierCto)
                                    ? (ECUIdentifierCto) e.getKey() : null;
                                Map<String, Object> m = new LinkedHashMap<>();
                                m.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(cid));
                                m.put("base_variant", cid != null ? cid.getBaseVariant() : null);
                                m.put("import_status", PsdzPathXmlUtils.enumName(e.getValue()));
                                list.add(m);
                            }
                        }
                        List<Map<String, Object>> tiFail = PsdzSessionManager.formatEcuFailures(r.getResultObject().getFailures(), localizer);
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
            return out;
        } finally {
            if (conn != null) {
                try {
                    conn.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    static Map<String, Object> handleLiveKdsCheck(JsonObject req) throws Exception {
        int rawRetries = PsdzPathXmlUtils.optInt(req, "retries") != null ? PsdzPathXmlUtils.optInt(req, "retries") : 1;
        int retries = Math.max(0, Math.min(rawRetries, 10));
        int rawTimeout = PsdzPathXmlUtils.optInt(req, "timeout_ms") != null ? PsdzPathXmlUtils.optInt(req, "timeout_ms") : 10000;
        int timeoutMs = Math.max(1000, Math.min(rawTimeout, 120000));
        boolean sp25 = PsdzPathXmlUtils.optBool(req, "sp25", false);
        boolean quickCheck = PsdzPathXmlUtils.optBool(req, "quick_check", true);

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
                Object statusObj = qm.get("action_status");
                String stUpper = statusObj != null ? statusObj.toString().trim().toUpperCase(Locale.ROOT) : "";
                if (stUpper.contains("FAIL") || stUpper.contains("ERROR") || stUpper.contains("ABORT")
                    || stUpper.contains("TIMEOUT") || stUpper.contains("CANCEL") || stUpper.contains("NOK")
                    || stUpper.contains("INVALID")) {
                    errors.putIfAbsent(qErrKey, "action_status=" + statusObj);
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
            boolean kdsOk;
            if (quickCheck && explicitKid != null) {
                kdsOk = explicitQuickSucceeded;
            } else if (quickCheck && !dedupIds.isEmpty()) {
                kdsOk = anyQuickSucceeded;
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
            return out;
        } finally {
            try { conn.close(); } catch (Throwable ignored) {}
        }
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
                ptm.requestProgrammingProtectionTokenOffline(uidCtos, tmpOut);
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

        PsdzSessionManager.LiveConnContext ctx = PsdzSessionManager.openPsdzConnection(req);
        Connection conn = ctx.conn;
        File tmpOut = new File(parentDir, "." + outFile.getName() + "." + UUID.randomUUID().toString().replace("-", "").substring(0, 8) + ".tmp");
        try {
            PsdzSessionManager.verifyLiveVinMatches(conn, vinStr, true);
            GenericPsdzResult<ProgrammingTokensResultCto> res =
                ptm.requestProgrammingTokensOfflineWithGenericResult(conn, vinObj, tal, svtIst, svtSoll, tmpOut);
            boolean wroteFresh = false;
            if (tmpOut.exists() && tmpOut.isFile() && tmpOut.length() > 0) {
                PsdzPathXmlUtils.moveFileAtomically(tmpOut, outFile);
                wroteFresh = true;
            }
            List<Map<String, Object>> tokList = new ArrayList<>();
            List<Map<String, Object>> failList = new ArrayList<>();
            if (res != null && res.getResultObject() != null) {
                ProgrammingTokensResultCto ptr = res.getResultObject();
                if (ptr.getTokens() != null) {
                    for (ProgrammingTokenCto tk : ptr.getTokens()) {
                        if (tk == null) continue;
                        Map<String, Object> tm = new LinkedHashMap<>();
                        tm.put("token_version", tk.getTokenVersion());
                        tm.put("diag_addr", PsdzSessionManager.formatEcuCtoAddr(tk.getECUIdentifierCto()));
                        tm.put("base_variant", tk.getECUIdentifierCto() != null ? tk.getECUIdentifierCto().getBaseVariant() : null);
                        tm.put("ecu_uid", tk.getEcuUidCto() != null ? tk.getEcuUidCto().getEcuUid() : null);
                        tm.put("is_signed", tk.isIsSigned());
                        tokList.add(tm);
                    }
                }
                failList = PsdzSessionManager.formatEcuFailures(ptr.getFailures(), localizer);
            }
            boolean hasResult = res != null && res.getResultObject() != null;
            boolean ok = hasResult && failList.isEmpty() && (!tokList.isEmpty() || wroteFresh);
            boolean partialOk = hasResult && !failList.isEmpty() && (!tokList.isEmpty() || wroteFresh);
            Map<String, Object> out = new LinkedHashMap<>();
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
            return out;
        } finally {
            try { Files.deleteIfExists(tmpOut.toPath()); } catch (Throwable ignored) {}
            try { conn.close(); } catch (Throwable ignored) {}
        }
    }
}
