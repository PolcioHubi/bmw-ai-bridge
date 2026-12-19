import com.bmw.psdz.api.Configuration;
import com.bmw.psdz.api.Connection;
import com.bmw.psdz.api.ConnectionFactory;
import com.bmw.psdz.api.Connections;
import com.bmw.psdz.api.FDL;
import com.bmw.psdz.api.Idr;
import com.bmw.psdz.api.Kds;
import com.bmw.psdz.api.Logic;
import com.bmw.psdz.api.MessageLocalizer;
import com.bmw.psdz.api.OdxDataAccess;
import com.bmw.psdz.api.Programming;
import com.bmw.psdz.api.ProgrammingTokenManagement;
import com.bmw.psdz.api.SecureCoding;
import com.bmw.psdz.api.SecureDiagnostics;
import com.bmw.psdz.api.SecureEcuModesAndFeatureActivation;
import com.bmw.psdz.api.SecurityManagement;
import com.bmw.psdz.api.ServiceLocator;
import com.bmw.psdz.api.VCM;
import com.bmw.psdz.api.VehicleId;
import com.bmw.psdz.api.data.BatHafSwitch1StatusCto;
import com.bmw.psdz.api.data.Baureihe;
import com.bmw.psdz.api.data.Baureihenverbund;
import com.bmw.psdz.api.data.FA;
import com.bmw.psdz.api.data.FP;
import com.bmw.psdz.api.data.GWSZ;
import com.bmw.psdz.api.data.IStufe;
import com.bmw.psdz.api.data.IStufenTriple;
import com.bmw.psdz.api.data.ProcessClass;
import com.bmw.psdz.api.data.ProgrammingPreConditionCto;
import com.bmw.psdz.api.data.ProgrammingProtocol;
import com.bmw.psdz.api.data.SGBMID;
import com.bmw.psdz.api.data.SVT;
import com.bmw.psdz.api.data.StandardFA;
import com.bmw.psdz.api.data.StandardFP;
import com.bmw.psdz.api.data.StandardSVK;
import com.bmw.psdz.api.data.StandardSVT;
import com.bmw.psdz.api.data.TargetSelector;
import com.bmw.psdz.api.data.VCMStatusInfoEto;
import com.bmw.psdz.api.data.VIN;
import com.bmw.psdz.api.data.VersionInfo;
import com.bmw.psdz.api.data.caf.FWLCto;
import com.bmw.psdz.api.data.caf.NCD;
import com.bmw.psdz.api.data.caf.SubCVN;
import com.bmw.psdz.api.data.certificate.AclEcuStateCodeEto;
import com.bmw.psdz.api.data.certificate.AclEcuStateResultCto;
import com.bmw.psdz.api.data.certificate.BasicSecurityFeaturesCto;
import com.bmw.psdz.api.data.certificate.BasicSecurityFeaturesResultCto;
import com.bmw.psdz.api.data.certificate.CertCaDataCto;
import com.bmw.psdz.api.data.certificate.CertCaDataResultCto;
import com.bmw.psdz.api.data.certificate.EcuFailureResponseCto;
import com.bmw.psdz.api.data.certificate.GenericFailureResponse;
import com.bmw.psdz.api.data.certificate.ImportStatusEto;
import com.bmw.psdz.api.data.certificate.IpSecStateCodeEto;
import com.bmw.psdz.api.data.certificate.IpSecStateResultCto;
import com.bmw.psdz.api.data.certificate.MACsecEcuStateCodeEto;
import com.bmw.psdz.api.data.certificate.MACsecEcuStateResultCto;
import com.bmw.psdz.api.data.certificate.SecOcDetailsCto;
import com.bmw.psdz.api.data.certificate.SecOcDetailsResultCto;
import com.bmw.psdz.api.data.certificate.SecOcStateCto;
import com.bmw.psdz.api.data.certificate.SecOcStateResultCto;
import com.bmw.psdz.api.data.certificate.SecureTokenImportStatusCto;
import com.bmw.psdz.api.data.securemodeandactivation.EcuUidCto;
import com.bmw.psdz.api.data.securemodeandactivation.ReadEcuUidResultCto;
import com.bmw.psdz.api.data.securemodeandactivation.ReadSecureEcuModeResultCto;
import com.bmw.psdz.api.data.securemodeandactivation.SecureEcuModeEto;
import com.bmw.psdz.api.data.to.DiscoverFeatureStatusResultCto;
import com.bmw.psdz.api.data.to.FeatureStatusTo;
import com.bmw.psdz.api.data.ecu.DiagAddress;
import com.bmw.psdz.api.data.ecu.ECU;
import com.bmw.psdz.api.data.ecu.ECUContextInfo;
import com.bmw.psdz.api.data.ecu.ECUContextItem;
import com.bmw.psdz.api.data.ecu.ECUDetailInfo;
import com.bmw.psdz.api.data.ecu.ECUIdentifier;
import com.bmw.psdz.api.data.ecu.ECUStatusInfo;
import com.bmw.psdz.api.data.kis.CafdBootloaderMappingCto;
import com.bmw.psdz.api.data.kis.ErrorDetailsCto;
import com.bmw.psdz.api.data.kis.PotentialBntnSgbmIdsCto;
import com.bmw.psdz.api.data.kis.PotentialCafdsResultCto;
import com.bmw.psdz.api.data.kis.PotentialSoftwareUnitsResultCto;
import com.bmw.psdz.api.data.kds.KdsClientsForRefurbishResultCto;
import com.bmw.psdz.api.data.kds.KdsFailureResponseCto;
import com.bmw.psdz.api.data.kds.KdsIdCto;
import com.bmw.psdz.api.data.kds.KdsQuickCheckResultCto;
import com.bmw.psdz.api.data.kds.PerformQuickKdsCheckResultCto;
import com.bmw.psdz.api.data.msm.FsCSMPropertyStatus;
import com.bmw.psdz.api.data.msm.MSMResultF11;
import com.bmw.psdz.api.data.svb.Sollverbauung;
import com.bmw.psdz.api.data.svb.SollverbauungGenerateConfig;
import com.bmw.psdz.api.data.svb.SollverbauungMatchWrapper;
import com.bmw.psdz.api.data.swt.SWTAction;
import com.bmw.psdz.api.data.swt.SWTApplication;
import com.bmw.psdz.api.data.swt.SWTApplicationID;
import com.bmw.psdz.api.data.swt.SWTECU;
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
import com.bmw.psdz.api.data.to.GenericPsdzResult;
import com.bmw.psdz.api.data.to.ProcessClassCto;
import com.bmw.psdz.api.data.to.ProgrammingTokenCto;
import com.bmw.psdz.api.data.to.ProgrammingTokensResultCto;
import com.bmw.psdz.api.data.to.SGBMIDCto;
import com.bmw.psdz.api.data.to.ecu.DiagAddressCto;
import com.bmw.psdz.api.data.to.ecu.ECUIdentifierCto;
import com.bmw.psdz.api.data.to.ecu.EcuCto;
import com.bmw.psdz.api.data.versions.SVTVersion;
import com.bmw.psdz.api.localization.LocalizableMessageTo;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.io.StringReader;
import java.io.StringWriter;
import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.io.IOException;
import java.nio.charset.Charset;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Properties;
import java.util.Set;
import java.util.TimeZone;
import java.util.UUID;

/**
 * Local JSON-over-stdio / CLI bridge to an installed BMW E-Sys PSdZ API (psdz-api.jar).
 * Uses ONLY the official public com.bmw.psdz.api interfaces via ServiceLocator.
 *
 * Supported commands:
 *   - info
 *   - list_targets
 *   - inspect_caf / decrypt_caf
 *   - decode_blocks
 *   - generate_ncd
 *   - fwl_to_ncd
 *   - ncd_to_fdl
 *   - detect_caf_for_swe
 *   - verify_ncd
 *   - sign_ncd
 *   - patch_ncd
 *   - diff_ncd
 *   - parse_fa_stream
 *   - decode_fa_fp
 *   - diff_fa_coding
 *   - calculate_svt_tal
 *   - inspect_tal
 *   - diff_svt
 *   - kis_lookup
 *   - live_discover_vehicles
 *   - live_read_vcm
 *   - live_read_ncds
 *   - live_ecu_health
 */
public final class EsysPsdzWorker {
    private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().create();
    private static PrintStream PROTO_OUT;
    private static Configuration cfg;
    private static Logic logic;
    private static ConnectionFactory connFactory;
    private static SecureCoding secureCoding;
    private static volatile Map<String, String> brrefSeriesToMainseries;
    private static final List<java.nio.file.Path> ALLOWED_WRITE_ROOTS = buildDefaultWriteRoots();

    private static List<java.nio.file.Path> buildDefaultWriteRoots() {
        List<java.nio.file.Path> roots = new ArrayList<>();
        addWriteRoot(roots, System.getProperty("java.io.tmpdir"));
        return roots;
    }

    private static java.nio.file.Path canonicalizeNonReparsePath(java.nio.file.Path p) {
        if (p == null) return null;
        java.nio.file.Path norm = p.toAbsolutePath().normalize();
        java.nio.file.Path rootComp = norm.getRoot();
        if (rootComp == null) return norm;
        // Walk TOP-DOWN so we never resolve through an NTFS junction/symlink ancestor,
        // while still expanding Windows 8.3 short names AND benign non-redirecting OneDrive placeholders.
        java.nio.file.Path cur = rootComp;
        int nameCount = norm.getNameCount();
        for (int i = 0; i < nameCount; i++) {
            java.nio.file.Path seg = norm.getName(i);
            java.nio.file.Path candidate = cur.resolve(seg);
            try {
                java.nio.file.attribute.BasicFileAttributes attrs = java.nio.file.Files.readAttributes(
                    candidate,
                    java.nio.file.attribute.BasicFileAttributes.class,
                    java.nio.file.LinkOption.NOFOLLOW_LINKS
                );
                if (attrs.isSymbolicLink()) {
                    return norm;
                }
                if (attrs.isOther()) {
                    // Benign OneDrive/Cloud Files placeholder resolves to the exact same path as NOFOLLOW_LINKS;
                    // redirecting NTFS junctions/mount points (even to a sibling dir!) resolve to a different target.
                    java.nio.file.Path noFollowCand = candidate.toRealPath(java.nio.file.LinkOption.NOFOLLOW_LINKS);
                    java.nio.file.Path realCand = candidate.toRealPath();
                    if (!realCand.toString().equalsIgnoreCase(noFollowCand.toString())) {
                        return norm;
                    }
                    cur = realCand;
                } else {
                    cur = candidate.toRealPath();
                }
            } catch (java.nio.file.NoSuchFileException nsfe) {
                for (int j = i; j < nameCount; j++) {
                    cur = cur.resolve(norm.getName(j));
                }
                return cur.normalize();
            } catch (Throwable ignored) {
                return norm;
            }
        }
        return cur.normalize();
    }

    private static void addWriteRoot(List<java.nio.file.Path> roots, String rawDir) {
        if (rawDir == null || rawDir.isBlank()) return;
        try {
            java.nio.file.Path p = canonicalizeNonReparsePath(java.nio.file.Paths.get(rawDir.trim()));
            String pStr = p.toString().replace('/', '\\').replaceAll("\\\\+$", "");
            if (pStr.isEmpty()) return;
            for (java.nio.file.Path existing : roots) {
                String eStr = existing.toString().replace('/', '\\').replaceAll("\\\\+$", "");
                if (eStr.equalsIgnoreCase(pStr)) return;
            }
            roots.add(p);
        } catch (Throwable ignored) {
        }
    }

    private static boolean isRedirectingReparsePoint(
        java.nio.file.Path path,
        java.nio.file.Path expectedRealPath,
        java.nio.file.attribute.BasicFileAttributes attrs
    ) {
        if (attrs == null) return true;
        if (attrs.isSymbolicLink()) return true;
        if (!attrs.isOther()) return false;
        try {
            // Windows Cloud Files / OneDrive placeholders set FILE_ATTRIBUTE_REPARSE_POINT (isOther()==true)
            // without redirecting the filesystem target: toRealPath() (GetFinalPathNameByHandleW) resolves to the
            // exact same path, whereas NTFS junctions / mount points resolve to a different target (or fail).
            java.nio.file.Path real = path.toRealPath();
            return !real.toString().equalsIgnoreCase(expectedRealPath.toString());
        } catch (Throwable t) {
            return true; // fail-closed on dangling junction, APPEXECLINK, device, or access error
        }
    }

    private static boolean hasReparseOrSymlinkUnderRoot(java.nio.file.Path root, java.nio.file.Path target) {
        try {
            java.nio.file.Path expectedRootReal = root.toAbsolutePath().normalize();
            java.nio.file.Path realRoot = expectedRootReal;
            // Check the root itself first (reject symlink/NTFS junction write-roots; allow benign OneDrive placeholders)
            try {
                java.nio.file.attribute.BasicFileAttributes rootAttrs = java.nio.file.Files.readAttributes(
                    root,
                    java.nio.file.attribute.BasicFileAttributes.class,
                    java.nio.file.LinkOption.NOFOLLOW_LINKS
                );
                if (isRedirectingReparsePoint(root, expectedRootReal, rootAttrs)) {
                    return true;
                }
                realRoot = root.toRealPath();
            } catch (java.nio.file.NoSuchFileException ignored) {
                // Root not created yet; segments below will be checked once created
            }
            if (root.toString().equalsIgnoreCase(target.toString())) {
                return false;
            }
            java.nio.file.Path rel = root.relativize(target);
            java.nio.file.Path cur = root;
            java.nio.file.Path curExpectedReal = realRoot;
            for (java.nio.file.Path seg : rel) {
                cur = cur.resolve(seg);
                curExpectedReal = curExpectedReal.resolve(seg).normalize();
                try {
                    java.nio.file.attribute.BasicFileAttributes attrs = java.nio.file.Files.readAttributes(
                        cur,
                        java.nio.file.attribute.BasicFileAttributes.class,
                        java.nio.file.LinkOption.NOFOLLOW_LINKS
                    );
                    if (isRedirectingReparsePoint(cur, curExpectedReal, attrs)) {
                        return true;
                    }
                } catch (java.nio.file.NoSuchFileException nsfe) {
                    break;
                }
            }
            return false;
        } catch (Throwable t) {
            return true; // fail-closed (e.g. AccessDeniedException or invalid path)
        }
    }

    private static void assertPathUnderAllowedWriteRoots(String rawPath) {
        assertPathUnderAllowedWriteRoots(rawPath, false);
    }

    private static void assertPathUnderAllowedWriteRoots(String rawPath, boolean requireStrictDescendant) {
        java.nio.file.Path target;
        try {
            target = canonicalizeNonReparsePath(java.nio.file.Paths.get(rawPath.trim()));
        } catch (Throwable t) {
            throw new IllegalArgumentException("Invalid write path: " + rawPath, t);
        }
        String tStr = target.toString().replace('/', '\\').replaceAll("\\\\+$", "");
        for (java.nio.file.Path root : ALLOWED_WRITE_ROOTS) {
            String rStr = root.toString().replace('/', '\\').replaceAll("\\\\+$", "");
            if (rStr.isEmpty()) continue;
            boolean isExact = tStr.equalsIgnoreCase(rStr);
            boolean isStrictChild = tStr.length() > rStr.length()
                && tStr.regionMatches(true, 0, rStr, 0, rStr.length())
                && tStr.charAt(rStr.length()) == '\\';
            if ((isExact && !requireStrictDescendant) || isStrictChild) {
                if (hasReparseOrSymlinkUnderRoot(root, target)) {
                    throw new IllegalArgumentException(
                        "Write path traverses a symlink/junction or unreadable directory under allowed root: " + rawPath
                    );
                }
                return;
            }
        }
        throw new IllegalArgumentException(
            "Write path is outside allowed write roots (exports/backups/temp): " + rawPath
        );
    }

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

    private static String validateSafePath(String rawPath, boolean forWrite) {
        if (rawPath == null || rawPath.isBlank()) {
            throw new IllegalArgumentException("File path is empty");
        }
        if (rawPath.indexOf('\0') >= 0 || rawPath.indexOf('\r') >= 0 || rawPath.indexOf('\n') >= 0) {
            throw new IllegalArgumentException("Illegal control character in path: " + rawPath);
        }
        String p = rawPath.trim();
        // Normalize '/' -> '\' FIRST so mixed-slash UNC/device paths like `/\host\share` or `/\.\NUL` are caught!
        String norm = p.replace('/', '\\');
        if (norm.startsWith("\\\\")) {
            throw new IllegalArgumentException("UNC or Win32 device paths are not allowed: " + rawPath);
        }
        int searchStart = 0;
        if (norm.length() >= 2 && Character.isLetter(norm.charAt(0)) && norm.charAt(1) == ':') {
            if (norm.length() < 3 || norm.charAt(2) != '\\') {
                throw new IllegalArgumentException("Drive-relative path is not allowed: " + rawPath);
            }
            searchStart = 2;
        }
        if (norm.indexOf(':', searchStart) >= 0) {
            throw new IllegalArgumentException("NTFS Alternate Data Stream (':') is not allowed in path: " + rawPath);
        }
        // Block reserved Windows device names in ANY path segment on BOTH read and write (reading CON/NUL can hang forever!)
        String tail = searchStart > 0 ? norm.substring(searchStart) : norm;
        for (String seg : tail.split("\\\\")) {
            if (seg.isEmpty()) continue;
            if (forWrite && "..".equals(seg)) {
                throw new IllegalArgumentException("Path traversal ('..') is not allowed in write path: " + rawPath);
            }
            String cleanSeg = seg.replaceAll("[ .]+$", "").toUpperCase(Locale.ROOT);
            int dot = cleanSeg.indexOf('.');
            String stem = dot >= 0 ? cleanSeg.substring(0, dot) : cleanSeg;
            if (stem.equals("CON") || stem.equals("PRN") || stem.equals("AUX") || stem.equals("NUL")
                || stem.matches("^COM[1-9]$") || stem.matches("^LPT[1-9]$")) {
                throw new IllegalArgumentException("Reserved Windows device name is not allowed: " + rawPath);
            }
        }
        // Second-line write-root confinement (mirrors C# IstaOperationBridge.IsPathUnderAllowedWriteRoots)
        if (forWrite) {
            assertPathUnderAllowedWriteRoots(p);
        }
        return p;
    }

    private static String readXmlFileSafely(String filePath) throws Exception {
        String safePath = validateSafePath(filePath, false);
        File f = new File(safePath);
        if (!f.exists() || !f.isFile()) {
            throw new IllegalArgumentException("XML file does not exist: " + filePath);
        }
        long len = f.length();
        if (len > 64L * 1024L * 1024L) {
            throw new IllegalArgumentException("XML file exceeds 64MB safety limit: " + filePath);
        }
        byte[] raw = Files.readAllBytes(f.toPath());
        Charset cs = StandardCharsets.UTF_8;
        if (raw.length >= 2 && ((raw[0] == (byte) 0xFE && raw[1] == (byte) 0xFF) || (raw[0] == (byte) 0xFF && raw[1] == (byte) 0xFE))) {
            cs = StandardCharsets.UTF_16;
        } else {
            int headLen = Math.min(raw.length, 256);
            String head = new String(raw, 0, headLen, StandardCharsets.ISO_8859_1);
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("encoding\\s*=\\s*[\"']([^\"']+)[\"']", java.util.regex.Pattern.CASE_INSENSITIVE).matcher(head);
            if (m.find()) {
                try {
                    cs = Charset.forName(m.group(1).trim());
                } catch (Throwable ignored) {
                    cs = StandardCharsets.UTF_8;
                }
            }
        }
        String text;
        if (StandardCharsets.UTF_8.equals(cs)) {
            try {
                text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(raw))
                    .toString();
            } catch (java.nio.charset.CharacterCodingException cce) {
                text = new String(raw, StandardCharsets.ISO_8859_1);
            }
        } else {
            text = new String(raw, cs);
        }
        return stripBom(text);
    }

    private static Document parseXmlSafely(String rawXml) throws Exception {
        String xml = stripBom(rawXml);
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        dbf.setXIncludeAware(false);
        dbf.setExpandEntityReferences(false);
        dbf.setFeature(javax.xml.XMLConstants.FEATURE_SECURE_PROCESSING, true);
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        dbf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        try { dbf.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_DTD, ""); } catch (Throwable ignored) {}
        try { dbf.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); } catch (Throwable ignored) {}
        return dbf.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
    }

    private static void moveFileAtomically(File src, File dst) throws IOException {
        try {
            Files.move(src.toPath(), dst.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
        } catch (java.nio.file.AtomicMoveNotSupportedException amnse) {
            Files.move(src.toPath(), dst.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static TAL loadTalFromFile(String talFile) throws Exception {
        String xml = readXmlFileSafely(talFile);
        parseXmlSafely(xml); // XXE defense before PSdZ TAL.parseXML
        TAL tal = new TAL();
        tal.parseXML(xml);
        return tal;
    }

    private static SVT fetchLiveSvtWithFallback(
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
            if (errors != null) errors.put("svt_ecu", compactErrorMessage(t));
        }
        if (svtObj == null || getSvtEcuList(svtObj).isEmpty()) {
            try {
                VCM effVcm = vcm != null ? vcm : ServiceLocator.locate(VCM.class);
                GenericPsdzResult<GenericFailureResponse<StandardSVT>> vcmSvt = effVcm.requestSVT(conn, SVTVersion.SVT_IST);
                if (vcmSvt != null && vcmSvt.getResultObject() != null) {
                    StandardSVT vcmStd = vcmSvt.getResultObject().getResultObject();
                    if (vcmStd != null) {
                        SVT vcmCandidate = new SVT(vcmStd);
                        if (svtObj == null || !getSvtEcuList(vcmCandidate).isEmpty()) {
                            svtObj = vcmCandidate;
                        }
                    }
                    if ((svtObj == null || getSvtEcuList(svtObj).isEmpty()) && errors != null) {
                        List<Map<String, Object>> fails = formatEcuFailures(vcmSvt.getResultObject().getFailures(), tryLocateLocalizer());
                        if (!fails.isEmpty()) {
                            errors.put("svt_vcm", GSON.toJson(fails));
                        }
                    }
                }
            } catch (Throwable t) {
                if (errors != null) errors.put("svt_vcm", compactErrorMessage(t));
            }
        }
        return svtObj;
    }

    private static void writeStringAtomically(File target, String content) throws Exception {
        String safePath = validateSafePath(target.getPath(), true);
        assertPathUnderAllowedWriteRoots(safePath, true); // file writes must stay strictly INSIDE an allowed write root!
        File abs = new File(safePath).getAbsoluteFile();
        File parent = abs.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs() && !parent.isDirectory()) {
            throw new IOException("Failed to create parent directory: " + parent.getAbsolutePath());
        }
        File tmp = new File(parent, "." + abs.getName() + "." + UUID.randomUUID().toString().replace("-", "").substring(0, 8) + ".tmp");
        try {
            Files.writeString(tmp.toPath(), content, StandardCharsets.UTF_8);
            moveFileAtomically(tmp, abs);
        } catch (Throwable t) {
            try { Files.deleteIfExists(tmp.toPath()); } catch (Throwable ignored) {}
            throw t;
        }
    }

    private static boolean vinsMatchSymmetrically(String a, String b) {
        if (a == null || b == null) return false;
        String va = a.trim().toUpperCase(Locale.ROOT);
        String vb = b.trim().toUpperCase(Locale.ROOT);
        // Require full 17-char exact VIN match (never treat a 7-char serial suffix as identifying the same vehicle!)
        return va.length() == 17 && vb.length() == 17 && va.equals(vb);
    }

    private static boolean isUsableRealVin(String raw) {
        if (raw == null || raw.isBlank()) return false;
        String clean = raw.trim().toUpperCase(Locale.ROOT);
        return StandardFA.isValidVin(clean)
            && clean.matches("^[A-HJ-NPR-Z0-9]{17}$")
            && !clean.matches("^(.)\\1{16}$");
    }

    private static String verifyLiveVinMatches(Connection conn, String requestedVin, boolean requireVinIfRequested) throws Exception {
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
                        vinErrs.add("vcm_vin: " + GSON.toJson(fails));
                    }
                }
            }
        } catch (Throwable t) {
            vinErrs.add("vcm_vin: " + compactErrorMessage(t));
        }
        if (!isUsableRealVin(liveVin)) {
            try {
                GenericPsdzResult<GenericFailureResponse<StandardFA>> faRes = vcm.requestFA(conn);
                if (faRes != null && faRes.getResultObject() != null) {
                    StandardFA faObj = faRes.getResultObject().getResultObject();
                    if (faObj != null) {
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
                            vinErrs.add("vcm_fa: " + GSON.toJson(fails));
                        }
                    }
                }
            } catch (Throwable t) {
                vinErrs.add("vcm_fa: " + compactErrorMessage(t));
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

    public static void main(String[] args) throws Exception {
        // JDK 17/21 enforces default XPath operator limit of 100 (JAXP0801002), which breaks
        // BMW CAF XSLT rules during PSdZ generateNoVehicleNCD / generateNCD.
        System.setProperty("jdk.xml.xpathExprOpLimit", "0");
        System.setProperty("jdk.xml.xpathExprGrpLimit", "0");
        System.setProperty("jdk.xml.xpathTotalOpLimit", "0");

        PROTO_OUT = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        System.setOut(System.err);

        String psdzRoot = null;
        String dealerId = null;
        String plantId = null;
        String testerSerial = null;
        String testerUsageCode = null;
        String programmingUseCase = null;
        boolean serverMode = false;
        String cmd = null;
        List<String> cmdArgs = new ArrayList<>();

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if ("--psdz-root".equals(arg) || "--dealer-id".equals(arg) || "--plant-id".equals(arg)
                || "--tester-serial".equals(arg) || "--tester-usage-code".equals(arg) || "--programming-use-case".equals(arg)
                || "--write-root".equals(arg) || "--exports-dir".equals(arg) || "--backups-dir".equals(arg)) {
                if (i + 1 >= args.length) {
                    throw new IllegalArgumentException("Missing value for CLI flag: " + arg);
                }
                String val = args[++i];
                if ("--psdz-root".equals(arg)) psdzRoot = val;
                else if ("--dealer-id".equals(arg)) dealerId = val;
                else if ("--plant-id".equals(arg)) plantId = val;
                else if ("--tester-serial".equals(arg)) testerSerial = val;
                else if ("--tester-usage-code".equals(arg)) testerUsageCode = val;
                else if ("--programming-use-case".equals(arg)) programmingUseCase = val;
                else addWriteRoot(ALLOWED_WRITE_ROOTS, val);
            } else if ("--stdio".equals(arg)) {
                serverMode = true;
            } else if (cmd == null) {
                cmd = arg;
            } else {
                cmdArgs.add(arg);
            }
        }

        int exitCode = 0;
        try {
            initPsdz(psdzRoot, dealerId, plantId, testerSerial, testerUsageCode, programmingUseCase);
            if (serverMode) {
                runStdioLoop();
            } else {
                if (cmd == null) {
                    cmd = "info";
                }
                Map<String, Object> resp = dispatchCli(cmd, cmdArgs);
                PROTO_OUT.println(GSON.toJson(resp));
            }
        } catch (Throwable fatal) {
            exitCode = 1;
            fatal.printStackTrace(System.err);
            if (!serverMode) {
                try {
                    Map<String, Object> errResp = new LinkedHashMap<>();
                    errResp.put("ok", false);
                    errResp.put("error", fatal.getClass().getSimpleName() + ": " + fatal.getMessage());
                    PROTO_OUT.println(GSON.toJson(errResp));
                } catch (Throwable ignored) {
                }
            }
        } finally {
            try {
                if (cfg != null) {
                    cfg.shutdownPsdz();
                }
            } catch (Throwable ignored) {
            }
            try {
                PROTO_OUT.flush();
            } catch (Throwable ignored) {
            }
        }
        System.exit(exitCode);
    }

    private static void initPsdz(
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

    private static String extractReqIdFallback(String rawLine) {
        if (rawLine == null || rawLine.isEmpty()) return null;
        java.util.regex.Matcher m = java.util.regex.Pattern
            .compile("\"_req_id\"\\s*:\\s*\"([^\"]{1,128})\"")
            .matcher(rawLine);
        String last = null;
        while (m.find()) {
            last = m.group(1);
        }
        return last;
    }

    @SuppressWarnings("deprecation")
    private static JsonElement parseJsonCompat(String raw) {
        try {
            return JsonParser.parseString(raw);
        } catch (NoSuchMethodError oldGson) {
            return new JsonParser().parse(raw);
        }
    }

    private static void runStdioLoop() throws Exception {
        BufferedReader br = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        String line;
        while ((line = br.readLine()) != null) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            Map<String, Object> resp = new LinkedHashMap<>();
            String reqId = extractReqIdFallback(trimmed);
            try {
                JsonObject obj = parseJsonCompat(trimmed).getAsJsonObject();
                String parsedReqId = optString(obj, "_req_id");
                reqId = (parsedReqId != null && !parsedReqId.isBlank()) ? parsedReqId : null;
                String cmd = optString(obj, "cmd");
                if (cmd == null) cmd = "";
                if ("quit".equals(cmd) || "exit".equals(cmd)) {
                    resp.put("ok", true);
                    resp.put("bye", true);
                    if (reqId != null) resp.put("_req_id", reqId);
                    PROTO_OUT.println(GSON.toJson(resp));
                    break;
                }
                resp = dispatchJson(cmd, obj);
                if (reqId != null && !resp.containsKey("_req_id")) {
                    resp.put("_req_id", reqId);
                }
            } catch (LinkageError | AssertionError linkErr) {
                resp = new LinkedHashMap<>();
                resp.put("ok", false);
                resp.put("error", linkErr.getClass().getSimpleName() + ": " + linkErr.getMessage());
                if (reqId != null) {
                    resp.put("_req_id", reqId);
                }
            } catch (Error err) {
                try {
                    Map<String, Object> fatalErr = new LinkedHashMap<>();
                    fatalErr.put("ok", false);
                    fatalErr.put("error", err.getClass().getSimpleName() + ": " + err.getMessage());
                    if (reqId != null) {
                        fatalErr.put("_req_id", reqId);
                    }
                    PROTO_OUT.println(GSON.toJson(fatalErr));
                    PROTO_OUT.flush();
                } catch (Throwable ignored) {
                }
                Runtime.getRuntime().halt(1);
            } catch (Throwable t) {
                resp = new LinkedHashMap<>();
                resp.put("ok", false);
                resp.put("error", t.getClass().getSimpleName() + ": " + t.getMessage());
                if (reqId != null) {
                    resp.put("_req_id", reqId);
                }
            }
            try {
                PROTO_OUT.println(GSON.toJson(resp));
            } catch (Throwable serErr) {
                Map<String, Object> fallbackErr = new LinkedHashMap<>();
                fallbackErr.put("ok", false);
                fallbackErr.put("error", "JSON serialization failed: " + serErr.getClass().getSimpleName() + ": " + serErr.getMessage());
                if (reqId != null) {
                    fallbackErr.put("_req_id", reqId);
                }
                PROTO_OUT.println(GSON.toJson(fallbackErr));
            }
            if (PROTO_OUT.checkError()) {
                break;
            }
        }
    }

    private static Map<String, Object> dispatchCli(String cmd, List<String> args) throws Exception {
        JsonObject obj = new JsonObject();
        obj.addProperty("cmd", cmd);
        switch (cmd) {
            case "info":
            case "list_targets":
            case "live_discover_vehicles":
                break;
            case "decrypt_caf":
            case "inspect_caf":
                if (args.isEmpty()) {
                    throw new IllegalArgumentException("usage: " + cmd + " <caf_file_or_sgbmid> [--did 3000] [--xml]");
                }
                obj.addProperty("target", args.get(0));
                obj.addProperty("include_xml", args.contains("--xml") || "decrypt_caf".equals(cmd));
                for (int i = 1; i < args.size(); i++) {
                    if ("--did".equals(args.get(i)) && i + 1 < args.size()) {
                        obj.addProperty("did_filter", args.get(++i));
                    }
                }
                break;
            case "decode_blocks":
                if (args.size() < 2) {
                    throw new IllegalArgumentException("usage: decode_blocks <caf_file_or_sgbmid> <did_hex:data_hex,...>");
                }
                obj.addProperty("target", args.get(0));
                obj.addProperty("blocks_spec", args.get(1));
                break;
            case "generate_ncd":
                if (args.size() < 2) {
                    throw new IllegalArgumentException("usage: generate_ncd <fa_xml_file> <caf_sgbmid_or_filename> [out_ncd_file]");
                }
                obj.addProperty("fa_file", args.get(0));
                obj.addProperty("caf", args.get(1));
                if (args.size() >= 3) obj.addProperty("out_ncd_file", args.get(2));
                break;
            case "fwl_to_ncd":
                if (args.isEmpty()) {
                    throw new IllegalArgumentException("usage: fwl_to_ncd <fwl_file> [fa_file] [out_ncd_file]");
                }
                obj.addProperty("fwl_file", args.get(0));
                if (args.size() >= 2) obj.addProperty("fa_file", args.get(1));
                if (args.size() >= 3) obj.addProperty("out_ncd_file", args.get(2));
                break;
            case "ncd_to_fdl":
                if (args.size() < 2) {
                    throw new IllegalArgumentException("usage: ncd_to_fdl <caf_sgbmid_or_filename> <did_hex:data_hex,...>");
                }
                obj.addProperty("caf", args.get(0));
                obj.addProperty("blocks_spec", args.get(1));
                break;
            case "detect_caf_for_swe":
                if (args.size() < 2) {
                    throw new IllegalArgumentException("usage: detect_caf_for_swe <swe_sgbmid> <ecu_hex_addr> [istep] [btld_sgbmid]");
                }
                obj.addProperty("swe", args.get(0));
                obj.addProperty("ecu_addr", args.get(1));
                if (args.size() >= 3) obj.addProperty("istep", args.get(2));
                if (args.size() >= 4) obj.addProperty("btld", args.get(3));
                break;
            case "verify_ncd":
                if (args.size() < 3) {
                    throw new IllegalArgumentException("usage: verify_ncd <fa_xml_file> <caf_sgbmid> <did_hex:data_hex,...>");
                }
                obj.addProperty("fa_file", args.get(0));
                obj.addProperty("caf", args.get(1));
                obj.addProperty("blocks_spec", args.get(2));
                break;
            case "sign_ncd":
                if (args.size() < 3) {
                    throw new IllegalArgumentException("usage: sign_ncd <caf_sgbmid> <did_hex:data_hex,...> <btld_sgbmid> [out_ncd_file]");
                }
                obj.addProperty("caf", args.get(0));
                obj.addProperty("blocks_spec", args.get(1));
                obj.addProperty("btld", args.get(2));
                if (args.size() >= 4) obj.addProperty("out_ncd_file", args.get(3));
                break;
            case "parse_fa_stream":
                if (args.isEmpty()) {
                    throw new IllegalArgumentException("usage: parse_fa_stream <raw_fa_hex> [vin]");
                }
                obj.addProperty("raw_hex", args.get(0));
                if (args.size() >= 2) obj.addProperty("vin", args.get(1));
                break;
            case "decode_fa_fp":
                if (args.isEmpty()) {
                    throw new IllegalArgumentException("usage: decode_fa_fp <fa_file> [fa_file_b]");
                }
                obj.addProperty("fa_file", args.get(0));
                if (args.size() >= 2) obj.addProperty("fa_file_b", args.get(1));
                break;
            case "diff_fa_coding":
                if (args.size() < 2) {
                    throw new IllegalArgumentException("usage: diff_fa_coding <fa_file_a> <caf> [fa_file_b]");
                }
                obj.addProperty("fa_file_a", args.get(0));
                obj.addProperty("caf", args.get(1));
                if (args.size() >= 3) obj.addProperty("fa_file_b", args.get(2));
                break;
            case "diff_ncd":
                if (args.size() < 3) {
                    throw new IllegalArgumentException("usage: diff_ncd <caf> <ncd_file_a> <ncd_file_b>");
                }
                obj.addProperty("caf", args.get(0));
                obj.addProperty("ncd_file_a", args.get(1));
                obj.addProperty("ncd_file_b", args.get(2));
                break;
            case "calculate_svt_tal":
                if (args.isEmpty()) {
                    throw new IllegalArgumentException("usage: calculate_svt_tal <fa_file> [svt_ist_file] [istep_shipment] [istep_target]");
                }
                obj.addProperty("fa_file", args.get(0));
                if (args.size() >= 2) obj.addProperty("svt_ist_file", args.get(1));
                if (args.size() >= 3) obj.addProperty("istep_shipment", args.get(2));
                if (args.size() >= 4) obj.addProperty("istep_target", args.get(3));
                break;
            case "inspect_tal":
                if (args.isEmpty()) {
                    throw new IllegalArgumentException("usage: inspect_tal <tal_file>");
                }
                obj.addProperty("tal_file", args.get(0));
                break;
            case "diff_svt":
                if (args.size() < 2) {
                    throw new IllegalArgumentException("usage: diff_svt <svt_file_a> <svt_file_b>");
                }
                obj.addProperty("svt_file_a", args.get(0));
                obj.addProperty("svt_file_b", args.get(1));
                break;
            case "kis_lookup":
                if (args.isEmpty()) {
                    throw new IllegalArgumentException("usage: kis_lookup <action> [series_or_istep]");
                }
                obj.addProperty("action", args.get(0));
                if (args.size() >= 2) {
                    if ("istep_swes".equals(args.get(0))) {
                        obj.addProperty("istep", args.get(1));
                    } else {
                        obj.addProperty("series", args.get(1));
                    }
                }
                break;
            case "live_read_vcm":
                if (args.isEmpty()) {
                    throw new IllegalArgumentException("usage: live_read_vcm <gateway_ip_or_uri> [project] [vehicle_info]");
                }
                obj.addProperty("gateway_uri", args.get(0));
                if (args.size() >= 2) obj.addProperty("project", args.get(1));
                if (args.size() >= 3) obj.addProperty("vehicle_info", args.get(2));
                break;
            case "live_read_ncds":
                if (args.size() < 2) {
                    throw new IllegalArgumentException("usage: live_read_ncds <gateway_ip_or_uri> <out_dir> [project] [vehicle_info]");
                }
                obj.addProperty("gateway_uri", args.get(0));
                obj.addProperty("out_dir", args.get(1));
                if (args.size() >= 3) obj.addProperty("project", args.get(2));
                if (args.size() >= 4) obj.addProperty("vehicle_info", args.get(3));
                break;
            case "live_ecu_health":
                if (args.isEmpty()) {
                    throw new IllegalArgumentException("usage: live_ecu_health <gateway_ip_or_uri> [project] [vehicle_info]");
                }
                obj.addProperty("gateway_uri", args.get(0));
                if (args.size() >= 2) obj.addProperty("project", args.get(1));
                if (args.size() >= 3) obj.addProperty("vehicle_info", args.get(2));
                break;
            default:
                throw new IllegalArgumentException("Unknown command: " + cmd);
        }
        return dispatchJson(cmd, obj);
    }

    private static Map<String, Object> dispatchJson(String cmd, JsonObject req) throws Exception {
        Map<String, Object> res;
        switch (cmd) {
            case "info":
                res = handleInfo();
                break;
            case "list_targets":
                res = handleListTargets();
                break;
            case "decrypt_caf":
            case "inspect_caf":
                res = handleCaf(
                    reqString(req, "target"),
                    optBool(req, "include_xml", "decrypt_caf".equals(cmd)),
                    optString(req, "did_filter")
                );
                break;
            case "decode_blocks":
                res = handleDecodeBlocks(req);
                break;
            case "generate_ncd":
                res = handleGenerateNcd(req);
                break;
            case "fwl_to_ncd":
                res = handleFwlToNcd(req);
                break;
            case "ncd_to_fdl":
                res = handleNcdToFdl(req);
                break;
            case "detect_caf_for_swe":
                res = handleDetectCafForSwe(
                    reqString(req, "swe"),
                    optString(req, "ecu_addr"),
                    optString(req, "istep"),
                    optString(req, "btld")
                );
                break;
            case "verify_ncd":
                res = handleVerifyNcd(req);
                break;
            case "calculate_svt_tal":
                res = handleCalculateSvtTal(req);
                break;
            case "sign_ncd":
                res = handleSignNcd(req);
                break;
            case "patch_ncd":
                res = handlePatchNcd(req);
                break;
            case "patch_fdl":
                res = handlePatchFdl(req);
                break;
            case "diff_ncd":
                res = handleDiffNcd(req);
                break;
            case "odx_inspect":
                res = handleOdxInspect(req);
                break;
            case "idr_tal":
                res = handleIdrTal(req);
                break;
            case "live_kds_check":
                res = handleLiveKdsCheck(req);
                break;
            case "live_programming_token_request":
                res = handleLiveProgrammingTokenRequest(req);
                break;
            case "parse_fa_stream":
                res = handleParseFaStream(
                    reqString(req, "raw_hex"),
                    optString(req, "vin")
                );
                break;
            case "decode_fa_fp":
                res = handleDecodeFaFp(req);
                break;
            case "diff_fa_coding":
                res = handleDiffFaCoding(req);
                break;
            case "inspect_tal":
                res = handleInspectTal(req);
                break;
            case "diff_svt":
                res = handleDiffSvt(req);
                break;
            case "kis_lookup":
                res = handleKisLookup(req);
                break;
            case "live_discover_vehicles":
                res = handleLiveDiscoverVehicles();
                break;
            case "live_read_vcm":
                res = handleLiveReadVcm(req);
                break;
            case "live_read_ncds":
                res = handleLiveReadNcds(req);
                break;
            case "live_ecu_health":
                res = handleLiveEcuHealth(req);
                break;
            case "live_secure_diagnostics":
                res = handleLiveSecureDiagnostics(req);
                break;
            default:
                throw new IllegalArgumentException("Unsupported command: " + cmd);
        }
        String reqId = optString(req, "_req_id");
        if (reqId != null && !res.containsKey("_req_id")) {
            res.put("_req_id", reqId);
        }
        return res;
    }

    private static Map<String, Object> handleInfo() {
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

    private static Map<String, Object> handleListTargets() {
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

    private static SGBMID resolveSgbmId(String target) {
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

    private static SGBMIDCto toSgbmIdCto(SGBMID s) {
        ProcessClassCto pc = ProcessClassCto.parse(s.getProcessClassAsString());
        return new SGBMIDCto(pc, s.getIDAsLong(), s.getMainVersionAsInt(), s.getSubVersionAsInt(), s.getPatchVersionAsInt());
    }

    private static Document loadCafDoc(String target) throws Exception {
        String safeTarget = target;
        if (target != null && (target.contains("/") || target.contains("\\") || target.contains(":"))) {
            safeTarget = validateSafePath(target, false);
        }
        File f = new File(safeTarget);
        return (f.exists() && f.isFile())
            ? logic.decryptVerifyCAF(f)
            : logic.decryptVerifyCAF(resolveSgbmId(safeTarget));
    }

    // -------------------------------------------------------------------------
    // NCD Construction, Serialization & Deserialization Helpers
    // -------------------------------------------------------------------------

    private static int parseHexOrInt(String s, int fallback) {
        if (s == null || s.isBlank()) return fallback;
        String clean = s.trim();
        try {
            if (clean.startsWith("0x") || clean.startsWith("0X")) {
                return Integer.parseInt(clean.substring(2), 16);
            }
            if (clean.matches("^[0-9A-Fa-f]+$")) {
                return Integer.parseInt(clean, 16);
            }
            return Integer.parseInt(clean);
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static NodeList elementsByLocalName(Document doc, String localName) {
        if (doc == null || localName == null) return null;
        NodeList nl = doc.getElementsByTagNameNS("*", localName);
        if (nl == null || nl.getLength() == 0) {
            nl = doc.getElementsByTagName(localName);
        }
        return nl;
    }

    private static boolean trySetHeaderVin(FA fa, String rawVin) {
        if (fa == null || rawVin == null) return false;
        String v = rawVin.trim().toUpperCase(Locale.ROOT);
        if (!StandardFA.isValidVin(v)) return false;
        try {
            fa.setVIN(v);
            return true;
        } catch (IllegalArgumentException ignored) {
            // Header.setVIN enforces US NHTSA mod-11 check digit at position 9; ECE/RoW/test VINs fail check digit
            return false;
        }
    }

    private static boolean trySetHeaderVin(SVT svt, String rawVin) {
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

    private static String extractRawHeaderVin(String rawXml) {
        if (rawXml == null || rawXml.isBlank()) return null;
        try {
            Document doc = parseXmlSafely(stripBom(rawXml));
            Element hdr = findFirstByLocalName(doc.getDocumentElement(), "header");
            if (hdr == null) return null;
            String v = hdr.getAttribute("vinLong");
            if (v == null || v.isBlank()) v = hdr.getAttribute("vin");
            if (v == null || v.isBlank()) return null;
            String clean = v.trim().toUpperCase(Locale.ROOT);
            return isUsableRealVin(clean) ? clean : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static FA ensureNonNullVinClone(FA fa) {
        if (fa == null || (fa.getVIN() != null && !fa.getVIN().isBlank())) {
            return fa;
        }
        // PSdZ internal APIs (generateFP, generateSollverbauung*, generateSVTSoll, generateNoVehicleNCD) require
        // fa.getVIN() != null, even though Header.setVIN rejects ~91% of real ECE/RoW VINs on US NHTSA mod-11 check.
        // Cloning with neutral 17-zero VIN satisfies non-null checks without altering FP criteria, KIS matching, or NCD data.
        FA tmp = new FA(fa);
        tmp.setVIN("00000000000000000");
        return tmp;
    }

    private static FP generateFpSafe(FA fa) throws Exception {
        if (fa == null) {
            throw new IllegalArgumentException("FA is null");
        }
        return logic.generateFP(ensureNonNullVinClone(fa));
    }

    private static NCD[] generateNoVehicleNcdSafe(SGBMID[] sgbmIds, FA fa, FP fp) throws Exception {
        if (fa == null) {
            throw new IllegalArgumentException("FA is null");
        }
        return logic.generateNoVehicleNCD(sgbmIds, ensureNonNullVinClone(fa), fp);
    }

    private static int[] byteArrayToIntArray(byte[] bytes) {
        if (bytes == null) return new int[0];
        int[] out = new int[bytes.length];
        for (int i = 0; i < bytes.length; i++) {
            out[i] = bytes[i] & 0xFF;
        }
        return out;
    }

    private static boolean isAllZeroOrPlaceholderVinBytes(int[] arr, int fromIdx, int toIdx) {
        for (int i = fromIdx; i < toIdx; i++) {
            int v = arr[i] & 0xFF;
            if (v != 0 && v != '0' && v != '?') {
                return false;
            }
        }
        return true;
    }

    private static boolean isPlaceholderZeroCps(int[] cps) {
        if (cps == null || cps.length == 0) return true;
        if (isAllZeroOrPlaceholderVinBytes(cps, 0, cps.length)) return true;
        // Coding 3 CPS has non-zero header (date + tester + VPC) followed by 17-char ASCII VIN.
        if (cps.length >= 30 && isAllZeroOrPlaceholderVinBytes(cps, cps.length - 17, cps.length)) {
            return true;
        }
        // Coding 2 CPS is 18 bytes: date(3) + testerNumber(3) + license/vpc(5) + 7-char short VIN.
        if (cps.length >= 18 && cps.length < 30 && isAllZeroOrPlaceholderVinBytes(cps, cps.length - 7, cps.length)) {
            return true;
        }
        return false;
    }

    private static void restoreAuthenticCoding1CpsIfZero(NCD ncd, String rawVin, boolean forceOverride) {
        if (ncd == null || isAdvancedCodingNcd(ncd)) return;
        if (rawVin == null || rawVin.isBlank()) return;
        String cleanVin = rawVin.trim().toUpperCase(Locale.ROOT);
        if (!isUsableRealVin(cleanVin)) return;
        if (forceOverride || isPlaceholderZeroCps(ncd.getCodingProofStamp())) {
            ncd.setCodingProofStamp(byteArrayToIntArray(new VIN(cleanVin).getCPS()));
        }
    }

    private static void restoreAuthenticCoding1CpsIfZero(NCD ncd, String rawVin) {
        restoreAuthenticCoding1CpsIfZero(ncd, rawVin, false);
    }

    private static boolean cpsMatchesVin(int[] cps, String rawVin, boolean isAdvanced) {
        if (cps == null || rawVin == null || rawVin.isBlank()) return false;
        int[] expectedShort7 = byteArrayToIntArray(new VIN(rawVin).getCPS());
        if (!isAdvanced) {
            return expectedShort7.length > 0 && Arrays.equals(cps, expectedShort7);
        }
        if (isPlaceholderZeroCps(cps)) {
            return false;
        }
        if (cps.length >= 30) {
            byte[] vinBytes = rawVin.getBytes(StandardCharsets.US_ASCII);
            if (vinBytes.length != 17) return false;
            int offset = cps.length - 17;
            for (int i = 0; i < 17; i++) {
                if ((cps[offset + i] & 0xFF) != (vinBytes[i] & 0xFF)) {
                    return false;
                }
            }
            return true;
        }
        if (cps.length >= 18) {
            if (expectedShort7.length != 7) return false;
            int offset = cps.length - 7;
            for (int i = 0; i < 7; i++) {
                if ((cps[offset + i] & 0xFF) != (expectedShort7[i] & 0xFF)) {
                    return false;
                }
            }
            return true;
        }
        return cps.length == 7 && expectedShort7.length == 7 && Arrays.equals(cps, expectedShort7);
    }

    private static NCD updateCpsSafe(NCD ncd, FA cpsFa, String fallbackRawVin) throws Exception {
        if (ncd == null) {
            throw new IllegalArgumentException("NCD is null");
        }
        String rawVin = (fallbackRawVin != null && !fallbackRawVin.isBlank())
            ? fallbackRawVin.trim().toUpperCase(Locale.ROOT)
            : null;
        if (rawVin != null && !isUsableRealVin(rawVin)) {
            throw new IllegalArgumentException("Invalid or placeholder VIN for CPS update: '" + rawVin + "'");
        }
        if (cpsFa != null && rawVin != null) {
            String faVinNow = cpsFa.getVIN() != null ? cpsFa.getVIN().trim().toUpperCase(Locale.ROOT) : "";
            if (!faVinNow.equals(rawVin)) {
                if (!trySetHeaderVin(cpsFa, rawVin)) {
                    // Explicit ECE/RoW non-NHTSA VIN override cannot be stored in FA header;
                    // do not fall back to the stale template FA VIN!
                    cpsFa = null;
                }
            }
        }
        if (cpsFa != null && isUsableRealVin(cpsFa.getVIN())) {
            NCD updated = logic.updateCps(ncd, cpsFa);
            if (updated == null) {
                throw new IllegalStateException("PSdZ logic.updateCps returned null");
            }
            return updated;
        }
        if (rawVin != null && isUsableRealVin(rawVin)) {
            byte[] cpsBytes = new VIN(rawVin).getCPS();
            int[] expectedCps = byteArrayToIntArray(cpsBytes);
            if (!isAdvancedCodingNcd(ncd)) {
                // Coding 1: stamp authentic 7-char VIN CPS via official PSdZ VIN(rawVin).getCPS()
                // (Header.setVIN rejects ~91% of real ECE/RoW VINs on NHTSA mod-11 check, whereas VIN.getCPS() accepts all 17-char VINs).
                if (expectedCps.length > 0) {
                    ncd.setCodingProofStamp(expectedCps);
                    return ncd;
                }
            } else if (cpsMatchesVin(ncd.getCodingProofStamp(), rawVin, true)) {
                // Coding 2/3 live NCD already carries this exact vehicle's authentic CPS — preserve it without crashing on Header.setVIN.
                return ncd;
            }
            throw new IllegalStateException(
                "PSdZ logic.updateCps cannot stamp non-NHTSA ECE/RoW VIN '" + rawVin
                + "' on Coding 2/3 NCD because Header.setVIN rejects non-US check digits; "
                + "pass require_cps_update=false to keep existing CPS or use live E-Sys coding."
            );
        }
        throw new IllegalStateException(
            "FA has no valid 17-character VIN for CPS update (fa.getVIN() is null and no raw <header vinLong> fallback found)."
        );
    }

    private static NCD zeroStaleCoding1SignatureIfNeeded(NCD ncd, int signBlockAddr, int tlidBlockAddr, SGBMID sgbmId) {
        if (ncd == null || signBlockAddr == 0 || isAdvancedCodingNcd(ncd)) return ncd;
        List<NCD.Coding1NcdEntry> curEntries = ncd.getUserDataCoding1();
        if (curEntries == null || curEntries.isEmpty()) return ncd;
        boolean hasStaleSigBytes = false;
        for (NCD.Coding1NcdEntry e : curEntries) {
            if (e != null && e.getBlockAddress() == signBlockAddr && e.getUserData() != null) {
                for (byte sb : e.getUserData()) {
                    if (sb != 0) {
                        hasStaleSigBytes = true;
                        break;
                    }
                }
                break;
            }
        }
        if (!hasStaleSigBytes) return ncd;
        List<NCD.Coding1NcdEntry> unsignedEntries = new ArrayList<>();
        NCD.Coding1NcdEntry deferredZeroSig = null;
        for (NCD.Coding1NcdEntry e : curEntries) {
            if (e == null) continue;
            if (e.getBlockAddress() == signBlockAddr) {
                byte[] zeroSig = new byte[e.getUserData() != null ? e.getUserData().length : 0];
                deferredZeroSig = new NCD.Coding1NcdEntry(e.getBlockAddress(), zeroSig, e.isWritable());
            } else {
                unsignedEntries.add(e);
            }
        }
        if (deferredZeroSig != null) {
            unsignedEntries.add(deferredZeroSig);
        }
        String unsignedMoto = buildMotorolaSString(sgbmId, unsignedEntries);
        NCD cleared = new NCD(
            unsignedEntries,
            ncd.getCodingVersion(),
            ncd.getOBDCRC32(),
            ncd.getObdRelevantBytes(),
            ncd.getCafId(),
            unsignedMoto,
            signBlockAddr,
            true,
            tlidBlockAddr,
            false
        );
        if (ncd.getCodingProofStamp() != null && ncd.getCodingProofStamp().length > 0) {
            cleared.setCodingProofStamp(ncd.getCodingProofStamp());
        }
        return cleared;
    }

    private static String extractCafCodingVersion(Document cafDoc) {
        if (cafDoc != null) {
            NodeList sweHeaders = elementsByLocalName(cafDoc, "sweHeader");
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
                    return parseHexOrInt(addr, 0);
                }
            }
        }
        return 0;
    }

    private static int extractCafSignBlockAddress(Document cafDoc) {
        if (cafDoc != null) {
            int sysAddr = extractSystemDatagroupAddress(cafDoc, "SIGNATURE");
            if (sysAddr != 0) return sysAddr;
            NodeList sweHeaders = elementsByLocalName(cafDoc, "sweHeader");
            if (sweHeaders != null && sweHeaders.getLength() > 0 && sweHeaders.item(0).getNodeType() == Node.ELEMENT_NODE) {
                Element sh = (Element) sweHeaders.item(0);
                String signAddr = sh.getAttribute("ncdSignAddress");
                if (signAddr != null && !signAddr.isBlank()) {
                    return parseHexOrInt(signAddr, 0);
                }
            }
        }
        return 0;
    }

    private static int extractCafTlidBlockAddress(Document cafDoc) {
        if (cafDoc != null) {
            int sysAddr = extractSystemDatagroupAddress(cafDoc, "TL_ID");
            if (sysAddr != 0) return sysAddr;
            NodeList sweHeaders = elementsByLocalName(cafDoc, "sweHeader");
            if (sweHeaders != null && sweHeaders.getLength() > 0 && sweHeaders.item(0).getNodeType() == Node.ELEMENT_NODE) {
                Element sh = (Element) sweHeaders.item(0);
                String tlid = sh.getAttribute("tlidBlockAddress");
                if (tlid == null || tlid.isBlank()) tlid = sh.getAttribute("tlidAddress");
                if (tlid != null && !tlid.isBlank()) {
                    return parseHexOrInt(tlid, 0);
                }
            }
        }
        return 0;
    }

    /**
     * Ensures a Coding 1 NCD carries the authoritative CAF signatureBlockAddress &amp; tlidBlockAddress before
     * {@code logic.signCodingData} (file-loaded unsigned NCDs have {@code signatureBlockAddress == lastS2BlockAddr}
     * and {@code tlidBlockAddress == 0} from {@code Ncd1BAImpl.fromString}).
     */
    private static NCD alignCoding1NcdMetadataFromCaf(NCD ncd, Document cafDoc, SGBMID sgbmId) {
        if (ncd == null || cafDoc == null || isAdvancedCodingNcd(ncd)) {
            return ncd;
        }
        int cafSignAddr = extractCafSignBlockAddress(cafDoc);
        int cafTlidAddr = extractCafTlidBlockAddress(cafDoc);
        // CAF metadata is authoritative even when 0 (a Coding 1 CAF with no SYSTEM SIGNATURE/TL_ID block):
        // Ncd1BAImpl.fromString otherwise sets signatureBlockAddress = lastS2BlockAddr on unsigned files!
        int effSignAddr = cafSignAddr;
        int effTlidAddr = cafTlidAddr;
        if (effSignAddr == ncd.getSignatureBlockAddress() && effTlidAddr == ncd.getTlidBlockAddress()) {
            return ncd;
        }
        List<NCD.Coding1NcdEntry> entries = ncd.getUserDataCoding1() != null
            ? new ArrayList<>(ncd.getUserDataCoding1())
            : new ArrayList<>();
        String motorolaS = sgbmId != null
            ? buildMotorolaSString(sgbmId, entries)
            : ncd.getAsMotorolaSString();
        NCD aligned = new NCD(
            entries,
            ncd.getCodingVersion(),
            ncd.getOBDCRC32(),
            ncd.getObdRelevantBytes(),
            ncd.getCafId(),
            motorolaS,
            effSignAddr,
            ncd.isValid(),
            effTlidAddr,
            ncd.isSigned()
        );
        if (ncd.getSignature() != null && ncd.getSignature().length > 0) {
            aligned.setSignature(ncd.getSignature());
        }
        if (ncd.getCodingProofStamp() != null && ncd.getCodingProofStamp().length > 0) {
            aligned.setCodingProofStamp(ncd.getCodingProofStamp());
        }
        return aligned;
    }

    private static byte[] buildCafIdBytes(SGBMID sgbmId) {
        if (sgbmId == null) return new byte[0];
        // SGBMID.getAsBytes() returns the full 8-byte binary SGBMID (processClass + 4-byte ID + 3-byte version)
        // which matches PSdZ NCD.getCafId() format; fallback to 4-byte hex ID if needed.
        byte[] raw = sgbmId.getAsBytes();
        if (raw != null && raw.length > 0) {
            return raw;
        }
        String idHex = sgbmId.getID();
        return (idHex != null && !idHex.isBlank()) ? hexToBytes(idHex) : new byte[0];
    }

    private static String buildMotorolaSString(SGBMID sgbmId, List<NCD.Coding1NcdEntry> entries) {
        if (sgbmId == null) return null;
        StringBuilder sb = new StringBuilder();
        long id = sgbmId.getIDAsLong();
        int[] payload = new int[] {
            (int) ((id >>> 24) & 0xFF),
            (int) ((id >>> 16) & 0xFF),
            (int) ((id >>> 8) & 0xFF),
            (int) (id & 0xFF),
            sgbmId.getMainVersionAsInt() & 0xFF,
            sgbmId.getSubVersionAsInt() & 0xFF,
            sgbmId.getPatchVersionAsInt() & 0xFF
        };
        int count = 2 + payload.length + 1; // 2-byte addr (0000) + 7 payload + 1 checksum = 0x0A
        int sum = count;
        sb.append(String.format("S0%02X0000", count));
        for (int b : payload) {
            sum += b;
            sb.append(String.format("%02X", b));
        }
        sb.append(String.format("%02X", (~sum) & 0xFF));

        // Emit valid S2 data records matching BMW PSdZ NCDManager.getAsS2Records:
        // 3-byte S2 address = ((blockAddress & 0xFFFF) << 8) | (offset & 0xFF), ending with S503<count><csum>.
        int s2Count = 0;
        if (entries != null) {
            for (NCD.Coding1NcdEntry entry : entries) {
                if (entry == null) continue;
                byte[] data = entry.getUserData();
                int blockAddr16 = entry.getBlockAddress() & 0xFFFF;
                if (data == null || data.length == 0) continue;
                int offset = 0;
                while (offset < data.length) {
                    if (offset > 255) {
                        throw new IllegalArgumentException(
                            String.format("Coding 1 block 0x%04X exceeds 256-byte Motorola-S S2 offset limit (len=%d)", blockAddr16, data.length)
                        );
                    }
                    int chunk = Math.min(32, data.length - offset);
                    int addr = ((blockAddr16 << 8) | offset) & 0xFFFFFF;
                    int recCount = 3 + chunk + 1;
                    int recSum = recCount
                        + ((addr >>> 16) & 0xFF)
                        + ((addr >>> 8) & 0xFF)
                        + (addr & 0xFF);
                    sb.append('\n');
                    sb.append(String.format("S2%02X%06X", recCount, addr));
                    for (int i = 0; i < chunk; i++) {
                        int bv = data[offset + i] & 0xFF;
                        recSum += bv;
                        sb.append(String.format("%02X", bv));
                    }
                    sb.append(String.format("%02X", (~recSum) & 0xFF));
                    s2Count++;
                    offset += chunk;
                }
            }
        }
        if (s2Count == 0) {
            sb.append("\nS204000000FB");
            s2Count = 1;
        }
        int s5Val = s2Count & 0xFFFF;
        int s5Sum = 3 + ((s5Val >>> 8) & 0xFF) + (s5Val & 0xFF);
        sb.append(String.format("\nS503%04X%02X", s5Val, (~s5Sum) & 0xFF));
        return sb.toString();
    }

    private static boolean isAdvancedCodingNcd(NCD ncd) {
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
    private static String detectCafCodingGeneration(Document cafDoc) {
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
    private static String detectNcdCodingGeneration(NCD ncd, String cafGeneration) {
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
        if (secureCoding != null) {
            try {
                String ser = secureCoding.serializeNcd(ncd);
                if (ser != null) {
                    if (ser.contains("structHash")) return "coding3";
                    return "coding2";
                }
            } catch (Throwable ignored) {
            }
        }
        return "advanced_unknown";
    }

    private static String detectCodingGenerationForCaf(String cafTarget) {
        try {
            return detectCafCodingGeneration(loadCafDoc(cafTarget));
        } catch (Throwable t) {
            return "unknown";
        }
    }

    private static NCD ensureCoding1SignatureBlock(NCD ncd, byte[] sig, int fallbackSignBlockAddr) {
        return ensureCoding1SignatureBlock(ncd, sig, fallbackSignBlockAddr, null);
    }

    private static NCD ensureCoding1SignatureBlock(NCD ncd, byte[] sig, int cafSignBlockAddr, SGBMID sgbmId) {
        if (ncd == null || sig == null || sig.length == 0 || isAdvancedCodingNcd(ncd)) {
            return ncd;
        }
        // CAF's SIGNATURE block address is authoritative (deserialized unsigned Motorola-S NCDs point signatureBlockAddress at the last coding block!)
        int signAddr = cafSignBlockAddr != 0 ? cafSignBlockAddr : ncd.getSignatureBlockAddress();
        if (signAddr == 0) {
            return ncd;
        }
        List<NCD.Coding1NcdEntry> existing = ncd.getUserDataCoding1();
        List<NCD.Coding1NcdEntry> updatedEntries = new ArrayList<>();
        boolean signWritable = true;
        boolean alreadyLastAndEqual = false;
        if (existing != null) {
            NCD.Coding1NcdEntry lastNonNull = null;
            for (NCD.Coding1NcdEntry e : existing) {
                if (e != null) lastNonNull = e;
            }
            if (lastNonNull != null && lastNonNull.getBlockAddress() == signAddr && Arrays.equals(lastNonNull.getUserData(), sig)) {
                alreadyLastAndEqual = true;
            }
            for (NCD.Coding1NcdEntry e : existing) {
                if (e == null) continue;
                if (e.getBlockAddress() == signAddr) {
                    signWritable = e.isWritable();
                } else {
                    updatedEntries.add(e);
                }
            }
        }
        if (alreadyLastAndEqual && ncd.getSignatureBlockAddress() == signAddr) {
            return ncd;
        }
        // PSdZ Ncd1BAImpl.fromString assigns ncd.setNCDSignAdr(lastS2BlockAddr) when reading S5:
        // ALWAYS place the signature block LAST in updatedEntries!
        updatedEntries.add(new NCD.Coding1NcdEntry(signAddr, Arrays.copyOf(sig, sig.length), signWritable));
        String motorolaS = sgbmId != null
            ? buildMotorolaSString(sgbmId, updatedEntries)
            : ncd.getAsMotorolaSString();
        NCD rebuilt = new NCD(
            updatedEntries,
            ncd.getCodingVersion(),
            ncd.getOBDCRC32(),
            ncd.getObdRelevantBytes(),
            ncd.getCafId(),
            motorolaS,
            signAddr,
            ncd.isValid(),
            ncd.getTlidBlockAddress(),
            true
        );
        rebuilt.setSignature(sig);
        rebuilt.setSigned(true);
        if (ncd.getCodingProofStamp() != null && ncd.getCodingProofStamp().length > 0) {
            rebuilt.setCodingProofStamp(ncd.getCodingProofStamp());
        }
        return rebuilt;
    }

    private static NCD buildNcdFromBlocks(SGBMID sgbmId, Document cafDoc, Map<String, byte[]> blocks) {
        List<NCD.Coding1NcdEntry> entries = new ArrayList<>();
        for (Map.Entry<String, byte[]> e : blocks.entrySet()) {
            int addr = Integer.parseInt(e.getKey().replace("0x", "").replace("0X", ""), 16);
            entries.add(new NCD.Coding1NcdEntry(addr, e.getValue(), true));
        }
        String codingVersion = extractCafCodingVersion(cafDoc);
        byte[] cafIdBytes = buildCafIdBytes(sgbmId);
        int signBlockAddr = extractCafSignBlockAddress(cafDoc);
        int tlidBlockAddr = extractCafTlidBlockAddress(cafDoc);
        String motorolaS = buildMotorolaSString(sgbmId, entries);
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

    private static void writeNcdToFile(NCD ncd, String outPath) throws Exception {
        if (ncd == null) {
            throw new IllegalArgumentException("Cannot write null NCD to file");
        }
        if (secureCoding == null) {
            throw new IllegalStateException("PSdZ SecureCoding service is not available for NCD serialization");
        }
        String serialized = secureCoding.serializeNcd(ncd);
        if (serialized == null) {
            throw new IllegalStateException("SecureCoding.serializeNcd returned null");
        }
        writeStringAtomically(new File(outPath), serialized);
    }

    private static boolean isWordMemoryLayout(String ml) {
        return ml != null && ml.trim().toUpperCase(Locale.ROOT).contains("WORD");
    }

    private static NCD loadNcdFromFile(String ncdFile) throws Exception {
        if (secureCoding == null) {
            throw new IllegalStateException("PSdZ SecureCoding service is not available for NCD deserialization");
        }
        // Uses readXmlFileSafely for validateSafePath, 64MB cap, UTF-16 BOM, XML encoding, and UTF-8 -> ISO-8859-1 fallback
        String content = stripBom(readXmlFileSafely(ncdFile));
        // XXE defense: PSdZ SecureCoding.deserializeNcd uses unhardened JAXB for Coding 2/3 XML NCDs!
        if (content.trim().startsWith("<")) {
            parseXmlSafely(content);
        }
        NCD ncd = secureCoding.deserializeNcd(content);
        if (ncd == null) {
            throw new IllegalArgumentException("Failed to deserialize NCD file: " + ncdFile);
        }
        return ncd;
    }

    private static NCD loadNcd(JsonObject req, SGBMID sgbmId, Document cafDoc) throws Exception {
        String ncdFile = optString(req, "ncd_file");
        if (ncdFile != null && !ncdFile.isBlank()) {
            return loadNcdFromFile(ncdFile);
        }
        String blocksSpec = optString(req, "blocks_spec");
        if (blocksSpec != null && !blocksSpec.isBlank()) {
            return buildNcdFromBlocks(sgbmId, cafDoc, parseBlocksSpec(blocksSpec));
        }
        throw new IllegalArgumentException("Missing required parameter: ncd_file or blocks_spec");
    }

    private static void verifyNcdMatchesCafSgbmId(NCD ncd, SGBMID expected, String label) {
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
                "NCD CAFD SGBMID mismatch (" + label + "): embedded NCD CAFD '" + bytesToHex(embedded)
                + "' does NOT match selected CAF '" + expected.toFileName("caf")
                + "' (expected '" + bytesToHex(expFull) + "'). Refusing to decode/patch/diff with mismatched CAFD version."
            );
        }
    }

    private static Map<String, byte[]> ncdToBlockMap(NCD ncd) {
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

    // -------------------------------------------------------------------------
    // Bitmask Extraction & Patching Helpers (Single-Byte & Multi-Byte)
    // -------------------------------------------------------------------------

    /**
     * Strict hex-only mask parser for {@code xsd:hexBinary} fields (Coding 2/3 {@code <mask>}) and explicit {@code mask_hex}.
     * Never interprets trailing {@code b/B} as binary (so {@code "0b" -> 0x0B}, {@code "1b" -> 0x1B}).
     */
    private static BigInteger parseMaskHexStrict(String maskStr) {
        if (maskStr == null || maskStr.isBlank()) {
            return null;
        }
        String t = maskStr.trim().replaceAll("\\s+", "");
        String hx;
        if (t.startsWith("0x") || t.startsWith("0X")) {
            hx = t.substring(2);
        } else if (t.endsWith("h") || t.endsWith("H")) {
            hx = t.substring(0, t.length() - 1);
        } else {
            hx = t;
        }
        if (hx.isEmpty() || !hx.matches("^[0-9A-Fa-f]+$")) {
            throw new IllegalArgumentException("Malformed hex bitmask: '" + maskStr + "'");
        }
        BigInteger val = new BigInteger(hx, 16);
        if (val.signum() <= 0) {
            throw new IllegalArgumentException("Zero or negative bitmask is invalid: '" + maskStr + "'");
        }
        return val;
    }

    /**
     * Strict mask parser matching PSdZ {@code CafParser.parseMask} &amp; {@code Fwl2BAImpl}:
     * supports {@code 0x...} hex, trailing {@code h/H} hex, lowercase binary ({@code [01]+b}),
     * and plain hex (never uppercase {@code B}, never decimal, so {@code "80"}, {@code "0B"}, {@code "1B"} parse as hex).
     */
    private static BigInteger parseMaskBigIntStrict(String maskStr) {
        if (maskStr == null || maskStr.isBlank()) {
            return null;
        }
        String t = maskStr.trim().replaceAll("\\s+", "");
        BigInteger val;
        if (t.startsWith("0x") || t.startsWith("0X")) {
            String hx = t.substring(2);
            if (hx.isEmpty() || !hx.matches("^[0-9A-Fa-f]+$")) {
                throw new IllegalArgumentException("Malformed hex bitmask: '" + maskStr + "'");
            }
            val = new BigInteger(hx, 16);
        } else if (t.endsWith("h") || t.endsWith("H")) {
            String hx = t.substring(0, t.length() - 1);
            if (hx.isEmpty() || !hx.matches("^[0-9A-Fa-f]+$")) {
                throw new IllegalArgumentException("Malformed hex bitmask: '" + maskStr + "'");
            }
            val = new BigInteger(hx, 16);
        } else if (t.matches("^[01]{2,}b$")) {
            String bits = t.substring(0, t.length() - 1);
            val = new BigInteger(bits, 2);
        } else if (t.matches("^[0-9A-Fa-f]+$")) {
            val = new BigInteger(t, 16);
        } else {
            throw new IllegalArgumentException("Unparseable bitmask: '" + maskStr + "'");
        }
        if (val.signum() <= 0) {
            throw new IllegalArgumentException("Zero or negative bitmask is invalid: '" + maskStr + "'");
        }
        return val;
    }

    private static BigInteger parseMaskBigInt(String maskBin, int fallbackMask, int spanBytes) {
        if (maskBin != null && !maskBin.isBlank()) {
            return parseMaskBigIntStrict(maskBin);
        }
        if (fallbackMask == 0 || (spanBytes > 1 && fallbackMask == 0xFF)) {
            return BigInteger.ONE.shiftLeft(spanBytes * 8).subtract(BigInteger.ONE);
        }
        return BigInteger.valueOf(fallbackMask & 0xFFFFFFFFL);
    }

    private static boolean isExplicitMultiByteMask(String maskBin, int mask) {
        return isExplicitMultiByteMask(maskBin, mask, 1);
    }

    private static boolean isExplicitMultiByteMask(String maskBin, int mask, int unitBytes) {
        int uBytes = unitBytes >= 2 ? 2 : 1;
        int uBits = uBytes * 8;
        int uHexChars = uBytes * 2;
        if (maskBin != null && !maskBin.isBlank()) {
            String t = maskBin.trim().replaceAll("\\s+", "");
            if (t.startsWith("0x") || t.startsWith("0X")) {
                if (t.substring(2).length() > uHexChars) {
                    return true;
                }
            } else if (t.endsWith("h") || t.endsWith("H")) {
                if (t.substring(0, t.length() - 1).length() > uHexChars) {
                    return true;
                }
            } else if (t.matches("^[01]{2,}b$")) {
                if (t.length() - 1 > uBits) {
                    return true;
                }
            } else if (t.matches("^[0-9a-fA-F]+$") && t.length() > uHexChars) {
                return true;
            }
            try {
                BigInteger bi = parseMaskBigIntStrict(t);
                if (bi != null && bi.bitLength() > uBits) return true;
            } catch (IllegalArgumentException ignored) {}
        }
        long fullUnit = (1L << uBits) - 1L;
        return (Integer.toUnsignedLong(mask) & ~fullUnit) != 0L;
    }

    private static String extractFunctionValueHex(byte[] raw, int start, int end, int mask, String maskBin) {
        if (raw == null || start < 0 || end < start || end >= raw.length) {
            return null;
        }
        if (start == end) {
            int m;
            if (maskBin != null && !maskBin.isBlank()) {
                BigInteger mb = parseMaskBigIntStrict(maskBin);
                if (mb.bitLength() > 8) return null;
                m = mb.intValue() & 0xFF;
            } else {
                m = (mask == 0) ? 0xFF : (mask & 0xFF);
            }
            if (m == 0) return null;
            int shift = Integer.numberOfTrailingZeros(m);
            int val = ((raw[start] & 0xFF) & m) >>> shift;
            return String.format("%02X", val);
        }
        int span = end - start + 1;
        byte[] slice = Arrays.copyOfRange(raw, start, end + 1);
        boolean explicitMulti = isExplicitMultiByteMask(maskBin, mask);
        if (!explicitMulti && ((maskBin == null || maskBin.isBlank()) && (mask == 0 || mask == 0xFF))) {
            return bytesToHex(slice);
        }
        if (explicitMulti) {
            BigInteger rawBig = new BigInteger(1, slice);
            BigInteger maskBig = parseMaskBigInt(maskBin, mask, span);
            if (maskBig.signum() <= 0 || maskBig.bitLength() > span * 8) {
                return null;
            }
            int shift = maskBig.getLowestSetBit();
            BigInteger valBig = rawBig.and(maskBig).shiftRight(shift);
            int shiftedBits = maskBig.shiftRight(shift).bitLength();
            int hexLen = Math.max(2, ((shiftedBits + 7) / 8) * 2);
            String hex = valBig.toString(16).toUpperCase(Locale.ROOT);
            if (hex.length() < hexLen) {
                hex = "0".repeat(hexLen - hex.length()) + hex;
            }
            return hex;
        }
        // Non-0xFF 8-bit mask on multi-byte span: apply mask & trailing-zero shift per byte in span
        int m = (maskBin != null && !maskBin.isBlank())
            ? (parseMaskBigIntStrict(maskBin).intValue() & 0xFF)
            : (mask & 0xFF);
        if (m == 0) return null;
        if (m == 0xFF) return bytesToHex(slice);
        int shift = Integer.numberOfTrailingZeros(m);
        byte[] masked = new byte[span];
        for (int i = 0; i < span; i++) {
            masked[i] = (byte) (((slice[i] & 0xFF) & m) >>> shift);
        }
        return bytesToHex(masked);
    }

    private static void patchFunctionValueBytes(byte[] raw, int start, int end, int mask, String maskBin, String valueHex) {
        if (raw == null || start < 0 || end < start || end >= raw.length) {
            throw new IllegalArgumentException("Byte range [" + start + ".." + end + "] out of bounds for block length "
                + (raw == null ? 0 : raw.length));
        }
        String cleanHex = valueHex.trim().replaceFirst("(?i)^0x", "").replaceAll("\\s+", "").toUpperCase(Locale.ROOT);
        if (cleanHex.isEmpty() || !cleanHex.matches("^[0-9A-F]+$")) {
            throw new IllegalArgumentException("Invalid hex value: " + valueHex);
        }
        if ((cleanHex.length() & 1) != 0) {
            cleanHex = "0" + cleanHex;
        }
        boolean hasMaskStr = (maskBin != null && !maskBin.isBlank());
        if (start == end) {
            int m;
            if (hasMaskStr) {
                BigInteger mb = parseMaskBigIntStrict(maskBin);
                if (mb.bitLength() > 8) {
                    throw new IllegalArgumentException("Bitmask '" + maskBin + "' exceeds 8-bit single-byte field");
                }
                m = mb.intValue() & 0xFF;
            } else {
                m = (mask == 0) ? 0xFF : (mask & 0xFF);
            }
            if (m == 0) {
                throw new IllegalArgumentException("Zero bitmask is invalid for single-byte patching");
            }
            int shift = Integer.numberOfTrailingZeros(m);
            int shiftedMask = m >>> shift;
            if ((shiftedMask & (shiftedMask + 1)) != 0) {
                throw new IllegalArgumentException(
                    String.format("Non-contiguous bitmask 0x%02X is not supported for shifted patching", m)
                );
            }
            int maxVal = shiftedMask;
            BigInteger vBig = new BigInteger(cleanHex, 16);
            if (vBig.signum() < 0 || vBig.compareTo(BigInteger.valueOf(maxVal)) > 0) {
                throw new IllegalArgumentException(
                    String.format("Value 0x%s exceeds max value 0x%X for mask 0x%02X", cleanHex, maxVal, m)
                );
            }
            int v = vBig.intValue();
            raw[start] = (byte) (((raw[start] & 0xFF) & ~m) | ((v << shift) & m));
            return;
        }
        int span = end - start + 1;
        boolean explicitMulti = isExplicitMultiByteMask(maskBin, mask);
        if (!explicitMulti && ((!hasMaskStr && (mask == 0 || mask == 0xFF)) || (hasMaskStr && parseMaskBigIntStrict(maskBin).equals(BigInteger.valueOf(0xFF))))) {
            byte[] valBytes = hexToBytes(cleanHex);
            if (valBytes.length != span) {
                throw new IllegalArgumentException(
                    "Multi-byte value requires exact " + span + " bytes, got " + valBytes.length + " bytes (hex=" + cleanHex + ")"
                );
            }
            System.arraycopy(valBytes, 0, raw, start, span);
            return;
        }
        if (explicitMulti) {
            byte[] slice = Arrays.copyOfRange(raw, start, end + 1);
            BigInteger rawBig = new BigInteger(1, slice);
            BigInteger maskBig = parseMaskBigInt(maskBin, mask, span);
            if (maskBig.signum() <= 0) {
                throw new IllegalArgumentException("Zero multi-byte bitmask is invalid for patching");
            }
            if (maskBig.bitLength() > span * 8) {
                throw new IllegalArgumentException("Multi-byte bitmask width (" + maskBig.bitLength() + " bits) exceeds span (" + (span * 8) + " bits)");
            }
            int shift = maskBig.getLowestSetBit();
            BigInteger maxVal = maskBig.shiftRight(shift);
            if (!maxVal.and(maxVal.add(BigInteger.ONE)).equals(BigInteger.ZERO)) {
                throw new IllegalArgumentException("Non-contiguous multi-byte bitmask is not supported for shifted patching");
            }
            BigInteger vBig = new BigInteger(cleanHex, 16);
            if (vBig.signum() < 0 || vBig.compareTo(maxVal) > 0) {
                throw new IllegalArgumentException("Value 0x" + cleanHex + " exceeds max value 0x" + maxVal.toString(16).toUpperCase(Locale.ROOT));
            }
            BigInteger fullSpanMask = BigInteger.ONE.shiftLeft(span * 8).subtract(BigInteger.ONE);
            BigInteger updated = rawBig.and(fullSpanMask.andNot(maskBig)).or(vBig.shiftLeft(shift).and(maskBig));
            byte[] outBytes = updated.toByteArray();
            byte[] padded = new byte[span];
            if (outBytes.length >= span) {
                System.arraycopy(outBytes, outBytes.length - span, padded, 0, span);
            } else {
                System.arraycopy(outBytes, 0, padded, span - outBytes.length, outBytes.length);
            }
            System.arraycopy(padded, 0, raw, start, span);
            return;
        }
        // Non-0xFF 8-bit mask applied across byte span
        int m = hasMaskStr ? (parseMaskBigIntStrict(maskBin).intValue() & 0xFF) : (mask & 0xFF);
        if (m == 0) {
            throw new IllegalArgumentException("Zero 8-bit bitmask is invalid for multi-byte patching");
        }
        int shift = Integer.numberOfTrailingZeros(m);
        int shiftedMask = m >>> shift;
        if ((shiftedMask & (shiftedMask + 1)) != 0) {
            throw new IllegalArgumentException(
                String.format("Non-contiguous bitmask 0x%02X is not supported for shifted patching", m)
            );
        }
        int maxByteVal = shiftedMask;
        byte[] valBytes = hexToBytes(cleanHex);
        if (valBytes.length != span) {
            throw new IllegalArgumentException(
                "Multi-byte masked value requires exact " + span + " bytes, got " + valBytes.length + " bytes"
            );
        }
        for (int i = 0; i < span; i++) {
            int bv = valBytes[i] & 0xFF;
            if (bv > maxByteVal) {
                throw new IllegalArgumentException(String.format("Byte value 0x%02X exceeds max 0x%02X for mask 0x%02X", bv, maxByteVal, m));
            }
            raw[start + i] = (byte) (((raw[start + i] & 0xFF) & ~m) | ((bv << shift) & m));
        }
    }

    @SuppressWarnings("unchecked")
    private static String matchOptionName(Map<String, Object> fn, String valueHex) {
        if (fn == null || valueHex == null) return null;
        List<Map<String, Object>> opts = (List<Map<String, Object>>) fn.get("options");
        if (opts == null) return null;
        for (Map<String, Object> opt : opts) {
            String ov = (String) opt.get("value_hex");
            if (ov != null && ov.equalsIgnoreCase(valueHex)) {
                return (String) opt.get("name");
            }
        }
        return null;
    }

    // -------------------------------------------------------------------------
    // CAF & Coding Handlers
    // -------------------------------------------------------------------------

    private static Map<String, Object> handleCaf(String target, boolean includeXml, String didFilter) throws Exception {
        Document doc = loadCafDoc(target);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("target", target);
        out.putAll(extractCafStructure(doc, didFilter));
        if (includeXml) {
            out.put("xml", documentToString(doc));
        }
        return out;
    }

    private static SGBMID resolveCafSgbmIdWithDocFallback(String target, Document doc) {
        try {
            return resolveSgbmId(target);
        } catch (Throwable ignored) {
            NodeList identNodes = elementsByLocalName(doc, "cafIdent");
            if (identNodes != null && identNodes.getLength() > 0 && identNodes.item(0).getNodeType() == Node.ELEMENT_NODE) {
                Element ident = (Element) identNodes.item(0);
                String id = childText(ident, "id");
                String maj = childText(ident, "mainVersion");
                String sub = childText(ident, "subVersion");
                String pat = childText(ident, "patchVersion");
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

    private static Map<String, Object> handleDecodeBlocks(JsonObject req) throws Exception {
        String target = reqString(req, "target");
        Document doc = loadCafDoc(target);
        Map<String, byte[]> liveBlocks;
        String ncdFile = optString(req, "ncd_file");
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
            liveBlocks = parseBlocksSpec(reqString(req, "blocks_spec"));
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
            dg.put("actual_len", raw.length);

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

                String liveHex = extractFunctionValueHex(raw, start, end, mask, maskBin);
                if (liveHex == null) {
                    blockSkippedFns++;
                    skippedFunctions++;
                    continue;
                }

                String defHex = (String) fn.get("default_hex");
                Map<String, Object> df = new LinkedHashMap<>(fn);
                df.put("live_hex", liveHex);
                String optName = matchOptionName(fn, liveHex);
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
            if (blockSkippedFns > 0) {
                truncatedBlocks.add(didHex);
                dg.put("truncated", true);
                dg.put("skipped_functions", blockSkippedFns);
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

    private static Map<String, Object> handleDetectCafForSwe(
        String sweSpec,
        String ecuAddrHex,
        String iStep,
        String btldSpec
    ) {
        SGBMID swe = resolveSgbmId(sweSpec);
        DiagAddress diagAddr = (ecuAddrHex != null && !ecuAddrHex.isBlank())
            ? new DiagAddress(Integer.parseInt(ecuAddrHex.trim().replace("0x", "").replace("0X", ""), 16))
            : null;
        SGBMID btld = (btldSpec != null && !btldSpec.isBlank()) ? resolveSgbmId(btldSpec) : null;
        String normIstep = (iStep != null && !iStep.isBlank()) ? iStep.trim() : null;

        Map<String, List<SGBMID>> result = logic.getCAFsForSWE(swe, normIstep, diagAddr, btld);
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

    private static Map<String, Object> handleVerifyNcd(JsonObject req) throws Exception {
        String faFile = reqString(req, "fa_file");
        String cafTarget = reqString(req, "caf");
        String faXml = readXmlFileSafely(faFile);
        FA fa = loadFaFromXml(faXml);
        applyFaMutations(fa, req);
        FP fp = generateFpSafe(fa);
        SGBMID sgbmId = resolveSgbmId(cafTarget);
        Document cafDoc = loadCafDoc(cafTarget);

        NCD ncd = loadNcd(req, sgbmId, cafDoc);
        Map<String, byte[]> blocks = ncdToBlockMap(ncd);
        boolean verified = logic.verifyNcdAgainstCafAndFp(ncd, toSgbmIdCto(sgbmId), fp);

        // Also compute factory NCD from FA+FP so caller gets exact factory diff alongside verification
        List<Map<String, Object>> factoryDiffs = new ArrayList<>();
        String factoryDiffError = null;
        try {
            NCD[] factoryNcds = generateNoVehicleNcdSafe(new SGBMID[]{sgbmId}, fa, fp);
            if (factoryNcds != null && factoryNcds.length > 0 && factoryNcds[0] != null) {
                if (isAdvancedCodingNcd(ncd) || isAdvancedCodingNcd(factoryNcds[0])) {
                    byte[] facAdv = factoryNcds[0].getUserDataAdvancedCoding();
                    byte[] candAdv = ncd.getUserDataAdvancedCoding();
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
                    Set<String> seenFactoryDids = new LinkedHashSet<>();
                    for (NCD.Coding1NcdEntry fe : factoryNcds[0].getUserDataCoding1()) {
                        if (fe == null || fe.getUserData() == null) continue;
                        int blkAddr = fe.getBlockAddress();
                        String didHex = String.format("0x%04X", blkAddr);
                        seenFactoryDids.add(didHex);
                        // Exclude SIGNATURE & TL_ID system blocks from user-coding factory diffs (generateNoVehicleNCD leaves SIGNATURE zeroed & TL_ID tester-local!)
                        if ((signAddr != 0 && blkAddr == signAddr) || (tlidAddr != 0 && blkAddr == tlidAddr)) {
                            continue;
                        }
                        byte[] cand = blocks.get(didHex);
                        if (cand == null) {
                            Map<String, Object> diff = new LinkedHashMap<>();
                            diff.put("did_hex", didHex);
                            diff.put("missing_in_candidate", true);
                            diff.put("factory_len", fe.getUserData().length);
                            diff.put("candidate_len", 0);
                            diff.put("factory_hex", bytesToHex(fe.getUserData()));
                            diff.put("candidate_hex", null);
                            factoryDiffs.add(diff);
                        } else if (!Arrays.equals(cand, fe.getUserData())) {
                            Map<String, Object> diff = new LinkedHashMap<>();
                            diff.put("did_hex", didHex);
                            diff.put("factory_len", fe.getUserData().length);
                            diff.put("candidate_len", cand.length);
                            diff.put("factory_hex", bytesToHex(fe.getUserData()));
                            diff.put("candidate_hex", bytesToHex(cand));
                            factoryDiffs.add(diff);
                        }
                    }
                    // Also report extra blocks present only in candidate NCD (excluding SIGNATURE / TL_ID system blocks)
                    String signDidHex = signAddr != 0 ? String.format("0x%04X", signAddr) : null;
                    String tlidDidHex = tlidAddr != 0 ? String.format("0x%04X", tlidAddr) : null;
                    for (Map.Entry<String, byte[]> ce : blocks.entrySet()) {
                        String candDid = ce.getKey();
                        if ((signDidHex != null && signDidHex.equalsIgnoreCase(candDid))
                            || (tlidDidHex != null && tlidDidHex.equalsIgnoreCase(candDid))) {
                            continue;
                        }
                        if (!seenFactoryDids.contains(candDid)) {
                            Map<String, Object> diff = new LinkedHashMap<>();
                            diff.put("did_hex", candDid);
                            diff.put("extra_in_candidate", true);
                            diff.put("factory_len", 0);
                            diff.put("candidate_len", ce.getValue() != null ? ce.getValue().length : 0);
                            diff.put("factory_hex", null);
                            diff.put("candidate_hex", bytesToHex(ce.getValue()));
                            factoryDiffs.add(diff);
                        }
                    }
                }
            } else {
                factoryDiffError = "generateNoVehicleNCD returned empty result";
            }
        } catch (Throwable t) {
            factoryDiffError = compactErrorMessage(t);
        }

        boolean verifyOk = verified && factoryDiffError == null;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", verifyOk);
        out.put("caf", sgbmId.toString());
        out.put("verified_against_caf_and_fp", verified);
        out.put("ncd_valid_flag", ncd.isValid());
        out.put("obd_crc32", ncd.getOBDCRC32());
        out.put("blocks_checked", blocks.size());
        out.put("factory_diff_count", factoryDiffError == null ? factoryDiffs.size() : null);
        out.put("factory_diffs", factoryDiffs);
        if (factoryDiffError != null) {
            out.put("factory_diff_error", factoryDiffError);
        }
        if (!verifyOk) {
            out.put("error", !verified
                ? "PSdZ verifyNcdAgainstCafAndFp rejected NCD against CAF/FP"
                : ("Factory NCD comparison failed: " + factoryDiffError));
        }
        return out;
    }

    private static SGBMID resolveBtldFromSvt(String svtFile, SGBMID cafSgbmId) throws Exception {
        if (svtFile == null || svtFile.isBlank()) return null;
        SVT svt = loadSvtFromFile(svtFile);
        List<ECU> ecus = getSvtEcuList(svt);
        SGBMID fallbackById = null;
        for (ECU ecu : ecus) {
            List<SGBMID> sgbms = getEcuSgbms(svt, ecu);
            boolean exactCaf = false;
            boolean idCaf = false;
            SGBMID ecuBtld = null;
            for (SGBMID s : sgbms) {
                if (s.getProcessClass() == ProcessClass.PC_BTLD && ecuBtld == null) {
                    ecuBtld = s;
                }
                if (s.equals(cafSgbmId)) {
                    exactCaf = true;
                } else if (s.getProcessClass() == ProcessClass.PC_CAFD
                    && cafSgbmId != null && s.getID() != null && s.getID().equalsIgnoreCase(cafSgbmId.getID())) {
                    idCaf = true;
                }
            }
            if (exactCaf && ecuBtld != null) return ecuBtld;
            if (idCaf && ecuBtld != null && fallbackById == null) fallbackById = ecuBtld;
        }
        return fallbackById;
    }

    private static Map<String, Object> handleSignNcd(JsonObject req) throws Exception {
        String cafTarget = reqString(req, "caf");
        SGBMID sgbmId = resolveSgbmId(cafTarget);
        Document cafDoc = loadCafDoc(cafTarget);

        String btldTarget = optString(req, "btld");
        SGBMID btldSgbmId = null;
        if (btldTarget != null && !btldTarget.isBlank()) {
            btldSgbmId = resolveSgbmId(btldTarget);
        } else {
            String svtFile = optString(req, "svt_file");
            if (svtFile != null && !svtFile.isBlank()) {
                btldSgbmId = resolveBtldFromSvt(svtFile, sgbmId);
            }
        }
        if (btldSgbmId == null) {
            throw new IllegalArgumentException("Missing required parameter: btld (or svt_file containing matching ECU BTLD)");
        }

        int cafSignAddr = extractCafSignBlockAddress(cafDoc);
        String signDidHex = cafSignAddr != 0 ? String.format("0x%04X", cafSignAddr) : null;

        NCD ncd = loadNcd(req, sgbmId, cafDoc);
        verifyNcdMatchesCafSgbmId(ncd, sgbmId, "sign_ncd");
        // Align Coding 1 signatureBlockAddress & tlidBlockAddress from authoritative CAF BEFORE signing!
        ncd = alignCoding1NcdMetadataFromCaf(ncd, cafDoc, sgbmId);
        String outNcdFile = optString(req, "out_ncd_file");

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("caf", sgbmId.toString());
        out.put("btld", btldSgbmId.toString());
        out.put("sign_key_id", btldSgbmId.toString());
        out.put("sign_did_hex", signDidHex);
        out.put("obd_crc32", ncd.getOBDCRC32());
        boolean signed = false;
        try {
            byte[] sig = logic.signCodingData(ncd, btldSgbmId);
            if (sig != null && sig.length > 0) {
                ncd.setSignature(sig);
                ncd.setSigned(true);
                ncd = ensureCoding1SignatureBlock(ncd, sig, cafSignAddr, sgbmId);
                signed = true;
                out.put("signed", true);
                out.put("signature_len", sig.length);
                out.put("signature_hex", bytesToHex(sig));
            } else {
                String rsn = "Logic.signCodingData returned empty signature";
                out.put("signed", false);
                out.put("reason", rsn);
                out.put("error", rsn);
            }
        } catch (Throwable t) {
            String rsn = t.getClass().getSimpleName() + ": " + t.getMessage();
            out.put("signed", false);
            out.put("reason", rsn);
            out.put("error", rsn);
        }
        out.put("ok", signed);
        if (signed && outNcdFile != null && !outNcdFile.isBlank()) {
            writeNcdToFile(ncd, outNcdFile);
            out.put("out_ncd_file", outNcdFile);
        }
        return out;
    }

    private static BigInteger parseMaskSpecBigInt(JsonElement el) {
        return parseMaskSpecBigInt(el, false);
    }

    private static BigInteger parseMaskSpecBigInt(JsonElement el, boolean hexOnly) {
        if (el == null || el.isJsonNull()) return null;
        if (el.isJsonPrimitive()) {
            com.google.gson.JsonPrimitive prim = el.getAsJsonPrimitive();
            if (prim.isNumber()) {
                BigInteger bi;
                try {
                    bi = prim.getAsBigDecimal().toBigIntegerExact();
                } catch (ArithmeticException | NumberFormatException ex) {
                    throw new IllegalArgumentException("Invalid non-integer numeric mask value: " + el);
                }
                if (bi.signum() <= 0) {
                    throw new IllegalArgumentException("Mask value must be strictly positive: " + el);
                }
                return bi;
            }
            if (prim.isString()) {
                String s = prim.getAsString().trim();
                if (s.isEmpty()) return null;
                return hexOnly ? parseMaskHexStrict(s) : parseMaskBigIntStrict(s);
            }
        }
        throw new IllegalArgumentException("Invalid mask value: " + el);
    }

    private static Integer parseMaskSpec(JsonElement el) {
        BigInteger bi = parseMaskSpecBigInt(el);
        return bi != null ? bi.intValue() : null;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> handlePatchNcd(JsonObject req) throws Exception {
        String cafTarget = reqString(req, "caf");
        SGBMID sgbmId = resolveSgbmId(cafTarget);
        Document cafDoc = loadCafDoc(cafTarget);
        Map<String, Object> parsedCaf = extractCafStructure(cafDoc, null);
        String patchGen = String.valueOf(parsedCaf.getOrDefault("coding_generation", "coding1"));
        if ("coding2".equalsIgnoreCase(patchGen) || "coding3".equalsIgnoreCase(patchGen)) {
            throw new UnsupportedOperationException(
                "Coding 2/3 CAF (" + patchGen + ") byte-block patching is not supported via patch_ncd; use patch_fdl"
            );
        }
        String memLayout = (String) parsedCaf.get("memory_layout");
        if (isWordMemoryLayout(memLayout)) {
            throw new UnsupportedOperationException(
                "Word-layout CAF (" + memLayout + ") patching is not supported via byte-indexed patch_ncd; use patch_fdl"
            );
        }

        if (!req.has("patches") || !req.get("patches").isJsonArray()) {
            throw new IllegalArgumentException("Missing required parameter: patches (JSON array)");
        }
        JsonArray patchesArr = req.getAsJsonArray("patches");
        List<String> warnings = new ArrayList<>();

        // 1. Load base NCD from ncd_file, or factory FA, or blocks_spec
        NCD baseNcd;
        String ncdFile = optString(req, "ncd_file");
        String faFile = optString(req, "fa_file");
        String blocksSpec = optString(req, "blocks_spec");
        if (ncdFile != null && !ncdFile.isBlank()) {
            baseNcd = loadNcdFromFile(ncdFile);
            verifyNcdMatchesCafSgbmId(baseNcd, sgbmId, "patch_ncd");
        } else if (faFile != null && !faFile.isBlank()) {
            String faXmlTmp = readXmlFileSafely(faFile);
            FA fa = loadFaFromXml(faXmlTmp);
            applyFaMutations(fa, req);
            FP fp = generateFpSafe(fa);
            NCD[] ncds = generateNoVehicleNcdSafe(new SGBMID[]{sgbmId}, fa, fp);
            if (ncds == null || ncds.length == 0 || ncds[0] == null) {
                throw new IllegalStateException("PSdZ generateNoVehicleNCD returned empty result for " + sgbmId);
            }
            baseNcd = ncds[0];
            String explicitVinGen = optString(req, "vin");
            String rawVinGen = (explicitVinGen != null && !explicitVinGen.isBlank()) ? explicitVinGen : extractRawHeaderVin(faXmlTmp);
            restoreAuthenticCoding1CpsIfZero(baseNcd, rawVinGen, explicitVinGen != null && !explicitVinGen.isBlank());
        } else if (blocksSpec != null && !blocksSpec.isBlank()) {
            baseNcd = buildNcdFromBlocks(sgbmId, cafDoc, parseBlocksSpec(blocksSpec));
        } else {
            throw new IllegalArgumentException("Missing required parameter: ncd_file or fa_file");
        }

        if (isAdvancedCodingNcd(baseNcd)) {
            throw new UnsupportedOperationException(
                "Coding 2/3 advanced-coding NCD byte-block patching is not supported; use FWL/FDL workflow"
            );
        }

        // Clone coding1 entries into mutable byte buffers keyed by normalized DID hex
        Map<String, NCD.Coding1NcdEntry> entryByDid = new LinkedHashMap<>();
        Map<String, byte[]> blockDataByDid = new LinkedHashMap<>();
        if (baseNcd.getUserDataCoding1() != null) {
            for (NCD.Coding1NcdEntry e : baseNcd.getUserDataCoding1()) {
                String didHex = String.format("0x%04X", e.getBlockAddress());
                byte[] copy = e.getUserData() != null ? Arrays.copyOf(e.getUserData(), e.getUserData().length) : new byte[0];
                byte[] prev = blockDataByDid.get(didHex);
                if (prev != null && !Arrays.equals(prev, copy)) {
                    throw new IllegalArgumentException("Duplicate conflicting block DID " + didHex + " in NCD");
                }
                entryByDid.put(didHex, e);
                blockDataByDid.put(didHex, copy);
            }
        }

        List<Map<String, Object>> cafGroups = (List<Map<String, Object>>) parsedCaf.get("datagroups");
        List<Map<String, Object>> appliedPatches = new ArrayList<>();

        for (int pIdx = 0; pIdx < patchesArr.size(); pIdx++) {
            JsonElement el = patchesArr.get(pIdx);
            if (!el.isJsonObject()) {
                throw new IllegalArgumentException("Patch at index " + pIdx + " is not a JSON object");
            }
            JsonObject po = el.getAsJsonObject();
            String fnNameReq = optString(po, "function_name");
            if (fnNameReq == null || fnNameReq.isBlank()) fnNameReq = optString(po, "name");
            String didFilterReq = optString(po, "did_hex");
            if (didFilterReq == null || didFilterReq.isBlank()) didFilterReq = optString(po, "group_id");
            if (didFilterReq == null || didFilterReq.isBlank()) didFilterReq = optString(po, "group");
            if (didFilterReq == null || didFilterReq.isBlank()) didFilterReq = optString(po, "did");
            String normDid = (didFilterReq != null && !didFilterReq.isBlank()) ? normalizeDidHex(didFilterReq) : null;
            Integer fnIndexReq = optInt(po, "function_index");
            if (fnIndexReq == null) fnIndexReq = optInt(po, "index");
            Integer startReq = optInt(po, "start");
            Integer endReq = optInt(po, "end");
            JsonElement maskEl = po.get("mask");
            if (maskEl != null && maskEl.isJsonPrimitive() && maskEl.getAsJsonPrimitive().isString()
                && maskEl.getAsString().trim().isEmpty()) {
                maskEl = null;
            }
            boolean maskFromHexField = false;
            if (maskEl == null || maskEl.isJsonNull()) {
                maskEl = po.get("mask_bin");
                if (maskEl != null && maskEl.isJsonPrimitive() && maskEl.getAsJsonPrimitive().isString()
                    && maskEl.getAsString().trim().isEmpty()) {
                    maskEl = null;
                }
            }
            if (maskEl == null || maskEl.isJsonNull()) {
                maskEl = po.get("mask_hex");
                if (maskEl != null && maskEl.isJsonPrimitive() && maskEl.getAsJsonPrimitive().isString()
                    && maskEl.getAsString().trim().isEmpty()) {
                    maskEl = null;
                }
                maskFromHexField = (maskEl != null && !maskEl.isJsonNull());
            }
            BigInteger maskReqBig = parseMaskSpecBigInt(maskEl, maskFromHexField);
            boolean hasExplicitCoords = (normDid != null && startReq != null);
            boolean allowTrimmedCoordFallback = optBool(po, "allow_trimmed_coord_fallback", hasExplicitCoords);
            String optionNameReq = optString(po, "option_name");
            String valueHexReq = optString(po, "value_hex");

            if ((fnNameReq == null || fnNameReq.isBlank()) && fnIndexReq == null && startReq == null) {
                throw new IllegalArgumentException("Patch at index " + pIdx + " requires function_name (or function_index / start)");
            }
            if ((optionNameReq == null || optionNameReq.isBlank()) && (valueHexReq == null || valueHexReq.isBlank())) {
                throw new IllegalArgumentException("Patch at index " + pIdx + " requires option_name or value_hex");
            }

            // Locate matching function in CAF datagroups
            Map<String, Object> matchedGroup = null;
            Map<String, Object> matchedFn = null;
            int matchCount = 0;

            for (Map<String, Object> g : cafGroups) {
                String gDid = (String) g.get("did_hex");
                if (normDid != null && !normDid.equalsIgnoreCase(gDid)) continue;
                List<Map<String, Object>> fns = (List<Map<String, Object>>) g.get("functions");
                if (fns == null) continue;
                for (Map<String, Object> fn : fns) {
                    if (!(fn.get("start") instanceof Number) || !(fn.get("end") instanceof Number) || !(fn.get("mask") instanceof Number)) {
                        continue;
                    }
                    boolean matches = false;
                    String fnName = (String) fn.get("name");
                    int idx = ((Number) fn.get("index")).intValue();
                    int st = ((Number) fn.get("start")).intValue();
                    int en = ((Number) fn.get("end")).intValue();
                    int mk = ((Number) fn.get("mask")).intValue();
                    String fnMaskBin = (String) fn.get("mask_bin");
                    BigInteger fnMaskBig;
                    if (fnMaskBin != null && !fnMaskBin.isBlank()) {
                        try {
                            fnMaskBig = parseMaskBigIntStrict(fnMaskBin);
                        } catch (IllegalArgumentException ignored) {
                            fnMaskBig = BigInteger.valueOf(mk & 0xFFFFFFFFL);
                        }
                    } else {
                        fnMaskBig = BigInteger.valueOf(mk & 0xFFFFFFFFL);
                    }
                    boolean fnNameIsTrimmed = (fnName == null || fnName.isBlank() || ".".equals(fnName.trim()));

                    String trimmedFnReq = fnNameReq != null ? fnNameReq.trim() : null;
                    if (trimmedFnReq != null && !trimmedFnReq.isEmpty() && !".".equals(trimmedFnReq)) {
                        if (!fnNameIsTrimmed && fnName.equalsIgnoreCase(trimmedFnReq)) {
                            matches = true;
                        } else if (allowTrimmedCoordFallback && fnNameIsTrimmed && normDid != null && startReq != null && st == startReq) {
                            // E-Sys XML cheatsheet on trimmed PSdZData CAFD: fall back to exact (did_hex, start, end, mask)
                            matches = true;
                        }
                    } else if (fnIndexReq != null) {
                        if (idx == fnIndexReq) matches = true;
                    } else if (startReq != null) {
                        if (st == startReq) matches = true;
                    }

                    // Enforce all explicitly provided coordinate constraints (arbitrary-width BigInteger mask comparison)
                    if (matches && fnIndexReq != null && idx != fnIndexReq) matches = false;
                    if (matches && startReq != null && st != startReq) matches = false;
                    if (matches && endReq != null && en != endReq) matches = false;
                    if (matches && maskReqBig != null && !fnMaskBig.equals(maskReqBig)) matches = false;

                    if (matches) {
                        matchCount++;
                        if (matchedFn == null) {
                            matchedGroup = g;
                            matchedFn = fn;
                        }
                    }
                }
            }

            if (matchedFn == null || matchedGroup == null) {
                throw new IllegalArgumentException(
                    "Target function not found in CAF " + sgbmId
                    + " (function_name=" + fnNameReq + ", did_hex=" + normDid
                    + ", function_index=" + fnIndexReq + ", start=" + startReq
                    + ", end=" + endReq + ", mask=" + maskReqBig + ")"
                );
            }
            if (matchCount > 1) {
                throw new IllegalArgumentException(
                    "Patch #" + pIdx + " matched " + matchCount
                    + " functions ambiguously; pass did_hex, function_index, or start + end + mask to uniquely identify the target function."
                );
            }

            String didHex = (String) matchedGroup.get("did_hex");
            String dgName = (String) matchedGroup.get("name");
            byte[] blockBytes = blockDataByDid.get(didHex);
            if (blockBytes == null) {
                throw new IllegalArgumentException("Datagroup " + didHex + " is not present in base NCD");
            }
            // Protect SYSTEM (SIGNATURE/TL_ID/CAF_ID) and read-only blocks from accidental mutation (CAF metadata is authoritative!)
            String dgClass = (String) matchedGroup.get("datagroup_class");
            if ("SYSTEM".equalsIgnoreCase(dgClass != null ? dgClass.trim() : "")) {
                throw new IllegalArgumentException("Refusing to patch protected SYSTEM datagroup " + didHex + " (" + dgName + ")");
            }
            NCD.Coding1NcdEntry targetEntry = entryByDid.get(didHex);
            int targetBlockAddr = targetEntry != null
                ? targetEntry.getBlockAddress()
                : Integer.parseInt(didHex.replace("0x", "").replace("0X", ""), 16);
            int cafSignAddr = extractCafSignBlockAddress(cafDoc);
            int cafTlidAddr = extractCafTlidBlockAddress(cafDoc);
            // CAF metadata is authoritative even when 0 (no SIGNATURE/TL_ID block in CAF)
            int curSignAddr = cafDoc != null ? cafSignAddr : baseNcd.getSignatureBlockAddress();
            int curTlidAddr = cafDoc != null ? cafTlidAddr : baseNcd.getTlidBlockAddress();
            if (targetEntry != null && !targetEntry.isWritable()) {
                throw new IllegalArgumentException("Datagroup " + didHex + " is marked read-only (not writable) in base NCD");
            }
            if ((curSignAddr != 0 && targetBlockAddr == curSignAddr) || (curTlidAddr != 0 && targetBlockAddr == curTlidAddr)) {
                throw new IllegalArgumentException("Refusing to patch protected signature/TLID block " + didHex);
            }

            int start = ((Number) matchedFn.get("start")).intValue();
            int end = ((Number) matchedFn.get("end")).intValue();
            int mask = ((Number) matchedFn.get("mask")).intValue();
            String maskBin = (String) matchedFn.get("mask_bin");
            if (Boolean.TRUE.equals(matchedFn.get("mask_invalid")) || (mask == 0 && (maskBin == null || maskBin.isBlank()))) {
                throw new IllegalArgumentException(
                    "Refusing to patch function '" + matchedFn.get("name") + "' in " + didHex
                    + " because its CAF <mask> is missing, zero, or malformed (cannot safely determine bitfield boundaries)."
                );
            }
            String resolvedFnName = (String) matchedFn.get("name");

            String beforeHex = extractFunctionValueHex(blockBytes, start, end, mask, maskBin);
            String beforeOption = matchOptionName(matchedFn, beforeHex);

            String targetValueHex;
            if (optionNameReq != null && !optionNameReq.isBlank()) {
                if (".".equals(optionNameReq.trim())) {
                    throw new IllegalArgumentException("Patch #" + pIdx + " cannot use trimmed placeholder option_name='.'; pass value_hex instead.");
                }
                Set<String> matchedVals = new LinkedHashSet<>();
                List<Map<String, Object>> opts = (List<Map<String, Object>>) matchedFn.get("options");
                if (opts != null) {
                    for (Map<String, Object> opt : opts) {
                        String on = (String) opt.get("name");
                        if (on != null && on.equalsIgnoreCase(optionNameReq.trim())) {
                            String vh = (String) opt.get("value_hex");
                            if (vh != null && !vh.isBlank()) {
                                matchedVals.add(vh.trim().toUpperCase(Locale.ROOT));
                            }
                        }
                    }
                }
                if (matchedVals.isEmpty()) {
                    throw new IllegalArgumentException("Option '" + optionNameReq + "' not found for function '" + resolvedFnName + "' in " + didHex);
                }
                if (matchedVals.size() > 1) {
                    throw new IllegalArgumentException(
                        "Ambiguous option_name '" + optionNameReq + "' for function '" + resolvedFnName + "' in " + didHex
                        + " matches multiple series-dependent values " + matchedVals + "; pass explicit value_hex instead."
                    );
                }
                targetValueHex = matchedVals.iterator().next();
            } else {
                targetValueHex = valueHexReq.trim();
            }

            patchFunctionValueBytes(blockBytes, start, end, mask, maskBin, targetValueHex);

            String afterHex = extractFunctionValueHex(blockBytes, start, end, mask, maskBin);
            String afterOption = matchOptionName(matchedFn, afterHex);

            Map<String, Object> applied = new LinkedHashMap<>();
            applied.put("did_hex", didHex);
            applied.put("datagroup", dgName);
            applied.put("function_name", resolvedFnName);
            applied.put("function_index", matchedFn.get("index"));
            applied.put("start", start);
            applied.put("end", end);
            applied.put("mask_hex", matchedFn.get("mask_hex"));
            applied.put("before_hex", beforeHex);
            applied.put("before_option", beforeOption);
            applied.put("after_hex", afterHex);
            applied.put("after_option", afterOption);
            appliedPatches.add(applied);
        }

        int cafSignBlockAddr = extractCafSignBlockAddress(cafDoc);
        int cafTlidBlockAddr = extractCafTlidBlockAddress(cafDoc);
        int signBlockAddr = cafDoc != null ? cafSignBlockAddr : baseNcd.getSignatureBlockAddress();
        int tlidBlockAddr = cafDoc != null ? cafTlidBlockAddr : baseNcd.getTlidBlockAddress();

        // Rebuild NCD with patched block data; keep signature block LAST so Motorola-S S5 assigns the right signAddr
        List<NCD.Coding1NcdEntry> newEntries = new ArrayList<>();
        NCD.Coding1NcdEntry deferredSignEntry = null;
        for (Map.Entry<String, byte[]> e : blockDataByDid.entrySet()) {
            NCD.Coding1NcdEntry orig = entryByDid.get(e.getKey());
            int addr = orig != null ? orig.getBlockAddress() : Integer.parseInt(e.getKey().replace("0x", ""), 16);
            boolean writable = orig == null || orig.isWritable();
            NCD.Coding1NcdEntry rebuiltEntry = new NCD.Coding1NcdEntry(addr, e.getValue(), writable);
            if (signBlockAddr != 0 && addr == signBlockAddr) {
                deferredSignEntry = rebuiltEntry;
            } else {
                newEntries.add(rebuiltEntry);
            }
        }
        if (deferredSignEntry != null) {
            newEntries.add(deferredSignEntry);
        }

        String codingVersion = baseNcd.getCodingVersion() != null && !baseNcd.getCodingVersion().isBlank()
            ? baseNcd.getCodingVersion()
            : extractCafCodingVersion(cafDoc);
        byte[] cafIdBytes = (baseNcd.getCafId() != null && baseNcd.getCafId().length > 0)
            ? baseNcd.getCafId()
            : buildCafIdBytes(sgbmId);

        // Always rebuild Motorola-S from patched entries and clear stale pre-patch OBD CRC/bytes
        String motorolaS = buildMotorolaSString(sgbmId, newEntries);
        NCD patchedNcd = new NCD(
            newEntries,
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
        if (baseNcd.getCodingProofStamp() != null && baseNcd.getCodingProofStamp().length > 0) {
            patchedNcd.setCodingProofStamp(baseNcd.getCodingProofStamp());
        }

        return finalizePatchedNcd(
            req, logic, baseNcd, patchedNcd, sgbmId, cafTarget, cafDoc,
            signBlockAddr, tlidBlockAddr,
            false, true, true,
            appliedPatches, warnings, null
        );
    }

    /**
     * Single Source of Truth post-patch NCD finalization shared by handlePatchNcd and handlePatchFdl:
     * fail-closed CPS update, BTLD/SVT signing (RT-3), stale Coding 1 signature wiping, SubCVN, atomic write & response.
     */
    private static Map<String, Object> finalizePatchedNcd(
            JsonObject req,
            Logic logic,
            NCD baseNcd,
            NCD patchedNcd,
            SGBMID sgbmId,
            String cafTarget,
            Document cafDocHint,
            int signBlockAddr,
            int tlidBlockAddr,
            boolean alignCoding1BeforeSign,
            boolean reevaluateFdlForSubCvn,
            boolean allowIncludeNcd,
            List<Map<String, Object>> appliedPatches,
            List<String> warnings,
            Map<String, Object> extraFields) throws Exception {
        // Optional CPS update (fail-closed by default whenever fa_file_for_cps is explicitly provided!)
        String faFileForCps = optString(req, "fa_file_for_cps");
        if (faFileForCps != null && !faFileForCps.isBlank()) {
            boolean requireCps = optBool(req, "require_cps_update", true);
            try {
                String cpsFaXml = readXmlFileSafely(faFileForCps);
                FA cpsFa = loadFaFromXml(cpsFaXml);
                applyFaMutations(cpsFa, req);
                String rawCpsVin = optString(req, "vin");
                if (rawCpsVin == null || rawCpsVin.isBlank()) rawCpsVin = extractRawHeaderVin(cpsFaXml);
                patchedNcd = updateCpsSafe(patchedNcd, cpsFa, rawCpsVin);
            } catch (Throwable t) {
                if (requireCps) {
                    throw new IllegalStateException("CPS update failed for fa_file_for_cps='" + faFileForCps + "': " + compactErrorMessage(t), t);
                }
                warnings.add("updateCps warning: " + compactErrorMessage(t));
            }
        }

        // Optional signing via BTLD or SVT lookup; fail-closed whenever btld, svt_file, or already-signed input NCD is passed (RT-3)
        boolean signed = false;
        String btldTarget = optString(req, "btld");
        String svtFile = optString(req, "svt_file");
        boolean baseWasSigned = baseNcd != null && baseNcd.isSigned();
        boolean requireSigned = optBool(req, "require_signed",
            baseWasSigned || (btldTarget != null && !btldTarget.isBlank()) || (svtFile != null && !svtFile.isBlank()));
        String signError = null;
        if (baseWasSigned && (btldTarget == null || btldTarget.isBlank()) && (svtFile == null || svtFile.isBlank())) {
            signError = "Input NCD was signed, but neither btld nor svt_file was provided to re-sign patched NCD (pass btld/svt_file, or require_signed=false explicitly for offline preview only).";
            warnings.add(signError);
        }
        SGBMID btldSgbmId = null;
        if (btldTarget != null && !btldTarget.isBlank()) {
            try {
                btldSgbmId = resolveSgbmId(btldTarget);
            } catch (Throwable t) {
                signError = "btld resolution failed: " + compactErrorMessage(t);
                warnings.add(signError);
            }
        } else if (svtFile != null && !svtFile.isBlank()) {
            try {
                btldSgbmId = resolveBtldFromSvt(svtFile, sgbmId);
                if (btldSgbmId == null) {
                    signError = "svt_file provided but no matching ECU BTLD found for " + sgbmId + "; NCD left unsigned";
                    warnings.add(signError);
                }
            } catch (Throwable t) {
                signError = "svt_file BTLD lookup failed: " + compactErrorMessage(t);
                warnings.add(signError);
            }
        }
        if (btldSgbmId != null) {
            try {
                Document cafDocForSig = null;
                if (alignCoding1BeforeSign && !isAdvancedCodingNcd(patchedNcd)) {
                    cafDocForSig = cafDocHint != null ? cafDocHint : loadCafDoc(cafTarget);
                    patchedNcd = alignCoding1NcdMetadataFromCaf(patchedNcd, cafDocForSig, sgbmId);
                }
                byte[] sig = logic.signCodingData(patchedNcd, btldSgbmId);
                if (sig != null && sig.length > 0) {
                    patchedNcd.setSignature(sig);
                    patchedNcd.setSigned(true);
                    if (!isAdvancedCodingNcd(patchedNcd)) {
                        int effSignAddr = signBlockAddr;
                        if (effSignAddr == 0) {
                            if (cafDocForSig == null) cafDocForSig = cafDocHint != null ? cafDocHint : loadCafDoc(cafTarget);
                            effSignAddr = extractCafSignBlockAddress(cafDocForSig);
                        }
                        patchedNcd = ensureCoding1SignatureBlock(patchedNcd, sig, effSignAddr, sgbmId);
                    }
                    signed = true;
                } else {
                    signError = "signCodingData returned empty signature";
                    warnings.add(signError);
                }
            } catch (Throwable t) {
                signError = "signCodingData failed: " + compactErrorMessage(t);
                warnings.add(signError);
            }
        }

        if (requireSigned && !signed) {
            Map<String, Object> fail = new LinkedHashMap<>();
            fail.put("ok", false);
            if (extraFields != null) fail.putAll(extraFields);
            fail.put("caf", sgbmId.toString());
            if (btldSgbmId != null) fail.put("btld", btldSgbmId.toString());
            fail.put("signed", false);
            fail.put("require_signed", true);
            fail.put("error", signError != null ? signError : "Signing required (require_signed=true) but NCD could not be signed");
            fail.put("applied_patches", appliedPatches);
            fail.put("warnings", warnings);
            return fail;
        }

        // Wipe any stale pre-patch Coding 1 SIGNATURE bytes when output is left unsigned
        if (!signed && !isAdvancedCodingNcd(patchedNcd) && signBlockAddr != 0) {
            patchedNcd = zeroStaleCoding1SignatureIfNeeded(patchedNcd, signBlockAddr, tlidBlockAddr, sgbmId);
        }

        String subCvn = null;
        try {
            NCD cvnTarget = patchedNcd;
            if (reevaluateFdlForSubCvn) {
                try {
                    FDL cvnFdl = logic.generateFDL(patchedNcd, sgbmId);
                    if (cvnFdl != null) {
                        NCD fdlNcd = cvnFdl.toNCD();
                        if (fdlNcd != null) cvnTarget = fdlNcd;
                    }
                } catch (Throwable ignored) {
                }
            }
            SubCVN cvn = logic.generateSubCVN(cvnTarget);
            if (cvn != null) subCvn = cvn.getValue();
        } catch (Throwable t) {
            warnings.add("generateSubCVN note: " + compactErrorMessage(t));
        }

        String outNcdFile = optString(req, "out_ncd_file");
        boolean wroteFile = false;
        if (outNcdFile != null && !outNcdFile.isBlank()) {
            writeNcdToFile(patchedNcd, outNcdFile);
            wroteFile = true;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        if (extraFields != null) out.putAll(extraFields);
        out.put("caf", sgbmId.toString());
        if (wroteFile) out.put("out_ncd_file", outNcdFile);
        if (btldSgbmId != null) out.put("btld", btldSgbmId.toString());
        out.put("sub_cvn", subCvn);
        out.put("signed", signed);
        out.put("applied_patches", appliedPatches);
        out.put("warnings", warnings);
        if (allowIncludeNcd && optBool(req, "include_ncd", false)) {
            out.put("ncd", serializeNcd(patchedNcd));
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> handleDiffNcd(JsonObject req) throws Exception {
        String cafTarget = reqString(req, "caf");
        String ncdFileA = reqString(req, "ncd_file_a");
        String ncdFileB = optString(req, "ncd_file_b");
        String faFileB = optString(req, "fa_file_b");
        String didFilter = optString(req, "did_filter");

        SGBMID sgbmId = resolveSgbmId(cafTarget);
        NCD ncdA = loadNcdFromFile(ncdFileA);
        verifyNcdMatchesCafSgbmId(ncdA, sgbmId, "diff_ncd:ncd_file_a");
        NCD ncdB;
        if (ncdFileB != null && !ncdFileB.isBlank()) {
            ncdB = loadNcdFromFile(ncdFileB);
            verifyNcdMatchesCafSgbmId(ncdB, sgbmId, "diff_ncd:ncd_file_b");
        } else if (faFileB != null && !faFileB.isBlank()) {
            FA faB = loadFaFromXml(readXmlFileSafely(faFileB));
            applyFaMutations(faB, req);
            FP fpB = generateFpSafe(faB);
            NCD[] ncdsB = generateNoVehicleNcdSafe(new SGBMID[]{sgbmId}, faB, fpB);
            if (ncdsB == null || ncdsB.length == 0 || ncdsB[0] == null) {
                throw new IllegalStateException("PSdZ generateNoVehicleNCD returned empty result for " + sgbmId);
            }
            ncdB = ncdsB[0];
        } else {
            throw new IllegalArgumentException("Missing required parameter: ncd_file_b or fa_file_b");
        }

        if (isAdvancedCodingNcd(ncdA) || isAdvancedCodingNcd(ncdB)) {
            String diffCafGen = detectCodingGenerationForCaf(cafTarget);
            String diffGen = detectNcdCodingGeneration(isAdvancedCodingNcd(ncdA) ? ncdA : ncdB, diffCafGen);
            Map<String, Object> fdlDiff = tryDiffAdvancedCodingViaFdl(ncdA, ncdB, sgbmId, didFilter);
            if (fdlDiff != null) {
                fdlDiff.put("coding_generation", diffGen);
                return fdlDiff;
            }
            byte[] advA = ncdA.getUserDataAdvancedCoding() != null ? ncdA.getUserDataAdvancedCoding() : new byte[0];
            byte[] advB = ncdB.getUserDataAdvancedCoding() != null ? ncdB.getUserDataAdvancedCoding() : new byte[0];
            boolean exactMatch = Arrays.equals(advA, advB);
            int maxLen = Math.max(advA.length, advB.length);
            List<Map<String, Object>> byteDiffs = new ArrayList<>();
            int diffCount = 0;
            for (int i = 0; i < maxLen; i++) {
                Integer ba = (i < advA.length) ? (advA[i] & 0xFF) : null;
                Integer bb = (i < advB.length) ? (advB[i] & 0xFF) : null;
                if (!Objects.equals(ba, bb)) {
                    diffCount++;
                    if (byteDiffs.size() < 64) {
                        Map<String, Object> d = new LinkedHashMap<>();
                        d.put("offset", i);
                        d.put("value_a_hex", ba != null ? String.format("%02X", ba) : null);
                        d.put("value_b_hex", bb != null ? String.format("%02X", bb) : null);
                        byteDiffs.add(d);
                    }
                }
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true);
            out.put("caf", sgbmId.toString());
            out.put("coding_mode", "advanced");
            out.put("coding_generation", diffGen);
            out.put("len_a", advA.length);
            out.put("len_b", advB.length);
            out.put("diff_count", diffCount);
            out.put("matches_target", exactMatch);
            out.put("diffs", byteDiffs);
            return out;
        }

        Map<String, byte[]> blocksA = ncdToBlockMap(ncdA);
        Map<String, byte[]> blocksB = ncdToBlockMap(ncdB);

        Document cafDoc = loadCafDoc(cafTarget);
        Map<String, Object> parsedCaf = extractCafStructure(cafDoc, didFilter);
        String diffCafGen = String.valueOf(parsedCaf.getOrDefault("coding_generation", "coding1"));
        if ("coding2".equalsIgnoreCase(diffCafGen) || "coding3".equalsIgnoreCase(diffCafGen)) {
            Map<String, Object> fdlDiff = tryDiffAdvancedCodingViaFdl(ncdA, ncdB, sgbmId, didFilter);
            if (fdlDiff != null) {
                fdlDiff.put("coding_generation", diffCafGen);
                return fdlDiff;
            }
            throw new UnsupportedOperationException("Coding 2/3 CAF (" + diffCafGen + ") byte-block diff failed FDL fallback");
        }
        String diffMemLayout = (String) parsedCaf.get("memory_layout");
        if (isWordMemoryLayout(diffMemLayout)) {
            Map<String, Object> fdlDiff = tryDiffAdvancedCodingViaFdl(ncdA, ncdB, sgbmId, didFilter);
            if (fdlDiff != null) {
                fdlDiff.put("memory_layout", diffMemLayout);
                return fdlDiff;
            }
            throw new UnsupportedOperationException("Byte-block diff for word-layout CAF (" + diffMemLayout + ") failed FDL fallback");
        }
        List<Map<String, Object>> cafGroups = (List<Map<String, Object>>) parsedCaf.get("datagroups");

        List<Map<String, Object>> diffs = new ArrayList<>();
        List<Map<String, Object>> rawBlockDiffs = new ArrayList<>();
        Set<String> comparedDids = new LinkedHashSet<>();
        int comparedBlockCount = 0;
        for (Map<String, Object> g : cafGroups) {
            String didHex = (String) g.get("did_hex");
            String dgName = (String) g.get("name");
            byte[] rawA = blocksA.get(didHex);
            byte[] rawB = blocksB.get(didHex);
            comparedDids.add(didHex);
            if (rawA == null && rawB == null) continue;
            comparedBlockCount++;
            if (Arrays.equals(rawA, rawB)) continue;

            int beforeCount = diffs.size();
            boolean lengthChanged = (rawA == null ? 0 : rawA.length) != (rawB == null ? 0 : rawB.length);
            int commonLen = (rawA != null && rawB != null) ? Math.min(rawA.length, rawB.length) : 0;
            int[] coveredMask = new int[commonLen];
            List<Map<String, Object>> fns = (List<Map<String, Object>>) g.get("functions");
            if (fns != null) {
                for (Map<String, Object> fn : fns) {
                    if (!(fn.get("start") instanceof Number) || !(fn.get("end") instanceof Number) || !(fn.get("mask") instanceof Number)) {
                        continue;
                    }
                    int start = ((Number) fn.get("start")).intValue();
                    int end = ((Number) fn.get("end")).intValue();
                    int mask = ((Number) fn.get("mask")).intValue();
                    String maskBin = (String) fn.get("mask_bin");
                    if (start >= 0 && end >= start && end < commonLen && !Boolean.TRUE.equals(fn.get("mask_invalid"))) {
                        if (start == end && start < commonLen) {
                            coveredMask[start] |= (mask & 0xFF);
                        } else {
                            int lim = Math.min(end, commonLen - 1);
                            int spanBytes = end - start + 1;
                            if (isExplicitMultiByteMask(maskBin, mask, 1) && maskBin != null && !maskBin.isBlank()) {
                                try {
                                    BigInteger mb = parseMaskBigIntStrict(maskBin);
                                    for (int bi = start; bi <= lim; bi++) {
                                        int shift = (spanBytes - 1 - (bi - start)) * 8;
                                        int byteMask = shift >= 0 ? mb.shiftRight(shift).intValue() & 0xFF : 0xFF;
                                        coveredMask[bi] |= byteMask;
                                    }
                                } catch (IllegalArgumentException ignored) {
                                    int perByteMask = (mask == 0) ? 0xFF : (mask & 0xFF);
                                    for (int bi = start; bi <= lim; bi++) {
                                        coveredMask[bi] |= perByteMask;
                                    }
                                }
                            } else {
                                int perByteMask = (mask == 0) ? 0xFF : (mask & 0xFF);
                                for (int bi = start; bi <= lim; bi++) {
                                    coveredMask[bi] |= perByteMask;
                                }
                            }
                        }
                    }
                    if (Boolean.TRUE.equals(fn.get("mask_invalid"))) {
                        continue;
                    }
                    String valA = (rawA != null && start >= 0 && end >= start && end < rawA.length)
                        ? extractFunctionValueHex(rawA, start, end, mask, maskBin) : null;
                    String valB = (rawB != null && start >= 0 && end >= start && end < rawB.length)
                        ? extractFunctionValueHex(rawB, start, end, mask, maskBin) : null;
                    boolean same = (valA == null && valB == null) || (valA != null && valA.equalsIgnoreCase(valB));
                    if (!same) {
                        Map<String, Object> d = new LinkedHashMap<>();
                        d.put("did_hex", didHex);
                        d.put("datagroup", dgName);
                        d.put("datagroup_class", g.get("datagroup_class"));
                        d.put("function_name", fn.get("name"));
                        d.put("function_index", fn.get("index"));
                        d.put("start", start);
                        d.put("end", end);
                        d.put("mask_hex", fn.get("mask_hex"));
                        d.put("value_a_hex", valA);
                        d.put("option_a", matchOptionName(fn, valA));
                        d.put("value_b_hex", valB);
                        d.put("option_b", matchOptionName(fn, valB));
                        diffs.add(d);
                    }
                }
            }
            boolean hasUnmappedByteDiff = false;
            for (int bi = 0; bi < commonLen; bi++) {
                int diffBits = (rawA[bi] ^ rawB[bi]) & 0xFF;
                if ((diffBits & (~coveredMask[bi] & 0xFF)) != 0) {
                    hasUnmappedByteDiff = true;
                    break;
                }
            }
            // Always emit rawBlockDiffs when block length changed, unmapped bytes differ, OR no semantic function explained the diff (#90)
            if (diffs.size() == beforeCount || lengthChanged || hasUnmappedByteDiff) {
                Map<String, Object> rbd = new LinkedHashMap<>();
                rbd.put("did_hex", didHex);
                rbd.put("datagroup", dgName);
                rbd.put("datagroup_class", g.get("datagroup_class"));
                rbd.put("length_changed", lengthChanged);
                if (hasUnmappedByteDiff) {
                    rbd.put("unmapped_bytes_changed", true);
                }
                rbd.put("len_a", rawA != null ? rawA.length : 0);
                rbd.put("len_b", rawB != null ? rawB.length : 0);
                rbd.put("hex_a", bytesToHex(rawA));
                rbd.put("hex_b", bytesToHex(rawB));
                rawBlockDiffs.add(rbd);
            }
        }
        // Also detect raw block differences in DIDs not covered by cafGroups (when no didFilter restricts scope)
        boolean hasFilter = (didFilter != null && !didFilter.isBlank());
        if (!hasFilter) {
            Set<String> allDids = new LinkedHashSet<>();
            allDids.addAll(blocksA.keySet());
            allDids.addAll(blocksB.keySet());
            for (String didHex : allDids) {
                if (comparedDids.contains(didHex)) continue;
                byte[] rawA = blocksA.get(didHex);
                byte[] rawB = blocksB.get(didHex);
                if (rawA == null && rawB == null) continue;
                comparedBlockCount++;
                if (!Arrays.equals(rawA, rawB)) {
                    Map<String, Object> rbd = new LinkedHashMap<>();
                    rbd.put("did_hex", didHex);
                    rbd.put("unmapped_block", true);
                    rbd.put("len_a", rawA != null ? rawA.length : 0);
                    rbd.put("len_b", rawB != null ? rawB.length : 0);
                    rbd.put("hex_a", bytesToHex(rawA));
                    rbd.put("hex_b", bytesToHex(rawB));
                    rawBlockDiffs.add(rbd);
                }
            }
        }

        boolean filterUnmatched = hasFilter && comparedBlockCount == 0;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("caf", sgbmId.toString());
        out.put("compared_blocks", comparedBlockCount);
        out.put("diff_count", diffs.size());
        out.put("raw_block_diff_count", rawBlockDiffs.size());
        // Never report matches_target=true when did_filter matched 0 blocks (#89)
        out.put("matches_target", !filterUnmatched && diffs.isEmpty() && rawBlockDiffs.isEmpty());
        if (hasFilter) {
            out.put("did_filter", didFilter);
            out.put("filter_matched", comparedBlockCount > 0);
        }
        out.put("diffs", diffs);
        if (!rawBlockDiffs.isEmpty()) {
            out.put("raw_block_diffs", rawBlockDiffs);
        }
        return out;
    }

    // -------------------------------------------------------------------------
    // FA & FP Handlers
    // -------------------------------------------------------------------------

    private static Map<String, Object> handleParseFaStream(String rawHex, String vinHint) throws Exception {
        byte[] raw = hexToBytes(rawHex);
        FA fa = null;
        Throwable lastErr = null;
        // BMW VCM 0x3F06 responses sometimes carry a 0, 1, 2, or 4-byte framing prefix before StandardFA stream.
        for (int off : new int[]{0, 1, 2, 4}) {
            if (off >= raw.length) break;
            byte[] slice = (off == 0) ? raw : Arrays.copyOfRange(raw, off, raw.length);
            try {
                FA cand = new FA();
                cand.parseStream(slice);
                if (cand.isValid()) {
                    fa = cand;
                    break;
                }
            } catch (Throwable t) {
                lastErr = t;
            }
        }
        if (fa == null) {
            // Also try ASCII StandardFA string format if bytes are printable
            try {
                String asText = new String(raw, StandardCharsets.UTF_8).trim();
                FA cand = new FA();
                cand.parse(asText);
                if (cand.isValid()) {
                    fa = cand;
                }
            } catch (Throwable t) {
                if (lastErr == null) lastErr = t;
            }
        }
        if (fa == null) {
            throw new IllegalArgumentException(
                "Could not parse binary FA stream (" + raw.length + " bytes)"
                + (lastErr != null ? ": " + lastErr.getMessage() : "")
            );
        }
        String outVin = fa.getVIN();
        if ((outVin == null || outVin.isBlank()) && vinHint != null && !vinHint.isBlank()) {
            String v = vinHint.trim().toUpperCase(Locale.ROOT);
            trySetHeaderVin(fa, v);
            outVin = (fa.getVIN() != null && !fa.getVIN().isBlank()) ? fa.getVIN() : v;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("valid", fa.isValid());
        out.put("version", fa.getVersion());
        out.put("series", fa.getEntwicklungsbaureihe());
        out.put("type_key", fa.getType());
        out.put("time_criteria", fa.getZeitkriterium());
        out.put("colour_code", fa.getLackcode());
        out.put("fabric_code", fa.getPolstercode());
        out.put("vin", outVin);
        out.put("sa_codes", fa.getSALAPAs() != null ? fa.getSALAPAs() : List.of());
        out.put("e_codes", fa.getEWords() != null ? fa.getEWords() : List.of());
        out.put("ho_codes", fa.getHOWords() != null ? fa.getHOWords() : List.of());
        out.put("fa_xml", serializeFaXmlWithVin(fa, outVin));
        return out;
    }

    private static Map<String, Object> validateFaDetails(FA fa) {
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("is_valid", fa.isValid());
        v.put("is_standard_valid", fa.isStandardValid());
        v.put("valid_baureihe", StandardFA.isValidBaureihe(fa.getEntwicklungsbaureihe()));
        v.put("valid_type", StandardFA.isValidType(fa.getType()));
        v.put("valid_zeitkriterium", StandardFA.isValidZeitkriterium(fa.getZeitkriterium()));
        v.put("valid_lackcode", StandardFA.isValidLackcode(fa.getLackcode()));
        v.put("valid_polstercode", StandardFA.isValidPolstercode(fa.getPolstercode()));
        v.put("valid_vin", fa.getVIN() != null && StandardFA.isValidVin(fa.getVIN()));

        List<String> invalidSalapa = new ArrayList<>();
        if (fa.getSALAPAs() != null) {
            for (String code : fa.getSALAPAs()) {
                if (!StandardFA.isValidSALAPA(code)) invalidSalapa.add(code);
            }
        }
        v.put("valid_salapa", invalidSalapa.isEmpty());
        if (!invalidSalapa.isEmpty()) v.put("invalid_salapa", invalidSalapa);

        List<String> invalidE = new ArrayList<>();
        if (fa.getEWords() != null) {
            for (String code : fa.getEWords()) {
                if (!StandardFA.isValidEWord(code)) invalidE.add(code);
            }
        }
        v.put("valid_ewords", invalidE.isEmpty());
        if (!invalidE.isEmpty()) v.put("invalid_ewords", invalidE);

        List<String> invalidHo = new ArrayList<>();
        if (fa.getHOWords() != null) {
            for (String code : fa.getHOWords()) {
                if (!StandardFA.isValidHOWord(code)) invalidHo.add(code);
            }
        }
        v.put("valid_howords", invalidHo.isEmpty());
        if (!invalidHo.isEmpty()) v.put("invalid_howords", invalidHo);
        return v;
    }

    private static final class FpDecodeResult {
        Map<String, List<Map<String, Object>>> criteriaByCategory = new LinkedHashMap<>();
        List<Map<String, Object>> salapaDecoded = new ArrayList<>();
        Map<String, Map<String, String>> descByCode = new LinkedHashMap<>();
        String fpError;
    }

    private static FpDecodeResult decodeFpForFa(FA fa) {
        FpDecodeResult res = new FpDecodeResult();
        try {
            FP fp = generateFpSafe(fa);
            FP interpreted = fp;
            try {
                if (fa.getEntwicklungsbaureihe() != null && !fa.getEntwicklungsbaureihe().isBlank()) {
                    FP interp = logic.generateFPInterpretation(fa.getEntwicklungsbaureihe(), fp);
                    if (interp != null) interpreted = interp;
                }
            } catch (Throwable ignored) {
            }

            Map<Integer, String> catNames = interpreted.getCategoryId2CategoryName();
            Map<Integer, List<StandardFP.Criterion>> catMap = interpreted.getCategory2CriteriaSorted();
            if (catMap == null) catMap = interpreted.getCategory2Criteria();

            List<Map<String, Object>> allCriteria = new ArrayList<>();
            if (catMap != null) {
                for (Map.Entry<Integer, List<StandardFP.Criterion>> e : catMap.entrySet()) {
                    Integer catId = e.getKey();
                    String rawCatName = (catNames != null) ? catNames.get(catId) : null;
                    String catName = (rawCatName != null && !rawCatName.isBlank())
                        ? rawCatName.trim()
                        : ("CATEGORY_" + catId);
                    List<Map<String, Object>> list = new ArrayList<>();
                    if (e.getValue() != null) {
                        for (StandardFP.Criterion c : e.getValue()) {
                            Map<String, Object> cm = new LinkedHashMap<>();
                            cm.put("value", c.getValue());
                            String de = c.getName();
                            String en = c.getNameEN();
                            cm.put("name_de", (de != null && !de.isBlank()) ? de.trim() : null);
                            cm.put("name_en", (en != null && !en.isBlank()) ? en.trim() : null);
                            cm.put("category_id", catId);
                            cm.put("category", catName);
                            list.add(cm);
                            allCriteria.add(cm);
                        }
                    }
                    res.criteriaByCategory.put(catName, list);
                }
            }

            // Decode SALAPA codes against FP criteria (by isolating exact FA2FP criterion delta per SA code)
            List<String> saCodes = fa.getSALAPAs() != null ? fa.getSALAPAs() : List.of();
            for (String code : saCodes) {
                String norm = normalizeSalapaCode(code);
                String nameEn = null;
                String nameDe = null;
                String category = null;
                List<Integer> matchedValues = new ArrayList<>();

                try {
                    FA minusOne = new FA(fa);
                    List<String> reduced = new ArrayList<>();
                    for (String s : saCodes) {
                        if (!normalizeSalapaCode(s).equalsIgnoreCase(norm)) reduced.add(s);
                    }
                    minusOne.setSALAPAs(reduced);
                    FP fpMinus = generateFpSafe(minusOne);
                    Set<Integer> minusValues = new LinkedHashSet<>();
                    Map<Integer, List<StandardFP.Criterion>> mm = fpMinus.getCategory2Criteria();
                    if (mm != null) {
                        for (List<StandardFP.Criterion> cl : mm.values()) {
                            if (cl != null) {
                                for (StandardFP.Criterion c : cl) {
                                    if (c.getValue() != null) minusValues.add(c.getValue());
                                }
                            }
                        }
                    }
                    for (Map<String, Object> cm : allCriteria) {
                        Object valObj = cm.get("value");
                        if (valObj instanceof Integer && !minusValues.contains((Integer) valObj)) {
                            matchedValues.add((Integer) valObj);
                            String en = (String) cm.get("name_en");
                            String de = (String) cm.get("name_de");
                            if (nameEn == null && en != null && !en.isBlank()) nameEn = en;
                            if (nameDe == null && de != null && !de.isBlank()) nameDe = de;
                            if (category == null) category = (String) cm.get("category");
                        }
                    }
                } catch (Throwable ignored) {
                }

                // Fallback: match criterion whose name/value mentions the SA code
                if (nameEn == null && nameDe == null && matchedValues.isEmpty()) {
                    for (Map<String, Object> cm : allCriteria) {
                        String en = (String) cm.get("name_en");
                        String de = (String) cm.get("name_de");
                        Object valObj = cm.get("value");
                        boolean hit = (en != null && en.toUpperCase(Locale.ROOT).contains(norm))
                            || (de != null && de.toUpperCase(Locale.ROOT).contains(norm))
                            || (valObj != null && norm.equalsIgnoreCase(String.valueOf(valObj)));
                        if (hit) {
                            nameEn = en;
                            nameDe = de;
                            category = (String) cm.get("category");
                            if (valObj instanceof Integer) matchedValues.add((Integer) valObj);
                            break;
                        }
                    }
                }

                Map<String, Object> row = new LinkedHashMap<>();
                row.put("code", norm);
                row.put("name_en", nameEn);
                row.put("name_de", nameDe);
                row.put("category", category);
                row.put("fp_criteria", matchedValues);
                res.salapaDecoded.add(row);

                Map<String, String> d = new LinkedHashMap<>();
                d.put("name_en", nameEn);
                d.put("name_de", nameDe);
                d.put("category", category);
                res.descByCode.put(norm, d);
            }
        } catch (Throwable t) {
            res.fpError = t.getClass().getSimpleName() + ": " + t.getMessage();
        }
        return res;
    }

    private static List<String> extractAllXmlVins(String rawXml) {
        Set<String> found = new LinkedHashSet<>();
        if (rawXml == null || rawXml.isBlank()) return new ArrayList<>();
        try {
            Document doc = parseXmlSafely(stripBom(rawXml));
            NodeList all = doc.getElementsByTagName("*");
            for (int i = 0; i < all.getLength(); i++) {
                Node nd = all.item(i);
                if (!(nd instanceof Element)) continue;
                Element el = (Element) nd;
                String ln = el.getLocalName() != null ? el.getLocalName() : el.getNodeName();
                if (ln != null) {
                    int colon = ln.indexOf(':');
                    if (colon >= 0) ln = ln.substring(colon + 1);
                }
                if (ln != null && (ln.equalsIgnoreCase("vin") || ln.equalsIgnoreCase("vinLong") || ln.equalsIgnoreCase("vin17"))) {
                    String txt = el.getTextContent() != null ? el.getTextContent().trim().toUpperCase(Locale.ROOT) : "";
                    if (StandardFA.isValidVin(txt)) found.add(txt);
                }
                org.w3c.dom.NamedNodeMap attrs = el.getAttributes();
                if (attrs != null) {
                    for (int j = 0; j < attrs.getLength(); j++) {
                        Node a = attrs.item(j);
                        String an = a.getLocalName() != null ? a.getLocalName() : a.getNodeName();
                        if (an != null) {
                            int c = an.indexOf(':');
                            if (c >= 0) an = an.substring(c + 1);
                        }
                        if (an != null && (an.equalsIgnoreCase("vin") || an.equalsIgnoreCase("vinLong") || an.equalsIgnoreCase("vin17"))) {
                            String av = a.getNodeValue() != null ? a.getNodeValue().trim().toUpperCase(Locale.ROOT) : "";
                            if (StandardFA.isValidVin(av)) found.add(av);
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return new ArrayList<>(found);
    }

    private static String extractRawHeaderCreated(String rawXml) {
        if (rawXml == null || rawXml.isBlank()) return null;
        try {
            Document doc = parseXmlSafely(stripBom(rawXml));
            Element hdr = findFirstByLocalName(doc.getDocumentElement(), "header");
            if (hdr == null) return null;
            String d = hdr.getAttribute("date");
            String t = hdr.getAttribute("time");
            if (d != null && !d.isBlank()) {
                d = d.trim();
                if (t != null && !t.isBlank()) {
                    return d + "T" + t.trim();
                }
                return d;
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static Map<String, Object> handleDecodeFaFp(JsonObject req) throws Exception {
        String faFile = reqString(req, "fa_file");
        String faXml = readXmlFileSafely(faFile);
        FA fa = loadFaFromXml(faXml, false);
        List<String> allVinsA = extractAllXmlVins(faXml);
        boolean vinConflictA = allVinsA.size() > 1;
        String rawVin = extractRawHeaderVin(faXml);
        String effVin = vinConflictA ? "" : ((fa.getVIN() != null && !fa.getVIN().isBlank()) ? fa.getVIN() : rawVin);
        Map<String, Object> validation = validateFaDetails(fa);
        if (vinConflictA) {
            validation.put("valid_vin", false);
            validation.put("vin_conflict", true);
            validation.put("embedded_vins", allVinsA);
        } else if (effVin != null && StandardFA.isValidVin(effVin)) {
            validation.put("valid_vin", true);
        }
        FpDecodeResult fpRes = decodeFpForFa(fa);

        String rawCreatedA = extractRawHeaderCreated(faXml);
        String effCreatedA = rawCreatedA != null ? rawCreatedA : formatDateIso(fa.getCreated());
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("vin", effVin);
        if (vinConflictA) {
            header.put("vin_conflict", true);
            header.put("embedded_vins", allVinsA);
        }
        header.put("created_by", fa.getCreatedBy());
        header.put("created", effCreatedA);
        header.put("version", fa.getVersion());

        Map<String, Object> stdFa = new LinkedHashMap<>();
        stdFa.put("version", fa.getVersion());
        stdFa.put("series", fa.getEntwicklungsbaureihe());
        stdFa.put("baureihenverbund", mapSeriesToVerbund(fa.getEntwicklungsbaureihe()));
        stdFa.put("type_key", fa.getType());
        stdFa.put("time_criteria", fa.getZeitkriterium());
        stdFa.put("colour_code", fa.getLackcode());
        stdFa.put("fabric_code", fa.getPolstercode());
        stdFa.put("sa_codes", fa.getSALAPAs() != null ? new ArrayList<>(fa.getSALAPAs()) : List.of());
        stdFa.put("e_codes", fa.getEWords() != null ? new ArrayList<>(fa.getEWords()) : List.of());
        stdFa.put("ho_codes", fa.getHOWords() != null ? new ArrayList<>(fa.getHOWords()) : List.of());

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("valid", fa.isValid() && !vinConflictA);
        out.put("validation", validation);
        out.put("header", header);
        out.put("standard_fa", stdFa);
        out.put("criteria_by_category", fpRes.criteriaByCategory);
        out.put("salapa_decoded", fpRes.salapaDecoded);
        if (fpRes.fpError != null) {
            out.put("fp_error", fpRes.fpError);
        }

        String faFileB = optString(req, "fa_file_b");
        if (faFileB != null && !faFileB.isBlank()) {
            String faXmlB = readXmlFileSafely(faFileB);
            FA faB = loadFaFromXml(faXmlB, false);
            List<String> allVinsB = extractAllXmlVins(faXmlB);
            boolean vinConflictB = allVinsB.size() > 1;
            String rawVinB = extractRawHeaderVin(faXmlB);
            String effVinB = vinConflictB ? "" : ((faB.getVIN() != null && !faB.getVIN().isBlank()) ? faB.getVIN() : rawVinB);
            Map<String, Object> valB = validateFaDetails(faB);
            if (vinConflictB) {
                valB.put("valid_vin", false);
                valB.put("vin_conflict", true);
                valB.put("embedded_vins", allVinsB);
            } else if (effVinB != null && StandardFA.isValidVin(effVinB)) {
                valB.put("valid_vin", true);
            }
            out.put("valid_b", faB.isValid() && !vinConflictB);
            out.put("validation_b", valB);
            String rawCreatedB = extractRawHeaderCreated(faXmlB);
            String effCreatedB = rawCreatedB != null ? rawCreatedB : formatDateIso(faB.getCreated());
            Map<String, Object> headerB = new LinkedHashMap<>();
            headerB.put("vin", effVinB);
            if (vinConflictB) {
                headerB.put("vin_conflict", true);
                headerB.put("embedded_vins", allVinsB);
            }
            headerB.put("created_by", faB.getCreatedBy());
            headerB.put("created", effCreatedB);
            headerB.put("version", faB.getVersion());
            Map<String, Object> stdFaB = new LinkedHashMap<>();
            stdFaB.put("version", faB.getVersion());
            stdFaB.put("series", faB.getEntwicklungsbaureihe());
            stdFaB.put("baureihenverbund", mapSeriesToVerbund(faB.getEntwicklungsbaureihe()));
            stdFaB.put("type_key", faB.getType());
            stdFaB.put("time_criteria", faB.getZeitkriterium());
            stdFaB.put("colour_code", faB.getLackcode());
            stdFaB.put("fabric_code", faB.getPolstercode());
            stdFaB.put("sa_codes", faB.getSALAPAs() != null ? new ArrayList<>(faB.getSALAPAs()) : List.of());
            stdFaB.put("e_codes", faB.getEWords() != null ? new ArrayList<>(faB.getEWords()) : List.of());
            stdFaB.put("ho_codes", faB.getHOWords() != null ? new ArrayList<>(faB.getHOWords()) : List.of());
            out.put("header_b", headerB);
            out.put("standard_fa_b", stdFaB);
            FpDecodeResult fpResB = decodeFpForFa(faB);
            if (fpResB.fpError != null) {
                out.put("fp_error_b", fpResB.fpError);
            }

            Map<String, Object> headerChanges = new LinkedHashMap<>();
            addDiffField(headerChanges, "version", String.valueOf(fa.getVersion()), String.valueOf(faB.getVersion()));
            addDiffField(headerChanges, "series", fa.getEntwicklungsbaureihe(), faB.getEntwicklungsbaureihe());
            addDiffField(headerChanges, "type_key", fa.getType(), faB.getType());
            addDiffField(headerChanges, "time_criteria", fa.getZeitkriterium(), faB.getZeitkriterium());
            addDiffField(headerChanges, "colour_code", fa.getLackcode(), faB.getLackcode());
            addDiffField(headerChanges, "fabric_code", fa.getPolstercode(), faB.getPolstercode());
            addDiffField(headerChanges, "vin", vinConflictA ? String.join(",", allVinsA) : effVin, vinConflictB ? String.join(",", allVinsB) : effVinB);
            addDiffField(headerChanges, "created_by", fa.getCreatedBy(), faB.getCreatedBy());
            addDiffField(headerChanges, "created", effCreatedA, effCreatedB);

            Set<String> saA = new LinkedHashSet<>();
            if (fa.getSALAPAs() != null) for (String s : fa.getSALAPAs()) saA.add(normalizeSalapaCode(s));
            Set<String> saB = new LinkedHashSet<>();
            if (faB.getSALAPAs() != null) for (String s : faB.getSALAPAs()) saB.add(normalizeSalapaCode(s));

            List<Map<String, Object>> addedSa = new ArrayList<>();
            for (String s : saB) {
                if (!saA.contains(s)) addedSa.add(formatCodeWithDesc(s, fpResB.descByCode.get(s)));
            }
            List<Map<String, Object>> removedSa = new ArrayList<>();
            for (String s : saA) {
                if (!saB.contains(s)) removedSa.add(formatCodeWithDesc(s, fpRes.descByCode.get(s)));
            }

            Set<String> eA = normalizeWordSet(fa.getEWords());
            Set<String> eB = normalizeWordSet(faB.getEWords());
            List<String> addedE = new ArrayList<>();
            for (String w : eB) if (!eA.contains(w)) addedE.add(w);
            List<String> removedE = new ArrayList<>();
            for (String w : eA) if (!eB.contains(w)) removedE.add(w);

            Set<String> hoA = normalizeWordSet(fa.getHOWords());
            Set<String> hoB = normalizeWordSet(faB.getHOWords());
            List<String> addedHo = new ArrayList<>();
            for (String w : hoB) if (!hoA.contains(w)) addedHo.add(w);
            List<String> removedHo = new ArrayList<>();
            for (String w : hoA) if (!hoB.contains(w)) removedHo.add(w);

            Map<String, Object> faDiff = new LinkedHashMap<>();
            faDiff.put("header_changes", headerChanges);
            faDiff.put("added_sa", addedSa);
            faDiff.put("removed_sa", removedSa);
            faDiff.put("added_e", addedE);
            faDiff.put("removed_e", removedE);
            faDiff.put("added_ho", addedHo);
            faDiff.put("removed_ho", removedHo);
            out.put("fa_diff", faDiff);
        }

        return out;
    }

    private static void addDiffField(Map<String, Object> map, String key, String a, String b) {
        String va = a == null ? "" : a.trim();
        String vb = b == null ? "" : b.trim();
        if (!va.equals(vb)) {
            Map<String, Object> ch = new LinkedHashMap<>();
            ch.put("before", a);
            ch.put("after", b);
            map.put(key, ch);
        }
    }

    private static Map<String, Object> formatCodeWithDesc(String code, Map<String, String> desc) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("code", code);
        m.put("name_en", desc != null ? desc.get("name_en") : null);
        m.put("name_de", desc != null ? desc.get("name_de") : null);
        m.put("category", desc != null ? desc.get("category") : null);
        return m;
    }

    private static Set<String> normalizeWordSet(List<String> words) {
        Set<String> out = new LinkedHashSet<>();
        if (words != null) {
            for (String w : words) {
                if (w != null && !w.isBlank()) out.add(w.trim().toUpperCase(Locale.ROOT));
            }
        }
        return out;
    }

    // -------------------------------------------------------------------------
    // SVT, TAL & KIS Handlers
    // -------------------------------------------------------------------------

    private static SVT loadSvtFromFile(String svtFile) throws Exception {
        String svtXml = readXmlFileSafely(svtFile);
        // Reject DOCTYPE / XXE BEFORE invoking PSdZ SVT.parseXML (which uses an unhardened DocumentBuilderFactory)
        Document doc = parseXmlSafely(svtXml);
        try {
            SVT svt = new SVT();
            svt.parseXML(svtXml);
            return svt;
        } catch (Exception firstErr) {
            // Header.parseFromSVTXML -> Header.setVIN rejects ~91% of real ECE/RoW VINs on US NHTSA mod-11 check digit.
            // Strip vinLong/vin from <header> and retry parsing so ECE/RoW SVT backups load cleanly!
            Element hdr = findFirstByLocalName(doc.getDocumentElement(), "header");
            if (hdr != null && (hdr.hasAttribute("vinLong") || hdr.hasAttribute("vin"))) {
                hdr.removeAttribute("vinLong");
                hdr.removeAttribute("vin");
                String sanitized = documentToString(doc);
                SVT svt2 = new SVT();
                svt2.parseXML(sanitized);
                return svt2;
            }
            throw firstErr;
        }
    }

    private static List<ECU> getSvtEcuList(SVT svt) {
        if (svt == null) return List.of();
        List<ECU> list = svt.getECUList();
        if (list == null || list.isEmpty()) {
            list = svt.getECUs();
        }
        return list != null ? list : List.of();
    }

    private static List<SGBMID> getEcuSgbms(SVT svt, ECU ecu) {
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

    private static Map<String, Object> inspectTalObject(TAL tal) {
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
                    ? normalizeEcuHex(ecuId.getDiagAddress().getOffsetAsHex()) : null;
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
                collectTalCategory(line.getSmacTransferStart(), "SMAC_TRANSFER_START", categories, sgbmids);
                collectTalCategory(line.getSmacTransferStatus(), "SMAC_TRANSFER_STATUS", categories, sgbmids);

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

    private static TALFilter buildTalFilter(JsonObject req) throws Exception {
        TALFilter filter = new TALFilter();
        String talFilterFile = optString(req, "tal_filter_file");
        boolean hasFilterFile = talFilterFile != null && !talFilterFile.isBlank();
        boolean codingOnly = optBool(req, "coding_only", false);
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
            String xml = readXmlFileSafely(talFilterFile);
            parseXmlSafely(xml);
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

    private static Map<String, Object> handleInspectTal(JsonObject req) throws Exception {
        String talFile = reqString(req, "tal_file");
        TAL tal = loadTalFromFile(talFile);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("tal_file", talFile);
        out.putAll(inspectTalObject(tal));
        return out;
    }

    private static Map<String, Object> handleDiffSvt(JsonObject req) throws Exception {
        String svtFileA = reqString(req, "svt_file_a");
        String svtFileB = reqString(req, "svt_file_b");
        SVT svtA = loadSvtFromFile(svtFileA);
        SVT svtB = loadSvtFromFile(svtFileB);

        List<String> vinsA = extractAllXmlVins(readXmlFileSafely(svtFileA));
        List<String> vinsB = extractAllXmlVins(readXmlFileSafely(svtFileB));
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
            String da = normalizeEcuHex(ecu.getPrimaryKey().getDiagAddress().getOffsetAsHex());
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

    private static Map<String, Object> handleCalculateSvtTal(JsonObject req) throws Exception {
        String faFile = reqString(req, "fa_file");
        String svtIstFile = optString(req, "svt_ist_file");
        JsonArray svtIstEcus = req.has("svt_ist_ecus") && req.get("svt_ist_ecus").isJsonArray()
            ? req.getAsJsonArray("svt_ist_ecus") : null;
        String istepShipment = optString(req, "istep_shipment");
        String istepTarget = optString(req, "istep_target");
        String project = optString(req, "project");
        String vehicleInfo = optString(req, "vehicle_info");
        String vinStr = optString(req, "vin");
        boolean includeXml = optBool(req, "include_xml", false);

        FA faIst;
        String faRawVin;
        try {
            String faXml = readXmlFileSafely(faFile);
            faRawVin = extractRawHeaderVin(faXml);
            faIst = loadFaFromXml(faXml);
        } catch (Exception e) {
            throw new IllegalArgumentException(
                "Failed to parse FA XML (fa_xml_path='" + faFile + "'): "
                    + e.getClass().getSimpleName() + ": " + e.getMessage(),
                e
            );
        }
        String faSollFile = optString(req, "fa_soll_file");
        FA fa;
        if (faSollFile != null && !faSollFile.isBlank()) {
            try {
                String faSollXml = readXmlFileSafely(faSollFile);
                String sollRawVin = extractRawHeaderVin(faSollXml);
                if (sollRawVin != null) faRawVin = sollRawVin;
                fa = loadFaFromXml(faSollXml);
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
        applyFaMutations(fa, req);

        String[] possibleIsteps = null;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        try {
            possibleIsteps = logic.getPossibleIStufe(ensureNonNullVinClone(fa));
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
                    StandardSVT filled = logic.fillBntnNames(verbund, svtIst);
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
        FA faForSvb = ensureNonNullVinClone(fa);
        FA faIstForSvb = ensureNonNullVinClone(faIst);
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
                logic.generateSollverbauungGesamtflashWithMatcher(svtIst, faForSvb, svbCfg);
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
            SVT alt = logic.generateSVTSoll(faIstForSvb, faForSvb, svtIst, ship, null, targ);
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
            String da = normalizeEcuHex(ecu.getPrimaryKey().getDiagAddress().getOffsetAsHex());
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
                    ? normalizeEcuHex(ecu.getPrimaryKey().getDiagAddress().getOffsetAsHex()) : null;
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

        SGBMID[] missing = svtSoll != null ? logic.getMissingSGBMIDs(svtSoll) : null;
        List<String> missingList = new ArrayList<>();
        if (missing != null) {
            for (SGBMID m : missing) missingList.add(m.toString());
        }
        out.put("missing_sgbmid_count", missingList.size());
        out.put("missing_sgbmids", missingList);

        if (includeXml && svtSoll != null) {
            out.put("svt_soll_xml", svtSoll.getAsXML());
        }

        TargetSelector ts = resolveTargetSelector(project, vehicleInfo, targ);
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
                VIN vin = parsePsdzVin(candVin);
                TAL tal = logic.generateTAL(ts, svtIst, svb, null, prebuiltTalFilter, new TALGenerationConfigParams(), vin);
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

    private static Map<String, Object> handleKisLookup(JsonObject req) throws Exception {
        String action = reqString(req, "action").trim().toLowerCase(Locale.ROOT);
        String seriesCheck = optString(req, "series");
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
        int limit = optInt(req, "limit") != null ? optInt(req, "limit") : 0;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("action", action);

        switch (action) {
            case "list_isteps": {
                String series = optString(req, "series");
                String verbund = (series != null && !series.isBlank()) ? mapSeriesToVerbund(series) : null;
                out.put("series", series);
                out.put("baureihenverbund", verbund);

                List<String> installed = new ArrayList<>();
                List<String> allInst = cfg.requestInstalledIStufen();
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
                            String[] p = cfg.getProgrammierbareIStufenBezeichner(cand);
                            if (p != null) progSet.addAll(Arrays.asList(p));
                        } catch (Throwable ignored) {}
                        try {
                            String[] r = logic.getErkennbareIStufen(cand);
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
                out.put("programmable_isteps", applyLimit(new ArrayList<>(progSet), limit));
                out.put("programmable_isteps_total", progSet.size());
                out.put("recognizable_isteps", applyLimit(new ArrayList<>(recogSet), limit));
                out.put("recognizable_isteps_total", recogSet.size());
                boolean anyTrunc = installedTrunc || progTrunc || recogTrunc;

                String faFile = optString(req, "fa_file");
                if (faFile != null && !faFile.isBlank()) {
                    FA fa = loadFaFromXml(readXmlFileSafely(faFile));
                    applyFaMutations(fa, req);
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
                        String[] possible = logic.getPossibleIStufe(ensureNonNullVinClone(fa));
                        int possTotal = possible != null ? possible.length : 0;
                        if (limit > 0 && possTotal > limit) anyTrunc = true;
                        out.put("fa_possible_isteps", possible != null ? applyLimit(Arrays.asList(possible), limit) : List.of());
                        out.put("fa_possible_isteps_total", possTotal);
                    } catch (Throwable t) {
                        out.put("fa_possible_isteps", List.of());
                        out.put("fa_possible_isteps_error", t.getClass().getSimpleName() + ": " + t.getMessage());
                    }
                    try {
                        Set<IStufe> faRecog = logic.getErkennbareIStufen(ensureNonNullVinClone(fa));
                        List<String> faRecogList = new ArrayList<>();
                        if (faRecog != null) for (IStufe s : faRecog) faRecogList.add(s.toString());
                        if (limit > 0 && faRecogList.size() > limit) anyTrunc = true;
                        out.put("fa_recognizable_isteps", applyLimit(faRecogList, limit));
                        out.put("fa_recognizable_isteps_total", faRecogList.size());
                    } catch (Throwable ignored) {}
                }
                out.put("truncated", anyTrunc);
                return out;
            }
            case "update_horizon": {
                String project = optString(req, "project");
                String vehicleInfo = optString(req, "vehicle_info");
                String series = optString(req, "series");
                String istepTarget = optString(req, "istep_target");
                if (istepTarget == null || istepTarget.isBlank()) {
                    istepTarget = optString(req, "istep");
                }
                String istepShipment = optString(req, "istep_shipment");
                String hint = (istepTarget != null && !istepTarget.isBlank())
                    ? istepTarget
                    : ((istepShipment != null && !istepShipment.isBlank()) ? istepShipment : series);
                TargetSelector ts = resolveTargetSelector(project, vehicleInfo, hint);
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
                IStufe[] horizon = logic.getUpdateHorizont(ts, queryIstep);
                // If caller passed an old shipment I-Step as istep_shipment and PSdZ returned empty,
                // automatically query against the TargetSelector's target I-Step and check membership!
                if ((horizon == null || horizon.length == 0) && istepShipment != null && !istepShipment.isBlank()
                    && (istepTarget == null || istepTarget.isBlank())) {
                    String projIstep = inferIstepFromProject(ts.getProject());
                    if (projIstep != null && !projIstep.equalsIgnoreCase(queryIstep)) {
                        IStufe[] alt = logic.getUpdateHorizont(ts, projIstep);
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
                            String[] pArr = cfg.getProgrammierbareIStufenBezeichner(kUp);
                            if (pArr != null) availSet.addAll(Arrays.asList(pArr));
                        } catch (Throwable ignored) {}
                        try {
                            String[] rArr = logic.getErkennbareIStufen(kUp);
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
                            IStufe[] alt2 = logic.getUpdateHorizont(ts, candTarget);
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
                list = applyLimit(list, limit);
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
                String istepStr = reqString(req, "istep").trim();
                IStufe iStufe = IStufe.valueOf(istepStr);
                List<EcuCto> allEcus = logic.getAllSWEsForOneIStufe(iStufe);
                Set<String> addrFilter = normalizeHexFilterSet(optStringList(req, "diag_addrs"));
                List<Map<String, Object>> ecusOut = new ArrayList<>();
                int totalMatched = 0;
                if (allEcus != null) {
                    for (EcuCto ecu : allEcus) {
                        String da = ecu.getPrimaryDiagAddress() != null
                            ? normalizeEcuHex(ecu.getPrimaryDiagAddress().getOffsetAsHex())
                            : (ecu.getPrimaryKey() != null && ecu.getPrimaryKey().getDiagAddress() != null
                                ? normalizeEcuHex(ecu.getPrimaryKey().getDiagAddress().getOffsetAsHex()) : null);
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
                String faFile = reqString(req, "fa_file");
                FA fa = loadFaFromXml(readXmlFileSafely(faFile));
                applyFaMutations(fa, req);
                String istep = optString(req, "istep");
                if (istep == null || istep.isBlank()) {
                    istep = inferLatestIstepFromTargets(null, fa.getEntwicklungsbaureihe());
                }
                if (istep == null || istep.isBlank()) {
                    throw new IllegalArgumentException("Could not infer istep; pass istep explicitly");
                }
                PotentialCafdsResultCto res = logic.calculatePotentialCAFDs(istep.trim(), new FA[]{ensureNonNullVinClone(fa)});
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
                    out.put("error", res == null ? "PSdZ calculatePotentialCafds returned null" : ("PSdZ calculatePotentialCafds returned errors: " + GSON.toJson(errors)));
                }
                out.put("istep", istep.trim());
                out.put("mapping_count", mappings.size());
                out.put("total_cafd_count", totalCafds);
                out.put("mappings", mappings);
                out.put("errors", errors);
                return out;
            }
            case "potential_swes": {
                String faFile = reqString(req, "fa_file");
                FA fa = loadFaFromXml(readXmlFileSafely(faFile));
                applyFaMutations(fa, req);
                String istep = optString(req, "istep");
                if (istep == null || istep.isBlank()) {
                    istep = inferLatestIstepFromTargets(null, fa.getEntwicklungsbaureihe());
                }
                if (istep == null || istep.isBlank()) {
                    throw new IllegalArgumentException("Could not infer istep; pass istep explicitly");
                }
                List<String> diagAddrsRaw = optStringList(req, "diag_addrs");
                PotentialSoftwareUnitsResultCto res;
                if (!diagAddrsRaw.isEmpty()) {
                    Set<DiagAddress> addrSet = new LinkedHashSet<>(Arrays.asList(parseDiagAddressArray(diagAddrsRaw)));
                    res = logic.calculatePotentialSoftwareUnits(istep.trim(), ensureNonNullVinClone(fa), addrSet);
                } else {
                    res = logic.calculatePotentialSoftwareUnits(istep.trim(), ensureNonNullVinClone(fa));
                }

                List<Map<String, Object>> ecusOut = new ArrayList<>();
                List<String> errors = new ArrayList<>();
                MessageLocalizer localizer = tryLocateLocalizer();
                if (res != null) {
                    if (res.getPotentialSoftwareUnits() != null) {
                        for (Map.Entry<DiagAddress, List<PotentialBntnSgbmIdsCto>> e : res.getPotentialSoftwareUnits().entrySet()) {
                            if (limit > 0 && ecusOut.size() >= limit) break;
                            Map<String, Object> ecuRow = new LinkedHashMap<>();
                            ecuRow.put("diag_addr", e.getKey() != null ? normalizeEcuHex(e.getKey().getOffsetAsHex()) : null);
                            List<Map<String, Object>> variants = new ArrayList<>();
                            if (e.getValue() != null) {
                                for (PotentialBntnSgbmIdsCto bntn : e.getValue()) {
                                    if (bntn == null) continue;
                                    Map<String, Object> vr = new LinkedHashMap<>();
                                    vr.put("bntn_name", bntn.getBntnName());
                                    Map<String, List<String>> perSnr = new LinkedHashMap<>();
                                    if (bntn.getPotentialSoftwareUnitsPerSnr() != null) {
                                        for (Map.Entry<String, List<SGBMID>> se : bntn.getPotentialSoftwareUnitsPerSnr().entrySet()) {
                                            List<String> sList = new ArrayList<>();
                                            if (se.getValue() != null) {
                                                for (SGBMID s : se.getValue()) sList.add(s.toString());
                                            }
                                            perSnr.put(se.getKey(), sList);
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
                    if (res.getErrorMessages() != null) {
                        for (LocalizableMessageTo msg : res.getErrorMessages()) {
                            errors.add(localizeMessage(localizer, msg));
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
                String svtFile = reqString(req, "svt_file");
                SVT svt = loadSvtFromFile(svtFile);
                SGBMID[] missing = logic.getMissingSGBMIDs(svt);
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
                out.put("missing_sgbmids", applyLimit(missingList, limit));
                out.put("missing_by_class", byClass);
                return out;
            }
            default:
                throw new IllegalArgumentException("Unsupported kis_lookup action: " + action
                    + " (expected: list_isteps | update_horizon | istep_swes | potential_cafds | potential_swes | check_missing_swes)");
        }
    }

    private static List<String> applyLimit(List<String> list, int limit) {
        if (limit > 0 && list.size() > limit) {
            return new ArrayList<>(list.subList(0, limit));
        }
        return list;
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
            String addrStr = optString(eo, "diag_addr");
            if (addrStr == null || addrStr.isBlank()) continue;
            int addrInt = Integer.parseInt(addrStr.trim().replace("0x", "").replace("0X", ""), 16);
            if (addrInt < 0 || addrInt > 0xFF) {
                throw new IllegalArgumentException("ECU diagnostic address out of range (expected 0x00..0xFF): " + addrStr);
            }
            String baseVariant = optString(eo, "base_variant");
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
                    SGBMID s = resolveSgbmId(raw);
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
            File root = (cfg != null) ? cfg.getRootDirectory() : null;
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
                    Document doc = parseXmlSafely(readXmlFileSafely(brref.getAbsolutePath()));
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
                            if (!"series".equalsIgnoreCase(localName(sEl))) continue;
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

    private static String mapSeriesToVerbund(String series) {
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
        if (cfg != null && cfg.isRootDirectorySet()) {
            for (String cand : new String[] { ext, raw }) {
                if (cand == null || cand.isBlank()) continue;
                try {
                    if (Baureihe.isValid(cand)) {
                        Baureihenverbund bv = cfg.requestBaureihenverbund(Baureihe.valueOf(cand));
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
        TargetSelector[] all = connFactory != null ? connFactory.getTargetSelectors() : null;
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

    private static String serializeFaXmlWithVin(FA fa, String fallbackRawVin) {
        if (fa == null) return null;
        String xml = fa.getAsXML();
        String existingVin = fa.getVIN();
        if (existingVin != null && !existingVin.isBlank()) {
            return xml;
        }
        if (fallbackRawVin == null || fallbackRawVin.isBlank() || xml == null || xml.isBlank()) {
            return xml;
        }
        String cleanVin = fallbackRawVin.trim().toUpperCase(Locale.ROOT);
        if (!StandardFA.isValidVin(cleanVin)) {
            return xml;
        }
        try {
            Document doc = parseXmlSafely(stripBom(xml));
            Element hdr = findFirstByLocalName(doc.getDocumentElement(), "header");
            if (hdr != null) {
                String cur = hdr.getAttribute("vinLong");
                if (cur == null || cur.isBlank()) {
                    hdr.setAttribute("vinLong", cleanVin);
                    return documentToString(doc);
                }
            }
        } catch (Throwable ignored) {
        }
        return xml;
    }

    private static Map<String, Object> summarizeFa(FA fa) {
        return summarizeFa(fa, null);
    }

    private static Map<String, Object> summarizeFa(FA fa, String fallbackRawVin) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("valid", fa.isValid());
        m.put("version", fa.getVersion());
        m.put("series", fa.getEntwicklungsbaureihe());
        m.put("type_key", fa.getType());
        m.put("time_criteria", fa.getZeitkriterium());
        m.put("colour_code", fa.getLackcode());
        m.put("fabric_code", fa.getPolstercode());
        String effVin = fa.getVIN();
        if ((effVin == null || effVin.isBlank()) && fallbackRawVin != null && !fallbackRawVin.isBlank()) {
            String cv = fallbackRawVin.trim().toUpperCase(Locale.ROOT);
            if (StandardFA.isValidVin(cv)) {
                effVin = cv;
            }
        }
        m.put("vin", effVin);
        m.put("sa_codes", fa.getSALAPAs() != null ? new ArrayList<>(fa.getSALAPAs()) : List.of());
        m.put("e_codes", fa.getEWords() != null ? new ArrayList<>(fa.getEWords()) : List.of());
        m.put("ho_codes", fa.getHOWords() != null ? new ArrayList<>(fa.getHOWords()) : List.of());
        return m;
    }

    private static void applyFaMutations(FA fa, JsonObject req) {
        String ovSeries = optString(req, "override_series");
        if (ovSeries != null && !ovSeries.isBlank()) fa.setEntwicklungsbaureihe(ovSeries.trim().toUpperCase(Locale.ROOT));
        String ovType = optString(req, "override_type_key");
        if (ovType != null && !ovType.isBlank()) fa.setType(ovType.trim().toUpperCase(Locale.ROOT));
        String ovTime = optString(req, "override_time_criteria");
        if (ovTime != null && !ovTime.isBlank()) fa.setZeitkriterium(ovTime.trim());

        List<String> addSa = optStringList(req, "add_sa");
        List<String> remSa = optStringList(req, "remove_sa");
        if (!addSa.isEmpty() || !remSa.isEmpty()) {
            List<String> sas = fa.getSALAPAs() != null ? new ArrayList<>(fa.getSALAPAs()) : new ArrayList<>();
            for (String r : remSa) {
                String nr = normalizeSalapaCode(r);
                sas.removeIf(x -> normalizeSalapaCode(x).equalsIgnoreCase(nr));
            }
            for (String a : addSa) {
                String na = normalizeSalapaCode(a);
                if (!na.isEmpty() && sas.stream().noneMatch(x -> normalizeSalapaCode(x).equalsIgnoreCase(na))) {
                    sas.add(na);
                }
            }
            fa.setSALAPAs(sas);
        }

        List<String> addE = optStringList(req, "add_e_words");
        List<String> remE = optStringList(req, "remove_e_words");
        if (!addE.isEmpty() || !remE.isEmpty()) {
            List<String> ew = fa.getEWords() != null ? new ArrayList<>(fa.getEWords()) : new ArrayList<>();
            for (String r : remE) ew.removeIf(x -> x.equalsIgnoreCase(r.trim()));
            for (String a : addE) {
                String na = a.trim().toUpperCase(Locale.ROOT);
                if (!na.isEmpty() && ew.stream().noneMatch(x -> x.equalsIgnoreCase(na))) ew.add(na);
            }
            fa.setEWords(ew);
        }

        List<String> addHo = optStringList(req, "add_ho_words");
        List<String> remHo = optStringList(req, "remove_ho_words");
        if (!addHo.isEmpty() || !remHo.isEmpty()) {
            List<String> hw = fa.getHOWords() != null ? new ArrayList<>(fa.getHOWords()) : new ArrayList<>();
            for (String r : remHo) hw.removeIf(x -> x.equalsIgnoreCase(r.trim()));
            for (String a : addHo) {
                String na = a.trim().toUpperCase(Locale.ROOT);
                if (!na.isEmpty() && hw.stream().noneMatch(x -> x.equalsIgnoreCase(na))) hw.add(na);
            }
            fa.setHOWords(hw);
        }
    }

    private static List<String> optStringList(JsonObject obj, String key) {
        List<String> out = new ArrayList<>();
        if (obj != null && obj.has(key) && obj.get(key).isJsonArray()) {
            for (JsonElement el : obj.getAsJsonArray(key)) {
                if (el.isJsonPrimitive()) {
                    String s = el.getAsString().trim();
                    if (!s.isEmpty()) out.add(s);
                }
            }
        }
        return out;
    }

    private static String normalizeSalapaCode(String code) {
        String c = code.trim().toUpperCase(Locale.ROOT);
        if (c.startsWith("$") || c.startsWith("+") || c.startsWith("-")) c = c.substring(1);
        if (c.length() == 4 && (c.startsWith("S") || c.startsWith("0"))) c = c.substring(1);
        return c;
    }

    private static Map<String, Object> handleDiffFaCoding(JsonObject req) throws Exception {
        String faFileA = reqString(req, "fa_file_a");
        String cafTarget = reqString(req, "caf");
        String faFileB = optString(req, "fa_file_b");
        String didFilter = optString(req, "did_filter");
        String normFilter = (didFilter != null && !didFilter.isBlank()) ? normalizeDidHex(didFilter) : null;

        String faXmlA = readXmlFileSafely(faFileA);
        String rawVinA = extractRawHeaderVin(faXmlA);
        FA faA = loadFaFromXml(faXmlA);
        String rawVinB = rawVinA;
        FA faB;
        if (faFileB != null && !faFileB.isBlank()) {
            String faXmlB = readXmlFileSafely(faFileB);
            rawVinB = extractRawHeaderVin(faXmlB);
            faB = loadFaFromXml(faXmlB);
        } else {
            faB = new FA(faA);
        }

        applyFaMutations(faB, req);

        SGBMID sgbmId = resolveSgbmId(cafTarget);
        FP fpA = generateFpSafe(faA);
        FP fpB = generateFpSafe(faB);
        NCD[] ncdsA = generateNoVehicleNcdSafe(new SGBMID[]{sgbmId}, faA, fpA);
        NCD[] ncdsB = generateNoVehicleNcdSafe(new SGBMID[]{sgbmId}, faB, fpB);
        if (ncdsA == null || ncdsA.length == 0 || ncdsA[0] == null || ncdsB == null || ncdsB.length == 0 || ncdsB[0] == null) {
            throw new IllegalStateException("PSdZ generateNoVehicleNCD returned empty result for " + sgbmId);
        }

        if (isAdvancedCodingNcd(ncdsA[0]) || isAdvancedCodingNcd(ncdsB[0])) {
            Map<String, Object> fdlDiff = tryDiffAdvancedCodingViaFdl(ncdsA[0], ncdsB[0], sgbmId, didFilter);
            Map<String, Object> advOut = new LinkedHashMap<>();
            boolean hasDidFilter = didFilter != null && !didFilter.isBlank();
            boolean filterMatched = (fdlDiff == null)
                ? !hasDidFilter
                : !Boolean.FALSE.equals(fdlDiff.get("filter_matched"));
            advOut.put("ok", filterMatched);
            if (!filterMatched) {
                advOut.put("filter_matched", false);
                advOut.put("error", (fdlDiff != null && fdlDiff.get("error") != null)
                    ? fdlDiff.get("error")
                    : (fdlDiff == null
                        ? ("did_filter '" + didFilter + "' could not be applied because advanced coding FDL decoding failed.")
                        : ("did_filter '" + didFilter + "' matched 0 groups in advanced coding diff.")));
            }
            advOut.put("caf", sgbmId.toString());
            advOut.put("coding_mode", fdlDiff != null ? fdlDiff.get("coding_mode") : "advanced");
            advOut.put("fa_a", summarizeFa(faA, rawVinA));
            advOut.put("fa_b", summarizeFa(faB, rawVinB));
            if (fdlDiff != null) {
                advOut.put("changed_function_count", fdlDiff.get("diff_count"));
                advOut.put("diffs", fdlDiff.get("diffs"));
            } else {
                byte[] advA = ncdsA[0].getUserDataAdvancedCoding() != null ? ncdsA[0].getUserDataAdvancedCoding() : new byte[0];
                byte[] advB = ncdsB[0].getUserDataAdvancedCoding() != null ? ncdsB[0].getUserDataAdvancedCoding() : new byte[0];
                advOut.put("len_a", advA.length);
                advOut.put("len_b", advB.length);
                advOut.put("bytes_equal", Arrays.equals(advA, advB));
                advOut.put("changed_function_count", Arrays.equals(advA, advB) ? 0 : -1);
            }
            return advOut;
        }

        Map<String, byte[]> blocksA = ncdToBlockMap(ncdsA[0]);
        Map<String, byte[]> blocksB = ncdToBlockMap(ncdsB[0]);

        Document cafDoc = loadCafDoc(cafTarget);
        Map<String, Object> parsedCaf = extractCafStructure(cafDoc, normFilter);
        String faDiffMemLayout = (String) parsedCaf.get("memory_layout");
        if (isWordMemoryLayout(faDiffMemLayout)) {
            Map<String, Object> fdlDiff = tryDiffAdvancedCodingViaFdl(ncdsA[0], ncdsB[0], sgbmId, didFilter);
            if (fdlDiff != null) {
                Map<String, Object> wordOut = new LinkedHashMap<>();
                boolean filterMatched = !Boolean.FALSE.equals(fdlDiff.get("filter_matched"));
                wordOut.put("ok", filterMatched);
                if (!filterMatched) {
                    wordOut.put("filter_matched", false);
                    wordOut.put("error", fdlDiff.get("error") != null ? fdlDiff.get("error") : ("DID filter '" + didFilter + "' matched 0 groups in word-layout FA coding diff."));
                }
                wordOut.put("caf", sgbmId.toString());
                wordOut.put("caf_id", parsedCaf.get("caf_id"));
                wordOut.put("caf_version", parsedCaf.get("caf_version"));
                wordOut.put("memory_layout", faDiffMemLayout);
                wordOut.put("coding_mode", fdlDiff.get("coding_mode"));
                wordOut.put("fa_a", summarizeFa(faA, rawVinA));
                wordOut.put("fa_b", summarizeFa(faB, rawVinB));
                wordOut.put("changed_function_count", fdlDiff.get("diff_count"));
                wordOut.put("diffs", fdlDiff.get("diffs"));
                return wordOut;
            }
            throw new UnsupportedOperationException("Byte-block FA diff for word-layout CAF (" + faDiffMemLayout + ") failed FDL fallback");
        }
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> cafGroups = (List<Map<String, Object>>) parsedCaf.get("datagroups");

        List<Map<String, Object>> diffGroups = new ArrayList<>();
        int totalBlocksCompared = 0;
        int totalDiffFunctions = 0;

        for (Map<String, Object> g : cafGroups) {
            String didHex = (String) g.get("did_hex");
            byte[] rawA = blocksA.get(didHex);
            byte[] rawB = blocksB.get(didHex);
            if (rawA == null && rawB == null) continue;
            totalBlocksCompared++;
            if (Arrays.equals(rawA, rawB)) continue;

            Map<String, Object> dg = new LinkedHashMap<>();
            dg.put("did_hex", didHex);
            dg.put("group_name", g.get("name"));
            dg.put("datagroup_class", g.get("datagroup_class"));
            dg.put("units", g.get("units"));
            dg.put("len_a", rawA != null ? rawA.length : 0);
            dg.put("len_b", rawB != null ? rawB.length : 0);
            dg.put("hex_a", bytesToHex(rawA));
            dg.put("hex_b", bytesToHex(rawB));

            List<Map<String, Object>> diffFns = new ArrayList<>();
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> fns = (List<Map<String, Object>>) g.get("functions");
            if (fns != null && rawA != null && rawB != null) {
                for (Map<String, Object> fn : fns) {
                    if (!(fn.get("start") instanceof Number) || !(fn.get("end") instanceof Number) || !(fn.get("mask") instanceof Number)) {
                        continue;
                    }
                    int start = ((Number) fn.get("start")).intValue();
                    int end = ((Number) fn.get("end")).intValue();
                    int mask = ((Number) fn.get("mask")).intValue();
                    String maskBin = (String) fn.get("mask_bin");
                    if (start < 0 || end < start || end >= rawA.length || end >= rawB.length || Boolean.TRUE.equals(fn.get("mask_invalid"))) continue;

                    String valA = extractFunctionValueHex(rawA, start, end, mask, maskBin);
                    String valB = extractFunctionValueHex(rawB, start, end, mask, maskBin);
                    if (valA != null && valB != null && !valA.equalsIgnoreCase(valB)) {
                        Map<String, Object> df = new LinkedHashMap<>(fn);
                        df.put("value_a_hex", valA);
                        df.put("option_a", matchOptionName(fn, valA));
                        df.put("value_b_hex", valB);
                        df.put("option_b", matchOptionName(fn, valB));
                        diffFns.add(df);
                        totalDiffFunctions++;
                    }
                }
            }
            dg.put("diff_function_count", diffFns.size());
            dg.put("diff_functions", diffFns);
            diffGroups.add(dg);
        }

        if (didFilter != null && !didFilter.isBlank() && totalBlocksCompared == 0) {
            Map<String, Object> errOut = new LinkedHashMap<>();
            errOut.put("ok", false);
            errOut.put("error", "DID filter '" + didFilter + "' matched 0 data blocks in CAFD " + sgbmId + ".");
            errOut.put("caf", sgbmId.toString());
            errOut.put("total_blocks_compared", 0);
            errOut.put("changed_block_count", 0);
            errOut.put("changed_function_count", 0);
            errOut.put("diff_groups", List.of());
            return errOut;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("caf", sgbmId.toString());
        out.put("caf_id", parsedCaf.get("caf_id"));
        out.put("caf_version", parsedCaf.get("caf_version"));
        out.put("is_trimmed", parsedCaf.get("is_trimmed"));
        out.put("fa_a", summarizeFa(faA, rawVinA));
        out.put("fa_b", summarizeFa(faB, rawVinB));
        out.put("total_blocks_compared", totalBlocksCompared);
        out.put("changed_block_count", diffGroups.size());
        out.put("changed_function_count", totalDiffFunctions);
        out.put("diff_groups", diffGroups);
        return out;
    }

    // -------------------------------------------------------------------------
    // Live Vehicle Connection & Read-Only Diagnostic Helpers
    // -------------------------------------------------------------------------

    private static final class LiveConnContext {
        Connection conn;
        String gatewayUri;
        String iface;
    }

    private static LiveConnContext openPsdzConnection(JsonObject req) throws Exception {
        boolean wantAuth29 = optBool(req, "perform_auth_service29", optBool(req, "perform_auth29", false))
            || optBool(req, "unlock_gateway", false);
        return openPsdzConnection(req, wantAuth29);
    }

    private static LiveConnContext openPsdzConnection(JsonObject req, boolean enableAuth29) throws Exception {
        String ifaceRaw = optString(req, "interface");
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

        String rawUri = optString(req, "gateway_uri");
        if (rawUri == null || rawUri.isBlank()) {
            rawUri = optString(req, "enet_ip");
        }
        String requestedVin = optString(req, "vin");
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
        String project = optString(req, "project");
        String vehicleInfo = optString(req, "vehicle_info");
        String istepHint = optString(req, "istep_hint");
        boolean tlsAllowed = optBool(req, "tls_allowed", true);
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
        builder.tlsAllowed(tlsAllowed);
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
        // E-Sys 25.10 PSdZ enforces Auth Service 0x29 callback handler unless suppressed for non-SecOC29 / standard ENET sessions
        try {
            SecureDiagnostics secDiag = ServiceLocator.locate(SecureDiagnostics.class);
            if (secDiag != null) {
                secDiag.suppressTlsAndAuthService29(!enableAuth29);
            } else if (enableAuth29) {
                throw new IllegalStateException("PSdZ SecureDiagnostics service is unavailable; cannot perform Auth Service 0x29 / gateway unlock.");
            }
        } catch (Throwable t) {
            if (enableAuth29) {
                throw (t instanceof Exception) ? (Exception) t : new IllegalStateException("Failed to configure Auth Service 0x29: " + compactErrorMessage(t), t);
            }
        }
        ctx.conn = (ts != null) ? builder.open() : builder.openAndIdentify();
        return ctx;
    }

    private static List<Map<String, Object>> parseSwtAction(SWTAction swt) {
        List<Map<String, Object>> entries = new ArrayList<>();
        if (swt == null || swt.getSWTECUs() == null) return entries;
        for (SWTECU swtEcu : swt.getSWTECUs()) {
            if (swtEcu == null) continue;
            ECUIdentifier ecuId = swtEcu.getECUIdentifier();
            String ecuDiagAddr = (ecuId != null && ecuId.getDiagAddress() != null)
                ? normalizeEcuHex(ecuId.getDiagAddress().getOffsetAsHex()) : null;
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
                    ? normalizeEcuHex(app.getDiagnoseAddr().getOffsetAsHex()) : ecuDiagAddr;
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

    /**
     * Read-only discovery of BMW vehicles reachable via E-Sys PSdZ ConnectionFactory (ENET/ICOM).
     */
    private static Map<String, Object> handleLiveDiscoverVehicles() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        List<Map<String, Object>> found = new ArrayList<>();
        if (connFactory != null) {
            VehicleId[] vids = connFactory.requestAvailableVehicles();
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

    /**
     * Strictly read-only official E-Sys PSdZ Live Bridge: connects over ENET or ICOM,
     * reads VIN, I-Step triple, FA (official FA.xml), SVT from VCM and/or live ECUs, and optional SWT/FSC status,
     * then always closes the PSdZ connection cleanly in a finally block.
     */
    private static Map<String, Object> handleLiveReadVcm(JsonObject req) throws Exception {
        boolean readEcuSvt = optBool(req, "read_ecu_svt", true);
        boolean includeSwt = optBool(req, "include_swt", false);
        boolean includeXml = optBool(req, "include_xml", true);

        LiveConnContext ctx = openPsdzConnection(req);
        Connection conn = ctx.conn;
        try {
            String reqVin = optString(req, "vin");
            String verifiedLiveVin = null;
            if (reqVin != null && !reqVin.isBlank()) {
                verifiedLiveVin = verifyLiveVinMatches(conn, reqVin, true);
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true);
            out.put("read_only", true);
            out.put("gateway_uri", ctx.gatewayUri);
            out.put("interface", ctx.iface);
            TargetSelector activeTs = conn.getTargetSelector();
            if (activeTs != null) {
                out.put("project", activeTs.getProject());
                out.put("vehicle_info", activeTs.getVehicleInfo());
                out.put("baureihenverbund", activeTs.getBaureihenverbund());
            }

            VCM vcm = ServiceLocator.locate(VCM.class);
            com.bmw.psdz.api.ECU ecuSvc = ServiceLocator.locate(com.bmw.psdz.api.ECU.class);
            MessageLocalizer localizer = tryLocateLocalizer();

            // 1. VIN from VCM master
            String vin = null;
            try {
                GenericPsdzResult<GenericFailureResponse<String>> vinRes = vcm.requestVINFromMaster(conn);
                if (vinRes != null && vinRes.getResultObject() != null) {
                    String rawVin = vinRes.getResultObject().getResultObject();
                    if (isUsableRealVin(rawVin)) {
                        vin = rawVin.trim().toUpperCase(Locale.ROOT);
                    }
                    List<Map<String, Object>> fails = formatEcuFailures(vinRes.getResultObject().getFailures(), localizer);
                    if (!fails.isEmpty()) out.put("vin_failures", fails);
                }
            } catch (Throwable t) {
                out.put("vin_error", t.getMessage());
            }
            if (vin == null && isUsableRealVin(verifiedLiveVin)) {
                vin = verifiedLiveVin.trim().toUpperCase(Locale.ROOT);
            }
            out.put("vin", vin);

            // 2. I-Step Triple from VCM
            try {
                GenericPsdzResult<GenericFailureResponse<IStufenTriple>> isRes = vcm.requestIStufen(conn);
                if (isRes != null && isRes.getResultObject() != null) {
                    List<Map<String, Object>> fails = formatEcuFailures(isRes.getResultObject().getFailures(), localizer);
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
                    List<Map<String, Object>> fails = formatEcuFailures(faRes.getResultObject().getFailures(), localizer);
                    if (!fails.isEmpty()) out.put("fa_failures", fails);
                    if (faRes.getResultObject().getResultObject() != null) {
                        StandardFA sfaObj = faRes.getResultObject().getResultObject();
                        String sfaVin = isUsableRealVin(sfaObj.getVIN()) ? sfaObj.getVIN().trim().toUpperCase(Locale.ROOT) : null;
                        String effLiveVin = isUsableRealVin(vin) ? vin : sfaVin;
                        if (vin == null && isUsableRealVin(effLiveVin)) {
                            vin = effLiveVin;
                            out.put("vin", vin);
                        }
                        FA fa = standardFaToFa(sfaObj, effLiveVin);
                        out.put("fa", summarizeFa(fa, effLiveVin));
                        if (includeXml) {
                            out.put("fa_xml", serializeFaXmlWithVin(fa, effLiveVin));
                        }
                    }
                }
            } catch (Throwable t) {
                out.put("fa_error", t.getMessage());
            }

            // 4. SVT from VCM
            try {
                GenericPsdzResult<GenericFailureResponse<StandardSVT>> svtRes = vcm.requestSVT(conn, SVTVersion.SVT_IST);
                if (svtRes != null && svtRes.getResultObject() != null) {
                    List<Map<String, Object>> fails = formatEcuFailures(svtRes.getResultObject().getFailures(), localizer);
                    if (!fails.isEmpty()) out.put("vcm_svt_failures", fails);
                    if (svtRes.getResultObject().getResultObject() != null) {
                        StandardSVT stdSvt = svtRes.getResultObject().getResultObject();
                        SVT svtObj = new SVT(stdSvt);
                        out.put("vcm_svt_ecus", summarizeSvt(svtObj));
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
                        out.put("ecu_svt_ecus", summarizeSvt(ecuSvt));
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
                        List<Map<String, Object>> swtEntries = parseSwtAction(swt);
                        out.put("swt_ecu_count", swt.getSWTECUs() != null ? swt.getSWTECUs().size() : 0);
                        out.put("swt_entry_count", swtEntries.size());
                        out.put("swt_entries", swtEntries);
                        if (includeXml) {
                            out.put("swt_xml", swt.getAsXML());
                        }
                    }
                } catch (Throwable t) {
                    out.put("swt_error", t.getMessage());
                }
            }

            boolean hasVcmSvt = out.get("vcm_svt_ecus") instanceof List && !((List<?>) out.get("vcm_svt_ecus")).isEmpty();
            boolean hasEcuSvt = out.get("ecu_svt_ecus") instanceof List && !((List<?>) out.get("ecu_svt_ecus")).isEmpty();
            boolean anySuccess = isUsableRealVin(vin)
                || out.containsKey("istep_triple")
                || out.containsKey("fa")
                || hasVcmSvt
                || hasEcuSvt;
            out.put("ok", anySuccess);
            if (!anySuccess) {
                out.put("error", "All VCM/ECU read requests failed or returned empty data");
            }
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

    private static Map<String, Object> handleLiveReadNcds(JsonObject req) throws Exception {
        String outDirPath = reqString(req, "out_dir");
        String svtFile = optString(req, "svt_file");
        Set<String> ecuFilter = normalizeHexFilterSet(optStringList(req, "ecu_addrs"));

        outDirPath = validateSafePath(outDirPath, true);
        File outDir = new File(outDirPath);
        if (outDir.exists()) {
            if (!outDir.isDirectory()) {
                throw new IllegalArgumentException("out_dir exists but is not a directory: " + outDirPath);
            }
        } else if (!outDir.mkdirs()) {
            throw new IllegalArgumentException("Could not create out_dir: " + outDirPath);
        }

        LiveConnContext ctx = openPsdzConnection(req);
        Connection conn = ctx.conn;
        try {
            com.bmw.psdz.api.ECU ecuSvc = ServiceLocator.locate(com.bmw.psdz.api.ECU.class);
            VCM vcm = ServiceLocator.locate(VCM.class);

            // Verify connected vehicle VIN matches requested VIN symmetrically before saving any live NCDs!
            String requestedVin = optString(req, "vin");
            String liveVin = verifyLiveVinMatches(conn, requestedVin, true);

            SVT svt = (svtFile != null && !svtFile.isBlank())
                ? loadSvtFromFile(svtFile)
                : fetchLiveSvtWithFallback(conn, ecuSvc, vcm, null);
            if (svt == null) {
                throw new IllegalStateException("Could not obtain SVT from vehicle or svt_file");
            }

            List<Map<String, Object>> savedNcds = new ArrayList<>();
            List<Map<String, Object>> errors = new ArrayList<>();

            for (ECU ecu : getSvtEcuList(svt)) {
                ECUIdentifier ecuId = ecu.getPrimaryKey();
                if (ecuId == null || ecuId.getDiagAddress() == null) continue;
                String daHex = normalizeEcuHex(ecuId.getDiagAddress().getOffsetAsHex());
                if (!ecuFilter.isEmpty() && !ecuFilter.contains(daHex)) continue;
                String baseVariant = ecuId.getBaseVariant() != null ? ecuId.getBaseVariant() : "UNKNOWN";
                String safeBv = baseVariant.replaceAll("[^A-Za-z0-9_.-]", "_");

                for (SGBMID s : getEcuSgbms(svt, ecu)) {
                    if (s == null || s.getProcessClass() != ProcessClass.PC_CAFD) continue;
                    try {
                        NCD ncd = ecuSvc.requestNCD(conn, ecuId, s);
                        if (ncd == null) {
                            Map<String, Object> err = new LinkedHashMap<>();
                            err.put("diag_addr", daHex);
                            err.put("base_variant", baseVariant);
                            err.put("cafd", s.toString());
                            err.put("error", "ecuSvc.requestNCD returned null");
                            errors.add(err);
                            continue;
                        }
                        String fileName = String.format("ECU_%02X_%s_%s.ncd",
                            ecuId.getDiagAddress().getOffsetAsInt(), safeBv, s.toFileName("caf"));
                        File outFile = new File(outDir, fileName);
                        writeNcdToFile(ncd, outFile.getAbsolutePath());

                        Map<String, Object> saved = new LinkedHashMap<>();
                        saved.put("diag_addr", daHex);
                        saved.put("base_variant", baseVariant);
                        saved.put("cafd", s.toString());
                        saved.put("path", outFile.getAbsolutePath());
                        saved.put("size_bytes", outFile.length());
                        savedNcds.add(saved);
                    } catch (Throwable t) {
                        Map<String, Object> err = new LinkedHashMap<>();
                        err.put("diag_addr", daHex);
                        err.put("base_variant", baseVariant);
                        err.put("cafd", s.toString());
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
            out.put("vin", liveVin);
            out.put("gateway_uri", ctx.gatewayUri);
            out.put("interface", ctx.iface);
            out.put("out_dir", outDir.getAbsolutePath());
            out.put("count", savedNcds.size());
            out.put("saved_ncds", savedNcds);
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

    private static Map<String, Object> handleLiveEcuHealth(JsonObject req) throws Exception {
        LiveConnContext ctx = openPsdzConnection(req);
        Connection conn = ctx.conn;
        try {
            String reqVin = optString(req, "vin");
            if (reqVin != null && !reqVin.isBlank()) {
                verifyLiveVinMatches(conn, reqVin, true);
            }
            Map<String, Object> out = new LinkedHashMap<>();
            Map<String, String> errors = new LinkedHashMap<>();
            out.put("ok", true);
            out.put("read_only", true);
            out.put("gateway_uri", ctx.gatewayUri);
            out.put("interface", ctx.iface);
            TargetSelector activeTs = conn.getTargetSelector();
            if (activeTs != null) {
                out.put("project", activeTs.getProject());
                out.put("vehicle_info", activeTs.getVehicleInfo());
                out.put("baureihenverbund", activeTs.getBaureihenverbund());
            }

            VCM vcm = ServiceLocator.locate(VCM.class);
            com.bmw.psdz.api.ECU ecuSvc = ServiceLocator.locate(com.bmw.psdz.api.ECU.class);
            Programming prog = ServiceLocator.locate(Programming.class);
            MessageLocalizer localizer = tryLocateLocalizer();

            // Base SVT + ECU identifier list for subsequent health calls
            SVT svtObj = fetchLiveSvtWithFallback(conn, ecuSvc, vcm, errors);
            List<ECUIdentifier> ecuIds = new ArrayList<>();
            Set<ECUIdentifierCto> ecuIdCtos = new LinkedHashSet<>();
            if (svtObj != null) {
                for (ECU ecu : getSvtEcuList(svtObj)) {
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
                                ? normalizeEcuHex(eid.getDiagAddress().getOffsetAsHex()) : null);
                            m.put("base_variant", eid != null ? eid.getBaseVariant() : null);
                            m.put("prog_counter", ci.getProgCounter());
                            m.put("performed_flash_cycles", ci.getPerformedFlashCycles());
                            m.put("remaining_flash_cycles", ci.getRemainingFlashCycles());
                            m.put("supplier_id", ci.getSupplierId());
                            m.put("manufacturing_date", formatDateIso(ci.getManufacturingDate()));
                            m.put("last_programming_date", formatDateIso(ci.getLastProgrammingDate()));
                            m.put("serial_number_hex", bytesToHex(ci.getSerialNumber()));
                            m.put("sgbd_id_hex", bytesToHex(ci.getSGBDID()));
                            m.put("fingerprint_hex", bytesToHex(ci.getFingerPrint()));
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
                }
            } catch (Throwable t) {
                errors.put("odometer", t.getClass().getSimpleName() + ": " + t.getMessage());
            }

            // 3. VCM Status Info
            try {
                GenericPsdzResult<GenericFailureResponse<VCMStatusInfoEto>> stRes = vcm.requestVCMStatusInfo(conn);
                if (stRes != null && stRes.getResultObject() != null) {
                    List<Map<String, Object>> fails = formatEcuFailures(stRes.getResultObject().getFailures(), localizer);
                    if (!fails.isEmpty()) {
                        out.put("vcm_status_failures", fails);
                        errors.put("vcm_status_failures", fails.size() + " ECU failure(s)");
                    }
                    if (stRes.getResultObject().getResultObject() != null) {
                        VCMStatusInfoEto st = stRes.getResultObject().getResultObject();
                        Map<String, Object> vm = new LinkedHashMap<>();
                        vm.put("version", st.getVersionStatusList());
                        vm.put("timestamp", formatDateIso(st.getTimeStamp()));
                        vm.put("fa_status", enumName(st.getFaStatus()));
                        vm.put("fa_signature_status", enumName(st.getFaSignatureStatus()));
                        vm.put("fp_status", enumName(st.getFpStatus()));
                        vm.put("fp_signature_status", enumName(st.getFpSignatureStatus()));
                        vm.put("istep_triple_status", enumName(st.getIStufenTripleStatus()));
                        vm.put("istep_triple_signature_status", enumName(st.getIStufenTripleSignatureStatus()));
                        vm.put("soll_svt_status", enumName(st.getSollSvtStatus()));
                        vm.put("soll_svt_signature_status", enumName(st.getSollSvtSignatureStatus()));
                        vm.put("vin_status", enumName(st.getVinStatus()));
                        vm.put("vpc_status", enumName(st.getVpcStatus()));
                        out.put("vcm_status", vm);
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
                    List<Map<String, Object>> fails = formatEcuFailures(bVin.getResultObject().getFailures(), localizer);
                    if (!fails.isEmpty()) {
                        vcmBackup.put("vin_failures", fails);
                        errors.put("vcm_backup_vin_failures", fails.size() + " ECU failure(s)");
                    }
                    if (bVin.getResultObject().getResultObject() != null) {
                        vcmBackup.put("vin", bVin.getResultObject().getResultObject());
                    }
                }
            } catch (Throwable t) {
                errors.put("vcm_backup_vin", t.getClass().getSimpleName() + ": " + t.getMessage());
            }
            try {
                GenericPsdzResult<GenericFailureResponse<IStufenTriple>> bIs = vcm.requestIStufenFromBackup(conn);
                if (bIs != null && bIs.getResultObject() != null) {
                    List<Map<String, Object>> fails = formatEcuFailures(bIs.getResultObject().getFailures(), localizer);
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
                    List<Map<String, Object>> fails = formatEcuFailures(bFa.getResultObject().getFailures(), localizer);
                    if (!fails.isEmpty()) {
                        vcmBackup.put("fa_failures", fails);
                        errors.put("vcm_backup_fa_failures", fails.size() + " ECU failure(s)");
                    }
                    if (bFa.getResultObject().getResultObject() != null) {
                        StandardFA bSfa = bFa.getResultObject().getResultObject();
                        String bVin = (String) vcmBackup.get("vin");
                        if (bVin == null || bVin.isBlank()) bVin = bSfa.getVIN();
                        FA fa = standardFaToFa(bSfa, bVin);
                        vcmBackup.put("fa", summarizeFa(fa, bVin));
                    }
                }
            } catch (Throwable t) {
                errors.put("vcm_backup_fa", t.getClass().getSimpleName() + ": " + t.getMessage());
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
                                    pm.put("message", localizeMessage(localizer, pc.getLocalizableMessageTo()));
                                    items.add(pm);
                                }
                            }
                            if (!items.isEmpty()) {
                                Map<String, Object> er = new LinkedHashMap<>();
                                er.put("diag_addr", e.getKey() != null && e.getKey().getDiagAddress() != null
                                    ? normalizeEcuHex(e.getKey().getDiagAddress().getOffsetAsHex()) : null);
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
                        List<Map<String, Object>> batFails = formatEcuFailures(bs.getFailures(), localizer);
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
                errors.put("bat_haf_switch1", t.getClass().getSimpleName() + ": " + t.getMessage());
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
                            propsMap.put(normalizeEcuHex(e.getKey().getOffsetAsHex()), pm);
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
                    GenericPsdzResult<SecOcStateResultCto> secRes = secMgmt.readSecOcState(conn, svtObj, ecuIdCtos);
                    if (secRes != null && secRes.getResultObject() != null) {
                        SecOcStateResultCto sr = secRes.getResultObject();
                        List<Map<String, Object>> secList = new ArrayList<>();
                        if (sr.getSecOcStateMap() != null) {
                            for (Map.Entry<ECUIdentifierCto, SecOcStateCto> e : sr.getSecOcStateMap().entrySet()) {
                                ECUIdentifierCto cid = e.getKey();
                                SecOcStateCto st = e.getValue();
                                if (st == null) continue;
                                Map<String, Object> sm = new LinkedHashMap<>();
                                sm.put("diag_addr", cid != null && cid.getDiagAddress() != null
                                    ? normalizeEcuHex(cid.getDiagAddress().getOffsetAsHex()) : null);
                                sm.put("base_variant", cid != null ? cid.getBaseVariant() : null);
                                sm.put("secoc_status", enumName(st.getSecOcStatus()));
                                sm.put("lcs_one_status", enumName(st.getLcsOneCurrentStatus()));
                                sm.put("keypack_status_hex", bytesToHex(st.getKeypackStatus()));
                                sm.put("keypack_creation_time_hex", bytesToHex(st.getKeypackCreationTimeStatus()));
                                sm.put("response_status_hex", bytesToHex(st.getResponseStatus()));
                                sm.put("unknown_status", enumName(st.getEcuUnknownStatus()));
                                secList.add(sm);
                            }
                        }
                        List<Map<String, Object>> secFailures = formatEcuFailures(sr.getFailures(), localizer);
                        Map<String, Object> secOut = new LinkedHashMap<>();
                        secOut.put("ecus", secList);
                        secOut.put("failures", secFailures);
                        out.put("secoc_state", secOut);
                        if (!secFailures.isEmpty()) {
                            errors.put("secoc_state_failures", secFailures.size() + " ECU failure(s)");
                        }
                    }
                }
            } catch (Throwable t) {
                errors.put("secoc_state", t.getClass().getSimpleName() + ": " + t.getMessage());
            }

            // 9. SWT/FSC Status (structured)
            try {
                SWTAction swt = prog.requestSWTStatus(conn, false);
                if (swt != null) {
                    List<Map<String, Object>> swtEntries = parseSwtAction(swt);
                    Map<String, Object> swtOut = new LinkedHashMap<>();
                    swtOut.put("ecu_count", swt.getSWTECUs() != null ? swt.getSWTECUs().size() : 0);
                    swtOut.put("entry_count", swtEntries.size());
                    swtOut.put("entries", swtEntries);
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
            boolean anyData = hasEcuContext
                || out.containsKey("odometer")
                || out.containsKey("vcm_status")
                || vcmBackup.containsKey("vin")
                || vcmBackup.containsKey("fa")
                || vcmBackup.containsKey("istep_triple")
                || out.containsKey("msm_status")
                || hasSecocData
                || hasBatHafData
                || out.containsKey("swt_status");
            boolean svtOk = svtObj != null && !ecuIds.isEmpty();
            boolean healthOk = svtOk && anyData;
            out.put("svt_ok", svtOk);
            out.put("partial_errors", !errors.isEmpty());
            out.put("ok", healthOk);
            if (!healthOk) {
                out.put("error", !svtOk
                    ? "Live ECU health failed to read SVT from ECU or VCM (partial data only)"
                    : "All live ECU health queries failed or returned empty data");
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

    private static final Set<String> VALID_SECURE_DIAG_SECTIONS = Set.of(
        "secoc", "ipsec", "macsec", "acl", "features", "token_import", "ecu_uid", "cert_ca", "ecu_mode", "sfa"
    );

    private static Map<String, Object> handleLiveSecureDiagnostics(JsonObject req) throws Exception {
        List<String> reqSections = optStringList(req, "sections");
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
        boolean performAuth29 = optBool(req, "perform_auth_service29", optBool(req, "perform_auth29", true));
        boolean doUnlockGw = optBool(req, "unlock_gateway", false);
        // Verify explicit 17-char VIN is provided BEFORE opening any live vehicle connection for Auth29 / gateway unlock!
        String reqVin = optString(req, "vin");
        if ((performAuth29 || doUnlockGw) && (reqVin == null || reqVin.isBlank())) {
            throw new IllegalArgumentException(
                "perform_auth_service29=true / unlock_gateway=true requires explicit 17-character vin for live VIN verification "
                + "(pass vin=... or set perform_auth_service29=false for passive read-only status)"
            );
        }

        LiveConnContext ctx = openPsdzConnection(req, performAuth29 || doUnlockGw);
        Connection conn = ctx.conn;
        Map<String, Object> out = new LinkedHashMap<>();
        Map<String, String> errors = new LinkedHashMap<>();
        out.put("gateway_uri", ctx.gatewayUri);
        out.put("interface", ctx.iface);

        try {
            MessageLocalizer localizer = tryLocateLocalizer();
            Set<String> addrFilter = normalizeHexFilterSet(optStringList(req, "diag_addrs"));
            out.put("sections", new ArrayList<>(sections));

            if (performAuth29 || doUnlockGw || (reqVin != null && !reqVin.isBlank())) {
                String verifiedLiveVin = verifyLiveVinMatches(conn, reqVin, true);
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
                        secDiag.checkAndPerformAuthService29IfNeeded(conn);
                        out.put("auth_service29_checked", true);
                    } catch (Throwable t) {
                        authOk = false;
                        String msg = compactErrorMessage(t);
                        if (msg.toLowerCase(Locale.ROOT).contains("callback handler must not be null")) {
                            msg = "Auth Service 0x29 requires a registered BMW Service 0x29 client certificate callback handler (not configured in headless PSdZ worker). PSdZ: " + msg;
                        }
                        errors.put("secure_diagnostics_auth", msg);
                    }
                }
                if (doUnlockGw && authOk) {
                    try {
                        secDiag.unlockGateway(conn);
                        out.put("gateway_unlock_requested", true);
                        unlockOk = true;
                    } catch (Throwable t) {
                        unlockOk = false;
                        String msg = compactErrorMessage(t);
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
            SVT svtObj = fetchLiveSvtWithFallback(conn, null, null, errors);
            Set<ECUIdentifierCto> ecuIdCtos = new LinkedHashSet<>();
            if (svtObj != null) {
                for (ECU ecu : getSvtEcuList(svtObj)) {
                    ECUIdentifier pk = ecu.getPrimaryKey();
                    if (pk == null || pk.getDiagAddress() == null) continue;
                    String da = normalizeEcuHex(pk.getDiagAddress().getOffsetAsHex());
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
                errors.put("security_management_service", compactErrorMessage(t));
            }
            SecureEcuModesAndFeatureActivation sfaSvc = null;
            try {
                sfaSvc = ServiceLocator.locate(SecureEcuModesAndFeatureActivation.class);
            } catch (Throwable t) {
                errors.put("sfa_service", compactErrorMessage(t));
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
                                m.put("diag_addr", formatEcuCtoAddr(e.getKey()));
                                m.put("base_variant", e.getKey() != null ? e.getKey().getBaseVariant() : null);
                                m.put("secoc_status", enumName(e.getValue().getSecOcStatus()));
                                m.put("lcs_one_status", enumName(e.getValue().getLcsOneCurrentStatus()));
                                m.put("keypack_status_hex", bytesToHex(e.getValue().getKeypackStatus()));
                                list.add(m);
                            }
                        }
                        List<Map<String, Object>> stFail = formatEcuFailures(r.getResultObject().getFailures(), localizer);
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
                    errors.put("secoc_state", compactErrorMessage(t));
                }
                try {
                    GenericPsdzResult<SecOcDetailsResultCto> d = secMgmt.readSecOcDetails(conn, svtObj, ecuIdCtos);
                    if (d != null && d.getResultObject() != null) {
                        List<Map<String, Object>> dlist = new ArrayList<>();
                        if (d.getResultObject().getSecOcDetailsMap() != null) {
                            for (Map.Entry<ECUIdentifierCto, SecOcDetailsCto> e : d.getResultObject().getSecOcDetailsMap().entrySet()) {
                                SecOcDetailsCto v = e.getValue();
                                if (v == null) continue;
                                Map<String, Object> m = new LinkedHashMap<>();
                                m.put("diag_addr", formatEcuCtoAddr(e.getKey()));
                                m.put("base_variant", e.getKey() != null ? e.getKey().getBaseVariant() : null);
                                m.put("lcs_one_nvm", v.getLcsOneValueStoredInNVM());
                                m.put("lcs_one_lifecycle", v.getLcsOneValueUsedForThisLifeCycle());
                                m.put("rx_counter_path", enumName(v.getUsedCounterReceivingPath()));
                                m.put("tx_counter_path", enumName(v.getUsedCounterSendingPath()));
                                dlist.add(m);
                            }
                        }
                        List<Map<String, Object>> detFail = formatEcuFailures(d.getResultObject().getFailures(), localizer);
                        secocOut.put("details", dlist);
                        secocOut.put("details_failures", detFail);
                        if (!detFail.isEmpty()) {
                            errors.put("secoc_details_failures", detFail.size() + " ECU failure(s)");
                        }
                        if (!dlist.isEmpty()) {
                            anyData = true;
                        }
                    }
                } catch (Throwable t) {
                    errors.put("secoc_details", compactErrorMessage(t));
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
                                m.put("diag_addr", formatEcuCtoAddr(e.getKey()));
                                m.put("base_variant", e.getKey() != null ? e.getKey().getBaseVariant() : null);
                                m.put("ipsec_state", enumName(e.getValue()));
                                list.add(m);
                            }
                        }
                        List<Map<String, Object>> ipFail = formatEcuFailures(r.getResultObject().getEcuSecFailureEcus(), localizer);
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
                    errors.put("ipsec", compactErrorMessage(t));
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
                                m.put("diag_addr", formatEcuCtoAddr(e.getKey()));
                                m.put("base_variant", e.getKey() != null ? e.getKey().getBaseVariant() : null);
                                m.put("macsec_state", enumName(e.getValue()));
                                list.add(m);
                            }
                        }
                        List<Map<String, Object>> mcFail = formatEcuFailures(r.getResultObject().getEcuSecFailureEcus(), localizer);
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
                    errors.put("macsec", compactErrorMessage(t));
                }
            }

            if (sections.contains("acl") && secMgmt != null && svtObj != null && !ecuIdCtos.isEmpty()) {
                try {
                    GenericPsdzResult<AclEcuStateResultCto> r = secMgmt.readAclStateECUs(conn, ecuIdCtos, svtObj);
                    if (r != null && r.getResultObject() != null) {
                        List<Map<String, Object>> list = new ArrayList<>();
                        if (r.getResultObject().getAclSuccessEcus() != null) {
                            for (Map.Entry<ECUIdentifierCto, AclEcuStateCodeEto> e : r.getResultObject().getAclSuccessEcus().entrySet()) {
                                Map<String, Object> m = new LinkedHashMap<>();
                                m.put("diag_addr", formatEcuCtoAddr(e.getKey()));
                                m.put("base_variant", e.getKey() != null ? e.getKey().getBaseVariant() : null);
                                m.put("acl_state", enumName(e.getValue()));
                                list.add(m);
                            }
                        }
                        List<Map<String, Object>> aclFail = formatEcuFailures(r.getResultObject().getEcuSecFailureEcus(), localizer);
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
                    errors.put("acl", compactErrorMessage(t));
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
                                m.put("diag_addr", formatEcuCtoAddr(e.getKey()));
                                m.put("base_variant", e.getKey() != null ? e.getKey().getBaseVariant() : null);
                                m.put("secure_token", enumName(f.getSecureTokenFeature()));
                                m.put("cert", enumName(f.getCertFeature()));
                                m.put("csr_keylist", enumName(f.getCsrKeylistFeature()));
                                m.put("secoc", enumName(f.getSecOcFeature()));
                                m.put("ipsec", enumName(f.getIpSecFeature()));
                                m.put("macsec", enumName(f.getMacSecFeature()));
                                m.put("eap", enumName(f.getEapFeature()));
                                list.add(m);
                            }
                        }
                        List<Map<String, Object>> featFail = formatEcuFailures(r.getResultObject().getFailures(), localizer);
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
                    errors.put("features", compactErrorMessage(t));
                }
            }

            if (sections.contains("token_import") && secMgmt != null && svtObj != null && !ecuIdCtos.isEmpty()) {
                try {
                    GenericPsdzResult<SecureTokenImportStatusCto> r = secMgmt.readEcuSecureTokenImportStatus(conn, svtObj, ecuIdCtos);
                    if (r != null && r.getResultObject() != null) {
                        List<Map<String, Object>> list = new ArrayList<>();
                        if (r.getResultObject().getImportStatus() != null) {
                            for (Map.Entry<ECUIdentifierCto, ImportStatusEto> e : r.getResultObject().getImportStatus().entrySet()) {
                                Map<String, Object> m = new LinkedHashMap<>();
                                m.put("diag_addr", formatEcuCtoAddr(e.getKey()));
                                m.put("base_variant", e.getKey() != null ? e.getKey().getBaseVariant() : null);
                                m.put("import_status", enumName(e.getValue()));
                                list.add(m);
                            }
                        }
                        List<Map<String, Object>> tiFail = formatEcuFailures(r.getResultObject().getFailures(), localizer);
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
                    errors.put("token_import", compactErrorMessage(t));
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
                                m.put("diag_addr", formatEcuCtoAddr(e.getKey()));
                                m.put("base_variant", e.getKey() != null ? e.getKey().getBaseVariant() : null);
                                m.put("ecu_uid", e.getValue() != null ? e.getValue().getEcuUid() : null);
                                list.add(m);
                            }
                        }
                        List<Map<String, Object>> uidFail = formatEcuFailures(r.getResultObject().getEcuFailureResponse(), localizer);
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
                    errors.put("ecu_uid", compactErrorMessage(t));
                }
            }

            if (sections.contains("cert_ca") && secMgmt != null && svtObj != null && !ecuIdCtos.isEmpty()) {
                try {
                    GenericPsdzResult<CertCaDataResultCto> r = secMgmt.ecuCertReadCAStatus(conn, svtObj, ecuIdCtos);
                    if (r != null && r.getResultObject() != null) {
                        List<Map<String, Object>> list = new ArrayList<>();
                        if (r.getResultObject().getCertCaDataMap() != null) {
                            for (Map.Entry<ECUIdentifierCto, Set<CertCaDataCto>> e : r.getResultObject().getCertCaDataMap().entrySet()) {
                                List<Map<String, Object>> certs = new ArrayList<>();
                                if (e.getValue() != null) {
                                    for (CertCaDataCto c : e.getValue()) {
                                        if (c == null) continue;
                                        Map<String, Object> cm = new LinkedHashMap<>();
                                        cm.put("cn", c.getCACertOneCn());
                                        cm.put("fingerprint_hex", bytesToHex(c.getCACertOneFingerprint()));
                                        certs.add(cm);
                                    }
                                }
                                Map<String, Object> m = new LinkedHashMap<>();
                                m.put("diag_addr", formatEcuCtoAddr(e.getKey()));
                                m.put("base_variant", e.getKey() != null ? e.getKey().getBaseVariant() : null);
                                m.put("ca_certs", certs);
                                list.add(m);
                            }
                        }
                        List<Map<String, Object>> caFail = formatEcuFailures(r.getResultObject().getFailures(), localizer);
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
                } catch (Throwable t) {
                    errors.put("cert_ca", compactErrorMessage(t));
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
                                m.put("diag_addr", formatEcuCtoAddr(e.getKey()));
                                m.put("base_variant", e.getKey() != null ? e.getKey().getBaseVariant() : null);
                                m.put("secure_ecu_mode", enumName(e.getValue()));
                                list.add(m);
                            }
                        }
                        List<Map<String, Object>> modeFail = formatEcuFailures(r.getResultObject().getEcuFailureResponse(), localizer);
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
                    errors.put("ecu_mode", compactErrorMessage(t));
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
                                String da = fs.getDiagAddress() != null ? normalizeEcuHex(fs.getDiagAddress().getOffsetAsHex()) : null;
                                if (!addrFilter.isEmpty() && (da == null || !addrFilter.contains(da))) continue;
                                Map<String, Object> m = new LinkedHashMap<>();
                                m.put("diag_addr", da);
                                m.put("feature_id", fs.getFeatureId() != null ? fs.getFeatureId().toString() : null);
                                m.put("feature_status", enumName(fs.getFeatureStatus()));
                                m.put("validation_status", enumName(fs.getValidationStatus()));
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
                    errors.put("sfa", compactErrorMessage(t));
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

    // -------------------------------------------------------------------------
    // Wave 5 Handlers: Native FDL XML Patching (Coding 1 & 2/3), OdxDataAccess,
    // Idr (Individual Data Backup/Restore TAL), Kds, ProgrammingTokenManagement
    // -------------------------------------------------------------------------

    private static final class FdlFunctionRef {
        final Element datagroupEl; // null for Coding 2/3 <data><function>
        final String groupKey;     // DID hex (Coding 1) or groupId (Coding 2/3)
        final String groupName;
        final Element fnEl;
        final int fnIndex;         // 0-based index within its datagroup / group
        final boolean isCoding23;

        FdlFunctionRef(Element dgEl, String groupKey, String groupName, Element fnEl, int fnIndex, boolean isCoding23) {
            this.datagroupEl = dgEl;
            this.groupKey = groupKey;
            this.groupName = groupName;
            this.fnEl = fnEl;
            this.fnIndex = fnIndex;
            this.isCoding23 = isCoding23;
        }
    }

    private static boolean hasChildElements(Element el) {
        if (el == null) return false;
        NodeList kids = el.getChildNodes();
        for (int i = 0; i < kids.getLength(); i++) {
            if (kids.item(i).getNodeType() == Node.ELEMENT_NODE) return true;
        }
        return false;
    }

    private static String extractCondOrInterpHex(Element parent, boolean isCoding23) {
        return extractCondOrInterpHex(parent, isCoding23, 2);
    }

    private static String extractCondOrInterpHex(Element parent, boolean isCoding23, int unitHexWidth) {
        if (parent == null) return null;
        String uv = extractUnitValsHex(firstChildElement(parent, "values"), unitHexWidth);
        if (uv != null && !uv.isBlank()) return uv;
        String directVal = childText(parent, "value");
        if (directVal != null && !directVal.isBlank()) {
            String clean = directVal.trim().replace("0x", "").replace("0X", "").replaceAll("\\s+", "").toUpperCase(Locale.ROOT);
            if (!clean.isEmpty()) return ((clean.length() & 1) != 0) ? ("0" + clean) : clean;
        }
        // Coding 2/3 <defVal> is xsd:hexBinary direct text (e.g. <defVal>23</defVal>) with no child elements
        if (isCoding23 && !hasChildElements(parent)) {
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

    /**
     * Strict hex-first parser for Coding 2/3 {@code <mask>} values in caf_V020300/caf_V030400 ({@code xsd:hexBinary}).
     */
    private static BigInteger parseCoding23MaskStrict(String maskStr) {
        return parseMaskHexStrict(maskStr);
    }

    /**
     * Strict fail-closed validation of a Coding 2/3 FDL value against {@code <storageInfo>} (byte span + unshifted 1-byte mask)
     * and {@code ncdDataType} ({@code uint/sint8..64}, {@code float}, {@code double}, {@code boolean}).
     * Matches PSdZ {@code CodingFunctionEvaluatorFdl} &amp; {@code caf_V020300/caf_V030400.xsd}:
     * Coding 2/3 {@code <mask>} is 1 byte (applied per byte WITHOUT bit-shifting; only {@code boolean} maps 01 -> FF).
     */
    private static void validateCoding23ValueAgainstStorage(Element fnEl, String cleanHex) {
        byte[] vb = hexToBytes(cleanHex);
        String dt = fnEl.getAttribute("ncdDataType");
        String dtClean = dt != null ? dt.trim().toLowerCase(Locale.ROOT) : "";
        Integer elemNeed = null;
        if (!dtClean.isEmpty()) {
            java.util.regex.Matcher dm = java.util.regex.Pattern.compile("^[us]?int(8|16|32|64)$").matcher(dtClean);
            if (dm.matches()) {
                elemNeed = Integer.parseInt(dm.group(1)) / 8;
            } else if ("float".equals(dtClean)) {
                elemNeed = 4;
            } else if ("double".equals(dtClean)) {
                elemNeed = 8;
            } else if ("boolean".equals(dtClean)) {
                elemNeed = 1;
            }
        }
        Element si = firstChildElement(fnEl, "storageInfo");
        if (si == null) {
            if (elemNeed != null && vb.length != elemNeed) {
                throw new IllegalArgumentException(
                    "Coding 2/3 value for ncdDataType=" + dt + " requires exactly " + elemNeed + " byte(s), got " + vb.length + " (hex=" + cleanHex + ")"
                );
            }
            return;
        }
        int start = parseIntSafe(childText(si, "start"), -1);
        int end = parseIntSafe(childText(si, "end"), start);
        if (start < 0 || end < start) {
            if (elemNeed != null && vb.length != elemNeed) {
                throw new IllegalArgumentException(
                    "Coding 2/3 value for ncdDataType=" + dt + " requires exactly " + elemNeed + " byte(s), got " + vb.length + " (hex=" + cleanHex + ")"
                );
            }
            return;
        }
        int spanBytes = end - start + 1;
        if (vb.length != spanBytes) {
            throw new IllegalArgumentException(
                "Coding 2/3 value requires exactly " + spanBytes + " byte(s) for storage span [" + start + ".." + end + "]"
                    + (!dtClean.isEmpty() ? " (ncdDataType=" + dt + ")" : "")
                    + ", got " + vb.length + " (hex=" + cleanHex + ")"
            );
        }
        // Coding 2/3 multi-element array functions declare scalar ncdDataType (e.g. uint16) with spanBytes = N * elemNeed
        if (elemNeed != null && spanBytes % elemNeed != 0) {
            throw new IllegalArgumentException(
                "Coding 2/3 storage span (" + spanBytes + " bytes) is not a multiple of ncdDataType=" + dt + " (" + elemNeed + " bytes)"
            );
        }
        String maskRaw = childText(si, "mask");
        if (maskRaw == null || maskRaw.isBlank()) return;
        BigInteger maskBig = parseCoding23MaskStrict(maskRaw);
        if (maskBig.bitLength() <= 8) {
            int m = maskBig.intValue() & 0xFF;
            if (m == 0xFF) {
                // Full-byte mask (standard for every multi-byte uint16/32/64, sint*, float, double, byte_t in caf2/caf3)
                return;
            }
            // PSdZ CodingFunctionEvaluatorFdl only expands exact single-byte "01" -> "FF" for boolean;
            // multi-element boolean arrays must validate every byte against mask m!
            if ("boolean".equals(dtClean) && vb.length == 1) {
                int b0 = vb[0] & 0xFF;
                if (b0 != 0x00 && b0 != 0x01 && (b0 & ~m) != 0) {
                    throw new IllegalArgumentException(
                        String.format("Coding 2/3 boolean value 0x%02X is invalid for mask 0x%02X", b0, m)
                    );
                }
                return;
            }
            // Non-boolean sub-byte mask: PSdZ applies (byteVal & mask) directly WITHOUT shifting!
            for (byte b : vb) {
                int bv = b & 0xFF;
                if ((bv & ~m) != 0) {
                    throw new IllegalArgumentException(
                        String.format("Coding 2/3 value byte 0x%02X sets bits outside mask 0x%02X (would be masked/corrupted)", bv, m)
                    );
                }
            }
            return;
        }
        if (maskBig.bitLength() > spanBytes * 8) {
            throw new IllegalArgumentException("Coding 2/3 <storageInfo> mask wider than storage span; refusing to patch");
        }
        BigInteger v = new BigInteger(1, vb);
        if (v.andNot(maskBig).signum() != 0) {
            throw new IllegalArgumentException(
                "Coding 2/3 value 0x" + cleanHex + " sets bits outside mask 0x" + maskBig.toString(16).toUpperCase(Locale.ROOT)
            );
        }
    }

    private static String validateFdlValueAgainstStorage(Element fnEl, Element interpEl, String resolvedHex, boolean isWordLayout, boolean isCoding23) {
        String cleanHex = resolvedHex.trim().replaceFirst("(?i)^0x", "").replaceAll("\\s+", "").toUpperCase(Locale.ROOT);
        if (cleanHex.isEmpty() || !cleanHex.matches("^[0-9A-F]+$")) {
            throw new IllegalArgumentException("Invalid hex value for FDL patch: " + resolvedHex);
        }
        if ((cleanHex.length() & 1) != 0) {
            cleanHex = "0" + cleanHex;
        }
        if (isCoding23) {
            // Coding 2/3 <value> is xsd:hexBinary; validate length against <defVal> or <condParam> if present
            Element defEl = firstChildElement(fnEl, "defVal");
            String defHex = extractCondOrInterpHex(defEl, true);
            if (defHex != null && !defHex.isBlank() && defHex.length() != cleanHex.length()) {
                throw new IllegalArgumentException(
                    "Coding 2/3 value length mismatch: expected " + (defHex.length() / 2) + " bytes, got " + (cleanHex.length() / 2) + " bytes (hex=" + cleanHex + ")"
                );
            }
            validateCoding23ValueAgainstStorage(fnEl, cleanHex);
            return cleanHex;
        }

        // Coding 1: strictly validate against <storageInfo> start/end/mask so NcdOperations.writeMaskedValueArrayToNcd
        // (which ORs (val << shift) without masking by mask!) can NEVER corrupt adjacent bit-masked functions!
        Element si = firstChildElement(fnEl, "storageInfo");
        if (si == null) return cleanHex;
        int start = parseIntSafe(childText(si, "start"), -1);
        int end = parseIntSafe(childText(si, "end"), start);
        String maskStr = childText(si, "mask");
        if (start < 0 || end < start) return cleanHex;

        int unitBytes = isWordLayout ? 2 : 1;
        int fullUnitMask = isWordLayout ? 0xFFFF : 0xFF;
        int spanUnits = end - start + 1;
        int spanBytes = spanUnits * unitBytes;

        // Strict fail-closed mask parsing: distinguish omitted <mask> (= fullUnitMask) from explicit malformed/zero <mask>
        BigInteger explicitMaskBig = (maskStr != null && !maskStr.isBlank()) ? parseMaskBigIntStrict(maskStr) : null;
        int mask = (explicitMaskBig != null) ? explicitMaskBig.intValue() : fullUnitMask;
        boolean explicitMulti = explicitMaskBig != null && isExplicitMultiByteMask(maskStr, mask, unitBytes);

        if (spanUnits == 1) {
            if (explicitMaskBig != null && explicitMaskBig.bitLength() > unitBytes * 8) {
                throw new IllegalArgumentException("Single-unit bitmask '" + maskStr + "' exceeds " + (unitBytes * 8) + "-bit unit width");
            }
            int m = (explicitMaskBig != null) ? (explicitMaskBig.intValue() & fullUnitMask) : fullUnitMask;
            if (m == 0) {
                throw new IllegalArgumentException("Zero bitmask in <storageInfo> cannot be patched");
            }
            int shift = Integer.numberOfTrailingZeros(m);
            int maxVal = m >>> shift;
            if ((maxVal & (maxVal + 1)) != 0) {
                throw new IllegalArgumentException(
                    String.format("Non-contiguous bitmask 0x%X in <storageInfo> cannot be safely patched", m)
                );
            }
            BigInteger vBig = new BigInteger(cleanHex, 16);
            if (vBig.signum() < 0 || vBig.compareTo(BigInteger.valueOf(maxVal)) > 0) {
                throw new IllegalArgumentException(
                    String.format("FDL value 0x%s exceeds max allowed 0x%X for bitmask 0x%X (would corrupt adjacent bits)", cleanHex, maxVal, m)
                );
            }
            byte[] valBytes = hexToBytes(cleanHex);
            if (valBytes.length > unitBytes) {
                throw new IllegalArgumentException(
                    "FDL single-unit value requires at most " + unitBytes + " byte(s), got " + valBytes.length + " bytes"
                );
            }
            // PSdZ CafParser.parseValues -> FunctionInternal.getMapValuesAsArray truncates every <unitVal> to 8 bits
            // via ByteUtil.extractByte(0, ...); fail closed on non-zero upper byte in Coding 1 WORDLSB/WORDMSB!
            if (isWordLayout && (vBig.intValue() & 0xFF00) != 0) {
                throw new IllegalArgumentException(
                    String.format("Coding 1 WORDLSB/WORDMSB FDL value 0x%s has non-zero upper byte (PSdZ CafParser truncates <unitVal> to 8 bits)", cleanHex)
                );
            }
            return cleanHex;
        }

        // Multi-unit span
        byte[] valBytes = hexToBytes(cleanHex);
        if (explicitMaskBig == null || (!explicitMulti && explicitMaskBig.equals(BigInteger.valueOf(fullUnitMask)))) {
            if (valBytes.length != spanBytes) {
                throw new IllegalArgumentException(
                    "FDL multi-unit value requires exact " + spanBytes + " bytes, got " + valBytes.length + " bytes (hex=" + cleanHex + ")"
                );
            }
            if (isWordLayout) {
                for (int i = 0; i < valBytes.length; i += 2) {
                    if (valBytes[i] != 0) {
                        throw new IllegalArgumentException(
                            String.format("Coding 1 WORDLSB/WORDMSB FDL word[%d] 0x%02X%02X has non-zero upper byte (PSdZ CafParser truncates <unitVal> to 8 bits)",
                                i / 2, valBytes[i] & 0xFF, valBytes[i + 1] & 0xFF)
                        );
                    }
                }
            }
            return cleanHex;
        } else if (explicitMulti) {
            if (explicitMaskBig.bitLength() > spanBytes * 8) {
                throw new IllegalArgumentException(
                    "FDL multi-unit bitmask width (" + explicitMaskBig.bitLength() + " bits) exceeds storage span (" + (spanBytes * 8) + " bits)"
                );
            }
            if (valBytes.length > spanBytes) {
                throw new IllegalArgumentException(
                    "FDL multi-unit masked value exceeds storage span (" + spanBytes + " bytes), got " + valBytes.length + " bytes (hex=" + cleanHex + ")"
                );
            }
            int shift = explicitMaskBig.getLowestSetBit();
            BigInteger maxVal = explicitMaskBig.shiftRight(shift);
            if (!maxVal.and(maxVal.add(BigInteger.ONE)).equals(BigInteger.ZERO)) {
                throw new IllegalArgumentException("Non-contiguous multi-byte bitmask in <storageInfo>");
            }
            BigInteger vBig = new BigInteger(cleanHex, 16);
            if (vBig.signum() < 0 || vBig.compareTo(maxVal) > 0) {
                throw new IllegalArgumentException(
                    "FDL value 0x" + cleanHex + " exceeds max value 0x" + maxVal.toString(16).toUpperCase(Locale.ROOT)
                );
            }
            // PSdZ NcdOperations.writeMaskedValueArrayToNcd (UnitSize.ARRAY) requires exact spanUnits <unitVal>
            // elements and writes them directly without bit-shifting. Perform big-endian RMW against existing
            // <unitVal> bytes so all spanUnits elements are emitted cleanly and isWordLayout checks even pairs.
            byte[] curBytes = new byte[spanBytes];
            if (interpEl != null) {
                String curHex = extractCondOrInterpHex(interpEl, false, unitBytes * 2);
                if (curHex != null && !curHex.isBlank()) {
                    byte[] parsedCur = hexToBytes(curHex);
                    int copyLen = Math.min(parsedCur.length, spanBytes);
                    System.arraycopy(parsedCur, parsedCur.length - copyLen, curBytes, spanBytes - copyLen, copyLen);
                }
            }
            BigInteger curBig = new BigInteger(1, curBytes);
            BigInteger merged = curBig.andNot(explicitMaskBig).or(vBig.shiftLeft(shift).and(explicitMaskBig));
            byte[] rawMerged = merged.toByteArray();
            byte[] outBytes = new byte[spanBytes];
            int srcOff = (rawMerged.length > 0 && rawMerged[0] == 0) ? 1 : 0;
            int srcLen = rawMerged.length - srcOff;
            if (srcLen > spanBytes) {
                throw new IllegalArgumentException("Merged multi-unit FDL value exceeds storage span (" + spanBytes + " bytes)");
            }
            System.arraycopy(rawMerged, srcOff, outBytes, spanBytes - srcLen, srcLen);
            if (isWordLayout) {
                for (int i = 0; i < outBytes.length; i += 2) {
                    if (outBytes[i] != 0) {
                        throw new IllegalArgumentException(
                            String.format("Coding 1 WORDLSB/WORDMSB FDL word[%d] 0x%02X%02X has non-zero upper byte (PSdZ CafParser truncates <unitVal> to 8 bits)",
                                i / 2, outBytes[i] & 0xFF, outBytes[i + 1] & 0xFF)
                        );
                    }
                }
            }
            return bytesToHex(outBytes);
        } else {
            int m = explicitMaskBig.intValue() & fullUnitMask;
            if (m == 0) {
                throw new IllegalArgumentException("Zero per-unit bitmask in <storageInfo>");
            }
            int shift = Integer.numberOfTrailingZeros(m);
            int maxUnitVal = m >>> shift;
            if ((maxUnitVal & (maxUnitVal + 1)) != 0) {
                throw new IllegalArgumentException(String.format("Non-contiguous bitmask 0x%X in <storageInfo>", m));
            }
            if (valBytes.length != spanBytes) {
                throw new IllegalArgumentException(
                    "FDL multi-unit masked value requires exact " + spanBytes + " bytes, got " + valBytes.length + " bytes"
                );
            }
            if (isWordLayout) {
                for (int i = 0; i < valBytes.length; i += 2) {
                    int wv = ((valBytes[i] & 0xFF) << 8) | (valBytes[i + 1] & 0xFF);
                    if (wv > maxUnitVal) {
                        throw new IllegalArgumentException(
                            String.format("Word value 0x%04X exceeds max 0x%04X for mask 0x%04X", wv, maxUnitVal, m)
                        );
                    }
                    if ((wv & 0xFF00) != 0) {
                        throw new IllegalArgumentException(
                            String.format("Coding 1 WORDLSB/WORDMSB FDL word[%d] 0x%04X has non-zero upper byte (PSdZ CafParser truncates <unitVal> to 8 bits)", i / 2, wv)
                        );
                    }
                }
            } else {
                for (byte b : valBytes) {
                    if ((b & 0xFF) > maxUnitVal) {
                        throw new IllegalArgumentException(
                            String.format("Byte value 0x%02X exceeds max 0x%02X for mask 0x%02X", b & 0xFF, maxUnitVal, m)
                        );
                    }
                }
            }
            return cleanHex;
        }
    }

    private static Map<String, Object> handlePatchFdl(JsonObject req) throws Exception {
        String cafTarget = reqString(req, "caf");
        SGBMID sgbmId = resolveSgbmId(cafTarget);
        if (!req.has("patches") || !req.get("patches").isJsonArray()) {
            throw new IllegalArgumentException("Missing required parameter: patches (JSON array)");
        }
        JsonArray patchesArr = req.getAsJsonArray("patches");
        List<String> warnings = new ArrayList<>();

        // 1. Load base NCD (ncd_file, fa_file, or blocks_spec)
        NCD baseNcd;
        FA faForGen = null;
        FP fpForGen = null;
        String ncdFile = optString(req, "ncd_file");
        String faFile = optString(req, "fa_file");
        String blocksSpec = optString(req, "blocks_spec");
        if (ncdFile != null && !ncdFile.isBlank()) {
            baseNcd = loadNcdFromFile(ncdFile);
            verifyNcdMatchesCafSgbmId(baseNcd, sgbmId, "patch_fdl");
            if (faFile != null && !faFile.isBlank()) {
                faForGen = loadFaFromXml(readXmlFileSafely(faFile));
                applyFaMutations(faForGen, req);
                fpForGen = generateFpSafe(faForGen);
            }
        } else if (faFile != null && !faFile.isBlank()) {
            String faXmlTmp = readXmlFileSafely(faFile);
            faForGen = loadFaFromXml(faXmlTmp);
            applyFaMutations(faForGen, req);
            fpForGen = generateFpSafe(faForGen);
            NCD[] ncds = generateNoVehicleNcdSafe(new SGBMID[]{sgbmId}, faForGen, fpForGen);
            if (ncds == null || ncds.length == 0 || ncds[0] == null) {
                throw new IllegalStateException("PSdZ generateNoVehicleNCD returned empty result for " + sgbmId);
            }
            baseNcd = ncds[0];
            String explicitVinGen = optString(req, "vin");
            String rawVinGen = (explicitVinGen != null && !explicitVinGen.isBlank()) ? explicitVinGen : extractRawHeaderVin(faXmlTmp);
            restoreAuthenticCoding1CpsIfZero(baseNcd, rawVinGen, explicitVinGen != null && !explicitVinGen.isBlank());
        } else if (blocksSpec != null && !blocksSpec.isBlank()) {
            Document cafDocTmp = loadCafDoc(cafTarget);
            baseNcd = buildNcdFromBlocks(sgbmId, cafDocTmp, parseBlocksSpec(blocksSpec));
        } else {
            throw new IllegalArgumentException("Missing required parameter: ncd_file or fa_file");
        }

        boolean isAdv = isAdvancedCodingNcd(baseNcd);
        String cafGenForFdl = detectCodingGenerationForCaf(cafTarget);
        String codingGen = detectNcdCodingGeneration(baseNcd, cafGenForFdl);
        if (isAdv && "coding1".equals(cafGenForFdl)) {
            throw new IllegalStateException("Base NCD is advanced (Coding 2/3) but CAF " + sgbmId + " is a Coding 1 CAF; NCD/CAF mismatch");
        }
        if (!isAdv && ("coding2".equals(cafGenForFdl) || "coding3".equals(cafGenForFdl))) {
            throw new IllegalStateException("Base NCD is Coding 1 but CAF " + sgbmId + " is a " + cafGenForFdl + " CAF; NCD/CAF mismatch");
        }

        // 2. Generate live PSdZ FDL & parse its official XML DOM (supports Coding 1 AND Coding 2/3!)
        FDL fdl = logic.generateFDL(baseNcd, sgbmId);
        if (fdl == null) {
            throw new IllegalStateException("PSdZ logic.generateFDL returned null for " + sgbmId);
        }
        String fdlXml = fdl.getAsXML();
        if (fdlXml == null || fdlXml.isBlank()) {
            throw new IllegalStateException("PSdZ FDL.getAsXML() returned empty XML for " + sgbmId);
        }

        Document doc = parseXmlSafely(stripBom(fdlXml));
        String nsUri = doc.getDocumentElement() != null ? doc.getDocumentElement().getNamespaceURI() : null;

        boolean isWordLayout = false;
        NodeList sweHeaders = doc.getElementsByTagName("*");
        Map<String, String> coding23GroupNames = new LinkedHashMap<>();
        List<FdlFunctionRef> allFunctions = new ArrayList<>();
        Map<String, Integer> groupCounters = new HashMap<>();

        for (int i = 0; i < sweHeaders.getLength(); i++) {
            if (sweHeaders.item(i).getNodeType() != Node.ELEMENT_NODE) continue;
            Element el = (Element) sweHeaders.item(i);
            String ln = localName(el);
            if ("sweHeader".equalsIgnoreCase(ln)) {
                String ml = el.getAttribute("memoryLayout");
                if (isWordMemoryLayout(ml)) isWordLayout = true;
            } else if ("group".equalsIgnoreCase(ln)) {
                String gid = el.getAttribute("id");
                String gname = el.getAttribute("name");
                if (gname == null || gname.isBlank()) {
                    gname = el.getTextContent();
                }
                if (gid != null && !gid.isBlank()) {
                    coding23GroupNames.put(gid.trim(), (gname != null && !gname.isBlank()) ? gname.trim() : gid.trim());
                }
            }
        }

        // Collect Coding 1 (<datagroup><function>) AND Coding 2/3 (<data><function>) functions
        NodeList allNodes = doc.getElementsByTagName("*");
        for (int i = 0; i < allNodes.getLength(); i++) {
            if (allNodes.item(i).getNodeType() != Node.ELEMENT_NODE) continue;
            Element el = (Element) allNodes.item(i);
            String ln = localName(el);
            if ("datagroup".equalsIgnoreCase(ln)) {
                String dgId = el.getAttribute("address");
                if (dgId == null || dgId.isBlank()) dgId = el.getAttribute("id");
                if (dgId == null || dgId.isBlank()) dgId = el.getAttribute("did");
                String dgDidHex = (dgId != null && !dgId.isBlank()) ? normalizeDidHex(dgId) : null;
                String dgName = el.getAttribute("name");
                int fnIdx = 0;
                NodeList kids = el.getChildNodes();
                for (int k = 0; k < kids.getLength(); k++) {
                    if (kids.item(k).getNodeType() != Node.ELEMENT_NODE) continue;
                    Element child = (Element) kids.item(k);
                    if (!"function".equalsIgnoreCase(localName(child))) continue;
                    boolean fnUsesCoding23 = isAdv || (firstChildElement(child, "storageInfo") == null
                        && (firstChildElement(firstChildElement(child, "interpretation"), "value") != null
                            || firstChildElement(firstChildElement(child, "defVal"), "value") != null));
                    allFunctions.add(new FdlFunctionRef(el, dgDidHex, dgName, child, fnIdx, fnUsesCoding23));
                    fnIdx++;
                }
            } else if ("function".equalsIgnoreCase(ln)) {
                Node parentNode = el.getParentNode();
                String parentLocal = (parentNode instanceof Element) ? localName((Element) parentNode) : "";
                if ("datagroup".equalsIgnoreCase(parentLocal)) continue; // already collected above
                String gid = el.getAttribute("groupId");
                if (gid == null || gid.isBlank()) gid = el.getAttribute("id");
                String gKey = (gid != null && !gid.isBlank()) ? gid.trim() : "DATA";
                String gName = coding23GroupNames.getOrDefault(gKey, gKey);
                int idx = groupCounters.getOrDefault(gKey, 0);
                groupCounters.put(gKey, idx + 1);
                allFunctions.add(new FdlFunctionRef(null, gKey, gName, el, idx, true));
            }
        }

        // Build Coding 1 block protection map (read-only, signature, TLID) matching handlePatchNcd
        Map<String, NCD.Coding1NcdEntry> fdlEntryByDid = new LinkedHashMap<>();
        if (!isAdv && baseNcd.getUserDataCoding1() != null) {
            for (NCD.Coding1NcdEntry e : baseNcd.getUserDataCoding1()) {
                if (e != null) {
                    fdlEntryByDid.put(String.format("0x%04X", e.getBlockAddress()), e);
                }
            }
        }
        Document cafDocForFdl = null;
        int fdlSignAddr = baseNcd.getSignatureBlockAddress();
        int fdlTlidAddr = baseNcd.getTlidBlockAddress();
        if (!isAdv) {
            try {
                cafDocForFdl = loadCafDoc(cafTarget);
                int cafSign = extractCafSignBlockAddress(cafDocForFdl);
                int cafTlid = extractCafTlidBlockAddress(cafDocForFdl);
                // CAF metadata is authoritative even when 0 (a Coding 1 CAF with no SYSTEM SIGNATURE/TL_ID block;
                // file-loaded unsigned NCDs otherwise have signatureBlockAddress == lastS2BlockAddr!)
                fdlSignAddr = cafSign;
                fdlTlidAddr = cafTlid;
            } catch (Throwable ignored) {
            }
        }
        int fdlUnitHexWidth = isWordLayout ? 4 : 2;

        List<Map<String, Object>> appliedPatches = new ArrayList<>();
        boolean touchedAsilFunction = false;
        for (int pIdx = 0; pIdx < patchesArr.size(); pIdx++) {
            if (!patchesArr.get(pIdx).isJsonObject()) {
                throw new IllegalArgumentException("patches[" + pIdx + "] must be a JSON object");
            }
            JsonObject po = patchesArr.get(pIdx).getAsJsonObject();
            String wantDid = optString(po, "did_hex");
            if (wantDid == null || wantDid.isBlank()) wantDid = optString(po, "group_id");
            if (wantDid == null || wantDid.isBlank()) wantDid = optString(po, "group");
            if (wantDid == null || wantDid.isBlank()) wantDid = optString(po, "did");
            String normDid = (wantDid != null && !wantDid.isBlank()) ? normalizeDidHex(wantDid) : null;
            String wantGroupRaw = (wantDid != null && !wantDid.isBlank()) ? wantDid.trim() : null;
            String wantNameRaw = optString(po, "function_name");
            if (wantNameRaw == null || wantNameRaw.isBlank()) wantNameRaw = optString(po, "name");
            String wantName = (wantNameRaw != null && !wantNameRaw.isBlank()) ? wantNameRaw.trim() : null;
            if (".".equals(wantName)) {
                throw new IllegalArgumentException(
                    "FDL patch[" + pIdx + "] cannot match trimmed placeholder function_name='.'; use did_hex + function_index or start instead."
                );
            }
            Integer wantIndex = optInt(po, "function_index");
            if (wantIndex == null) wantIndex = optInt(po, "index");
            Integer wantStart = optInt(po, "start");
            Integer wantEnd = optInt(po, "end");
            JsonElement fdlMaskEl = po.get("mask");
            if (fdlMaskEl != null && fdlMaskEl.isJsonPrimitive() && fdlMaskEl.getAsJsonPrimitive().isString()
                && fdlMaskEl.getAsString().trim().isEmpty()) {
                fdlMaskEl = null;
            }
            boolean fdlMaskFromHexField = false;
            if (fdlMaskEl == null || fdlMaskEl.isJsonNull()) {
                fdlMaskEl = po.get("mask_bin");
                if (fdlMaskEl != null && fdlMaskEl.isJsonPrimitive() && fdlMaskEl.getAsJsonPrimitive().isString()
                    && fdlMaskEl.getAsString().trim().isEmpty()) {
                    fdlMaskEl = null;
                }
            }
            if (fdlMaskEl == null || fdlMaskEl.isJsonNull()) {
                fdlMaskEl = po.get("mask_hex");
                if (fdlMaskEl != null && fdlMaskEl.isJsonPrimitive() && fdlMaskEl.getAsJsonPrimitive().isString()
                    && fdlMaskEl.getAsString().trim().isEmpty()) {
                    fdlMaskEl = null;
                }
                fdlMaskFromHexField = (fdlMaskEl != null && !fdlMaskEl.isJsonNull());
            }
            BigInteger wantMask = parseMaskSpecBigInt(fdlMaskEl, fdlMaskFromHexField);
            boolean hasExplicitFdlCoords = (wantGroupRaw != null && wantStart != null);
            boolean allowTrimmedCoordFallback = optBool(po, "allow_trimmed_coord_fallback", hasExplicitFdlCoords);
            String wantFnId = optString(po, "function_id");
            if (wantFnId == null || wantFnId.isBlank()) wantFnId = optString(po, "id");
            if (wantFnId != null && wantFnId.isBlank()) wantFnId = null;

            if (wantName == null && wantIndex == null && wantStart == null && wantFnId == null) {
                throw new IllegalArgumentException(
                    "FDL patch[" + pIdx + "] requires at least one selector: function_name, function_index, start, or function_id"
                );
            }
            String wantOpt = optString(po, "option_name");
            String wantHex = optString(po, "value_hex");
            if ((wantOpt == null || wantOpt.isBlank()) && (wantHex == null || wantHex.isBlank())) {
                throw new IllegalArgumentException("FDL patch[" + pIdx + "] requires option_name or value_hex");
            }
            if (wantOpt != null && ".".equals(wantOpt.trim())) {
                throw new IllegalArgumentException("FDL patch[" + pIdx + "] cannot use trimmed placeholder option_name='.'; pass value_hex instead.");
            }

            BigInteger defaultUnitMask = BigInteger.valueOf(isWordLayout ? 0xFFFFL : 0xFFL);
            FdlFunctionRef matchedRef = null;
            int matchCount = 0;

            for (FdlFunctionRef ref : allFunctions) {
                if (wantGroupRaw != null) {
                    boolean grpMatch = (ref.groupKey != null && (ref.groupKey.equalsIgnoreCase(normDid) || ref.groupKey.equalsIgnoreCase(wantGroupRaw)))
                        || (ref.groupName != null && ref.groupName.equalsIgnoreCase(wantGroupRaw));
                    if (!grpMatch) continue;
                }
                if (wantName != null) {
                    String fnNameAttr = ref.fnEl.getAttribute("name");
                    boolean fnTrimmed = (fnNameAttr == null || fnNameAttr.isBlank() || ".".equals(fnNameAttr.trim()));
                    if (!fnTrimmed) {
                        if (!fnNameAttr.trim().equalsIgnoreCase(wantName)) continue;
                    } else if (!(allowTrimmedCoordFallback && wantGroupRaw != null && wantStart != null)) {
                        continue;
                    }
                }
                if (wantFnId != null) {
                    String idAttr = ref.fnEl.getAttribute("id");
                    if (idAttr == null || !idAttr.trim().equalsIgnoreCase(wantFnId.trim())) continue;
                }
                if (wantIndex != null && ref.fnIndex != wantIndex) {
                    continue;
                }
                if (wantStart != null || wantEnd != null || wantMask != null) {
                    Element si = firstChildElement(ref.fnEl, "storageInfo");
                    if (si == null) continue;
                    if (wantStart != null) {
                        int st = parseIntSafe(childText(si, "start"), -1);
                        if (st != wantStart) continue;
                    }
                    if (wantEnd != null) {
                        int en = parseIntSafe(childText(si, "end"), parseIntSafe(childText(si, "start"), -1));
                        if (en != wantEnd) continue;
                    }
                    if (wantMask != null) {
                        String ms = childText(si, "mask");
                        BigInteger fmk;
                        try {
                            fmk = (ms != null && !ms.isBlank())
                                ? (ref.isCoding23 ? parseCoding23MaskStrict(ms) : parseMaskBigIntStrict(ms))
                                : defaultUnitMask;
                        } catch (IllegalArgumentException ignored) {
                            fmk = null;
                        }
                        if (fmk == null || !fmk.equals(wantMask)) continue;
                    }
                }
                matchCount++;
                if (matchedRef == null) matchedRef = ref;
            }

            if (matchedRef == null) {
                throw new IllegalArgumentException(
                    "FDL patch[" + pIdx + "] target function not found (did_hex=" + wantDid
                    + ", function_name=" + wantName + ", function_index=" + wantIndex
                    + ", start=" + wantStart + ", end=" + wantEnd + ", mask=" + wantMask + ", function_id=" + wantFnId + ")"
                );
            }
            if (matchCount > 1) {
                throw new IllegalArgumentException(
                    "FDL patch[" + pIdx + "] ambiguously matched " + matchCount
                    + " functions; pass did_hex, function_index, start/end/mask, or function_id to uniquely select the target."
                );
            }

            Element matchedFn = matchedRef.fnEl;
            boolean fnIsCoding23 = matchedRef.isCoding23;
            // Coding 3 ASIL-relevant functions carry asilCrcRef="...": Fdl3Impl.toNCD() runs in FROM_FDL_WITHOUT_FA
            // mode (vpc=null) and skips ASIL CRC32 recalculation, leaving stale <functionCrc> bytes!
            // Auto-enable logic.generateNCD() whenever FA/FP are available; fail closed if FA/FP are absent.
            if (fnIsCoding23) {
                String asilRef = matchedFn.getAttribute("asilCrcRef");
                if (asilRef != null && !asilRef.isBlank()) {
                    touchedAsilFunction = true;
                    boolean canRecalcAsil = faForGen != null && fpForGen != null;
                    if (!canRecalcAsil && !optBool(req, "allow_stale_asil_crc", false)) {
                        throw new IllegalStateException(
                            "Refusing to patch Coding 3 ASIL-relevant function '" + matchedFn.getAttribute("name")
                            + "' (asilCrcRef=" + asilRef + ") via default Fdl3Impl.toNCD(), which cannot recalculate "
                            + "<functionCrc> without FA/FP VPC. Pass fa_file (and optionally use_generate_ncd=true)."
                        );
                    }
                }
            }
            // Enforce Coding 1 SYSTEM, read-only, signature, and TLID block protections matching handlePatchNcd
            if (!fnIsCoding23 && matchedRef.datagroupEl != null) {
                String dgCls = matchedRef.datagroupEl.getAttribute("datagroupClass");
                if ("SYSTEM".equalsIgnoreCase(dgCls != null ? dgCls.trim() : "")) {
                    throw new IllegalArgumentException("Refusing to patch protected SYSTEM datagroup " + matchedRef.groupKey + " (" + matchedRef.groupName + ")");
                }
            }
            if (!fnIsCoding23 && matchedRef.groupKey != null && matchedRef.groupKey.startsWith("0x")) {
                NCD.Coding1NcdEntry targetEntry = fdlEntryByDid.get(matchedRef.groupKey);
                if (targetEntry != null && !targetEntry.isWritable()) {
                    throw new IllegalArgumentException("Datagroup " + matchedRef.groupKey + " is marked read-only (not writable) in base NCD");
                }
                int targetBlockAddr = targetEntry != null
                    ? targetEntry.getBlockAddress()
                    : parseHexOrInt(matchedRef.groupKey, -1);
                if (targetBlockAddr > 0 && ((fdlSignAddr != 0 && targetBlockAddr == fdlSignAddr) || (fdlTlidAddr != 0 && targetBlockAddr == fdlTlidAddr))) {
                    throw new IllegalArgumentException("Refusing to patch protected signature/TLID block " + matchedRef.groupKey);
                }
            }
            Element interpEl = firstChildElement(matchedFn, "interpretation");
            if (interpEl == null) {
                interpEl = nsUri != null ? doc.createElementNS(nsUri, "interpretation") : doc.createElement("interpretation");
                // Respect XSD <xsd:sequence>: insert <interpretation> immediately after <storageInfo> (or before <defVal>/<condParam>)
                Element storageEl = firstChildElement(matchedFn, "storageInfo");
                Element defValEl = firstChildElement(matchedFn, "defVal");
                Element firstCondEl = firstChildElement(matchedFn, "condParam");
                if (storageEl != null && storageEl.getNextSibling() != null) {
                    matchedFn.insertBefore(interpEl, storageEl.getNextSibling());
                } else if (defValEl != null) {
                    matchedFn.insertBefore(interpEl, defValEl);
                } else if (firstCondEl != null) {
                    matchedFn.insertBefore(interpEl, firstCondEl);
                } else {
                    matchedFn.appendChild(interpEl);
                }
            }
            String oldHex = extractCondOrInterpHex(interpEl, fnIsCoding23, fdlUnitHexWidth);
            String oldOpt = childText(interpEl, "paramName");

            String resolvedHex = null;
            String resolvedOptName = null;
            if (wantOpt != null && !wantOpt.isBlank()) {
                Set<String> matchedOptHexes = new LinkedHashSet<>();
                NodeList fnKids = matchedFn.getChildNodes();
                for (int k = 0; k < fnKids.getLength(); k++) {
                    if (fnKids.item(k).getNodeType() != Node.ELEMENT_NODE) continue;
                    Element fk = (Element) fnKids.item(k);
                    if (!"condParam".equalsIgnoreCase(localName(fk))) continue;
                    String pn = childText(fk, "paramName");
                    if (pn != null && pn.equalsIgnoreCase(wantOpt.trim())) {
                        String candHex = extractCondOrInterpHex(fk, fnIsCoding23, fdlUnitHexWidth);
                        if (candHex != null && !candHex.isBlank()) {
                            matchedOptHexes.add(candHex.trim().toUpperCase(Locale.ROOT));
                            if (resolvedOptName == null) resolvedOptName = pn;
                        }
                    }
                }
                if (matchedOptHexes.isEmpty()) {
                    throw new IllegalArgumentException(
                        "FDL patch[" + pIdx + "] option '" + wantOpt + "' not found on function '"
                        + matchedFn.getAttribute("name") + "'"
                    );
                }
                if (matchedOptHexes.size() > 1) {
                    throw new IllegalArgumentException(
                        "FDL patch[" + pIdx + "] option '" + wantOpt + "' on function '" + matchedFn.getAttribute("name")
                        + "' is ambiguous across series rules (" + matchedOptHexes + "); pass explicit value_hex instead."
                    );
                }
                resolvedHex = matchedOptHexes.iterator().next();
            } else {
                String cleanH = wantHex.trim().replaceFirst("(?i)^0x", "").replaceAll("\\s+", "").toUpperCase(Locale.ROOT);
                if (cleanH.isEmpty() || !cleanH.matches("^[0-9A-F]+$")) {
                    throw new IllegalArgumentException("FDL patch[" + pIdx + "] invalid hex value: '" + wantHex + "'");
                }
                if ((cleanH.length() & 1) != 0) cleanH = "0" + cleanH;
                resolvedHex = cleanH;
                NodeList fnKids = matchedFn.getChildNodes();
                for (int k = 0; k < fnKids.getLength(); k++) {
                    if (fnKids.item(k).getNodeType() != Node.ELEMENT_NODE) continue;
                    Element fk = (Element) fnKids.item(k);
                    if (!"condParam".equalsIgnoreCase(localName(fk))) continue;
                    String ch = extractCondOrInterpHex(fk, fnIsCoding23, fdlUnitHexWidth);
                    if (ch != null && ch.equalsIgnoreCase(resolvedHex)) {
                        String candName = childText(fk, "paramName");
                        if (candName != null && !candName.isBlank() && !".".equals(candName.trim())) {
                            resolvedOptName = candName;
                            break;
                        }
                    }
                }
            }
            if ((resolvedHex.length() & 1) != 0) {
                resolvedHex = "0" + resolvedHex;
            }

            // CRITICAL: validate value against <storageInfo> bitmask & byte-span BEFORE mutating XML!
            resolvedHex = validateFdlValueAgainstStorage(matchedFn, interpEl, resolvedHex, isWordLayout, fnIsCoding23);

            // Always ensure <paramName> is first child of <interpretation> (XSD minOccurs=1)
            Element pnEl = firstChildElement(interpEl, "paramName");
            if (pnEl == null) {
                pnEl = nsUri != null ? doc.createElementNS(nsUri, "paramName") : doc.createElement("paramName");
                interpEl.insertBefore(pnEl, interpEl.getFirstChild());
            }
            pnEl.setTextContent((resolvedOptName != null && !resolvedOptName.isBlank()) ? resolvedOptName : "WERTE");

            if (fnIsCoding23) {
                // Coding 2/3 schema: <interpretation><paramName>...</paramName><value>HEX</value></interpretation>
                Element oldVals = firstChildElement(interpEl, "values");
                if (oldVals != null) interpEl.removeChild(oldVals);
                Element valEl = firstChildElement(interpEl, "value");
                if (valEl == null) {
                    valEl = nsUri != null ? doc.createElementNS(nsUri, "value") : doc.createElement("value");
                    interpEl.appendChild(valEl);
                }
                valEl.setTextContent(resolvedHex.toUpperCase(Locale.ROOT));
            } else {
                // Coding 1 schema: <interpretation><paramName>...</paramName><values><unitVal position="i">XX</unitVal></values></interpretation>
                Element valsEl = firstChildElement(interpEl, "values");
                if (valsEl == null) {
                    valsEl = nsUri != null ? doc.createElementNS(nsUri, "values") : doc.createElement("values");
                    interpEl.appendChild(valsEl);
                } else {
                    while (valsEl.hasChildNodes()) {
                        valsEl.removeChild(valsEl.getFirstChild());
                    }
                }
                byte[] newBytes = hexToBytes(resolvedHex);
                if (isWordLayout) {
                    // ML_WORD layout: each <unitVal> is a 16-bit word (2 bytes, big-endian %04X)
                    if ((newBytes.length & 1) != 0) {
                        byte[] padded = new byte[newBytes.length + 1];
                        System.arraycopy(newBytes, 0, padded, 1, newBytes.length);
                        newBytes = padded;
                    }
                    for (int b = 0; b < newBytes.length; b += 2) {
                        int word = ((newBytes[b] & 0xFF) << 8) | (newBytes[b + 1] & 0xFF);
                        Element uv = nsUri != null ? doc.createElementNS(nsUri, "unitVal") : doc.createElement("unitVal");
                        uv.setAttribute("position", String.valueOf(b / 2));
                        uv.setTextContent(String.format("%04X", word));
                        valsEl.appendChild(uv);
                    }
                } else {
                    for (int b = 0; b < newBytes.length; b++) {
                        Element uv = nsUri != null ? doc.createElementNS(nsUri, "unitVal") : doc.createElement("unitVal");
                        uv.setAttribute("position", String.valueOf(b));
                        uv.setTextContent(String.format("%02X", newBytes[b] & 0xFF));
                        valsEl.appendChild(uv);
                    }
                }
            }

            String afterHex = extractCondOrInterpHex(interpEl, fnIsCoding23, fdlUnitHexWidth);
            if (afterHex == null || afterHex.isBlank()) afterHex = resolvedHex;

            Element recSi = firstChildElement(matchedFn, "storageInfo");
            Integer recStart = null;
            Integer recEnd = null;
            String recMaskHex = null;
            String recMaskBin = null;
            if (recSi != null) {
                int rSt = parseIntSafe(childText(recSi, "start"), -1);
                if (rSt >= 0) {
                    recStart = rSt;
                    recEnd = parseIntSafe(childText(recSi, "end"), rSt);
                }
                String rMs = childText(recSi, "mask");
                if (rMs != null && !rMs.isBlank()) {
                    try {
                        BigInteger rBi = matchedRef.isCoding23
                            ? parseCoding23MaskStrict(rMs.trim())
                            : parseMaskBigIntStrict(rMs.trim());
                        recMaskHex = formatMaskHexBig(rBi, isWordLayout ? 4 : 2);
                        recMaskBin = formatMaskBin(rBi, isWordLayout ? 16 : 8);
                    } catch (IllegalArgumentException ignored) {
                    }
                } else if (recStart != null) {
                    recMaskHex = isWordLayout ? "0xFFFF" : "0xFF";
                    recMaskBin = isWordLayout ? "1111111111111111b" : "11111111b";
                }
            }

            Map<String, Object> rec = new LinkedHashMap<>();
            rec.put("did_hex", matchedRef.groupKey);
            rec.put("datagroup", matchedRef.groupName);
            rec.put("function_name", matchedFn.getAttribute("name"));
            rec.put("function_index", matchedRef.fnIndex);
            rec.put("coding_schema", fnIsCoding23 ? "coding23" : "coding1");
            if (recStart != null) rec.put("start", recStart);
            if (recEnd != null) rec.put("end", recEnd);
            if (recMaskHex != null) rec.put("mask_hex", recMaskHex);
            if (recMaskBin != null) rec.put("mask_bin", recMaskBin);
            rec.put("before_hex", oldHex);
            rec.put("before_option", oldOpt);
            rec.put("after_hex", afterHex);
            rec.put("after_option", resolvedOptName);
            rec.put("old_value_hex", oldHex);
            rec.put("old_option", oldOpt);
            rec.put("new_value_hex", afterHex);
            rec.put("new_option", resolvedOptName);
            appliedPatches.add(rec);
        }

        // 3. Re-parse patched FDL XML into official PSdZ FDL and regenerate NCD!
        String patchedFdlXml = documentToString(doc);
        fdl.parseXML(patchedFdlXml, sgbmId);

        NCD patchedNcd = null;
        boolean reqUseGenNcd = optBool(req, "use_generate_ncd", false) || touchedAsilFunction;
        boolean allowStaleAsil = optBool(req, "allow_stale_asil_crc", false);
        if (reqUseGenNcd && faForGen != null && fpForGen != null) {
            NCD[] genArr = logic.generateNCD(ensureNonNullVinClone(faForGen), fpForGen, new FDL[]{fdl});
            if (genArr != null && genArr.length > 0 && genArr[0] != null) {
                patchedNcd = genArr[0];
            } else {
                throw new IllegalStateException(
                    "PSdZ logic.generateNCD() returned empty result for " + sgbmId
                    + "; refusing silent fallback to fdl.toNCD() (which skips Coding 3 ASIL <functionCrc> recalculation)."
                );
            }
        }
        if (patchedNcd == null) {
            if (touchedAsilFunction && !allowStaleAsil) {
                throw new IllegalStateException(
                    "Refusing fdl.toNCD() fallback for Coding 3 ASIL-relevant function in " + sgbmId + " without logic.generateNCD()."
                );
            }
            patchedNcd = fdl.toNCD();
        }
        if (patchedNcd == null) {
            throw new IllegalStateException("PSdZ FDL.toNCD() returned null for " + sgbmId);
        }
        // Preserve baseNcd's authentic CodingProofStamp whenever toNCD() returned empty CPS OR
        // logic.generateNCD(ensureNonNullVinClone(...)) stamped placeholder all-zero CPS ("0000000") on an ECE VIN!
        if (isPlaceholderZeroCps(patchedNcd.getCodingProofStamp())
            && !isPlaceholderZeroCps(baseNcd.getCodingProofStamp())) {
            patchedNcd.setCodingProofStamp(baseNcd.getCodingProofStamp());
        }
        if (!isAdvancedCodingNcd(patchedNcd) && cafDocForFdl != null) {
            patchedNcd = alignCoding1NcdMetadataFromCaf(patchedNcd, cafDocForFdl, sgbmId);
        }

        Map<String, Object> fdlExtras = new LinkedHashMap<>();
        fdlExtras.put("coding_mode", isAdv ? "advanced_fdl" : "coding1_fdl");
        fdlExtras.put("coding_generation", codingGen);
        return finalizePatchedNcd(
            req, logic, baseNcd, patchedNcd, sgbmId, cafTarget, cafDocForFdl,
            fdlSignAddr, fdlTlidAddr,
            true, false, false,
            appliedPatches, warnings, fdlExtras
        );
    }

    private static Map<String, Object> handleOdxInspect(JsonObject req) throws Exception {
        String project = optString(req, "project");
        String vehicleInfo = optString(req, "vehicle_info");
        String series = optString(req, "series");
        String istepHint = optString(req, "istep_hint");
        if ((project == null || project.isBlank()) && (vehicleInfo == null || vehicleInfo.isBlank()) && series != null && !series.isBlank()) {
            project = mapSeriesToVerbund(series);
            if (project == null || project.isBlank()) project = series.trim().toUpperCase(Locale.ROOT);
        }
        TargetSelector ts = resolveTargetSelector(project, vehicleInfo, istepHint);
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
            out.put("vcm_diag_addr", vcmAddr != null ? normalizeEcuHex(vcmAddr.getOffsetAsHex()) : null);
            if (vcmAddr != null) anyData = true;
        } catch (Throwable t) {
            out.put("vcm_diag_addr_error", compactErrorMessage(t));
        }

        if (req.has("application_number") && !req.get("application_number").isJsonNull()) {
            String rawApp = req.get("application_number").getAsString().trim();
            int appNo = (rawApp.startsWith("0x") || rawApp.startsWith("0X"))
                ? Integer.parseInt(rawApp.substring(2), 16)
                : Integer.parseInt(rawApp);
            try {
                ProgrammingProtocol pp = odx.getProgrammingProtocolForApplicationNumber(ts, appNo);
                out.put("application_number", appNo);
                out.put("application_programming_protocol", enumName(pp));
                if (pp != null) anyData = true;
            } catch (Throwable t) {
                out.put("application_programming_protocol_error", compactErrorMessage(t));
            }
        }

        String svtFile = optString(req, "svt_file");
        if (svtFile != null && !svtFile.isBlank()) {
            SVT svt = loadSvtFromFile(svtFile);
            try {
                List<DiagAddress> hvAddrs = odx.getDiagAddressesForHighVoltageSupportEcus(ts, svt);
                List<String> hvHex = new ArrayList<>();
                if (hvAddrs != null) {
                    for (DiagAddress da : hvAddrs) {
                        if (da != null) hvHex.add(normalizeEcuHex(da.getOffsetAsHex()));
                    }
                }
                out.put("high_voltage_support_ecus", hvHex);
                anyData = true;
            } catch (Throwable t) {
                out.put("high_voltage_support_ecus_error", compactErrorMessage(t));
            }

            Map<String, Object> protoMap = new LinkedHashMap<>();
            for (ProgrammingProtocol proto : ProgrammingProtocol.values()) {
                try {
                    List<DiagAddress> addrs = odx.getDiagAddressesForProgrammingProtocol(proto, ts, svt);
                    List<String> hx = new ArrayList<>();
                    if (addrs != null) {
                        for (DiagAddress da : addrs) {
                            if (da != null) hx.add(normalizeEcuHex(da.getOffsetAsHex()));
                        }
                    }
                    protoMap.put(proto.name(), hx);
                    anyData = true;
                } catch (Throwable t) {
                    protoMap.put(proto.name() + "_error", compactErrorMessage(t));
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

    @SuppressWarnings("deprecation")
    private static Map<String, Object> handleIdrTal(JsonObject req) throws Exception {
        String mode = optString(req, "mode");
        if (mode == null || mode.isBlank()) mode = "restore_offline";
        String m = mode.trim().toLowerCase(Locale.ROOT);
        if (!"restore_offline".equals(m) && !"backup_live".equals(m) && !"restore_live".equals(m)) {
            throw new IllegalArgumentException("Unknown idr_tal mode '" + mode + "'. Valid: restore_offline, backup_live, restore_live");
        }

        String talFile = reqString(req, "tal_file");
        String backupDirStr = validateSafePath(reqString(req, "backup_dir"), true);
        validateSafePath(talFile, false);
        assertPathUnderAllowedWriteRoots(backupDirStr, true);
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

        TAL baseTal = loadTalFromFile(talFile);
        TALFilter filter = buildTalFilter(req);
        Idr idr = ServiceLocator.locate(Idr.class);

        TAL outTal;
        String liveBackupVinToManifest = null;
        if ("restore_offline".equals(m)) {
            outTal = idr.generateIDRestoreTAL(backupDir, baseTal, filter);
        } else {
            LiveConnContext ctx = openPsdzConnection(req);
            Connection conn = ctx.conn;
            try {
                String verifiedLiveVin = verifyLiveVinMatches(conn, optString(req, "vin"), true);
                if (verifiedLiveVin == null || !StandardFA.isValidVin(verifiedLiveVin) || verifiedLiveVin.matches("^(.)\\1{16}$")) {
                    throw new SecurityException("Live IDR operation '" + m + "' requires a verified valid 17-char vehicle VIN (got '" + verifiedLiveVin + "').");
                }
                // Inspect existing manifests inside backupDir safely (NOFOLLOW_LINKS + 1 MiB cap + strict VIN schema)
                File idrMan = new File(backupDir, "idr_manifest.json");
                File gMan = new File(backupDir, "golden_manifest.json");
                String boundDirVin = null;
                java.nio.file.Path backupDirReal = backupDir.toPath().toRealPath();
                for (File mf : new File[] { idrMan, gMan }) {
                    if (mf != null && mf.exists()) {
                        java.nio.file.attribute.BasicFileAttributes mattrs = java.nio.file.Files.readAttributes(
                            mf.toPath(),
                            java.nio.file.attribute.BasicFileAttributes.class,
                            java.nio.file.LinkOption.NOFOLLOW_LINKS
                        );
                        java.nio.file.Path expectedMfReal = backupDirReal.resolve(mf.getName()).normalize();
                        if (mattrs.isSymbolicLink() || mattrs.isDirectory()
                            || (mattrs.isOther() && isRedirectingReparsePoint(mf.toPath(), expectedMfReal, mattrs))) {
                            throw new SecurityException("Refusing symlink/non-regular IDR manifest file: " + mf.getName());
                        }
                        if (mattrs.size() > 1024L * 1024L) {
                            throw new SecurityException("IDR manifest file exceeds 1 MiB safety limit: " + mf.getName());
                        }
                        String txt = Files.readString(mf.toPath(), StandardCharsets.UTF_8);
                        JsonElement mel = parseJsonCompat(txt);
                        if (mel == null || !mel.isJsonObject()) {
                            throw new SecurityException("IDR manifest '" + mf.getName() + "' must be a JSON object.");
                        }
                        JsonObject mo = mel.getAsJsonObject();
                        if (mo == null || !mo.has("vin") || mo.get("vin").isJsonNull() || !mo.get("vin").isJsonPrimitive() || !mo.get("vin").getAsJsonPrimitive().isString()) {
                            throw new SecurityException("IDR manifest '" + mf.getName() + "' has missing or malformed 'vin' field.");
                        }
                        String mv = mo.get("vin").getAsString().trim().toUpperCase(Locale.ROOT);
                        if (!mv.matches("^[A-HJ-NPR-Z0-9]{17}$")) {
                            throw new SecurityException("IDR manifest '" + mf.getName() + "' contains invalid 17-char VIN '" + mv + "'.");
                        }
                        if (!mv.equals(verifiedLiveVin)) {
                            throw new SecurityException(
                                "IDR backup manifest VIN '" + mv + "' does NOT match live vehicle VIN '" + verifiedLiveVin + "' (refusing cross-VIN " + m + ")"
                            );
                        }
                        boundDirVin = mv;
                    }
                }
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
                if ("restore_live".equals(m)) {
                    if (boundDirVin == null) {
                        throw new SecurityException(
                            "IDR backup directory '" + backupDirStr + "' lacks explicit manifest (idr_manifest.json/golden_manifest.json) matching '" + verifiedLiveVin + "'"
                        );
                    }
                } else if ("backup_live".equals(m)) {
                    // Prevent cross-VIN contamination when ANY unmanifested files/subdirs already exist in backupDir!
                    if (boundDirVin == null) {
                        String[] existingEntries = backupDir.list();
                        if (existingEntries == null || existingEntries.length > 0) {
                            throw new SecurityException(
                                "Refusing backup_live into non-empty unmanifested directory '" + backupDirStr + "' (could contain files from another vehicle)."
                            );
                        }
                    }
                }
                outTal = "backup_live".equals(m)
                    ? idr.generateIDBackupTAL(conn, backupDir, baseTal, filter)
                    : idr.generateIDRestoreTAL(conn, backupDir, baseTal, filter);
                if ("backup_live".equals(m)) {
                    liveBackupVinToManifest = verifiedLiveVin;
                }
            } finally {
                try { conn.close(); } catch (Throwable ignored) {}
            }
        }

        if (outTal == null) {
            throw new IllegalStateException("PSdZ Idr returned null TAL for mode=" + m);
        }
        String xml = outTal.getAsXML();
        if (xml == null || xml.isBlank()) {
            throw new IllegalStateException("PSdZ Idr produced TAL with null/empty XML for mode=" + m);
        }
        if (liveBackupVinToManifest != null) {
            Map<String, Object> iman = new LinkedHashMap<>();
            iman.put("vin", liveBackupVinToManifest);
            iman.put("mode", "backup_live");
            iman.put("source", "EsysPsdzWorker");
            writeStringAtomically(new File(backupDir, "idr_manifest.json"), GSON.toJson(iman));
        }
        String outTalFile = optString(req, "out_tal_file");
        if (outTalFile != null && !outTalFile.isBlank()) {
            writeStringAtomically(new File(outTalFile), xml);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("mode", m);
        out.put("backup_dir", backupDir.getAbsolutePath());
        if (outTalFile != null && !outTalFile.isBlank()) out.put("out_tal_file", outTalFile);
        out.putAll(inspectTalObject(outTal));
        if (optBool(req, "include_xml", false) && xml != null) {
            out.put("tal_xml", xml);
        }
        return out;
    }

    private static Map<String, Object> handleLiveKdsCheck(JsonObject req) throws Exception {
        int rawRetries = optInt(req, "retries") != null ? optInt(req, "retries") : 1;
        int retries = Math.max(0, Math.min(rawRetries, 10));
        int rawTimeout = optInt(req, "timeout_ms") != null ? optInt(req, "timeout_ms") : 10000;
        int timeoutMs = Math.max(1000, Math.min(rawTimeout, 120000));
        boolean sp25 = optBool(req, "sp25", false);
        boolean quickCheck = optBool(req, "quick_check", true);

        KdsIdCto explicitKid = null;
        String explicitKdsId = optString(req, "kds_id");
        if (explicitKdsId != null && !explicitKdsId.isBlank()) {
            String clean = explicitKdsId.trim();
            int v = (clean.startsWith("0x") || clean.startsWith("0X"))
                ? Integer.parseInt(clean.substring(2), 16)
                : Integer.parseInt(clean);
            explicitKid = new KdsIdCto(v);
        }

        LiveConnContext ctx = openPsdzConnection(req);
        Connection conn = ctx.conn;
        Map<String, Object> out = new LinkedHashMap<>();
        Map<String, String> errors = new LinkedHashMap<>();
        out.put("read_only", true);
        out.put("gateway_uri", ctx.gatewayUri);
        out.put("interface", ctx.iface);
        try {
            String reqVin = optString(req, "vin");
            if (reqVin != null && !reqVin.isBlank()) {
                verifyLiveVinMatches(conn, reqVin, true);
            }
            Kds kds = ServiceLocator.locate(Kds.class);
            MessageLocalizer localizer = tryLocateLocalizer();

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
                        out.put("refurbish_failure", localizeMessage(localizer, fail.getCause()));
                    } else {
                        refurbishSucceeded = true;
                    }
                }
            } catch (Throwable t) {
                errors.put("get_kds_clients_for_refurbish", compactErrorMessage(t));
            }
            out.put("refurbish_clients", refurbishClients);

            if (explicitKid != null) {
                dedupIds.putIfAbsent(explicitKid.getValue(), explicitKid);
            }

            List<Map<String, Object>> quickResults = new ArrayList<>();
            if (quickCheck && !dedupIds.isEmpty()) {
                for (KdsIdCto kid : dedupIds.values()) {
                    try {
                        PerformQuickKdsCheckResultCto qr = sp25
                            ? kds.performQuickKdsCheckSP25(conn, kid, retries, timeoutMs)
                            : kds.performQuickKdsCheck(conn, kid, retries, timeoutMs);
                        if (qr == null) continue;
                        Map<String, Object> qm = new LinkedHashMap<>();
                        qm.put("kds_id", kid.getValue());
                        qm.put("kds_id_hex", kid.getAsHexString());
                        qm.put("action_status", enumName(qr.getKdsActionStatus()));
                        qm.put("action_error_code", qr.getActionErrorCode());
                        if (qr.getKdsFailureResponse() != null) {
                            qm.put("failure", localizeMessage(localizer, qr.getKdsFailureResponse().getCause()));
                        }
                        List<Map<String, Object>> sub = new ArrayList<>();
                        if (qr.getKdsQuickCheckResults() != null) {
                            for (KdsQuickCheckResultCto s : qr.getKdsQuickCheckResults()) {
                                if (s == null) continue;
                                Map<String, Object> sm = new LinkedHashMap<>();
                                sm.put("kds_id", s.getKdsId() != null ? s.getKdsId().getValue() : null);
                                sm.put("kds_id_hex", s.getKdsId() != null ? s.getKdsId().getAsHexString() : null);
                                sm.put("result", enumName(s.getQuickCheckResult()));
                                sub.add(sm);
                            }
                        }
                        qm.put("quick_check_results", sub);
                        quickResults.add(qm);
                    } catch (Throwable t) {
                        errors.put("quick_check_" + kid.getAsHexString(), compactErrorMessage(t));
                    }
                }
            }
            out.put("quick_checks", quickResults);
            boolean anyQuickSucceeded = false;
            boolean explicitQuickSucceeded = false;
            for (Map<String, Object> qm : quickResults) {
                if (qm.containsKey("failure")) {
                    continue;
                }
                Object errCodeObj = qm.get("action_error_code");
                if (errCodeObj instanceof Number && ((Number) errCodeObj).longValue() != 0L) {
                    continue;
                }
                if (errCodeObj instanceof String && !((String) errCodeObj).isBlank() && !"0".equals(((String) errCodeObj).trim())) {
                    continue;
                }
                Object statusObj = qm.get("action_status");
                String stUpper = statusObj != null ? statusObj.toString().trim().toUpperCase(Locale.ROOT) : "";
                if (stUpper.contains("FAIL") || stUpper.contains("ERROR") || stUpper.contains("ABORT")
                    || stUpper.contains("TIMEOUT") || stUpper.contains("CANCEL") || stUpper.contains("NOK")
                    || stUpper.contains("INVALID")) {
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

    private static Map<String, Object> handleLiveProgrammingTokenRequest(JsonObject req) throws Exception {
        String mode = optString(req, "mode");
        if (mode == null || mode.isBlank()) mode = "programming_tokens";
        String m = mode.trim().toLowerCase(Locale.ROOT);
        if (!"protection_token_offline".equals(m) && !"programming_tokens".equals(m)) {
            throw new IllegalArgumentException("Unknown mode '" + mode + "'. Valid: programming_tokens, protection_token_offline");
        }
        String outFileStr = validateSafePath(reqString(req, "out_file"), true);
        assertPathUnderAllowedWriteRoots(outFileStr, true);
        File outFile = new File(outFileStr).getAbsoluteFile();
        File parentDir = outFile.getParentFile();

        ProgrammingTokenManagement ptm = ServiceLocator.locate(ProgrammingTokenManagement.class);
        MessageLocalizer localizer = tryLocateLocalizer();

        if ("protection_token_offline".equals(m)) {
            List<String> rawUids = optStringList(req, "ecu_uids");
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
                    moveFileAtomically(tmpOut, outFile);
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

        String vinStr = reqString(req, "vin");
        VIN vinObj = parsePsdzVin(vinStr);
        if (vinObj == null || vinObj == VIN.EMPTY_VIN) {
            throw new IllegalArgumentException("Invalid VIN for programming_tokens request: '" + vinStr + "'");
        }
        String talFile = reqString(req, "tal_file");
        String svtIstFile = reqString(req, "svt_ist_file");
        String svtSollFile = reqString(req, "svt_soll_file");

        TAL tal = loadTalFromFile(talFile);
        SVT svtIst = loadSvtFromFile(svtIstFile);
        SVT svtSoll = loadSvtFromFile(svtSollFile);
        if (parentDir != null && !parentDir.exists() && !parentDir.mkdirs() && !parentDir.isDirectory()) {
            throw new IOException("Failed to create parent directory: " + parentDir.getAbsolutePath());
        }

        LiveConnContext ctx = openPsdzConnection(req);
        Connection conn = ctx.conn;
        File tmpOut = new File(parentDir, "." + outFile.getName() + "." + UUID.randomUUID().toString().replace("-", "").substring(0, 8) + ".tmp");
        try {
            verifyLiveVinMatches(conn, vinStr, true);
            GenericPsdzResult<ProgrammingTokensResultCto> res =
                ptm.requestProgrammingTokensOfflineWithGenericResult(conn, vinObj, tal, svtIst, svtSoll, tmpOut);
            boolean wroteFresh = false;
            if (tmpOut.exists() && tmpOut.isFile() && tmpOut.length() > 0) {
                moveFileAtomically(tmpOut, outFile);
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
                        tm.put("diag_addr", formatEcuCtoAddr(tk.getECUIdentifierCto()));
                        tm.put("base_variant", tk.getECUIdentifierCto() != null ? tk.getECUIdentifierCto().getBaseVariant() : null);
                        tm.put("ecu_uid", tk.getEcuUidCto() != null ? tk.getEcuUidCto().getEcuUid() : null);
                        tm.put("is_signed", tk.isIsSigned());
                        tokList.add(tm);
                    }
                }
                failList = formatEcuFailures(ptr.getFailures(), localizer);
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

    private static String formatEcuCtoAddr(ECUIdentifierCto cid) {
        return (cid != null && cid.getDiagAddress() != null)
            ? normalizeEcuHex(cid.getDiagAddress().getOffsetAsHex())
            : null;
    }

    private static VIN parsePsdzVin(String rawVin) {
        if (rawVin == null || rawVin.isBlank()) return VIN.EMPTY_VIN;
        String clean = rawVin.trim().toUpperCase(Locale.ROOT);
        if (clean.matches("^[A-HJ-NPR-Z0-9]{17}$") || clean.matches("^[A-HJ-NPR-Z0-9]{7}$")) {
            return new VIN(clean);
        }
        return VIN.EMPTY_VIN;
    }

    private static Map<String, Object> tryDiffAdvancedCodingViaFdl(NCD ncdA, NCD ncdB, SGBMID sgbmId, String didFilter) {
        try {
            FDL fdlA = logic.generateFDL(ncdA, sgbmId);
            FDL fdlB = logic.generateFDL(ncdB, sgbmId);
            if (fdlA == null || fdlB == null) return null;
            String xmlA = fdlA.getAsXML();
            String xmlB = fdlB.getAsXML();
            if (xmlA == null || xmlB == null || xmlA.isBlank() || xmlB.isBlank()) return null;

            Map<String, String> mapA = extractFdlFunctionValues(xmlA);
            Map<String, String> mapB = extractFdlFunctionValues(xmlB);
            if (mapA.isEmpty() && mapB.isEmpty()) return null;

            String normDidFilter = (didFilter != null && !didFilter.isBlank()) ? normalizeDidHex(didFilter) : null;
            String rawDidFilter = (didFilter != null && !didFilter.isBlank()) ? didFilter.trim().toLowerCase(Locale.ROOT) : null;
            String rawBare = null;
            String rawBareNoZero = null;
            if (rawDidFilter != null) {
                rawBare = rawDidFilter.startsWith("0x") ? rawDidFilter.substring(2) : rawDidFilter;
                rawBareNoZero = rawBare.replaceFirst("^0+(?!$)", "");
            }
            String nf = normDidFilter != null ? normDidFilter.toLowerCase(Locale.ROOT) : null;
            String nfBare = (nf != null && nf.startsWith("0x")) ? nf.substring(2) : nf;
            String nfBareNoZero = nfBare != null ? nfBare.replaceFirst("^0+(?!$)", "") : null;

            Set<String> allKeys = new LinkedHashSet<>();
            allKeys.addAll(mapA.keySet());
            allKeys.addAll(mapB.keySet());
            int matchedKeyCount = 0;
            List<Map<String, Object>> diffs = new ArrayList<>();
            for (String k : allKeys) {
                if (rawDidFilter != null) {
                    String kl = k.toLowerCase(Locale.ROOT);
                    int slashIdx = kl.indexOf('/');
                    int dotIdx = kl.indexOf('.');
                    int colonIdx = kl.indexOf(':');
                    int sepIdx = -1;
                    for (int cand : new int[]{slashIdx, dotIdx, colonIdx}) {
                        if (cand >= 0 && (sepIdx < 0 || cand < sepIdx)) sepIdx = cand;
                    }
                    String kGroup = (sepIdx > 0) ? kl.substring(0, sepIdx) : "";
                    String kGroupBare = kGroup.startsWith("0x") ? kGroup.substring(2) : kGroup;
                    String kGroupNoZero = kGroupBare.replaceFirst("^0+(?!$)", "");
                    boolean hit = (!kGroup.isEmpty() && (
                            kGroup.equals(rawDidFilter)
                            || (rawBare != null && kGroup.equals(rawBare))
                            || (rawBareNoZero != null && (kGroup.equals(rawBareNoZero) || kGroupNoZero.equals(rawBareNoZero)))
                            || (nf != null && kGroup.equals(nf))
                            || (nfBare != null && kGroup.equals(nfBare))
                            || (nfBareNoZero != null && !nfBareNoZero.isEmpty() && (kGroup.equals(nfBareNoZero) || kGroupNoZero.equals(nfBareNoZero)))
                        ))
                        || kl.equals(rawDidFilter)
                        || (nf != null && kl.equals(nf));
                    if (!hit) continue;
                }
                matchedKeyCount++;
                String va = mapA.get(k);
                String vb = mapB.get(k);
                if (!Objects.equals(va, vb)) {
                    Map<String, Object> d = new LinkedHashMap<>();
                    d.put("function", k);
                    d.put("value_a", va);
                    d.put("value_b", vb);
                    diffs.add(d);
                }
            }
            boolean rawBytesEqual;
            if (isAdvancedCodingNcd(ncdA) || isAdvancedCodingNcd(ncdB)) {
                byte[] advA = ncdA.getUserDataAdvancedCoding() != null ? ncdA.getUserDataAdvancedCoding() : new byte[0];
                byte[] advB = ncdB.getUserDataAdvancedCoding() != null ? ncdB.getUserDataAdvancedCoding() : new byte[0];
                rawBytesEqual = Arrays.equals(advA, advB);
            } else {
                Map<String, byte[]> bmA = ncdToBlockMap(ncdA);
                Map<String, byte[]> bmB = ncdToBlockMap(ncdB);
                rawBytesEqual = bmA.keySet().equals(bmB.keySet());
                if (rawBytesEqual) {
                    for (Map.Entry<String, byte[]> be : bmA.entrySet()) {
                        if (!Arrays.equals(be.getValue(), bmB.get(be.getKey()))) {
                            rawBytesEqual = false;
                            break;
                        }
                    }
                }
            }
            boolean hasFilter = (rawDidFilter != null);
            boolean filterUnmatched = hasFilter && matchedKeyCount == 0;
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true);
            out.put("caf", sgbmId.toString());
            out.put("coding_mode", "advanced_fdl");
            out.put("total_functions", hasFilter ? matchedKeyCount : allKeys.size());
            out.put("diff_count", diffs.size());
            out.put("raw_bytes_equal", rawBytesEqual);
            if (hasFilter) {
                out.put("filter_matched", !filterUnmatched);
            }
            // Never report matches_target=true when did_filter matched 0 functions (JAVA-2)
            out.put("matches_target", !filterUnmatched && diffs.isEmpty() && (hasFilter || rawBytesEqual));
            out.put("diffs", diffs);
            return out;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Map<String, String> extractFdlFunctionValues(String fdlXml) throws Exception {
        Map<String, String> values = new LinkedHashMap<>();
        Document doc = parseXmlSafely(stripBom(fdlXml));
        boolean isWordLayout = false;
        NodeList nodes = doc.getElementsByTagName("*");
        for (int i = 0; i < nodes.getLength(); i++) {
            if (nodes.item(i).getNodeType() != Node.ELEMENT_NODE) continue;
            Element el = (Element) nodes.item(i);
            if ("sweHeader".equalsIgnoreCase(localName(el))) {
                if (isWordMemoryLayout(el.getAttribute("memoryLayout"))) {
                    isWordLayout = true;
                }
                break;
            }
        }
        int unitHexWidth = isWordLayout ? 4 : 2;
        int ordinal = 0;
        for (int i = 0; i < nodes.getLength(); i++) {
            if (nodes.item(i).getNodeType() != Node.ELEMENT_NODE) continue;
            Element el = (Element) nodes.item(i);
            String tag = localName(el).toLowerCase(Locale.ROOT);
            if ("function".equals(tag) || "parameter".equals(tag) || "codingfunction".equals(tag) || "functioncrc".equals(tag)) {
                String rawName = el.getAttribute("name");
                String fnId = el.getAttribute("id");
                String groupCtx = "";
                Node parent = el.getParentNode();
                if (parent instanceof Element && "datagroup".equalsIgnoreCase(localName((Element) parent))) {
                    Element dg = (Element) parent;
                    String addr = dg.getAttribute("address");
                    if (addr == null || addr.isBlank()) addr = dg.getAttribute("id");
                    if (addr != null && !addr.isBlank()) groupCtx = normalizeDidHex(addr) + "/";
                } else {
                    String gid = el.getAttribute("groupId");
                    if (gid != null && !gid.isBlank()) groupCtx = gid.trim() + "/";
                }

                String baseKey;
                if (rawName != null && !rawName.isBlank() && !".".equals(rawName.trim())) {
                    baseKey = groupCtx + rawName.trim();
                } else if (fnId != null && !fnId.isBlank()) {
                    baseKey = groupCtx + "id:" + fnId.trim();
                } else {
                    Element si = firstChildElement(el, "storageInfo");
                    String st = childText(si, "start");
                    String msk = childText(si, "mask");
                    baseKey = (st != null && !st.isBlank())
                        ? (groupCtx + "byte:" + st + (msk != null && !msk.isBlank() ? ":" + msk : ""))
                        : (groupCtx + "fn#" + ordinal);
                }
                String uniqueKey = baseKey;
                if (values.containsKey(uniqueKey)) {
                    uniqueKey = baseKey + "#" + ordinal;
                }
                ordinal++;

                String val = el.getAttribute("value");
                if (val == null || val.isBlank()) {
                    Element interp = firstChildElement(el, "interpretation");
                    if (interp != null) {
                        String hexV = extractCondOrInterpHex(interp, false, unitHexWidth);
                        String pn = childText(interp, "paramName");
                        if (hexV != null && !hexV.isBlank()) {
                            val = (pn != null && !pn.isBlank() && !".".equals(pn)) ? (pn + " (0x" + hexV + ")") : ("0x" + hexV);
                        } else if (pn != null && !pn.isBlank()) {
                            val = pn;
                        }
                    }
                }
                if (val == null || val.isBlank()) {
                    Element valChild = firstChildElement(el, "value");
                    if (valChild != null && valChild.getTextContent() != null) {
                        val = valChild.getTextContent().trim();
                    }
                }
                if (val == null || val.isBlank()) {
                    String tc = el.getTextContent();
                    val = tc != null ? tc.trim().replaceAll("\\s+", " ") : "";
                }
                values.put(uniqueKey, val);
            }
        }
        return values;
    }

    private static FA standardFaToFa(StandardFA sfa, String vin) {
        FA fa = new FA();
        fa.setVersion(sfa.getVersion());
        if (sfa.getEntwicklungsbaureihe() != null) fa.setEntwicklungsbaureihe(sfa.getEntwicklungsbaureihe());
        if (sfa.getType() != null) fa.setType(sfa.getType());
        if (sfa.getZeitkriterium() != null) fa.setZeitkriterium(sfa.getZeitkriterium());
        if (sfa.getLackcode() != null) fa.setLackcode(sfa.getLackcode());
        if (sfa.getPolstercode() != null) fa.setPolstercode(sfa.getPolstercode());
        if (sfa.getSALAPAs() != null) fa.setSALAPAs(sfa.getSALAPAs());
        if (sfa.getEWords() != null) fa.setEWords(sfa.getEWords());
        if (sfa.getHOWords() != null) fa.setHOWords(sfa.getHOWords());
        String cleanVin = vin != null ? vin.trim().toUpperCase(Locale.ROOT) : "";
        if (!trySetHeaderVin(fa, cleanVin) && sfa.getVIN() != null) {
            trySetHeaderVin(fa, sfa.getVIN());
        }
        return fa;
    }

    private static List<Map<String, Object>> formatEcuFailures(Set<EcuFailureResponseCto> failures, MessageLocalizer localizer) {
        List<Map<String, Object>> list = new ArrayList<>();
        if (failures == null) return list;
        for (EcuFailureResponseCto f : failures) {
            if (f == null) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            ECUIdentifierCto cid = f.getEcu();
            m.put("diag_addr", cid != null && cid.getDiagAddress() != null
                ? normalizeEcuHex(cid.getDiagAddress().getOffsetAsHex()) : null);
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

    private static MessageLocalizer tryLocateLocalizer() {
        try {
            return ServiceLocator.locate(MessageLocalizer.class);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String localizeMessage(MessageLocalizer localizer, LocalizableMessageTo msg) {
        if (msg == null) return null;
        if (localizer != null) {
            try {
                String txt = localizer.getLocalizedMessage("en", msg);
                if (txt != null && !txt.isBlank()) return txt;
            } catch (Throwable ignored) {}
        }
        return msg.toString();
    }

    private static String enumName(Object e) {
        return e != null ? e.toString() : null;
    }

    private static String formatDateIso(Date d) {
        if (d == null) return null;
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.ROOT);
        sdf.setTimeZone(TimeZone.getTimeZone("UTC"));
        return sdf.format(d);
    }

    private static List<Map<String, Object>> summarizeSvt(SVT svt) {
        List<Map<String, Object>> list = new ArrayList<>();
        for (ECU ecu : getSvtEcuList(svt)) {
            Map<String, Object> row = new LinkedHashMap<>();
            ECUIdentifier id = ecu.getPrimaryKey();
            row.put("diag_addr", id != null && id.getDiagAddress() != null
                ? normalizeEcuHex(id.getDiagAddress().getOffsetAsHex()) : null);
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

    private static TargetSelector resolveTargetSelector(String project, String vehicleInfo, String istepHint) throws Exception {
        TargetSelector[] all = connFactory != null ? connFactory.getTargetSelectors() : null;
        String p = (project != null) ? project.trim() : "";
        String v = (vehicleInfo != null) ? vehicleInfo.trim() : "";
        String hint = (istepHint != null) ? istepHint.trim() : "";

        if (p.isEmpty() && v.isEmpty() && hint.isEmpty()) {
            return null;
        }

        if (all != null && all.length > 0) {
            if (!p.isEmpty() && !v.isEmpty()) {
                for (TargetSelector ts : all) {
                    if (ts != null && p.equalsIgnoreCase(ts.getProject()) && v.equalsIgnoreCase(ts.getVehicleInfo())) {
                        return ts;
                    }
                }
            }
            boolean wantDirect = v.toUpperCase(Locale.ROOT).endsWith("_DIRECT");
            // Prefer exact I-Step hint match (e.g. "S18A-25-07-530" -> project "S18A_25_07_530")
            if (!hint.isEmpty()) {
                String hintProj = hint.replace('-', '_').toUpperCase(Locale.ROOT);
                TargetSelector bestHintPref = null;
                TargetSelector bestHintAny = null;
                for (TargetSelector ts : all) {
                    if (ts == null || ts.getProject() == null) continue;
                    String projUp = ts.getProject().toUpperCase(Locale.ROOT);
                    if (projUp.equals(hintProj) || projUp.startsWith(hintProj + "_")) {
                        if (!v.isEmpty() && ts.getVehicleInfo() != null && v.equalsIgnoreCase(ts.getVehicleInfo())) {
                            return ts;
                        }
                        if (bestHintAny == null || compareTargetSelectors(ts, bestHintAny) > 0) bestHintAny = ts;
                        if (ts.isDirect() == wantDirect && (bestHintPref == null || compareTargetSelectors(ts, bestHintPref) > 0)) {
                            bestHintPref = ts;
                        }
                    }
                }
                if (bestHintPref != null) return bestHintPref;
                if (bestHintAny != null) return bestHintAny;
            }
            String rawPrefix = !p.isEmpty() ? p : (!v.isEmpty() ? v.replaceAll("(?i)_DIRECT$", "") : (hint.contains("-") ? hint.substring(0, hint.indexOf('-')) : hint));
            String[] candidates = new String[] { rawPrefix, mapSeriesToVerbund(rawPrefix) };
            for (String cand : candidates) {
                if (cand == null || cand.isBlank()) continue;
                String candUp = cand.trim().toUpperCase(Locale.ROOT);
                TargetSelector bestPref = null;
                TargetSelector bestAny = null;
                for (TargetSelector ts : all) {
                    if (ts == null) continue;
                    String projUp = ts.getProject() != null ? ts.getProject().toUpperCase(Locale.ROOT) : "";
                    boolean projMatches = projUp.equals(candUp) || projUp.startsWith(candUp + "_");
                    boolean matches = projMatches
                        || (ts.getVehicleInfo() != null && (ts.getVehicleInfo().equalsIgnoreCase(candUp) || ts.getVehicleInfo().equalsIgnoreCase(candUp + "_DIRECT")))
                        || (ts.getBaureihenverbund() != null && ts.getBaureihenverbund().equalsIgnoreCase(candUp));
                    if (matches) {
                        if (bestAny == null || compareTargetSelectors(ts, bestAny) > 0) {
                            bestAny = ts;
                        }
                        if (ts.isDirect() == wantDirect && (bestPref == null || compareTargetSelectors(ts, bestPref) > 0)) {
                            bestPref = ts;
                        }
                    }
                }
                if (bestPref != null) return bestPref;
                if (bestAny != null) return bestAny;
            }
            return null;
        }

        if (!p.isEmpty() && !v.isEmpty()) {
            return new TargetSelector(p, v);
        }
        return null;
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

    // -------------------------------------------------------------------------
    // CAF XML Extraction & FA XML Parsing
    // -------------------------------------------------------------------------

    private static Map<String, Object> extractCafStructure(Document doc, String didFilter) {
        Map<String, Object> res = new LinkedHashMap<>();
        String normFilter = didFilter != null && !didFilter.isBlank() ? normalizeDidHex(didFilter) : null;

        NodeList identNodes = elementsByLocalName(doc, "cafIdent");
        if (identNodes != null && identNodes.getLength() > 0 && identNodes.item(0).getNodeType() == Node.ELEMENT_NODE) {
            Element ident = (Element) identNodes.item(0);
            String id = childText(ident, "id");
            String maj = childText(ident, "mainVersion");
            String sub = childText(ident, "subVersion");
            String pat = childText(ident, "patchVersion");
            res.put("caf_id", id);
            res.put("caf_version", maj + "_" + sub + "_" + pat);
        }

        res.put("caf_schema_version", extractCafSchemaVersion(doc));
        res.put("coding_generation", detectCafCodingGeneration(doc));

        NodeList sweHeaders = elementsByLocalName(doc, "sweHeader");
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

        NodeList dgNodes = elementsByLocalName(doc, "datagroup");
        int dgCount = dgNodes != null ? dgNodes.getLength() : 0;
        for (int i = 0; i < dgCount; i++) {
            Element dg = (Element) dgNodes.item(i);
            String addr = dg.getAttribute("address");
            String didHex = normalizeDidHex(addr);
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
            if (unitsStr != null && !unitsStr.isEmpty()) {
                String cleanUnits = unitsStr.trim().replace("0x", "").replace("0X", "");
                try {
                    gm.put("units", Integer.parseInt(cleanUnits, 16));
                    gm.put("units_hex", cleanUnits.toUpperCase(Locale.ROOT));
                } catch (NumberFormatException ignored) {
                    gm.put("units_raw", unitsStr);
                }
            }

            List<Map<String, Object>> fns = new ArrayList<>();
            NodeList children = dg.getChildNodes();
            for (int j = 0; j < children.getLength(); j++) {
                if (children.item(j).getNodeType() != Node.ELEMENT_NODE) continue;
                Element child = (Element) children.item(j);
                if (!"function".equalsIgnoreCase(localName(child))) continue;

                totalFunctions++;
                String fnName = child.getAttribute("name");
                if (fnName == null || fnName.isBlank() || fnName.equals(".") || fnName.startsWith(".")) {
                    dottedNames++;
                } else {
                    readableNames++;
                }

                Element si = firstChildElement(child, "storageInfo");
                int start = parseIntSafe(childText(si, "start"), -1);
                int end = parseIntSafe(childText(si, "end"), start);
                String maskStr = childText(si, "mask");
                boolean isWordCaf = (unitHexWidth == 4);
                int mask;
                BigInteger maskBi = null;
                boolean maskParsedOk = false;
                boolean maskInvalid = false;
                if (maskStr != null && !maskStr.isBlank()) {
                    try {
                        maskBi = parseMaskBigIntStrict(maskStr);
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
                String sizeKind = childText(si, "size");

                Element defEl = firstChildElement(child, "defVal");
                String defHex = extractUnitValsHex(defEl, unitHexWidth);
                if (defHex == null && defEl != null) {
                    String defValTxt = childText(defEl, "value");
                    if (defValTxt != null && !defValTxt.isBlank()) defHex = defValTxt;
                }

                List<Map<String, Object>> options = new ArrayList<>();
                NodeList fnKids = child.getChildNodes();
                for (int k = 0; k < fnKids.getLength(); k++) {
                    if (fnKids.item(k).getNodeType() != Node.ELEMENT_NODE) continue;
                    Element fk = (Element) fnKids.item(k);
                    if (!"condParam".equalsIgnoreCase(localName(fk))) continue;

                    Map<String, Object> opt = new LinkedHashMap<>();
                    opt.put("name", childText(fk, "paramName"));
                    Element valsEl = firstChildElement(fk, "values");
                    String valHex = extractUnitValsHex(valsEl, unitHexWidth);
                    if (valHex == null && valsEl != null) {
                        String vt = childText(valsEl, "value");
                        if (vt != null && !vt.isBlank()) valHex = vt;
                    }
                    if (valHex != null) opt.put("value_hex", valHex);

                    Map<String, String> seriesRules = new LinkedHashMap<>();
                    NodeList condKids = fk.getChildNodes();
                    for (int m = 0; m < condKids.getLength(); m++) {
                        if (condKids.item(m).getNodeType() != Node.ELEMENT_NODE) continue;
                        Element ck = (Element) condKids.item(m);
                        if ("bool".equalsIgnoreCase(localName(ck))) {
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
                fm.put("start", start);
                fm.put("end", end);
                fm.put("mask", mask);
                int unitBits = isWordCaf ? 16 : 8;
                int unitHex = isWordCaf ? 4 : 2;
                int effMaskBits = (end > start && maskStr != null && !maskStr.isBlank() && isExplicitMultiByteMask(maskStr, mask, isWordCaf ? 2 : 1))
                    ? (end - start + 1) * unitBits
                    : unitBits;
                int effMaskHex = effMaskBits / 4;
                fm.put("mask_hex", maskBi != null ? formatMaskHexBig(maskBi, Math.max(unitHex, effMaskHex)) : formatMaskHex(null, mask));
                if (maskBi != null && !maskInvalid) {
                    fm.put("mask_bin", formatMaskBin(maskBi, effMaskBits));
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
            if ("group".equalsIgnoreCase(localName(el))) {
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
            if (!"function".equalsIgnoreCase(localName(child))) continue;
            Node pNode = child.getParentNode();
            if (pNode instanceof Element && "datagroup".equalsIgnoreCase(localName((Element) pNode))) {
                continue; // already processed in Coding 1 loop above
            }
            String gid = child.getAttribute("groupId");
            if (gid == null || gid.isBlank()) gid = child.getAttribute("id");
            String gKey = (gid != null && !gid.isBlank()) ? gid.trim() : "DATA";
            String gName = coding23Groups.getOrDefault(gKey, gKey);
            String rawFilterBare = rawFilter != null ? rawFilter.replaceFirst("(?i)^0x", "") : null;
            String normGKey = normalizeDidHex(gKey);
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
            Element defEl = firstChildElement(child, "defVal");
            String defVal = extractUnitValsHex(defEl, unitHexWidth);
            if (defVal == null && defEl != null) {
                String vt = childText(defEl, "value");
                if (vt != null && !vt.isBlank()) {
                    defVal = vt;
                } else if (!hasChildElements(defEl)) {
                    String dt = defEl.getTextContent();
                    if (dt != null && !dt.isBlank()) defVal = dt.trim().toUpperCase(Locale.ROOT);
                }
            }
            List<Map<String, Object>> options = new ArrayList<>();
            NodeList fnKids = child.getChildNodes();
            for (int k = 0; k < fnKids.getLength(); k++) {
                if (fnKids.item(k).getNodeType() != Node.ELEMENT_NODE) continue;
                Element fk = (Element) fnKids.item(k);
                if (!"condParam".equalsIgnoreCase(localName(fk))) continue;
                Map<String, Object> opt = new LinkedHashMap<>();
                opt.put("name", childText(fk, "paramName"));
                Element valsEl = firstChildElement(fk, "values");
                String valStr = extractUnitValsHex(valsEl, unitHexWidth);
                if (valStr == null && valsEl != null) {
                    String vt = childText(valsEl, "value");
                    if (vt != null && !vt.isBlank()) valStr = vt;
                }
                if (valStr == null) {
                    // Coding 2/3 schema: <condParam><paramName>...</paramName><value>HEX</value></condParam>
                    String directV = childText(fk, "value");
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
            fm.put("coding_schema", "coding23");
            String ncdDataType = child.getAttribute("ncdDataType");
            if (ncdDataType != null && !ncdDataType.isBlank()) fm.put("ncd_data_type", ncdDataType.trim());
            String asilCrcRef = child.getAttribute("asilCrcRef");
            if (asilCrcRef != null && !asilCrcRef.isBlank()) fm.put("asil_crc_ref", asilCrcRef.trim());
            Element si23 = firstChildElement(child, "storageInfo");
            if (si23 != null) {
                int st23 = parseIntSafe(childText(si23, "start"), -1);
                if (st23 >= 0) {
                    int en23 = parseIntSafe(childText(si23, "end"), st23);
                    fm.put("start", st23);
                    fm.put("end", en23);
                }
                String ms23 = childText(si23, "mask");
                if (ms23 != null && !ms23.isBlank()) {
                    try {
                        BigInteger bi23 = parseCoding23MaskStrict(ms23);
                        fm.put("mask", bi23.intValue());
                        fm.put("mask_hex", formatMaskHexBig(bi23, 2));
                        if (bi23.signum() > 0) {
                            fm.put("mask_bin", formatMaskBin(bi23, 8));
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

    private static FA loadFaFromXml(String rawXml) throws Exception {
        return loadFaFromXml(rawXml, true);
    }

    private static FA loadFaFromXml(String rawXml, boolean requireValid) throws Exception {
        String faXml = stripBom(rawXml);
        // XXE defense FIRST — before any PSdZ direct.parseXML call!
        Document doc = parseXmlSafely(faXml);

        // Enforce BMW FA root element (reject foreign wrappers like <envelope>, #566)
        Element rootEl = doc.getDocumentElement();
        String rootLocal = rootEl != null ? (rootEl.getLocalName() != null ? rootEl.getLocalName() : rootEl.getNodeName()) : "";
        if (rootLocal != null) {
            int rColon = rootLocal.indexOf(':');
            if (rColon >= 0) rootLocal = rootLocal.substring(rColon + 1);
        }
        if (rootLocal == null || !(rootLocal.equalsIgnoreCase("faList") || rootLocal.equalsIgnoreCase("fa") || rootLocal.equalsIgnoreCase("standardFA"))) {
            throw new IllegalArgumentException("Invalid BMW FA XML: unexpected root element <" + rootLocal + ">");
        }

        // Reject ambiguous multi-entry FAList files instead of silently ignoring 2nd+ <fa> entries (#232)
        int faCount = 0;
        NodeList allNodes = doc.getElementsByTagName("*");
        for (int i = 0; i < allNodes.getLength(); i++) {
            Node nd = allNodes.item(i);
            String ln = nd.getLocalName() != null ? nd.getLocalName() : nd.getNodeName();
            if (ln != null) {
                int colon = ln.indexOf(':');
                if (colon >= 0) ln = ln.substring(colon + 1);
                if ("fa".equalsIgnoreCase(ln)) {
                    faCount++;
                }
            }
        }
        if (faCount > 1) {
            throw new IllegalArgumentException(
                "Ambiguous FAList XML contains " + faCount + " <fa> entries; provide a single-entry FA XML."
            );
        }

        try {
            FA direct = new FA();
            direct.parseXML(faXml);
            if (direct.isValid() || !requireValid) {
                if (direct.getEntwicklungsbaureihe() != null || direct.isValid()) {
                    return direct;
                }
            }
        } catch (Throwable ignored) {
        }

        // Header.setVIN rejects ~91% of real ECE/RoW VINs on US NHTSA mod-11 check digit.
        // Strip vinLong/vin from <header> and retry official FA.parseXML so <vpc>, <created>, and extended FA metadata are preserved!
        Element hdrStrip = findFirstByLocalName(doc.getDocumentElement(), "header");
        if (hdrStrip != null && (hdrStrip.hasAttribute("vinLong") || hdrStrip.hasAttribute("vin"))) {
            boolean hadVinLong = hdrStrip.hasAttribute("vinLong");
            String savedVinLong = hadVinLong ? hdrStrip.getAttribute("vinLong") : null;
            boolean hadVin = hdrStrip.hasAttribute("vin");
            String savedVin = hadVin ? hdrStrip.getAttribute("vin") : null;
            try {
                hdrStrip.removeAttribute("vinLong");
                hdrStrip.removeAttribute("vin");
                String sanitizedFaXml = documentToString(doc);
                FA sanitized = new FA();
                sanitized.parseXML(sanitizedFaXml);
                if (sanitized.isValid() || !requireValid) {
                    if (sanitized.getEntwicklungsbaureihe() != null || sanitized.isValid()) {
                        return sanitized;
                    }
                }
            } catch (Throwable ignored) {
            } finally {
                if (hadVinLong) hdrStrip.setAttribute("vinLong", savedVinLong);
                if (hadVin) hdrStrip.setAttribute("vin", savedVin);
            }
        }

        Element faEl = findFirstByLocalName(doc.getDocumentElement(), "fa");
        Element stdEl = null;
        if (faEl != null) {
            try {
                FA fromEl = new FA();
                fromEl.parseXML(faEl);
                if (fromEl.isValid()) {
                    return fromEl;
                }
            } catch (Throwable ignored) {
            }
            stdEl = findFirstByLocalName(faEl, "standardFA");
        } else if ("standardFA".equalsIgnoreCase(rootLocal)) {
            stdEl = doc.getDocumentElement();
        }
        if (stdEl == null) {
            throw new IllegalArgumentException("No <fa> or <standardFA> element found in FA XML");
        }
        FA fa = new FA();
        fa.setVersion(parseIntSafe(stdEl.getAttribute("faVersion"), 3));
        String series = stdEl.getAttribute("series");
        if (series != null && !series.isBlank()) fa.setEntwicklungsbaureihe(series.trim());
        String typeKey = stdEl.getAttribute("typeKey");
        if (typeKey != null && !typeKey.isBlank()) fa.setType(typeKey.trim());
        String timeCrit = stdEl.getAttribute("timeCriteria");
        if (timeCrit != null && !timeCrit.isBlank()) fa.setZeitkriterium(timeCrit.trim());
        String lack = stdEl.getAttribute("colourCode");
        if (lack != null && !lack.isBlank()) fa.setLackcode(lack.trim());
        String polster = stdEl.getAttribute("fabricCode");
        if (polster != null && !polster.isBlank()) fa.setPolstercode(polster.trim());

        Element hdrEl = findFirstByLocalName(faEl, "header");
        if (hdrEl != null) {
            String vin = hdrEl.getAttribute("vinLong");
            if (vin == null || vin.isBlank()) vin = hdrEl.getAttribute("vin");
            if (vin != null && !vin.isBlank()) {
                trySetHeaderVin(fa, vin);
            }
            String createdBy = hdrEl.getAttribute("createdBy");
            if (createdBy != null && !createdBy.isBlank()) {
                fa.setCreatedBy(createdBy.trim());
            }
        }

        List<String> saCodes = collectTextsByLocalName(stdEl, "saCode");
        if (!saCodes.isEmpty()) fa.setSALAPAs(saCodes);
        List<String> eCodes = collectTextsByLocalName(stdEl, "eCode");
        if (!eCodes.isEmpty()) fa.setEWords(eCodes);
        List<String> hoCodes = collectTextsByLocalName(stdEl, "hoCode");
        if (!hoCodes.isEmpty()) fa.setHOWords(hoCodes);

        if (requireValid && !fa.isValid()) {
            throw new IllegalArgumentException(
                "Parsed FA is invalid (series=" + fa.getEntwicklungsbaureihe()
                + ", type=" + fa.getType()
                + ", timeCriteria=" + fa.getZeitkriterium()
                + ", colour=" + fa.getLackcode()
                + ", fabric=" + fa.getPolstercode()
                + ", version=" + fa.getVersion() + ")"
            );
        }
        return fa;
    }

    private static Element findFirstByLocalName(Element root, String targetLocal) {
        if (root == null) return null;
        if (targetLocal.equalsIgnoreCase(localName(root))) {
            return root;
        }
        NodeList kids = root.getChildNodes();
        for (int i = 0; i < kids.getLength(); i++) {
            if (kids.item(i).getNodeType() == Node.ELEMENT_NODE) {
                Element found = findFirstByLocalName((Element) kids.item(i), targetLocal);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static List<String> collectTextsByLocalName(Element root, String targetLocal) {
        List<String> out = new ArrayList<>();
        if (root == null) return out;
        NodeList all = root.getElementsByTagName("*");
        for (int i = 0; i < all.getLength(); i++) {
            if (all.item(i).getNodeType() != Node.ELEMENT_NODE) continue;
            Element el = (Element) all.item(i);
            if (targetLocal.equalsIgnoreCase(localName(el))) {
                String txt = el.getTextContent();
                if (txt != null && !txt.trim().isEmpty()) {
                    out.add(txt.trim());
                }
            }
        }
        return out;
    }

    private static Map<String, Object> handleGenerateNcd(JsonObject req) throws Exception {
        String faFile = reqString(req, "fa_file");
        String cafTarget = reqString(req, "caf");
        String faXml = readXmlFileSafely(faFile);
        FA fa = loadFaFromXml(faXml);
        applyFaMutations(fa, req);

        FP fp = generateFpSafe(fa);
        SGBMID sgbmId = resolveSgbmId(cafTarget);

        NCD[] ncds = generateNoVehicleNcdSafe(new SGBMID[]{sgbmId}, fa, fp);
        String explicitVinGen = optString(req, "vin");
        String rawVinGen = (explicitVinGen != null && !explicitVinGen.isBlank()) ? explicitVinGen : extractRawHeaderVin(faXml);
        boolean cpsPlaceholderZero = false;
        if (ncds != null && ncds.length > 0 && ncds[0] != null) {
            restoreAuthenticCoding1CpsIfZero(ncds[0], rawVinGen, explicitVinGen != null && !explicitVinGen.isBlank());
            cpsPlaceholderZero = isPlaceholderZeroCps(ncds[0].getCodingProofStamp());
        }
        String outNcdFile = optString(req, "out_ncd_file");
        boolean wroteNcd = false;
        if (outNcdFile != null && !outNcdFile.isBlank() && ncds != null && ncds.length > 0 && ncds[0] != null) {
            writeNcdToFile(ncds[0], outNcdFile);
            wroteNcd = true;
        }

        boolean genOk = ncds != null && ncds.length > 0 && ncds[0] != null;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", genOk);
        if (!genOk) {
            out.put("error", "PSdZ generateNoVehicleNCD returned empty/null result for " + sgbmId);
        }
        if (cpsPlaceholderZero) {
            boolean isAdvGen = genOk && isAdvancedCodingNcd(ncds[0]);
            out.put("cps_placeholder_zero", true);
            out.put(
                "warning",
                isAdvGen
                    ? "Generated Coding 2/3 NCD carries a placeholder all-zero CPS (ECE/RoW VIN); do not flash directly without live CPS stamping."
                    : "Generated Coding 1 NCD carries a placeholder all-zero CPS (missing or invalid VIN); pass a valid 17-char VIN or stamp CPS before coding."
            );
        }
        out.put("sgbmid", sgbmId.toString());
        String genCafGen = detectCodingGenerationForCaf(cafTarget);
        out.put("caf_coding_generation", genCafGen);
        if (genOk) {
            out.put("coding_generation", detectNcdCodingGeneration(ncds[0], genCafGen));
        }
        out.put("fa", summarizeFa(fa, extractRawHeaderVin(faXml)));
        out.put("ncd_count", ncds != null ? ncds.length : 0);
        if (wroteNcd) {
            out.put("out_ncd_file", outNcdFile);
        }
        List<Map<String, Object>> list = new ArrayList<>();
        if (ncds != null) {
            for (NCD ncd : ncds) {
                if (ncd != null) list.add(serializeNcd(ncd));
            }
        }
        out.put("ncds", list);
        return out;
    }

    private static Map<String, Object> handleFwlToNcd(JsonObject req) throws Exception {
        String fwlFile = validateSafePath(reqString(req, "fwl_file"), false);
        String faFile = optString(req, "fa_file");
        String outNcdFile = optString(req, "out_ncd_file");

        // Uses readXmlFileSafely for validateSafePath, 64MB cap, and Windows-1252/ISO-8859-1/UTF-16 tolerance
        // (PSdZ Fwl2BAImpl parses plain-text .fwl in platform Cp1252; XML FWL inputs still get strict XXE check!)
        String fwlContent = stripBom(readXmlFileSafely(fwlFile));
        if (fwlContent.trim().startsWith("<")) {
            parseXmlSafely(fwlContent);
        }
        File fwlFileObj = new File(fwlFile);
        FWLCto fwl = logic.parseFwl(fwlFileObj);
        if (fwl == null) {
            throw new IllegalArgumentException("PSdZ parseFwl returned null for file: " + fwlFile);
        }
        NCD[] ncds = logic.generateNCD(new FWLCto[]{fwl});

        String cpsWarning = null;
        if (faFile != null && !faFile.isBlank() && ncds != null) {
            boolean requireCps = optBool(req, "require_cps_update", true);
            try {
                String cpsFaXml = readXmlFileSafely(faFile);
                FA fa = loadFaFromXml(cpsFaXml);
                String rawCpsVin = optString(req, "vin");
                if (rawCpsVin == null || rawCpsVin.isBlank()) rawCpsVin = extractRawHeaderVin(cpsFaXml);
                for (int i = 0; i < ncds.length; i++) {
                    if (ncds[i] != null) {
                        ncds[i] = updateCpsSafe(ncds[i], fa, rawCpsVin);
                    }
                }
            } catch (Throwable t) {
                if (requireCps) {
                    throw new IllegalStateException("CPS update failed for fa_file='" + faFile + "': " + compactErrorMessage(t), t);
                }
                cpsWarning = compactErrorMessage(t);
            }
        }

        boolean wroteNcd = false;
        if (outNcdFile != null && !outNcdFile.isBlank() && ncds != null && ncds.length > 0 && ncds[0] != null) {
            writeNcdToFile(ncds[0], outNcdFile);
            wroteNcd = true;
        }

        boolean fwlOk = ncds != null && ncds.length > 0 && ncds[0] != null;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", fwlOk);
        if (!fwlOk) {
            out.put("error", "PSdZ generateNCD from FWL returned empty/null result");
        }
        out.put("caf_id", fwl.getCAFID() != null ? fwl.getCAFID().toString() : null);
        out.put("input_function_count", fwl.getFunctions() != null ? fwl.getFunctions().size() : 0);
        if (wroteNcd) {
            out.put("out_ncd_file", outNcdFile);
        }
        if (cpsWarning != null) {
            out.put("cps_warning", cpsWarning);
        }
        List<Map<String, Object>> list = new ArrayList<>();
        if (ncds != null) {
            for (NCD ncd : ncds) {
                if (ncd != null) list.add(serializeNcd(ncd));
            }
        }
        out.put("ncds", list);
        return out;
    }

    private static Map<String, Object> handleNcdToFdl(JsonObject req) throws Exception {
        String cafTarget = reqString(req, "caf");
        SGBMID sgbmId = resolveSgbmId(cafTarget);
        Document cafDoc = loadCafDoc(cafTarget);
        NCD ncd = loadNcd(req, sgbmId, cafDoc);
        verifyNcdMatchesCafSgbmId(ncd, sgbmId, "ncd_to_fdl");
        FDL fdl = logic.generateFDL(ncd, sgbmId);
        if (fdl == null || fdl.getAsXML() == null) {
            throw new IllegalStateException("PSdZ generateFDL returned null or empty XML for " + sgbmId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("sgbmid", sgbmId.toString());
        out.put("fdl_xml", fdl.getAsXML());
        return out;
    }

    private static Map<String, byte[]> parseBlocksSpec(String blocksSpec) {
        Map<String, byte[]> map = new LinkedHashMap<>();
        for (String part : blocksSpec.split(",")) {
            String p = part.trim();
            if (p.isEmpty()) continue;
            String[] kv = p.split(":");
            if (kv.length != 2) throw new IllegalArgumentException("Expected DID:HEX, got: " + p);
            String did = normalizeDidHex(kv[0]);
            byte[] val = hexToBytes(kv[1].trim());
            byte[] prev = map.get(did);
            if (prev != null && !Arrays.equals(prev, val)) {
                throw new IllegalArgumentException("Duplicate conflicting block DID " + did + " in blocks_spec");
            }
            map.put(did, val);
        }
        return map;
    }

    private static Map<String, Object> serializeNcd(NCD ncd) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("valid", ncd.isValid());
        m.put("signed", ncd.isSigned());
        m.put("coding_version", ncd.getCodingVersion());
        m.put("coding_generation", detectNcdCodingGeneration(ncd, null));
        m.put("coding_area", ncd.getCodingArea());
        m.put("obd_crc32", ncd.getOBDCRC32());
        m.put("caf_id_hex", bytesToHex(ncd.getCafId()));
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
                bm.put("hex", bytesToHex(e.getUserData()));
                blocks.add(bm);
            }
        }
        m.put("coding1_blocks", blocks);
        if (ncd.getUserDataAdvancedCoding() != null && ncd.getUserDataAdvancedCoding().length > 0) {
            m.put("advanced_coding_hex", bytesToHex(ncd.getUserDataAdvancedCoding()));
        }
        return m;
    }

    // -------------------------------------------------------------------------
    // Generic JSON & Utility Helpers
    // -------------------------------------------------------------------------

    private static String reqString(JsonObject req, String key) {
        if (req == null || !req.has(key) || req.get(key).isJsonNull()) {
            throw new IllegalArgumentException("Missing required parameter: " + key);
        }
        String val = req.get(key).getAsString();
        if (val == null || val.isBlank()) {
            throw new IllegalArgumentException("Missing required parameter: " + key);
        }
        return val;
    }

    private static String optString(JsonObject obj, String key) {
        return obj != null && obj.has(key) && !obj.get(key).isJsonNull() ? obj.get(key).getAsString() : null;
    }

    private static Integer optInt(JsonObject obj, String key) {
        return obj != null && obj.has(key) && !obj.get(key).isJsonNull() ? obj.get(key).getAsInt() : null;
    }

    private static boolean optBool(JsonObject obj, String key, boolean fallback) {
        if (obj == null || !obj.has(key) || obj.get(key).isJsonNull()) {
            return fallback;
        }
        JsonElement el = obj.get(key);
        if (!el.isJsonPrimitive()) {
            throw new IllegalArgumentException("Expected boolean parameter for '" + key + "', got non-primitive JSON value.");
        }
        com.google.gson.JsonPrimitive prim = el.getAsJsonPrimitive();
        if (prim.isBoolean()) {
            return prim.getAsBoolean();
        }
        if (prim.isNumber()) {
            return prim.getAsBigDecimal().signum() != 0;
        }
        String s = prim.getAsString().trim().toLowerCase(Locale.ROOT);
        if (s.isEmpty()) {
            return fallback;
        }
        if ("true".equals(s) || "1".equals(s) || "yes".equals(s)) {
            return true;
        }
        if ("false".equals(s) || "0".equals(s) || "no".equals(s)) {
            return false;
        }
        throw new IllegalArgumentException("Invalid boolean value for '" + key + "': '" + prim.getAsString() + "'");
    }

    private static String compactErrorMessage(Throwable t) {
        if (t == null) return "Unknown error";
        String msg = t.getMessage();
        if (msg == null) return t.getClass().getSimpleName();
        int ncdDump = msg.indexOf(" :NCD [");
        if (ncdDump < 0) ncdDump = msg.indexOf(":NCD [");
        if (ncdDump > 0) {
            msg = msg.substring(0, ncdDump).trim();
        }
        if (msg.length() > 280) {
            msg = msg.substring(0, 280) + "...";
        }
        return t.getClass().getSimpleName() + ": " + msg;
    }

    private static String stripBom(String s) {
        if (s == null) return "";
        return s.startsWith("\uFEFF") ? s.substring(1) : s;
    }

    private static String normalizeEcuHex(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String clean = raw.trim().replace("0x", "").replace("0X", "");
        try {
            int v = Integer.parseInt(clean, 16);
            return String.format("0x%02X", v);
        } catch (NumberFormatException e) {
            return raw.trim().toUpperCase(Locale.ROOT);
        }
    }

    private static Set<String> normalizeHexFilterSet(List<String> hexList) {
        Set<String> out = new LinkedHashSet<>();
        if (hexList != null) {
            for (String h : hexList) {
                String n = normalizeEcuHex(h);
                if (n != null) out.add(n);
            }
        }
        return out;
    }

    private static String localName(Element el) {
        return el.getLocalName() != null ? el.getLocalName() : el.getTagName();
    }

    private static Element firstChildElement(Element parent, String tag) {
        if (parent == null) return null;
        NodeList kids = parent.getChildNodes();
        for (int i = 0; i < kids.getLength(); i++) {
            if (kids.item(i).getNodeType() == Node.ELEMENT_NODE) {
                Element e = (Element) kids.item(i);
                if (tag.equalsIgnoreCase(localName(e))) return e;
            }
        }
        return null;
    }

    private static String childText(Element parent, String tag) {
        Element c = firstChildElement(parent, tag);
        return c != null && c.getTextContent() != null ? c.getTextContent().trim() : null;
    }

    private static String extractUnitValsHex(Element container) {
        return extractUnitValsHex(container, 2);
    }

    private static String extractUnitValsHex(Element container, int unitHexWidth) {
        if (container == null) return null;
        int w = unitHexWidth >= 4 ? 4 : 2;
        String zeroPad = w == 4 ? "0000" : "00";
        NodeList kids = container.getChildNodes();
        Map<Integer, String> ordered = new HashMap<>();
        int maxPos = -1;
        for (int i = 0; i < kids.getLength(); i++) {
            if (kids.item(i).getNodeType() != Node.ELEMENT_NODE) continue;
            Element e = (Element) kids.item(i);
            if (!"unitVal".equalsIgnoreCase(localName(e))) continue;
            int pos = parseIntSafe(e.getAttribute("position"), maxPos + 1);
            String hex = e.getTextContent() != null ? e.getTextContent().trim().toUpperCase(Locale.ROOT) : "";
            if (hex.startsWith("0X")) hex = hex.substring(2);
            while (hex.length() < w) hex = "0" + hex;
            ordered.put(pos, hex);
            if (pos > maxPos) maxPos = pos;
        }
        if (maxPos < 0) return null;
        StringBuilder sb = new StringBuilder();
        for (int p = 0; p <= maxPos; p++) {
            sb.append(ordered.getOrDefault(p, zeroPad));
        }
        return sb.toString();
    }

    private static int parseIntSafe(String s, int fallback) {
        if (s == null || s.isBlank()) return fallback;
        try {
            return Integer.parseInt(s.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static int parseMask(String s) {
        if (s == null || s.isBlank()) return 0xFF;
        return parseMaskBigIntStrict(s).intValue();
    }

    private static String formatMaskBin(BigInteger bi, int minBits) {
        if (bi == null || bi.signum() < 0) return null;
        String raw = bi.toString(2);
        int targetBits = Math.max(minBits, ((raw.length() + 7) / 8) * 8);
        if (targetBits < 8) targetBits = 8;
        if (raw.length() < targetBits) {
            StringBuilder sb = new StringBuilder(targetBits + 1);
            for (int i = raw.length(); i < targetBits; i++) sb.append('0');
            sb.append(raw);
            sb.append('b');
            return sb.toString();
        }
        return raw + "b";
    }

    private static String formatMaskHexBig(BigInteger bi, int minHexChars) {
        if (bi == null || bi.signum() < 0) return null;
        String h = bi.toString(16).toUpperCase(Locale.ROOT);
        int target = Math.max(minHexChars, ((h.length() + 1) / 2) * 2);
        if (target < 2) target = 2;
        if (h.length() < target) {
            StringBuilder sb = new StringBuilder(target + 2);
            sb.append("0x");
            for (int i = h.length(); i < target; i++) sb.append('0');
            sb.append(h);
            return sb.toString();
        }
        return "0x" + h;
    }

    private static String formatMaskHex(String maskStr, int fallbackMask) {
        if (maskStr != null && !maskStr.isBlank()) {
            try {
                BigInteger bi = parseMaskBigIntStrict(maskStr);
                if (bi != null && bi.signum() >= 0) {
                    String h = bi.toString(16).toUpperCase(Locale.ROOT);
                    if (h.length() == 1) h = "0" + h;
                    return "0x" + h;
                }
            } catch (IllegalArgumentException ignored) {
            }
        }
        return (fallbackMask < 0 || fallbackMask > 0xFF)
            ? String.format("0x%X", fallbackMask & 0xFFFFFFFFL)
            : String.format("0x%02X", fallbackMask & 0xFF);
    }

    private static String normalizeDidHex(String raw) {
        if (raw == null) return "0x0000";
        String clean = raw.trim().replace("0x", "").replace("0X", "");
        try {
            int v = Integer.parseInt(clean, 16);
            return String.format("0x%04X", v);
        } catch (NumberFormatException e) {
            return raw.trim().toUpperCase(Locale.ROOT);
        }
    }

    private static String documentToString(Document doc) throws Exception {
        TransformerFactory tf = TransformerFactory.newInstance();
        try { tf.setFeature(javax.xml.XMLConstants.FEATURE_SECURE_PROCESSING, true); } catch (Throwable ignored) {}
        try { tf.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_DTD, ""); } catch (Throwable ignored) {}
        try { tf.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_STYLESHEET, ""); } catch (Throwable ignored) {}
        Transformer t = tf.newTransformer();
        t.setOutputProperty(OutputKeys.INDENT, "yes");
        t.setOutputProperty(OutputKeys.ENCODING, "UTF-8");
        StringWriter sw = new StringWriter();
        t.transform(new DOMSource(doc), new StreamResult(sw));
        return sw.toString();
    }

    private static String bytesToHex(byte[] b) {
        if (b == null) return null;
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte v : b) sb.append(String.format("%02X", v & 0xFF));
        return sb.toString();
    }

    private static byte[] hexToBytes(String hex) {
        String s = hex.replaceAll("\\s+", "");
        if (s.startsWith("0x") || s.startsWith("0X")) s = s.substring(2);
        if ((s.length() & 1) != 0) throw new IllegalArgumentException("Odd hex length");
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }
}
