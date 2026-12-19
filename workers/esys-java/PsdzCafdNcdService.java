import com.bmw.psdz.api.FDL;
import com.bmw.psdz.api.Logic;
import com.bmw.psdz.api.data.FA;
import com.bmw.psdz.api.data.FP;
import com.bmw.psdz.api.data.ProcessClass;
import com.bmw.psdz.api.data.SGBMID;
import com.bmw.psdz.api.data.SVT;
import com.bmw.psdz.api.data.VIN;
import com.bmw.psdz.api.data.caf.FWLCto;
import com.bmw.psdz.api.data.caf.NCD;
import com.bmw.psdz.api.data.caf.SubCVN;
import com.bmw.psdz.api.data.ecu.DiagAddress;
import com.bmw.psdz.api.data.ecu.ECU;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import java.io.File;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * CAFD/NCD decryption, structure inspection, block decoding, native FDL/block patching
 * (Coding 1 and Coding 2/3), NCD diffing, CPS VIN alignment, Motorola-S S0 generation,
 * BTLD signing, and strict bitmask/hex helpers.
 */
final class PsdzCafdNcdService {
    private PsdzCafdNcdService() {}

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

    static NCD[] generateNoVehicleNcdSafe(SGBMID[] sgbmIds, FA fa, FP fp) throws Exception {
        if (fa == null) {
            throw new IllegalArgumentException("FA is null");
        }
        return PsdzSessionManager.logic.generateNoVehicleNCD(sgbmIds, PsdzFaSvtTalService.ensureNonNullVinClone(fa), fp);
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

    static boolean isPlaceholderZeroCps(int[] cps) {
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
        if (!PsdzSessionManager.isUsableRealVin(cleanVin)) return;
        if (forceOverride || isPlaceholderZeroCps(ncd.getCodingProofStamp())) {
            ncd.setCodingProofStamp(PsdzPathXmlUtils.byteArrayToIntArray(new VIN(cleanVin).getCPS()));
        }
    }

    private static void restoreAuthenticCoding1CpsIfZero(NCD ncd, String rawVin) {
        restoreAuthenticCoding1CpsIfZero(ncd, rawVin, false);
    }

    static boolean cpsMatchesVin(int[] cps, String rawVin, boolean isAdvanced) {
        if (cps == null || rawVin == null || rawVin.isBlank()) return false;
        int[] expectedShort7 = PsdzPathXmlUtils.byteArrayToIntArray(new VIN(rawVin).getCPS());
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
        if (rawVin != null && !PsdzSessionManager.isUsableRealVin(rawVin)) {
            throw new IllegalArgumentException("Invalid or placeholder VIN for CPS update: '" + rawVin + "'");
        }
        if (cpsFa != null && rawVin != null) {
            String faVinNow = cpsFa.getVIN() != null ? cpsFa.getVIN().trim().toUpperCase(Locale.ROOT) : "";
            if (!faVinNow.equals(rawVin)) {
                if (!PsdzFaSvtTalService.trySetHeaderVin(cpsFa, rawVin)) {
                    // Explicit ECE/RoW non-NHTSA VIN override cannot be stored in FA header;
                    // do not fall back to the stale template FA VIN!
                    cpsFa = null;
                }
            }
        }
        if (cpsFa != null && PsdzSessionManager.isUsableRealVin(cpsFa.getVIN())) {
            NCD updated = PsdzSessionManager.logic.updateCps(ncd, cpsFa);
            if (updated == null) {
                throw new IllegalStateException("PSdZ logic.updateCps returned null");
            }
            return updated;
        }
        if (rawVin != null && PsdzSessionManager.isUsableRealVin(rawVin)) {
            byte[] cpsBytes = new VIN(rawVin).getCPS();
            int[] expectedCps = PsdzPathXmlUtils.byteArrayToIntArray(cpsBytes);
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

    private static int extractCafSignBlockAddress(Document cafDoc) {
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

    private static int extractCafTlidBlockAddress(Document cafDoc) {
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
        return (idHex != null && !idHex.isBlank()) ? PsdzPathXmlUtils.hexToBytes(idHex) : new byte[0];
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

    static void writeNcdToFile(NCD ncd, String outPath) throws Exception {
        if (ncd == null) {
            throw new IllegalArgumentException("Cannot write null NCD to file");
        }
        if (PsdzSessionManager.secureCoding == null) {
            throw new IllegalStateException("PSdZ SecureCoding service is not available for NCD serialization");
        }
        String serialized = PsdzSessionManager.secureCoding.serializeNcd(ncd);
        if (serialized == null) {
            throw new IllegalStateException("SecureCoding.serializeNcd returned null");
        }
        PsdzPathXmlUtils.writeStringAtomically(new File(outPath), serialized);
    }

    static boolean isWordMemoryLayout(String ml) {
        return ml != null && ml.trim().toUpperCase(Locale.ROOT).contains("WORD");
    }

    private static NCD loadNcdFromFile(String ncdFile) throws Exception {
        if (PsdzSessionManager.secureCoding == null) {
            throw new IllegalStateException("PSdZ SecureCoding service is not available for NCD deserialization");
        }
        // Uses readXmlFileSafely for validateSafePath, 64MB cap, UTF-16 BOM, XML encoding, and UTF-8 -> ISO-8859-1 fallback
        String content = PsdzPathXmlUtils.stripBom(PsdzPathXmlUtils.readXmlFileSafely(ncdFile));
        // XXE defense: PSdZ SecureCoding.deserializeNcd uses unhardened JAXB for Coding 2/3 XML NCDs!
        if (content.trim().startsWith("<")) {
            PsdzPathXmlUtils.parseXmlSafely(content);
        }
        NCD ncd = PsdzSessionManager.secureCoding.deserializeNcd(content);
        if (ncd == null) {
            throw new IllegalArgumentException("Failed to deserialize NCD file: " + ncdFile);
        }
        return ncd;
    }

    private static NCD loadNcd(JsonObject req, SGBMID sgbmId, Document cafDoc) throws Exception {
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

    /**
     * Strict hex-only mask parser for {@code xsd:hexBinary} fields (Coding 2/3 {@code <mask>}) and explicit {@code mask_hex}.
     * Never interprets trailing {@code b/B} as binary (so {@code "0b" -> 0x0B}, {@code "1b" -> 0x1B}).
     */
    static BigInteger parseMaskHexStrict(String maskStr) {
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

    static String extractFunctionValueHex(byte[] raw, int start, int end, int mask, String maskBin) {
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
            return PsdzPathXmlUtils.bytesToHex(slice);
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
        if (m == 0xFF) return PsdzPathXmlUtils.bytesToHex(slice);
        int shift = Integer.numberOfTrailingZeros(m);
        byte[] masked = new byte[span];
        for (int i = 0; i < span; i++) {
            masked[i] = (byte) (((slice[i] & 0xFF) & m) >>> shift);
        }
        return PsdzPathXmlUtils.bytesToHex(masked);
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
            byte[] valBytes = PsdzPathXmlUtils.hexToBytes(cleanHex);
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
        byte[] valBytes = PsdzPathXmlUtils.hexToBytes(cleanHex);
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
    static String matchOptionName(Map<String, Object> fn, String valueHex) {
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
        FA fa = PsdzFaSvtTalService.loadFaFromXml(faXml);
        PsdzFaSvtTalService.applyFaMutations(fa, req);
        FP fp = PsdzFaSvtTalService.generateFpSafe(fa);
        SGBMID sgbmId = PsdzSessionManager.resolveSgbmId(cafTarget);
        Document cafDoc = loadCafDoc(cafTarget);

        NCD ncd = loadNcd(req, sgbmId, cafDoc);
        Map<String, byte[]> blocks = ncdToBlockMap(ncd);
        boolean verified = PsdzSessionManager.logic.verifyNcdAgainstCafAndFp(ncd, PsdzSessionManager.toSgbmIdCto(sgbmId), fp);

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
                            diff.put("factory_hex", PsdzPathXmlUtils.bytesToHex(fe.getUserData()));
                            diff.put("candidate_hex", null);
                            factoryDiffs.add(diff);
                        } else if (!Arrays.equals(cand, fe.getUserData())) {
                            Map<String, Object> diff = new LinkedHashMap<>();
                            diff.put("did_hex", didHex);
                            diff.put("factory_len", fe.getUserData().length);
                            diff.put("candidate_len", cand.length);
                            diff.put("factory_hex", PsdzPathXmlUtils.bytesToHex(fe.getUserData()));
                            diff.put("candidate_hex", PsdzPathXmlUtils.bytesToHex(cand));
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
                            diff.put("candidate_hex", PsdzPathXmlUtils.bytesToHex(ce.getValue()));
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
        SVT svt = PsdzFaSvtTalService.loadSvtFromFile(svtFile);
        List<ECU> ecus = PsdzFaSvtTalService.getSvtEcuList(svt);
        SGBMID fallbackById = null;
        for (ECU ecu : ecus) {
            List<SGBMID> sgbms = PsdzFaSvtTalService.getEcuSgbms(svt, ecu);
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

    static Map<String, Object> handleSignNcd(JsonObject req) throws Exception {
        String cafTarget = PsdzPathXmlUtils.reqString(req, "caf");
        SGBMID sgbmId = PsdzSessionManager.resolveSgbmId(cafTarget);
        Document cafDoc = loadCafDoc(cafTarget);

        String btldTarget = PsdzPathXmlUtils.optString(req, "btld");
        SGBMID btldSgbmId = null;
        if (btldTarget != null && !btldTarget.isBlank()) {
            btldSgbmId = PsdzSessionManager.resolveSgbmId(btldTarget);
        } else {
            String svtFile = PsdzPathXmlUtils.optString(req, "svt_file");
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
        String outNcdFile = PsdzPathXmlUtils.optString(req, "out_ncd_file");

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("caf", sgbmId.toString());
        out.put("btld", btldSgbmId.toString());
        out.put("sign_key_id", btldSgbmId.toString());
        out.put("sign_did_hex", signDidHex);
        out.put("obd_crc32", ncd.getOBDCRC32());
        boolean signed = false;
        try {
            byte[] sig = PsdzSessionManager.logic.signCodingData(ncd, btldSgbmId);
            if (sig != null && sig.length > 0) {
                ncd.setSignature(sig);
                ncd.setSigned(true);
                ncd = ensureCoding1SignatureBlock(ncd, sig, cafSignAddr, sgbmId);
                signed = true;
                out.put("signed", true);
                out.put("signature_len", sig.length);
                out.put("signature_hex", PsdzPathXmlUtils.bytesToHex(sig));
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
    static Map<String, Object> handlePatchNcd(JsonObject req) throws Exception {
        String cafTarget = PsdzPathXmlUtils.reqString(req, "caf");
        SGBMID sgbmId = PsdzSessionManager.resolveSgbmId(cafTarget);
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
        String ncdFile = PsdzPathXmlUtils.optString(req, "ncd_file");
        String faFile = PsdzPathXmlUtils.optString(req, "fa_file");
        String blocksSpec = PsdzPathXmlUtils.optString(req, "blocks_spec");
        if (ncdFile != null && !ncdFile.isBlank()) {
            baseNcd = loadNcdFromFile(ncdFile);
            verifyNcdMatchesCafSgbmId(baseNcd, sgbmId, "patch_ncd");
        } else if (faFile != null && !faFile.isBlank()) {
            String faXmlTmp = PsdzPathXmlUtils.readXmlFileSafely(faFile);
            FA fa = PsdzFaSvtTalService.loadFaFromXml(faXmlTmp);
            PsdzFaSvtTalService.applyFaMutations(fa, req);
            FP fp = PsdzFaSvtTalService.generateFpSafe(fa);
            NCD[] ncds = generateNoVehicleNcdSafe(new SGBMID[]{sgbmId}, fa, fp);
            if (ncds == null || ncds.length == 0 || ncds[0] == null) {
                throw new IllegalStateException("PSdZ generateNoVehicleNCD returned empty result for " + sgbmId);
            }
            baseNcd = ncds[0];
            String explicitVinGen = PsdzPathXmlUtils.optString(req, "vin");
            String rawVinGen = (explicitVinGen != null && !explicitVinGen.isBlank()) ? explicitVinGen : PsdzFaSvtTalService.extractRawHeaderVin(faXmlTmp);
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
            String fnNameReq = PsdzPathXmlUtils.optString(po, "function_name");
            if (fnNameReq == null || fnNameReq.isBlank()) fnNameReq = PsdzPathXmlUtils.optString(po, "name");
            String didFilterReq = PsdzPathXmlUtils.optString(po, "did_hex");
            if (didFilterReq == null || didFilterReq.isBlank()) didFilterReq = PsdzPathXmlUtils.optString(po, "group_id");
            if (didFilterReq == null || didFilterReq.isBlank()) didFilterReq = PsdzPathXmlUtils.optString(po, "group");
            if (didFilterReq == null || didFilterReq.isBlank()) didFilterReq = PsdzPathXmlUtils.optString(po, "did");
            String normDid = (didFilterReq != null && !didFilterReq.isBlank()) ? PsdzPathXmlUtils.normalizeDidHex(didFilterReq) : null;
            Integer fnIndexReq = PsdzPathXmlUtils.optInt(po, "function_index");
            if (fnIndexReq == null) fnIndexReq = PsdzPathXmlUtils.optInt(po, "index");
            Integer startReq = PsdzPathXmlUtils.optInt(po, "start");
            Integer endReq = PsdzPathXmlUtils.optInt(po, "end");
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
            boolean allowTrimmedCoordFallback = PsdzPathXmlUtils.optBool(po, "allow_trimmed_coord_fallback", hasExplicitCoords);
            String optionNameReq = PsdzPathXmlUtils.optString(po, "option_name");
            String valueHexReq = PsdzPathXmlUtils.optString(po, "value_hex");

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
            req, PsdzSessionManager.logic, baseNcd, patchedNcd, sgbmId, cafTarget, cafDoc,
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
        String faFileForCps = PsdzPathXmlUtils.optString(req, "fa_file_for_cps");
        if (faFileForCps != null && !faFileForCps.isBlank()) {
            boolean requireCps = PsdzPathXmlUtils.optBool(req, "require_cps_update", true);
            try {
                String cpsFaXml = PsdzPathXmlUtils.readXmlFileSafely(faFileForCps);
                FA cpsFa = PsdzFaSvtTalService.loadFaFromXml(cpsFaXml);
                PsdzFaSvtTalService.applyFaMutations(cpsFa, req);
                String rawCpsVin = PsdzPathXmlUtils.optString(req, "vin");
                if (rawCpsVin == null || rawCpsVin.isBlank()) rawCpsVin = PsdzFaSvtTalService.extractRawHeaderVin(cpsFaXml);
                patchedNcd = updateCpsSafe(patchedNcd, cpsFa, rawCpsVin);
            } catch (Throwable t) {
                if (requireCps) {
                    throw new IllegalStateException("CPS update failed for fa_file_for_cps='" + faFileForCps + "': " + PsdzPathXmlUtils.compactErrorMessage(t), t);
                }
                warnings.add("updateCps warning: " + PsdzPathXmlUtils.compactErrorMessage(t));
            }
        }

        // Optional signing via BTLD or SVT lookup; fail-closed whenever btld, svt_file, or already-signed input NCD is passed (RT-3)
        boolean signed = false;
        String btldTarget = PsdzPathXmlUtils.optString(req, "btld");
        String svtFile = PsdzPathXmlUtils.optString(req, "svt_file");
        boolean baseWasSigned = baseNcd != null && baseNcd.isSigned();
        boolean requireSigned = PsdzPathXmlUtils.optBool(req, "require_signed",
            baseWasSigned || (btldTarget != null && !btldTarget.isBlank()) || (svtFile != null && !svtFile.isBlank()));
        String signError = null;
        if (baseWasSigned && (btldTarget == null || btldTarget.isBlank()) && (svtFile == null || svtFile.isBlank())) {
            signError = "Input NCD was signed, but neither btld nor svt_file was provided to re-sign patched NCD (pass btld/svt_file, or require_signed=false explicitly for offline preview only).";
            warnings.add(signError);
        }
        SGBMID btldSgbmId = null;
        if (btldTarget != null && !btldTarget.isBlank()) {
            try {
                btldSgbmId = PsdzSessionManager.resolveSgbmId(btldTarget);
            } catch (Throwable t) {
                signError = "btld resolution failed: " + PsdzPathXmlUtils.compactErrorMessage(t);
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
                signError = "svt_file BTLD lookup failed: " + PsdzPathXmlUtils.compactErrorMessage(t);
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
                signError = "signCodingData failed: " + PsdzPathXmlUtils.compactErrorMessage(t);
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
            warnings.add("generateSubCVN note: " + PsdzPathXmlUtils.compactErrorMessage(t));
        }

        String outNcdFile = PsdzPathXmlUtils.optString(req, "out_ncd_file");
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
        if (allowIncludeNcd && PsdzPathXmlUtils.optBool(req, "include_ncd", false)) {
            out.put("ncd", serializeNcd(patchedNcd));
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> handleDiffNcd(JsonObject req) throws Exception {
        String cafTarget = PsdzPathXmlUtils.reqString(req, "caf");
        String ncdFileA = PsdzPathXmlUtils.reqString(req, "ncd_file_a");
        String ncdFileB = PsdzPathXmlUtils.optString(req, "ncd_file_b");
        String faFileB = PsdzPathXmlUtils.optString(req, "fa_file_b");
        String didFilter = PsdzPathXmlUtils.optString(req, "did_filter");

        SGBMID sgbmId = PsdzSessionManager.resolveSgbmId(cafTarget);
        NCD ncdA = loadNcdFromFile(ncdFileA);
        verifyNcdMatchesCafSgbmId(ncdA, sgbmId, "diff_ncd:ncd_file_a");
        NCD ncdB;
        if (ncdFileB != null && !ncdFileB.isBlank()) {
            ncdB = loadNcdFromFile(ncdFileB);
            verifyNcdMatchesCafSgbmId(ncdB, sgbmId, "diff_ncd:ncd_file_b");
        } else if (faFileB != null && !faFileB.isBlank()) {
            FA faB = PsdzFaSvtTalService.loadFaFromXml(PsdzPathXmlUtils.readXmlFileSafely(faFileB));
            PsdzFaSvtTalService.applyFaMutations(faB, req);
            FP fpB = PsdzFaSvtTalService.generateFpSafe(faB);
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
                rbd.put("hex_a", PsdzPathXmlUtils.bytesToHex(rawA));
                rbd.put("hex_b", PsdzPathXmlUtils.bytesToHex(rawB));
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
                    rbd.put("hex_a", PsdzPathXmlUtils.bytesToHex(rawA));
                    rbd.put("hex_b", PsdzPathXmlUtils.bytesToHex(rawB));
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

    private static String extractCondOrInterpHex(Element parent, boolean isCoding23) {
        return extractCondOrInterpHex(parent, isCoding23, 2);
    }

    private static String extractCondOrInterpHex(Element parent, boolean isCoding23, int unitHexWidth) {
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
        byte[] vb = PsdzPathXmlUtils.hexToBytes(cleanHex);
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
        Element si = PsdzPathXmlUtils.firstChildElement(fnEl, "storageInfo");
        if (si == null) {
            if (elemNeed != null && vb.length != elemNeed) {
                throw new IllegalArgumentException(
                    "Coding 2/3 value for ncdDataType=" + dt + " requires exactly " + elemNeed + " byte(s), got " + vb.length + " (hex=" + cleanHex + ")"
                );
            }
            return;
        }
        int start = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si, "start"), -1);
        int end = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si, "end"), start);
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
        String maskRaw = PsdzPathXmlUtils.childText(si, "mask");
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
            Element defEl = PsdzPathXmlUtils.firstChildElement(fnEl, "defVal");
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
        Element si = PsdzPathXmlUtils.firstChildElement(fnEl, "storageInfo");
        if (si == null) return cleanHex;
        int start = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si, "start"), -1);
        int end = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si, "end"), start);
        String maskStr = PsdzPathXmlUtils.childText(si, "mask");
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
            byte[] valBytes = PsdzPathXmlUtils.hexToBytes(cleanHex);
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
        byte[] valBytes = PsdzPathXmlUtils.hexToBytes(cleanHex);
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
                    byte[] parsedCur = PsdzPathXmlUtils.hexToBytes(curHex);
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
            return PsdzPathXmlUtils.bytesToHex(outBytes);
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

    static Map<String, Object> handlePatchFdl(JsonObject req) throws Exception {
        String cafTarget = PsdzPathXmlUtils.reqString(req, "caf");
        SGBMID sgbmId = PsdzSessionManager.resolveSgbmId(cafTarget);
        if (!req.has("patches") || !req.get("patches").isJsonArray()) {
            throw new IllegalArgumentException("Missing required parameter: patches (JSON array)");
        }
        JsonArray patchesArr = req.getAsJsonArray("patches");
        List<String> warnings = new ArrayList<>();

        // 1. Load base NCD (ncd_file, fa_file, or blocks_spec)
        NCD baseNcd;
        FA faForGen = null;
        FP fpForGen = null;
        String ncdFile = PsdzPathXmlUtils.optString(req, "ncd_file");
        String faFile = PsdzPathXmlUtils.optString(req, "fa_file");
        String blocksSpec = PsdzPathXmlUtils.optString(req, "blocks_spec");
        if (ncdFile != null && !ncdFile.isBlank()) {
            baseNcd = loadNcdFromFile(ncdFile);
            verifyNcdMatchesCafSgbmId(baseNcd, sgbmId, "patch_fdl");
            if (faFile != null && !faFile.isBlank()) {
                faForGen = PsdzFaSvtTalService.loadFaFromXml(PsdzPathXmlUtils.readXmlFileSafely(faFile));
                PsdzFaSvtTalService.applyFaMutations(faForGen, req);
                fpForGen = PsdzFaSvtTalService.generateFpSafe(faForGen);
            }
        } else if (faFile != null && !faFile.isBlank()) {
            String faXmlTmp = PsdzPathXmlUtils.readXmlFileSafely(faFile);
            faForGen = PsdzFaSvtTalService.loadFaFromXml(faXmlTmp);
            PsdzFaSvtTalService.applyFaMutations(faForGen, req);
            fpForGen = PsdzFaSvtTalService.generateFpSafe(faForGen);
            NCD[] ncds = generateNoVehicleNcdSafe(new SGBMID[]{sgbmId}, faForGen, fpForGen);
            if (ncds == null || ncds.length == 0 || ncds[0] == null) {
                throw new IllegalStateException("PSdZ generateNoVehicleNCD returned empty result for " + sgbmId);
            }
            baseNcd = ncds[0];
            String explicitVinGen = PsdzPathXmlUtils.optString(req, "vin");
            String rawVinGen = (explicitVinGen != null && !explicitVinGen.isBlank()) ? explicitVinGen : PsdzFaSvtTalService.extractRawHeaderVin(faXmlTmp);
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
        FDL fdl = PsdzSessionManager.logic.generateFDL(baseNcd, sgbmId);
        if (fdl == null) {
            throw new IllegalStateException("PSdZ logic.generateFDL returned null for " + sgbmId);
        }
        String fdlXml = fdl.getAsXML();
        if (fdlXml == null || fdlXml.isBlank()) {
            throw new IllegalStateException("PSdZ FDL.getAsXML() returned empty XML for " + sgbmId);
        }

        Document doc = PsdzPathXmlUtils.parseXmlSafely(PsdzPathXmlUtils.stripBom(fdlXml));
        String nsUri = doc.getDocumentElement() != null ? doc.getDocumentElement().getNamespaceURI() : null;

        boolean isWordLayout = false;
        NodeList sweHeaders = doc.getElementsByTagName("*");
        Map<String, String> coding23GroupNames = new LinkedHashMap<>();
        List<FdlFunctionRef> allFunctions = new ArrayList<>();
        Map<String, Integer> groupCounters = new HashMap<>();

        for (int i = 0; i < sweHeaders.getLength(); i++) {
            if (sweHeaders.item(i).getNodeType() != Node.ELEMENT_NODE) continue;
            Element el = (Element) sweHeaders.item(i);
            String ln = PsdzPathXmlUtils.localName(el);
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
            String ln = PsdzPathXmlUtils.localName(el);
            if ("datagroup".equalsIgnoreCase(ln)) {
                String dgId = el.getAttribute("address");
                if (dgId == null || dgId.isBlank()) dgId = el.getAttribute("id");
                if (dgId == null || dgId.isBlank()) dgId = el.getAttribute("did");
                String dgDidHex = (dgId != null && !dgId.isBlank()) ? PsdzPathXmlUtils.normalizeDidHex(dgId) : null;
                String dgName = el.getAttribute("name");
                int fnIdx = 0;
                NodeList kids = el.getChildNodes();
                for (int k = 0; k < kids.getLength(); k++) {
                    if (kids.item(k).getNodeType() != Node.ELEMENT_NODE) continue;
                    Element child = (Element) kids.item(k);
                    if (!"function".equalsIgnoreCase(PsdzPathXmlUtils.localName(child))) continue;
                    boolean fnUsesCoding23 = isAdv || (PsdzPathXmlUtils.firstChildElement(child, "storageInfo") == null
                        && (PsdzPathXmlUtils.firstChildElement(PsdzPathXmlUtils.firstChildElement(child, "interpretation"), "value") != null
                            || PsdzPathXmlUtils.firstChildElement(PsdzPathXmlUtils.firstChildElement(child, "defVal"), "value") != null));
                    allFunctions.add(new FdlFunctionRef(el, dgDidHex, dgName, child, fnIdx, fnUsesCoding23));
                    fnIdx++;
                }
            } else if ("function".equalsIgnoreCase(ln)) {
                Node parentNode = el.getParentNode();
                String parentLocal = (parentNode instanceof Element) ? PsdzPathXmlUtils.localName((Element) parentNode) : "";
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
            String wantDid = PsdzPathXmlUtils.optString(po, "did_hex");
            if (wantDid == null || wantDid.isBlank()) wantDid = PsdzPathXmlUtils.optString(po, "group_id");
            if (wantDid == null || wantDid.isBlank()) wantDid = PsdzPathXmlUtils.optString(po, "group");
            if (wantDid == null || wantDid.isBlank()) wantDid = PsdzPathXmlUtils.optString(po, "did");
            String normDid = (wantDid != null && !wantDid.isBlank()) ? PsdzPathXmlUtils.normalizeDidHex(wantDid) : null;
            String wantGroupRaw = (wantDid != null && !wantDid.isBlank()) ? wantDid.trim() : null;
            String wantNameRaw = PsdzPathXmlUtils.optString(po, "function_name");
            if (wantNameRaw == null || wantNameRaw.isBlank()) wantNameRaw = PsdzPathXmlUtils.optString(po, "name");
            String wantName = (wantNameRaw != null && !wantNameRaw.isBlank()) ? wantNameRaw.trim() : null;
            if (".".equals(wantName)) {
                throw new IllegalArgumentException(
                    "FDL patch[" + pIdx + "] cannot match trimmed placeholder function_name='.'; use did_hex + function_index or start instead."
                );
            }
            Integer wantIndex = PsdzPathXmlUtils.optInt(po, "function_index");
            if (wantIndex == null) wantIndex = PsdzPathXmlUtils.optInt(po, "index");
            Integer wantStart = PsdzPathXmlUtils.optInt(po, "start");
            Integer wantEnd = PsdzPathXmlUtils.optInt(po, "end");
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
            boolean allowTrimmedCoordFallback = PsdzPathXmlUtils.optBool(po, "allow_trimmed_coord_fallback", hasExplicitFdlCoords);
            String wantFnId = PsdzPathXmlUtils.optString(po, "function_id");
            if (wantFnId == null || wantFnId.isBlank()) wantFnId = PsdzPathXmlUtils.optString(po, "id");
            if (wantFnId != null && wantFnId.isBlank()) wantFnId = null;

            if (wantName == null && wantIndex == null && wantStart == null && wantFnId == null) {
                throw new IllegalArgumentException(
                    "FDL patch[" + pIdx + "] requires at least one selector: function_name, function_index, start, or function_id"
                );
            }
            String wantOpt = PsdzPathXmlUtils.optString(po, "option_name");
            String wantHex = PsdzPathXmlUtils.optString(po, "value_hex");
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
                    Element si = PsdzPathXmlUtils.firstChildElement(ref.fnEl, "storageInfo");
                    if (si == null) continue;
                    if (wantStart != null) {
                        int st = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si, "start"), -1);
                        if (st != wantStart) continue;
                    }
                    if (wantEnd != null) {
                        int en = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si, "end"), PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si, "start"), -1));
                        if (en != wantEnd) continue;
                    }
                    if (wantMask != null) {
                        String ms = PsdzPathXmlUtils.childText(si, "mask");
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
                    if (!canRecalcAsil && !PsdzPathXmlUtils.optBool(req, "allow_stale_asil_crc", false)) {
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
                    : PsdzPathXmlUtils.parseHexOrInt(matchedRef.groupKey, -1);
                if (targetBlockAddr > 0 && ((fdlSignAddr != 0 && targetBlockAddr == fdlSignAddr) || (fdlTlidAddr != 0 && targetBlockAddr == fdlTlidAddr))) {
                    throw new IllegalArgumentException("Refusing to patch protected signature/TLID block " + matchedRef.groupKey);
                }
            }
            Element interpEl = PsdzPathXmlUtils.firstChildElement(matchedFn, "interpretation");
            if (interpEl == null) {
                interpEl = nsUri != null ? doc.createElementNS(nsUri, "interpretation") : doc.createElement("interpretation");
                // Respect XSD <xsd:sequence>: insert <interpretation> immediately after <storageInfo> (or before <defVal>/<condParam>)
                Element storageEl = PsdzPathXmlUtils.firstChildElement(matchedFn, "storageInfo");
                Element defValEl = PsdzPathXmlUtils.firstChildElement(matchedFn, "defVal");
                Element firstCondEl = PsdzPathXmlUtils.firstChildElement(matchedFn, "condParam");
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
            String oldOpt = PsdzPathXmlUtils.childText(interpEl, "paramName");

            String resolvedHex = null;
            String resolvedOptName = null;
            if (wantOpt != null && !wantOpt.isBlank()) {
                Set<String> matchedOptHexes = new LinkedHashSet<>();
                NodeList fnKids = matchedFn.getChildNodes();
                for (int k = 0; k < fnKids.getLength(); k++) {
                    if (fnKids.item(k).getNodeType() != Node.ELEMENT_NODE) continue;
                    Element fk = (Element) fnKids.item(k);
                    if (!"condParam".equalsIgnoreCase(PsdzPathXmlUtils.localName(fk))) continue;
                    String pn = PsdzPathXmlUtils.childText(fk, "paramName");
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
                    if (!"condParam".equalsIgnoreCase(PsdzPathXmlUtils.localName(fk))) continue;
                    String ch = extractCondOrInterpHex(fk, fnIsCoding23, fdlUnitHexWidth);
                    if (ch != null && ch.equalsIgnoreCase(resolvedHex)) {
                        String candName = PsdzPathXmlUtils.childText(fk, "paramName");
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
            Element pnEl = PsdzPathXmlUtils.firstChildElement(interpEl, "paramName");
            if (pnEl == null) {
                pnEl = nsUri != null ? doc.createElementNS(nsUri, "paramName") : doc.createElement("paramName");
                interpEl.insertBefore(pnEl, interpEl.getFirstChild());
            }
            pnEl.setTextContent((resolvedOptName != null && !resolvedOptName.isBlank()) ? resolvedOptName : "WERTE");

            if (fnIsCoding23) {
                // Coding 2/3 schema: <interpretation><paramName>...</paramName><value>HEX</value></interpretation>
                Element oldVals = PsdzPathXmlUtils.firstChildElement(interpEl, "values");
                if (oldVals != null) interpEl.removeChild(oldVals);
                Element valEl = PsdzPathXmlUtils.firstChildElement(interpEl, "value");
                if (valEl == null) {
                    valEl = nsUri != null ? doc.createElementNS(nsUri, "value") : doc.createElement("value");
                    interpEl.appendChild(valEl);
                }
                valEl.setTextContent(resolvedHex.toUpperCase(Locale.ROOT));
            } else {
                // Coding 1 schema: <interpretation><paramName>...</paramName><values><unitVal position="i">XX</unitVal></values></interpretation>
                Element valsEl = PsdzPathXmlUtils.firstChildElement(interpEl, "values");
                if (valsEl == null) {
                    valsEl = nsUri != null ? doc.createElementNS(nsUri, "values") : doc.createElement("values");
                    interpEl.appendChild(valsEl);
                } else {
                    while (valsEl.hasChildNodes()) {
                        valsEl.removeChild(valsEl.getFirstChild());
                    }
                }
                byte[] newBytes = PsdzPathXmlUtils.hexToBytes(resolvedHex);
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

            Element recSi = PsdzPathXmlUtils.firstChildElement(matchedFn, "storageInfo");
            Integer recStart = null;
            Integer recEnd = null;
            String recMaskHex = null;
            String recMaskBin = null;
            if (recSi != null) {
                int rSt = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(recSi, "start"), -1);
                if (rSt >= 0) {
                    recStart = rSt;
                    recEnd = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(recSi, "end"), rSt);
                }
                String rMs = PsdzPathXmlUtils.childText(recSi, "mask");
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
        String patchedFdlXml = PsdzPathXmlUtils.documentToString(doc);
        fdl.parseXML(patchedFdlXml, sgbmId);

        NCD patchedNcd = null;
        boolean reqUseGenNcd = PsdzPathXmlUtils.optBool(req, "use_generate_ncd", false) || touchedAsilFunction;
        boolean allowStaleAsil = PsdzPathXmlUtils.optBool(req, "allow_stale_asil_crc", false);
        if (reqUseGenNcd && faForGen != null && fpForGen != null) {
            NCD[] genArr = PsdzSessionManager.logic.generateNCD(PsdzFaSvtTalService.ensureNonNullVinClone(faForGen), fpForGen, new FDL[]{fdl});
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
            req, PsdzSessionManager.logic, baseNcd, patchedNcd, sgbmId, cafTarget, cafDocForFdl,
            fdlSignAddr, fdlTlidAddr,
            true, false, false,
            appliedPatches, warnings, fdlExtras
        );
    }

    static Map<String, Object> tryDiffAdvancedCodingViaFdl(NCD ncdA, NCD ncdB, SGBMID sgbmId, String didFilter) {
        try {
            FDL fdlA = PsdzSessionManager.logic.generateFDL(ncdA, sgbmId);
            FDL fdlB = PsdzSessionManager.logic.generateFDL(ncdB, sgbmId);
            if (fdlA == null || fdlB == null) return null;
            String xmlA = fdlA.getAsXML();
            String xmlB = fdlB.getAsXML();
            if (xmlA == null || xmlB == null || xmlA.isBlank() || xmlB.isBlank()) return null;

            Map<String, String> mapA = extractFdlFunctionValues(xmlA);
            Map<String, String> mapB = extractFdlFunctionValues(xmlB);
            if (mapA.isEmpty() && mapB.isEmpty()) return null;

            String normDidFilter = (didFilter != null && !didFilter.isBlank()) ? PsdzPathXmlUtils.normalizeDidHex(didFilter) : null;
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
        Document doc = PsdzPathXmlUtils.parseXmlSafely(PsdzPathXmlUtils.stripBom(fdlXml));
        boolean isWordLayout = false;
        NodeList nodes = doc.getElementsByTagName("*");
        for (int i = 0; i < nodes.getLength(); i++) {
            if (nodes.item(i).getNodeType() != Node.ELEMENT_NODE) continue;
            Element el = (Element) nodes.item(i);
            if ("sweHeader".equalsIgnoreCase(PsdzPathXmlUtils.localName(el))) {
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
            String tag = PsdzPathXmlUtils.localName(el).toLowerCase(Locale.ROOT);
            if ("function".equals(tag) || "parameter".equals(tag) || "codingfunction".equals(tag) || "functioncrc".equals(tag)) {
                String rawName = el.getAttribute("name");
                String fnId = el.getAttribute("id");
                String groupCtx = "";
                Node parent = el.getParentNode();
                if (parent instanceof Element && "datagroup".equalsIgnoreCase(PsdzPathXmlUtils.localName((Element) parent))) {
                    Element dg = (Element) parent;
                    String addr = dg.getAttribute("address");
                    if (addr == null || addr.isBlank()) addr = dg.getAttribute("id");
                    if (addr != null && !addr.isBlank()) groupCtx = PsdzPathXmlUtils.normalizeDidHex(addr) + "/";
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
                    Element si = PsdzPathXmlUtils.firstChildElement(el, "storageInfo");
                    String st = PsdzPathXmlUtils.childText(si, "start");
                    String msk = PsdzPathXmlUtils.childText(si, "mask");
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
                    Element interp = PsdzPathXmlUtils.firstChildElement(el, "interpretation");
                    if (interp != null) {
                        String hexV = extractCondOrInterpHex(interp, false, unitHexWidth);
                        String pn = PsdzPathXmlUtils.childText(interp, "paramName");
                        if (hexV != null && !hexV.isBlank()) {
                            val = (pn != null && !pn.isBlank() && !".".equals(pn)) ? (pn + " (0x" + hexV + ")") : ("0x" + hexV);
                        } else if (pn != null && !pn.isBlank()) {
                            val = pn;
                        }
                    }
                }
                if (val == null || val.isBlank()) {
                    Element valChild = PsdzPathXmlUtils.firstChildElement(el, "value");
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

        res.put("caf_schema_version", extractCafSchemaVersion(doc));
        res.put("coding_generation", detectCafCodingGeneration(doc));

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
            fm.put("coding_schema", "coding23");
            String ncdDataType = child.getAttribute("ncdDataType");
            if (ncdDataType != null && !ncdDataType.isBlank()) fm.put("ncd_data_type", ncdDataType.trim());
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

    static Map<String, Object> handleGenerateNcd(JsonObject req) throws Exception {
        String faFile = PsdzPathXmlUtils.reqString(req, "fa_file");
        String cafTarget = PsdzPathXmlUtils.reqString(req, "caf");
        String faXml = PsdzPathXmlUtils.readXmlFileSafely(faFile);
        FA fa = PsdzFaSvtTalService.loadFaFromXml(faXml);
        PsdzFaSvtTalService.applyFaMutations(fa, req);

        FP fp = PsdzFaSvtTalService.generateFpSafe(fa);
        SGBMID sgbmId = PsdzSessionManager.resolveSgbmId(cafTarget);

        NCD[] ncds = generateNoVehicleNcdSafe(new SGBMID[]{sgbmId}, fa, fp);
        String explicitVinGen = PsdzPathXmlUtils.optString(req, "vin");
        String rawVinGen = (explicitVinGen != null && !explicitVinGen.isBlank()) ? explicitVinGen : PsdzFaSvtTalService.extractRawHeaderVin(faXml);
        boolean cpsPlaceholderZero = false;
        if (ncds != null && ncds.length > 0 && ncds[0] != null) {
            restoreAuthenticCoding1CpsIfZero(ncds[0], rawVinGen, explicitVinGen != null && !explicitVinGen.isBlank());
            cpsPlaceholderZero = isPlaceholderZeroCps(ncds[0].getCodingProofStamp());
        }
        String outNcdFile = PsdzPathXmlUtils.optString(req, "out_ncd_file");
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
        out.put("fa", PsdzFaSvtTalService.summarizeFa(fa, PsdzFaSvtTalService.extractRawHeaderVin(faXml)));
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

    static Map<String, Object> handleFwlToNcd(JsonObject req) throws Exception {
        String fwlFile = PsdzPathXmlUtils.validateSafePath(PsdzPathXmlUtils.reqString(req, "fwl_file"), false);
        String faFile = PsdzPathXmlUtils.optString(req, "fa_file");
        String outNcdFile = PsdzPathXmlUtils.optString(req, "out_ncd_file");

        // Uses readXmlFileSafely for validateSafePath, 64MB cap, and Windows-1252/ISO-8859-1/UTF-16 tolerance
        // (PSdZ Fwl2BAImpl parses plain-text .fwl in platform Cp1252; XML FWL inputs still get strict XXE check!)
        String fwlContent = PsdzPathXmlUtils.stripBom(PsdzPathXmlUtils.readXmlFileSafely(fwlFile));
        if (fwlContent.trim().startsWith("<")) {
            PsdzPathXmlUtils.parseXmlSafely(fwlContent);
        }
        File fwlFileObj = new File(fwlFile);
        FWLCto fwl = PsdzSessionManager.logic.parseFwl(fwlFileObj);
        if (fwl == null) {
            throw new IllegalArgumentException("PSdZ parseFwl returned null for file: " + fwlFile);
        }
        NCD[] ncds = PsdzSessionManager.logic.generateNCD(new FWLCto[]{fwl});

        String cpsWarning = null;
        if (faFile != null && !faFile.isBlank() && ncds != null) {
            boolean requireCps = PsdzPathXmlUtils.optBool(req, "require_cps_update", true);
            try {
                String cpsFaXml = PsdzPathXmlUtils.readXmlFileSafely(faFile);
                FA fa = PsdzFaSvtTalService.loadFaFromXml(cpsFaXml);
                String rawCpsVin = PsdzPathXmlUtils.optString(req, "vin");
                if (rawCpsVin == null || rawCpsVin.isBlank()) rawCpsVin = PsdzFaSvtTalService.extractRawHeaderVin(cpsFaXml);
                for (int i = 0; i < ncds.length; i++) {
                    if (ncds[i] != null) {
                        ncds[i] = updateCpsSafe(ncds[i], fa, rawCpsVin);
                    }
                }
            } catch (Throwable t) {
                if (requireCps) {
                    throw new IllegalStateException("CPS update failed for fa_file='" + faFile + "': " + PsdzPathXmlUtils.compactErrorMessage(t), t);
                }
                cpsWarning = PsdzPathXmlUtils.compactErrorMessage(t);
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

    static Map<String, Object> handleNcdToFdl(JsonObject req) throws Exception {
        String cafTarget = PsdzPathXmlUtils.reqString(req, "caf");
        SGBMID sgbmId = PsdzSessionManager.resolveSgbmId(cafTarget);
        Document cafDoc = loadCafDoc(cafTarget);
        NCD ncd = loadNcd(req, sgbmId, cafDoc);
        verifyNcdMatchesCafSgbmId(ncd, sgbmId, "ncd_to_fdl");
        FDL fdl = PsdzSessionManager.logic.generateFDL(ncd, sgbmId);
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

    private static Map<String, Object> serializeNcd(NCD ncd) {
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
            if (!"unitVal".equalsIgnoreCase(PsdzPathXmlUtils.localName(e))) continue;
            int pos = PsdzPathXmlUtils.parseIntSafe(e.getAttribute("position"), maxPos + 1);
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
}
