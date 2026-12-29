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
import java.util.Set;

/**
 * Native NCD generation, FWL-to-NCD conversion, NCD-to-FDL extraction, Coding 1 and Coding 2/3
 * block/FDL patching, Motorola-S S0 record building, CPS VIN alignment, and BTLD signing.
 */
final class PsdzNcdPatcher {
    private PsdzNcdPatcher() {}

    static NCD[] generateNoVehicleNcdSafe(SGBMID[] sgbmIds, FA fa, FP fp) throws Exception {
        if (fa == null) {
            throw new IllegalArgumentException("FA is null");
        }
        return PsdzSessionManager.logic.generateNoVehicleNCD(sgbmIds, PsdzFaService.ensureNonNullVinClone(fa), fp);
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
        if (ncd == null || PsdzCafdInspector.isAdvancedCodingNcd(ncd)) return;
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
                if (!PsdzFaService.trySetHeaderVin(cpsFa, rawVin)) {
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
            if (!PsdzCafdInspector.isAdvancedCodingNcd(ncd)) {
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
        if (ncd == null || signBlockAddr == 0 || PsdzCafdInspector.isAdvancedCodingNcd(ncd)) return ncd;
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

    /**
     * Ensures a Coding 1 NCD carries the authoritative CAF signatureBlockAddress &amp; tlidBlockAddress before
     * {@code logic.signCodingData} (file-loaded unsigned NCDs have {@code signatureBlockAddress == lastS2BlockAddr}
     * and {@code tlidBlockAddress == 0} from {@code Ncd1BAImpl.fromString}).
     */
    private static NCD alignCoding1NcdMetadataFromCaf(NCD ncd, Document cafDoc, SGBMID sgbmId) {
        if (ncd == null || cafDoc == null || PsdzCafdInspector.isAdvancedCodingNcd(ncd)) {
            return ncd;
        }
        int cafSignAddr = PsdzCafdInspector.extractCafSignBlockAddress(cafDoc);
        int cafTlidAddr = PsdzCafdInspector.extractCafTlidBlockAddress(cafDoc);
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

    static String buildMotorolaSString(SGBMID sgbmId, List<NCD.Coding1NcdEntry> entries) {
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

    private static NCD ensureCoding1SignatureBlock(NCD ncd, byte[] sig, int fallbackSignBlockAddr) {
        return ensureCoding1SignatureBlock(ncd, sig, fallbackSignBlockAddr, null);
    }

    private static NCD ensureCoding1SignatureBlock(NCD ncd, byte[] sig, int cafSignBlockAddr, SGBMID sgbmId) {
        if (ncd == null || sig == null || sig.length == 0 || PsdzCafdInspector.isAdvancedCodingNcd(ncd)) {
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

    static SGBMID resolveBtldFromSvt(String svtFile, SGBMID cafSgbmId) throws Exception {
        return resolveBtldFromSvt(svtFile, cafSgbmId, null);
    }

    static SGBMID resolveBtldFromSvt(String svtFile, SGBMID cafSgbmId, String ecuAddrFilter) throws Exception {
        if (svtFile == null || svtFile.isBlank()) return null;
        SVT svt = PsdzSvtTalKisService.loadSvtFromFile(svtFile);
        return resolveBtldFromSvt(svt, cafSgbmId, ecuAddrFilter);
    }

    static SGBMID resolveBtldFromSvt(SVT svt, SGBMID cafSgbmId, String ecuAddrFilter) {
        if (svt == null || cafSgbmId == null) return null;
        String normEcuFilter = (ecuAddrFilter != null && !ecuAddrFilter.isBlank())
            ? PsdzPathXmlUtils.normalizeEcuHex(ecuAddrFilter) : null;
        Map<String, SGBMID> exactBtlds = new LinkedHashMap<>();
        Set<String> exactDetails = new LinkedHashSet<>();
        Map<String, SGBMID> idBtlds = new LinkedHashMap<>();
        Set<String> idDetails = new LinkedHashSet<>();
        for (ECU ecu : PsdzSvtTalKisService.getSvtEcuList(svt)) {
            String ecuAddr = (ecu != null && ecu.getPrimaryKey() != null && ecu.getPrimaryKey().getDiagAddress() != null)
                ? PsdzPathXmlUtils.normalizeEcuHex(ecu.getPrimaryKey().getDiagAddress().getOffsetAsHex()) : null;
            if (normEcuFilter != null && (ecuAddr == null || !normEcuFilter.equalsIgnoreCase(ecuAddr))) {
                continue;
            }
            List<SGBMID> sgbms = PsdzSvtTalKisService.getEcuSgbms(svt, ecu);
            boolean exactCaf = false;
            boolean idCaf = false;
            List<SGBMID> ecuBtlds = new ArrayList<>();
            for (SGBMID s : sgbms) {
                if (s == null) continue;
                if (s.getProcessClass() == ProcessClass.PC_BTLD) {
                    ecuBtlds.add(s);
                }
                if (s.equals(cafSgbmId)) {
                    exactCaf = true;
                } else if (s.getProcessClass() == ProcessClass.PC_CAFD
                    && s.getID() != null && s.getID().equalsIgnoreCase(cafSgbmId.getID())) {
                    idCaf = true;
                }
            }
            String ecuTag = ecuAddr != null ? ecuAddr : "unknown-ECU";
            for (SGBMID b : ecuBtlds) {
                String bk = b.toString().toUpperCase(Locale.ROOT);
                if (exactCaf) {
                    exactBtlds.putIfAbsent(bk, b);
                    exactDetails.add(ecuTag + "->" + b);
                } else if (idCaf) {
                    idBtlds.putIfAbsent(bk, b);
                    idDetails.add(ecuTag + "->" + b);
                }
            }
        }
        // Prefer exact versioned CAFD match before bare ID fallback; reject ambiguous BTLDs across ECUs (A04)
        if (exactBtlds.size() == 1) return exactBtlds.values().iterator().next();
        if (exactBtlds.size() > 1) {
            throw new IllegalArgumentException(
                "Ambiguous BTLD in SVT for CAFD " + cafSgbmId + " across multiple ECUs ("
                + String.join(", ", exactDetails) + "); specify explicit btld or target ecu_addr."
            );
        }
        if (idBtlds.size() == 1) return idBtlds.values().iterator().next();
        if (idBtlds.size() > 1) {
            throw new IllegalArgumentException(
                "Ambiguous BTLD in SVT for CAFD ID " + cafSgbmId + " across multiple ECUs ("
                + String.join(", ", idDetails) + "); specify explicit btld or target ecu_addr."
            );
        }
        return null;
    }

    private static String formatResolvedBtldHex(SGBMID btldSgbmId) {
        if (btldSgbmId == null) return null;
        long id = btldSgbmId.getIDAsLong() & 0xFFFFFFFFL;
        return id != 0L ? String.format("%08X", id) : null;
    }

    static Map<String, Object> handleSignNcd(JsonObject req) throws Exception {
        String cafTarget = PsdzPathXmlUtils.reqString(req, "caf");
        SGBMID sgbmId = PsdzSessionManager.resolveSgbmId(cafTarget);
        Document cafDoc = PsdzCafdInspector.loadCafDoc(cafTarget);

        String btldTarget = PsdzPathXmlUtils.optString(req, "btld");
        String ecuAddr = PsdzPathXmlUtils.optString(req, "ecu_addr");
        if (ecuAddr == null || ecuAddr.isBlank()) ecuAddr = PsdzPathXmlUtils.optString(req, "diag_addr");
        SGBMID btldSgbmId = null;
        if (btldTarget != null && !btldTarget.isBlank()) {
            btldSgbmId = PsdzSessionManager.resolveSgbmId(btldTarget);
        } else {
            String svtFile = PsdzPathXmlUtils.optString(req, "svt_file");
            if (svtFile != null && !svtFile.isBlank()) {
                btldSgbmId = resolveBtldFromSvt(svtFile, sgbmId, ecuAddr);
            }
        }
        if (btldSgbmId == null) {
            throw new IllegalArgumentException("Missing required parameter: btld (or svt_file containing matching ECU BTLD)");
        }

        int cafSignAddr = PsdzCafdInspector.extractCafSignBlockAddress(cafDoc);
        String signDidHex = cafSignAddr != 0 ? String.format("0x%04X", cafSignAddr) : null;

        NCD ncd = PsdzCafdInspector.loadNcd(req, sgbmId, cafDoc);
        PsdzCafdInspector.verifyNcdMatchesCafSgbmId(ncd, sgbmId, "sign_ncd");
        // Align Coding 1 signatureBlockAddress & tlidBlockAddress from authoritative CAF BEFORE signing!
        ncd = alignCoding1NcdMetadataFromCaf(ncd, cafDoc, sgbmId);
        String outNcdFile = PsdzPathXmlUtils.optString(req, "out_ncd_file");

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("caf", sgbmId.toString());
        out.put("btld", btldSgbmId.toString());
        out.put("resolved_btld", formatResolvedBtldHex(btldSgbmId));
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
            PsdzCafdInspector.writeNcdToFile(ncd, outNcdFile);
            out.put("out_ncd_file", outNcdFile);
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> handlePatchNcd(JsonObject req) throws Exception {
        String cafTarget = PsdzPathXmlUtils.reqString(req, "caf");
        SGBMID sgbmId = PsdzSessionManager.resolveSgbmId(cafTarget);
        PsdzPathXmlUtils.verifyExpectedCafdPrefix(sgbmId, req, "patch_ncd");
        Document cafDoc = PsdzCafdInspector.loadCafDoc(cafTarget);
        Map<String, Object> parsedCaf = PsdzCafdInspector.extractCafStructure(cafDoc, null);
        String patchGen = String.valueOf(parsedCaf.getOrDefault("coding_generation", "coding1"));
        if ("coding2".equalsIgnoreCase(patchGen) || "coding3".equalsIgnoreCase(patchGen)) {
            throw new UnsupportedOperationException(
                "Coding 2/3 CAF (" + patchGen + ") byte-block patching is not supported via patch_ncd; use patch_fdl"
            );
        }
        String memLayout = (String) parsedCaf.get("memory_layout");
        if (PsdzCafdInspector.isWordMemoryLayout(memLayout)) {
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
        PsdzPathXmlUtils.assertDistinctInputOutputPaths(ncdFile, PsdzPathXmlUtils.optString(req, "out_ncd_file"), "ncd_file", "out_ncd_file");
        String faFile = PsdzPathXmlUtils.optString(req, "fa_file");
        String blocksSpec = PsdzPathXmlUtils.optString(req, "blocks_spec");
        if (ncdFile != null && !ncdFile.isBlank()) {
            baseNcd = PsdzCafdInspector.loadNcdFromFile(ncdFile);
            PsdzCafdInspector.verifyNcdMatchesCafSgbmId(baseNcd, sgbmId, "patch_ncd");
        } else if (faFile != null && !faFile.isBlank()) {
            String faXmlTmp = PsdzPathXmlUtils.readXmlFileSafely(faFile);
            FA fa = PsdzFaService.loadFaFromXml(faXmlTmp);
            PsdzFaService.applyFaMutations(fa, req);
            String explicitVinGen = PsdzPathXmlUtils.optString(req, "vin");
            PsdzFaService.VinPrepResult vinPrep = PsdzFaService.prepareFaWithExplicitVin(
                fa, PsdzFaService.extractRawHeaderVin(faXmlTmp), explicitVinGen
            );
            FP fp = PsdzFaService.generateFpSafe(vinPrep.faCopy);
            NCD[] ncds = generateNoVehicleNcdSafe(new SGBMID[]{sgbmId}, vinPrep.faCopy, fp);
            if (ncds == null || ncds.length == 0 || ncds[0] == null) {
                throw new IllegalStateException("PSdZ generateNoVehicleNCD returned empty result for " + sgbmId);
            }
            baseNcd = ncds[0];
            restoreAuthenticCoding1CpsIfZero(baseNcd, vinPrep.targetVin, explicitVinGen != null && !explicitVinGen.isBlank());
        } else if (blocksSpec != null && !blocksSpec.isBlank()) {
            baseNcd = PsdzCafdInspector.buildNcdFromBlocks(sgbmId, cafDoc, PsdzCafdInspector.parseBlocksSpec(blocksSpec));
        } else {
            throw new IllegalArgumentException("Missing required parameter: ncd_file or fa_file");
        }

        if (PsdzCafdInspector.isAdvancedCodingNcd(baseNcd)) {
            throw new UnsupportedOperationException(
                "Coding 2/3 advanced-coding NCD byte-block patching is not supported; use FWL/FDL workflow"
            );
        }

        // Clone coding1 entries into mutable byte buffers AND immutable original snapshots (for UNDO before_hex)
        Map<String, NCD.Coding1NcdEntry> entryByDid = PsdzCafdInspector.indexCoding1Entries(baseNcd);
        Map<String, byte[]> blockDataByDid = new LinkedHashMap<>();
        Map<String, byte[]> origBlockDataByDid = new LinkedHashMap<>();
        entryByDid.forEach((didHex, entry) -> {
            byte[] data = entry.getUserData();
            byte[] copy = data != null ? Arrays.copyOf(data, data.length) : new byte[0];
            blockDataByDid.put(didHex, copy);
            origBlockDataByDid.put(didHex, Arrays.copyOf(copy, copy.length));
        });

        List<Map<String, Object>> cafGroups = (List<Map<String, Object>>) parsedCaf.get("datagroups");
        List<Map<String, Object>> appliedPatches = new ArrayList<>();
        PsdzNcdDiffService.BitPatchConflictTracker conflictTracker = new PsdzNcdDiffService.BitPatchConflictTracker();
        List<Object[]> pendingPatches = new ArrayList<>();

        for (int pIdx = 0; pIdx < patchesArr.size(); pIdx++) {
            JsonElement el = patchesArr.get(pIdx);
            if (!el.isJsonObject()) {
                throw new IllegalArgumentException("Patch at index " + pIdx + " is not a JSON object");
            }
            JsonObject po = el.getAsJsonObject();
            PsdzPathXmlUtils.verifyExpectedCafdPrefix(sgbmId, po, "patch_ncd[" + pIdx + "]");
            String fnNameReq = PsdzPathXmlUtils.optString(po, "function_name");
            if (fnNameReq == null || fnNameReq.isBlank()) fnNameReq = PsdzPathXmlUtils.optString(po, "name");
            String didFilterReq = PsdzPathXmlUtils.resolvePatchGroupAlias(po, false, pIdx);
            String normDid = (didFilterReq != null && !didFilterReq.isBlank()) ? PsdzPathXmlUtils.normalizeDidHex(didFilterReq) : null;
            Integer fnIndexReq = PsdzPathXmlUtils.resolvePatchIndexAlias(po, pIdx);
            Integer startReq = PsdzPathXmlUtils.optNonNegativeInt(po, "start");
            Integer endReq = PsdzPathXmlUtils.optNonNegativeInt(po, "end");
            if (startReq != null && endReq != null && startReq > endReq) {
                throw new IllegalArgumentException(
                    "Patch[" + pIdx + "] has inverted bounds: start (" + startReq + ") > end (" + endReq + ")"
                );
            }
            BigInteger maskReqBig = PsdzNcdDiffService.extractPatchMaskSpec(po);
            Integer maskReqWidthBytes = PsdzPathXmlUtils.extractPatchMaskExplicitBytes(po);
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
            String widthMismatchErr = null;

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
                            fnMaskBig = PsdzNcdDiffService.parseMaskBigIntStrict(fnMaskBin);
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

                    // Enforce all explicitly provided coordinate constraints simultaneously
                    if (matches) {
                        String cErr = PsdzPathXmlUtils.checkPatchCoordinateConstraints(
                            fnIndexReq, idx, startReq, st, endReq, en, maskReqBig, fnMaskBig,
                            maskReqWidthBytes, fnMaskBin != null ? fnMaskBin : (String) fn.get("mask_hex"),
                            1, false, "Patch[" + pIdx + "]"
                        );
                        if (cErr != null) {
                            widthMismatchErr = cErr;
                            matches = false;
                        }
                    }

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
                if (widthMismatchErr != null) {
                    throw new IllegalArgumentException(widthMismatchErr);
                }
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
            int cafSignAddr = PsdzCafdInspector.extractCafSignBlockAddress(cafDoc);
            int cafTlidAddr = PsdzCafdInspector.extractCafTlidBlockAddress(cafDoc);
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
                if (valueHexReq != null && !valueHexReq.isBlank()) {
                    String optNorm = PsdzPathXmlUtils.normalizeStrictHex(targetValueHex, "Patch #" + pIdx + " option");
                    String valNorm = PsdzPathXmlUtils.normalizeStrictHex(valueHexReq, "Patch #" + pIdx);
                    if (!optNorm.equalsIgnoreCase(valNorm)) {
                        throw new IllegalArgumentException(
                            "Patch #" + pIdx + " conflicting option_name '" + optionNameReq + "' (resolves to 0x" + optNorm
                            + ") and value_hex '" + valueHexReq + "' (0x" + valNorm + ") for function '" + resolvedFnName + "' in " + didHex
                        );
                    }
                }
            } else {
                targetValueHex = PsdzPathXmlUtils.normalizeStrictHex(valueHexReq, "Patch #" + pIdx);
            }

            // Detect overlapping bit-coordinate conflicts before applying any mutation (A05)
            String patchLabel = "patch[" + pIdx + "] (" + didHex + "/" + (resolvedFnName != null ? resolvedFnName : ("#" + matchedFn.get("index"))) + ")";
            conflictTracker.recordCoding1BytePatch(patchLabel, didHex, start, end, mask, maskBin, targetValueHex);
            pendingPatches.add(new Object[]{didHex, dgName, matchedFn, blockBytes, start, end, mask, maskBin, resolvedFnName, targetValueHex});
        }

        for (Object[] pp : pendingPatches) {
            String didHex = (String) pp[0];
            String dgName = (String) pp[1];
            Map<String, Object> matchedFn = (Map<String, Object>) pp[2];
            byte[] blockBytes = (byte[]) pp[3];
            int start = (Integer) pp[4];
            int end = (Integer) pp[5];
            int mask = (Integer) pp[6];
            String maskBin = (String) pp[7];
            String resolvedFnName = (String) pp[8];
            String targetValueHex = (String) pp[9];

            byte[] origBlockBytes = origBlockDataByDid.get(didHex);
            String beforeHex = PsdzNcdDiffService.extractFunctionValueHex(origBlockBytes, start, end, mask, maskBin);
            String beforeOption = PsdzNcdDiffService.matchOptionName(matchedFn, beforeHex);
            PsdzNcdDiffService.patchFunctionValueBytes(blockBytes, start, end, mask, maskBin, targetValueHex);
            String afterHex = PsdzNcdDiffService.extractFunctionValueHex(blockBytes, start, end, mask, maskBin);
            String afterOption = PsdzNcdDiffService.matchOptionName(matchedFn, afterHex);

            Map<String, Object> applied = new LinkedHashMap<>();
            applied.put("did_hex", didHex);
            applied.put("datagroup", dgName);
            applied.put("function_name", resolvedFnName);
            applied.put("function_index", matchedFn.get("index"));
            applied.put("start", start);
            applied.put("end", end);
            applied.put("mask_hex", matchedFn.get("mask_hex"));
            PsdzPathXmlUtils.copyMaskMetadata(matchedFn, applied);
            applied.put("before_hex", beforeHex);
            applied.put("before_option", beforeOption);
            applied.put("after_hex", afterHex);
            applied.put("after_option", afterOption);
            appliedPatches.add(applied);
        }

        int cafSignBlockAddr = PsdzCafdInspector.extractCafSignBlockAddress(cafDoc);
        int cafTlidBlockAddr = PsdzCafdInspector.extractCafTlidBlockAddress(cafDoc);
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
            : PsdzCafdInspector.extractCafCodingVersion(cafDoc);
        byte[] cafIdBytes = (baseNcd.getCafId() != null && baseNcd.getCafId().length > 0)
            ? baseNcd.getCafId()
            : PsdzCafdInspector.buildCafIdBytes(sgbmId);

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

    private static boolean isBaseNcdSigned(NCD baseNcd, int signBlockAddr) {
        if (baseNcd == null) {
            return false;
        }
        if (PsdzCafdInspector.isAdvancedCodingNcd(baseNcd)) {
            return baseNcd.isSigned();
        }
        if (signBlockAddr == 0 || baseNcd.getUserDataCoding1() == null) {
            return false;
        }
        for (NCD.Coding1NcdEntry entry : baseNcd.getUserDataCoding1()) {
            if (entry == null || entry.getBlockAddress() != signBlockAddr) {
                continue;
            }
            byte[] data = entry.getUserData();
            if (data == null || data.length == 0) {
                continue;
            }
            boolean allZero = true;
            boolean allFf = true;
            for (byte b : data) {
                int v = b & 0xFF;
                if (v != 0x00) allZero = false;
                if (v != 0xFF) allFf = false;
                if (!allZero && !allFf) {
                    return true;
                }
            }
        }
        return false;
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
                FA cpsFa = PsdzFaService.loadFaFromXml(cpsFaXml);
                PsdzFaService.applyFaMutations(cpsFa, req);
                String rawCpsVin = PsdzPathXmlUtils.optString(req, "vin");
                if (rawCpsVin == null || rawCpsVin.isBlank()) rawCpsVin = PsdzFaService.extractRawHeaderVin(cpsFaXml);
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
        boolean baseWasSigned = isBaseNcdSigned(baseNcd, signBlockAddr);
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
            String ecuAddr = PsdzPathXmlUtils.optString(req, "ecu_addr");
            if (ecuAddr == null || ecuAddr.isBlank()) ecuAddr = PsdzPathXmlUtils.optString(req, "diag_addr");
            try {
                btldSgbmId = resolveBtldFromSvt(svtFile, sgbmId, ecuAddr);
                if (btldSgbmId == null) {
                    signError = "svt_file provided but no matching ECU BTLD found for " + sgbmId + "; NCD left unsigned";
                    warnings.add(signError);
                }
            } catch (IllegalArgumentException iae) {
                throw iae;
            } catch (Throwable t) {
                signError = "svt_file BTLD lookup failed: " + PsdzPathXmlUtils.compactErrorMessage(t);
                warnings.add(signError);
            }
        }
        if (btldSgbmId != null) {
            try {
                Document cafDocForSig = null;
                if (alignCoding1BeforeSign && !PsdzCafdInspector.isAdvancedCodingNcd(patchedNcd)) {
                    cafDocForSig = cafDocHint != null ? cafDocHint : PsdzCafdInspector.loadCafDoc(cafTarget);
                    patchedNcd = alignCoding1NcdMetadataFromCaf(patchedNcd, cafDocForSig, sgbmId);
                }
                byte[] sig = logic.signCodingData(patchedNcd, btldSgbmId);
                if (sig != null && sig.length > 0) {
                    patchedNcd.setSignature(sig);
                    patchedNcd.setSigned(true);
                    if (!PsdzCafdInspector.isAdvancedCodingNcd(patchedNcd)) {
                        int effSignAddr = signBlockAddr;
                        if (effSignAddr == 0) {
                            if (cafDocForSig == null) cafDocForSig = cafDocHint != null ? cafDocHint : PsdzCafdInspector.loadCafDoc(cafTarget);
                            effSignAddr = PsdzCafdInspector.extractCafSignBlockAddress(cafDocForSig);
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

        String resolvedBtld = formatResolvedBtldHex(btldSgbmId);
        if (requireSigned && !signed) {
            Map<String, Object> fail = new LinkedHashMap<>();
            fail.put("ok", false);
            if (extraFields != null) fail.putAll(extraFields);
            fail.put("caf", sgbmId.toString());
            if (btldSgbmId != null) fail.put("btld", btldSgbmId.toString());
            fail.put("resolved_btld", resolvedBtld);
            fail.put("signed", false);
            fail.put("require_signed", true);
            fail.put("error", signError != null ? signError : "Signing required (require_signed=true) but NCD could not be signed");
            fail.put("applied_patches", appliedPatches);
            fail.put("warnings", warnings);
            return fail;
        }

        // Wipe any stale pre-patch Coding 1 SIGNATURE bytes when output is left unsigned
        if (!signed && !PsdzCafdInspector.isAdvancedCodingNcd(patchedNcd) && signBlockAddr != 0) {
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
            PsdzCafdInspector.writeNcdToFile(patchedNcd, outNcdFile, false, PsdzPathXmlUtils.optString(req, "ncd_file"));
            wroteFile = true;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        if (extraFields != null) out.putAll(extraFields);
        out.put("caf", sgbmId.toString());
        if (wroteFile) out.put("out_ncd_file", outNcdFile);
        if (btldSgbmId != null) out.put("btld", btldSgbmId.toString());
        out.put("resolved_btld", resolvedBtld);
        out.put("sub_cvn", subCvn);
        out.put("signed", signed);
        out.put("applied_patches", appliedPatches);
        out.put("warnings", warnings);
        if (allowIncludeNcd && PsdzPathXmlUtils.optBool(req, "include_ncd", false)) {
            out.put("ncd", PsdzCafdInspector.serializeNcd(patchedNcd));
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

    static Map<String, Object> handlePatchFdl(JsonObject req) throws Exception {
        String cafTarget = PsdzPathXmlUtils.reqString(req, "caf");
        SGBMID sgbmId = PsdzSessionManager.resolveSgbmId(cafTarget);
        PsdzPathXmlUtils.verifyExpectedCafdPrefix(sgbmId, req, "patch_fdl");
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
        PsdzPathXmlUtils.assertDistinctInputOutputPaths(ncdFile, PsdzPathXmlUtils.optString(req, "out_ncd_file"), "ncd_file", "out_ncd_file");
        String faFile = PsdzPathXmlUtils.optString(req, "fa_file");
        String blocksSpec = PsdzPathXmlUtils.optString(req, "blocks_spec");
        if (ncdFile != null && !ncdFile.isBlank()) {
            baseNcd = PsdzCafdInspector.loadNcdFromFile(ncdFile);
            PsdzCafdInspector.verifyNcdMatchesCafSgbmId(baseNcd, sgbmId, "patch_fdl");
            if (faFile != null && !faFile.isBlank()) {
                faForGen = PsdzFaService.loadFaFromXml(PsdzPathXmlUtils.readXmlFileSafely(faFile));
                PsdzFaService.applyFaMutations(faForGen, req);
                fpForGen = PsdzFaService.generateFpSafe(faForGen);
            }
        } else if (faFile != null && !faFile.isBlank()) {
            String faXmlTmp = PsdzPathXmlUtils.readXmlFileSafely(faFile);
            faForGen = PsdzFaService.loadFaFromXml(faXmlTmp);
            PsdzFaService.applyFaMutations(faForGen, req);
            String explicitVinGen = PsdzPathXmlUtils.optString(req, "vin");
            PsdzFaService.VinPrepResult vinPrep = PsdzFaService.prepareFaWithExplicitVin(
                faForGen, PsdzFaService.extractRawHeaderVin(faXmlTmp), explicitVinGen
            );
            faForGen = vinPrep.faCopy;
            fpForGen = PsdzFaService.generateFpSafe(faForGen);
            NCD[] ncds = generateNoVehicleNcdSafe(new SGBMID[]{sgbmId}, faForGen, fpForGen);
            if (ncds == null || ncds.length == 0 || ncds[0] == null) {
                throw new IllegalStateException("PSdZ generateNoVehicleNCD returned empty result for " + sgbmId);
            }
            baseNcd = ncds[0];
            restoreAuthenticCoding1CpsIfZero(baseNcd, vinPrep.targetVin, explicitVinGen != null && !explicitVinGen.isBlank());
        } else if (blocksSpec != null && !blocksSpec.isBlank()) {
            Document cafDocTmp = PsdzCafdInspector.loadCafDoc(cafTarget);
            baseNcd = PsdzCafdInspector.buildNcdFromBlocks(sgbmId, cafDocTmp, PsdzCafdInspector.parseBlocksSpec(blocksSpec));
        } else {
            throw new IllegalArgumentException("Missing required parameter: ncd_file or fa_file");
        }

        boolean isAdv = PsdzCafdInspector.isAdvancedCodingNcd(baseNcd);
        String cafGenForFdl = PsdzCafdInspector.detectCodingGenerationForCaf(cafTarget);
        String codingGen = PsdzCafdInspector.detectNcdCodingGeneration(baseNcd, cafGenForFdl);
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
                if (PsdzCafdInspector.isWordMemoryLayout(ml)) isWordLayout = true;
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
                String dgId = PsdzPathXmlUtils.dataGroupAddress(el);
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
                String gKey = PsdzPathXmlUtils.fdlGroupKey(el);
                String gName = coding23GroupNames.getOrDefault(gKey, gKey);
                int idx = groupCounters.getOrDefault(gKey, 0);
                groupCounters.put(gKey, idx + 1);
                allFunctions.add(new FdlFunctionRef(null, gKey, gName, el, idx, true));
            }
        }

        // Build Coding 1 block protection map (read-only, signature, TLID) matching handlePatchNcd
        Map<String, NCD.Coding1NcdEntry> fdlEntryByDid = PsdzCafdInspector.indexCoding1Entries(baseNcd);
        Document cafDocForFdl = null;
        int fdlSignAddr = baseNcd.getSignatureBlockAddress();
        int fdlTlidAddr = baseNcd.getTlidBlockAddress();
        if (!isAdv) {
            try {
                cafDocForFdl = PsdzCafdInspector.loadCafDoc(cafTarget);
                int cafSign = PsdzCafdInspector.extractCafSignBlockAddress(cafDocForFdl);
                int cafTlid = PsdzCafdInspector.extractCafTlidBlockAddress(cafDocForFdl);
                // CAF metadata is authoritative even when 0 (a Coding 1 CAF with no SYSTEM SIGNATURE/TL_ID block;
                // file-loaded unsigned NCDs otherwise have signatureBlockAddress == lastS2BlockAddr!)
                fdlSignAddr = cafSign;
                fdlTlidAddr = cafTlid;
            } catch (Throwable ignored) {
            }
        }
        int fdlUnitHexWidth = isWordLayout ? 4 : 2;

        List<Map<String, Object>> appliedPatches = new ArrayList<>();
        PsdzNcdDiffService.BitPatchConflictTracker fdlConflictTracker = new PsdzNcdDiffService.BitPatchConflictTracker();
        List<Object[]> pendingFdlPatches = new ArrayList<>();
        boolean touchedAsilFunction = false;
        for (int pIdx = 0; pIdx < patchesArr.size(); pIdx++) {
            if (!patchesArr.get(pIdx).isJsonObject()) {
                throw new IllegalArgumentException("patches[" + pIdx + "] must be a JSON object");
            }
            JsonObject po = patchesArr.get(pIdx).getAsJsonObject();
            PsdzPathXmlUtils.verifyExpectedCafdPrefix(sgbmId, po, "patch_fdl[" + pIdx + "]");
            String wantDid = PsdzPathXmlUtils.resolvePatchGroupAlias(po, true, pIdx);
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
            Integer wantIndex = PsdzPathXmlUtils.resolvePatchIndexAlias(po, pIdx);
            Integer wantStart = PsdzPathXmlUtils.optNonNegativeInt(po, "start");
            Integer wantEnd = PsdzPathXmlUtils.optNonNegativeInt(po, "end");
            if (wantStart != null && wantEnd != null && wantStart > wantEnd) {
                throw new IllegalArgumentException(
                    "FDL patch[" + pIdx + "] has inverted bounds: start (" + wantStart + ") > end (" + wantEnd + ")"
                );
            }
            BigInteger wantMask = PsdzNcdDiffService.extractPatchMaskSpec(po);
            Integer wantMaskWidthBytes = PsdzPathXmlUtils.extractPatchMaskExplicitBytes(po);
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
            String widthMismatchErr = null;

            String wantBare = (wantGroupRaw != null) ? wantGroupRaw.replaceFirst("(?i)^0x", "") : null;
            for (FdlFunctionRef ref : allFunctions) {
                if (wantGroupRaw != null) {
                    String refNormDid = (ref.groupKey != null) ? PsdzPathXmlUtils.normalizeDidHex(ref.groupKey) : null;
                    String refBare = (ref.groupKey != null) ? ref.groupKey.replaceFirst("(?i)^0x", "") : null;
                    boolean grpMatch = (ref.groupKey != null && (
                            ref.groupKey.equalsIgnoreCase(normDid)
                            || ref.groupKey.equalsIgnoreCase(wantGroupRaw)
                            || (wantBare != null && ref.groupKey.equalsIgnoreCase(wantBare))
                            || (refBare != null && wantBare != null && refBare.equalsIgnoreCase(wantBare))
                            || (refNormDid != null && normDid != null && refNormDid.equalsIgnoreCase(normDid))
                        ))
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
                if (wantStart != null || wantEnd != null || wantMask != null || wantMaskWidthBytes != null) {
                    Element si = PsdzPathXmlUtils.firstChildElement(ref.fnEl, "storageInfo");
                    if (si == null) continue;
                    int stW = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si, "start"), -1);
                    int enW = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si, "end"), stW);
                    String ms = PsdzPathXmlUtils.childText(si, "mask");
                    BigInteger fmk = null;
                    if (wantMask != null) {
                        try {
                            fmk = (ms != null && !ms.isBlank())
                                ? (ref.isCoding23 ? PsdzNcdDiffService.parseCoding23MaskStrict(ms) : PsdzNcdDiffService.parseMaskBigIntStrict(ms))
                                : defaultUnitMask;
                        } catch (IllegalArgumentException ignored) {
                        }
                    }
                    String cErr = PsdzPathXmlUtils.checkPatchCoordinateConstraints(
                        null, ref.fnIndex, wantStart, stW, wantEnd, enW, wantMask, fmk,
                        wantMaskWidthBytes, ms, isWordLayout ? 2 : 1, ref.isCoding23, "FDL patch[" + pIdx + "]"
                    );
                    if (cErr != null) {
                        widthMismatchErr = cErr;
                        continue;
                    }
                }
                matchCount++;
                if (matchedRef == null) matchedRef = ref;
            }

            if (matchedRef == null) {
                if (widthMismatchErr != null) {
                    throw new IllegalArgumentException(widthMismatchErr);
                }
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
            Element existingInterp = PsdzPathXmlUtils.firstChildElement(matchedFn, "interpretation");
            String oldHex = existingInterp != null ? PsdzCafdInspector.extractCondOrInterpHex(existingInterp, fnIsCoding23, fdlUnitHexWidth) : null;
            String oldOpt = existingInterp != null ? PsdzPathXmlUtils.childText(existingInterp, "paramName") : null;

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
                        String candHex = PsdzCafdInspector.extractCondOrInterpHex(fk, fnIsCoding23, fdlUnitHexWidth);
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
                if (wantHex != null && !wantHex.isBlank()) {
                    String optNorm = PsdzPathXmlUtils.normalizeStrictHex(resolvedHex, "FDL patch[" + pIdx + "] option");
                    String valNorm = PsdzPathXmlUtils.normalizeStrictHex(wantHex, "FDL patch[" + pIdx + "]");
                    if (!optNorm.equalsIgnoreCase(valNorm)) {
                        throw new IllegalArgumentException(
                            "FDL patch[" + pIdx + "] conflicting option_name '" + wantOpt + "' (resolves to 0x" + optNorm
                            + ") and value_hex '" + wantHex + "' (0x" + valNorm + ") on function '" + matchedFn.getAttribute("name") + "'"
                        );
                    }
                }
            } else {
                resolvedHex = PsdzPathXmlUtils.normalizeStrictHex(wantHex, "FDL patch[" + pIdx + "]");
                NodeList fnKids = matchedFn.getChildNodes();
                for (int k = 0; k < fnKids.getLength(); k++) {
                    if (fnKids.item(k).getNodeType() != Node.ELEMENT_NODE) continue;
                    Element fk = (Element) fnKids.item(k);
                    if (!"condParam".equalsIgnoreCase(PsdzPathXmlUtils.localName(fk))) continue;
                    String ch = PsdzCafdInspector.extractCondOrInterpHex(fk, fnIsCoding23, fdlUnitHexWidth);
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

            // CRITICAL: validate value against <storageInfo> & check bit-coordinate conflicts BEFORE mutating XML! (A05)
            String rawResolvedHex = resolvedHex;
            String validatedHex = PsdzNcdDiffService.validateFdlValueAgainstStorage(matchedFn, existingInterp, resolvedHex, isWordLayout, fnIsCoding23);
            String fdlPatchLabel = "patch[" + pIdx + "] (" + matchedRef.groupKey + "/" + matchedFn.getAttribute("name") + ")";
            fdlConflictTracker.recordFdlFunctionPatch(fdlPatchLabel, matchedRef.groupKey, matchedFn, rawResolvedHex, isWordLayout, fnIsCoding23, matchedRef.fnIndex);
            pendingFdlPatches.add(new Object[]{matchedRef, matchedFn, fnIsCoding23, oldHex, oldOpt, validatedHex, resolvedOptName});
        }

        for (Object[] pf : pendingFdlPatches) {
            FdlFunctionRef matchedRef = (FdlFunctionRef) pf[0];
            appliedPatches.add(PsdzNcdDiffService.applyFdlDomPatchAndRecord(
                doc, nsUri, matchedRef.groupKey, matchedRef.groupName, matchedRef.fnIndex,
                (Element) pf[1], (Boolean) pf[2], isWordLayout, fdlUnitHexWidth,
                (String) pf[3], (String) pf[4], (String) pf[5], (String) pf[6]
            ));
        }

        // 3. Re-parse patched FDL XML into official PSdZ FDL and regenerate NCD!
        String patchedFdlXml = PsdzPathXmlUtils.documentToString(doc);
        fdl.parseXML(patchedFdlXml, sgbmId);

        NCD patchedNcd = null;
        boolean reqUseGenNcd = PsdzPathXmlUtils.optBool(req, "use_generate_ncd", false) || touchedAsilFunction;
        boolean allowStaleAsil = PsdzPathXmlUtils.optBool(req, "allow_stale_asil_crc", false);
        if (reqUseGenNcd && faForGen != null && fpForGen != null) {
            NCD[] genArr = PsdzSessionManager.logic.generateNCD(PsdzFaService.ensureNonNullVinClone(faForGen), fpForGen, new FDL[]{fdl});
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
        if (!PsdzCafdInspector.isAdvancedCodingNcd(patchedNcd) && cafDocForFdl != null) {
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

    static Map<String, Object> handleGenerateNcd(JsonObject req) throws Exception {
        String faFile = PsdzPathXmlUtils.reqString(req, "fa_file");
        String cafTarget = PsdzPathXmlUtils.reqString(req, "caf");
        SGBMID sgbmId = PsdzSessionManager.resolveSgbmId(cafTarget);
        PsdzPathXmlUtils.verifyExpectedCafdPrefix(sgbmId, req, "generate_ncd");
        String faXml = PsdzPathXmlUtils.readXmlFileSafely(faFile);
        FA fa = PsdzFaService.loadFaFromXml(faXml);
        PsdzFaService.applyFaMutations(fa, req);
        String explicitVinGen = PsdzPathXmlUtils.optString(req, "vin");
        PsdzFaService.VinPrepResult vinPrep = PsdzFaService.prepareFaWithExplicitVin(
            fa, PsdzFaService.extractRawHeaderVin(faXml), explicitVinGen
        );

        FP fp = PsdzFaService.generateFpSafe(vinPrep.faCopy);
        NCD[] ncds = generateNoVehicleNcdSafe(new SGBMID[]{sgbmId}, vinPrep.faCopy, fp);
        boolean genOk = ncds != null && ncds.length > 0 && ncds[0] != null;
        boolean cpsPlaceholderZero = true;
        boolean isAdvGen = false;
        boolean cpsVerified = false;
        if (genOk) {
            isAdvGen = PsdzCafdInspector.isAdvancedCodingNcd(ncds[0]);
            restoreAuthenticCoding1CpsIfZero(ncds[0], vinPrep.targetVin, explicitVinGen != null && !explicitVinGen.isBlank());
            cpsPlaceholderZero = isPlaceholderZeroCps(ncds[0].getCodingProofStamp());
            cpsVerified = !cpsPlaceholderZero && vinPrep.targetVin != null
                && cpsMatchesVin(ncds[0].getCodingProofStamp(), vinPrep.targetVin, isAdvGen);
        }
        boolean vinBound = genOk && cpsVerified;
        boolean draftOnly = !vinBound || !ncds[0].isValid();
        String outNcdFile = PsdzPathXmlUtils.optString(req, "out_ncd_file");
        boolean wroteNcd = false;
        if (outNcdFile != null && !outNcdFile.isBlank() && genOk) {
            PsdzCafdInspector.writeNcdToFile(ncds[0], outNcdFile);
            wroteNcd = true;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", genOk);
        if (!genOk) {
            out.put("error", "PSdZ generateNoVehicleNCD returned empty/null result for " + sgbmId);
        }
        out.put("vin_bound", vinBound);
        out.put("draft_only", draftOnly);
        out.put("cps_verified", cpsVerified);
        out.put("sdk_vin_applied", vinPrep.sdkVinApplied);
        if (vinPrep.targetVin != null) {
            out.put("target_vin", vinPrep.targetVin);
        }
        if (cpsPlaceholderZero || draftOnly) {
            out.put("cps_placeholder_zero", cpsPlaceholderZero);
            out.put(
                "warning",
                vinBound ? "Generated NCD is draft_only=true because the SDK marked it invalid."
                    : isAdvGen
                    ? "Generated Coding 2/3 NCD is draft_only=true (vin_bound=false, cps_verified=false); SDK did not bind VIN/CPS — do not flash directly."
                    : "Generated Coding 1 NCD is draft_only=true (vin_bound=false, cps_verified=false); pass a valid 17-char VIN or stamp CPS before coding."
            );
        }
        out.put("sgbmid", sgbmId.toString());
        String genCafGen = PsdzCafdInspector.detectCodingGenerationForCaf(cafTarget);
        out.put("caf_coding_generation", genCafGen);
        if (genOk) {
            out.put("coding_generation", PsdzCafdInspector.detectNcdCodingGeneration(ncds[0], genCafGen));
        }
        out.put("fa", PsdzFaService.summarizeFa(vinPrep.faCopy, vinPrep.targetVin != null ? vinPrep.targetVin : PsdzFaService.extractRawHeaderVin(faXml)));
        out.put("ncd_count", ncds != null ? ncds.length : 0);
        if (wroteNcd) {
            out.put("out_ncd_file", outNcdFile);
        }
        List<Map<String, Object>> list = new ArrayList<>();
        if (ncds != null) {
            for (NCD ncd : ncds) {
                if (ncd != null) list.add(PsdzCafdInspector.serializeNcd(ncd));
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
        String requestedVin = PsdzPathXmlUtils.optString(req, "vin");
        boolean explicitVin = requestedVin != null && !requestedVin.isBlank();
        if (explicitVin) {
            requestedVin = requestedVin.trim().toUpperCase(Locale.ROOT);
            if (faFile == null || faFile.isBlank() || !PsdzSessionManager.isUsableRealVin(requestedVin)) {
                throw new IllegalArgumentException("Explicit FWL VIN requires a valid VIN and FA file");
            }
        }
        if (faFile != null && !faFile.isBlank() && ncds != null) {
            boolean requireCps = explicitVin || PsdzPathXmlUtils.optBool(req, "require_cps_update", true);
            try {
                String cpsFaXml = PsdzPathXmlUtils.readXmlFileSafely(faFile);
                FA fa = PsdzFaService.loadFaFromXml(cpsFaXml);
                String rawCpsVin = requestedVin;
                if (rawCpsVin == null || rawCpsVin.isBlank()) rawCpsVin = PsdzFaService.extractRawHeaderVin(cpsFaXml);
                for (int i = 0; i < ncds.length; i++) {
                    if (ncds[i] != null) {
                        ncds[i] = updateCpsSafe(ncds[i], fa, rawCpsVin);
                        if (explicitVin && !cpsMatchesVin(ncds[i].getCodingProofStamp(), requestedVin,
                                PsdzCafdInspector.isAdvancedCodingNcd(ncds[i]))) {
                            throw new IllegalStateException("FWL CPS update did not confirm the requested VIN");
                        }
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
            PsdzCafdInspector.writeNcdToFile(ncds[0], outNcdFile);
            wroteNcd = true;
        }

        boolean fwlOk = ncds != null && ncds.length > 0 && ncds[0] != null;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", fwlOk);
        out.put("cps_verified", fwlOk && explicitVin);
        out.put("vin_bound", fwlOk && explicitVin);
        out.put("draft_only", !fwlOk || !explicitVin || !ncds[0].isValid());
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
                if (ncd != null) list.add(PsdzCafdInspector.serializeNcd(ncd));
            }
        }
        out.put("ncds", list);
        return out;
    }

    static Map<String, Object> handleNcdToFdl(JsonObject req) throws Exception {
        String cafTarget = PsdzPathXmlUtils.reqString(req, "caf");
        SGBMID sgbmId = PsdzSessionManager.resolveSgbmId(cafTarget);
        Document cafDoc = PsdzCafdInspector.loadCafDoc(cafTarget);
        NCD ncd = PsdzCafdInspector.loadNcd(req, sgbmId, cafDoc);
        PsdzCafdInspector.verifyNcdMatchesCafSgbmId(ncd, sgbmId, "ncd_to_fdl");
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
}
