import com.bmw.psdz.api.FDL;
import com.bmw.psdz.api.data.FA;
import com.bmw.psdz.api.data.FP;
import com.bmw.psdz.api.data.SGBMID;
import com.bmw.psdz.api.data.caf.NCD;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * NCD diffing (Coding 1 byte/bitmask and Coding 2/3 FDL diff), strict bitmask parsers,
 * bitmask/hex value extraction, patching, and storage validation helpers.
 */
final class PsdzNcdDiffService {
    private PsdzNcdDiffService() {}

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
    static BigInteger parseMaskBigIntStrict(String maskStr) {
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

    static boolean isExplicitMultiByteMask(String maskBin, int mask) {
        return isExplicitMultiByteMask(maskBin, mask, 1);
    }

    static boolean isExplicitMultiByteMask(String maskBin, int mask, int unitBytes) {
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

    static void patchFunctionValueBytes(byte[] raw, int start, int end, int mask, String maskBin, String valueHex) {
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

    static BigInteger parseMaskSpecBigInt(JsonElement el) {
        return parseMaskSpecBigInt(el, false);
    }

    static BigInteger parseMaskSpecBigInt(JsonElement el, boolean hexOnly) {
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
    static Map<String, Object> handleDiffNcd(JsonObject req) throws Exception {
        String cafTarget = PsdzPathXmlUtils.reqString(req, "caf");
        String ncdFileA = PsdzPathXmlUtils.reqString(req, "ncd_file_a");
        String ncdFileB = PsdzPathXmlUtils.optString(req, "ncd_file_b");
        String faFileB = PsdzPathXmlUtils.optString(req, "fa_file_b");
        String didFilter = PsdzPathXmlUtils.optString(req, "did_filter");

        SGBMID sgbmId = PsdzSessionManager.resolveSgbmId(cafTarget);
        NCD ncdA = PsdzCafdInspector.loadNcdFromFile(ncdFileA);
        PsdzCafdInspector.verifyNcdMatchesCafSgbmId(ncdA, sgbmId, "diff_ncd:ncd_file_a");
        NCD ncdB;
        if (ncdFileB != null && !ncdFileB.isBlank()) {
            ncdB = PsdzCafdInspector.loadNcdFromFile(ncdFileB);
            PsdzCafdInspector.verifyNcdMatchesCafSgbmId(ncdB, sgbmId, "diff_ncd:ncd_file_b");
        } else if (faFileB != null && !faFileB.isBlank()) {
            FA faB = PsdzFaService.loadFaFromXml(PsdzPathXmlUtils.readXmlFileSafely(faFileB));
            PsdzFaService.applyFaMutations(faB, req);
            FP fpB = PsdzFaService.generateFpSafe(faB);
            NCD[] ncdsB = PsdzNcdPatcher.generateNoVehicleNcdSafe(new SGBMID[]{sgbmId}, faB, fpB);
            if (ncdsB == null || ncdsB.length == 0 || ncdsB[0] == null) {
                throw new IllegalStateException("PSdZ generateNoVehicleNCD returned empty result for " + sgbmId);
            }
            ncdB = ncdsB[0];
        } else {
            throw new IllegalArgumentException("Missing required parameter: ncd_file_b or fa_file_b");
        }

        if (PsdzCafdInspector.isAdvancedCodingNcd(ncdA) || PsdzCafdInspector.isAdvancedCodingNcd(ncdB)) {
            String diffCafGen = PsdzCafdInspector.detectCodingGenerationForCaf(cafTarget);
            String diffGen = PsdzCafdInspector.detectNcdCodingGeneration(PsdzCafdInspector.isAdvancedCodingNcd(ncdA) ? ncdA : ncdB, diffCafGen);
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
            boolean hasDidFilter = (didFilter != null && !didFilter.isBlank());
            out.put("ok", !hasDidFilter);
            out.put("caf", sgbmId.toString());
            out.put("coding_mode", "advanced");
            out.put("coding_generation", diffGen);
            out.put("len_a", advA.length);
            out.put("len_b", advB.length);
            out.put("diff_count", diffCount);
            if (hasDidFilter) {
                out.put("did_filter", didFilter);
                out.put("filter_matched", false);
                out.put("matches_target", false);
                out.put("error", "did_filter '" + didFilter + "' could not be applied because advanced coding FDL decoding failed.");
            } else {
                out.put("matches_target", exactMatch);
            }
            out.put("diffs", byteDiffs);
            return out;
        }

        Map<String, byte[]> blocksA = PsdzCafdInspector.ncdToBlockMap(ncdA);
        Map<String, byte[]> blocksB = PsdzCafdInspector.ncdToBlockMap(ncdB);

        Document cafDoc = PsdzCafdInspector.loadCafDoc(cafTarget);
        Map<String, Object> parsedCaf = PsdzCafdInspector.extractCafStructure(cafDoc, didFilter);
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
        if (PsdzCafdInspector.isWordMemoryLayout(diffMemLayout)) {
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

    /**
     * Strict hex-first parser for Coding 2/3 {@code <mask>} values in caf_V020300/caf_V030400 ({@code xsd:hexBinary}).
     */
    static BigInteger parseCoding23MaskStrict(String maskStr) {
        return parseMaskHexStrict(maskStr);
    }

    /**
     * Strict fail-closed validation of a Coding 2/3 FDL value against {@code <storageInfo>} (byte span + unshifted 1-byte mask)
     * and {@code ncdDataType} ({@code uint/sint8..64}, {@code float}, {@code double}, {@code boolean}).
     * Matches PSdZ {@code CodingFunctionEvaluatorFdl} &amp; {@code caf_V020300/caf_V030400.xsd}:
     * Coding 2/3 {@code <mask>} is 1 byte (applied per byte WITHOUT bit-shifting; only {@code boolean} maps 01 -> FF).
     */
    private static void validateCoding23ValueAgainstStorage(Element fnEl, String cleanHex, boolean hasDefValLength) {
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
            if (elemNeed != null && (hasDefValLength ? (vb.length % elemNeed != 0) : (vb.length != elemNeed))) {
                throw new IllegalArgumentException(
                    "Coding 2/3 value for ncdDataType=" + dt + " requires "
                        + (hasDefValLength ? "a multiple of " : "exactly ") + elemNeed + " byte(s), got " + vb.length + " (hex=" + cleanHex + ")"
                );
            }
            return;
        }
        int start = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si, "start"), -1);
        int end = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si, "end"), start);
        if (start < 0 || end < start) {
            if (elemNeed != null && (hasDefValLength ? (vb.length % elemNeed != 0) : (vb.length != elemNeed))) {
                throw new IllegalArgumentException(
                    "Coding 2/3 value for ncdDataType=" + dt + " requires "
                        + (hasDefValLength ? "a multiple of " : "exactly ") + elemNeed + " byte(s), got " + vb.length + " (hex=" + cleanHex + ")"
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

    static String validateFdlValueAgainstStorage(Element fnEl, Element interpEl, String resolvedHex, boolean isWordLayout, boolean isCoding23) {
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
            String defHex = PsdzCafdInspector.extractCondOrInterpHex(defEl, true);
            boolean hasDefValLength = defHex != null && !defHex.isBlank();
            if (hasDefValLength && defHex.length() != cleanHex.length()) {
                throw new IllegalArgumentException(
                    "Coding 2/3 value length mismatch: expected " + (defHex.length() / 2) + " bytes, got " + (cleanHex.length() / 2) + " bytes (hex=" + cleanHex + ")"
                );
            }
            validateCoding23ValueAgainstStorage(fnEl, cleanHex, hasDefValLength);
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
                String curHex = PsdzCafdInspector.extractCondOrInterpHex(interpEl, false, unitBytes * 2);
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
            if (PsdzCafdInspector.isAdvancedCodingNcd(ncdA) || PsdzCafdInspector.isAdvancedCodingNcd(ncdB)) {
                byte[] advA = ncdA.getUserDataAdvancedCoding() != null ? ncdA.getUserDataAdvancedCoding() : new byte[0];
                byte[] advB = ncdB.getUserDataAdvancedCoding() != null ? ncdB.getUserDataAdvancedCoding() : new byte[0];
                rawBytesEqual = Arrays.equals(advA, advB);
            } else {
                Map<String, byte[]> bmA = PsdzCafdInspector.ncdToBlockMap(ncdA);
                Map<String, byte[]> bmB = PsdzCafdInspector.ncdToBlockMap(ncdB);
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
                if (PsdzCafdInspector.isWordMemoryLayout(el.getAttribute("memoryLayout"))) {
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
                        String hexV = PsdzCafdInspector.extractCondOrInterpHex(interp, false, unitHexWidth);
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

    private static int parseMask(String s) {
        if (s == null || s.isBlank()) return 0xFF;
        return parseMaskBigIntStrict(s).intValue();
    }

    static String formatMaskBin(BigInteger bi, int minBits) {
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

    static String formatMaskHexBig(BigInteger bi, int minHexChars) {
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

    static String formatMaskHex(String maskStr, int fallbackMask) {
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
