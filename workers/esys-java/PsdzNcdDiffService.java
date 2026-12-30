import com.bmw.psdz.api.data.FA;
import com.bmw.psdz.api.data.FP;
import com.bmw.psdz.api.data.SGBMID;
import com.bmw.psdz.api.data.caf.NCD;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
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

    static BigInteger parseMaskHexStrict(String maskStr) {
        return PsdzPathXmlUtils.parseMaskHexStrict(maskStr);
    }

    static BigInteger parseMaskBinStrict(String maskStr) {
        return PsdzPathXmlUtils.parseMaskBinStrict(maskStr);
    }

    static BigInteger parsePatchMaskStringStrict(String maskStr) {
        return PsdzPathXmlUtils.parsePatchMaskStringStrict(maskStr);
    }

    static BigInteger parseMaskBigIntStrict(String maskStr) {
        return PsdzPathXmlUtils.parseMaskBigIntStrict(maskStr);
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
            } else if (t.startsWith("0b") || t.startsWith("0B")) {
                if (t.substring(2).length() > uBits) {
                    return true;
                }
            } else if (t.matches("^[01]{2,}[bB]$")) {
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
        String cleanHex = PsdzPathXmlUtils.normalizeStrictHex(valueHex, "patchFunctionValueBytes");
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

    static BigInteger parsePatchMaskField(JsonElement el, String fieldName) {
        return PsdzPathXmlUtils.parsePatchMaskField(el, fieldName);
    }

    static BigInteger extractPatchMaskSpec(JsonObject po) {
        return PsdzPathXmlUtils.extractPatchMaskSpec(po);
    }

    /**
     * Tracks bit-level patch targets across a batch of NCD/FDL patches to prevent silent last-write-wins
     * overwrites on overlapping bit coordinates (A05). Allows identical values and disjoint bitmasks.
     */
    static final class BitPatchConflictTracker {
        private static final class ByteSlot {
            int ownedMask;
            int ownedValues;
            final String[] bitOwners = new String[8];
        }

        private final Map<String, Map<Integer, ByteSlot>> slotsByBlock = new LinkedHashMap<>();
        private final Map<String, String[]> opaqueTargets = new LinkedHashMap<>();

        void recordByteBits(String label, String blockKey, int byteOffset, int writeMask, int writeBits) {
            int m = writeMask & 0xFF;
            if (m == 0) return;
            int v = writeBits & m;
            String bk = (blockKey != null && !blockKey.isBlank()) ? blockKey : "DEFAULT";
            Map<Integer, ByteSlot> byByte = slotsByBlock.computeIfAbsent(bk, k -> new LinkedHashMap<>());
            ByteSlot slot = byByte.computeIfAbsent(byteOffset, k -> new ByteSlot());
            int overlap = slot.ownedMask & m;
            if (overlap != 0) {
                int diffBits = (slot.ownedValues ^ v) & overlap;
                if (diffBits != 0) {
                    int bitIdx = Integer.numberOfTrailingZeros(diffBits);
                    String prevLabel = slot.bitOwners[bitIdx] != null ? slot.bitOwners[bitIdx] : "earlier patch";
                    throw new IllegalArgumentException(String.format(
                        "Conflicting patch bit coordinates at (%s, byte=%d, bit_mask=0x%02X): %s sets 0x%02X vs %s sets 0x%02X",
                        bk, byteOffset, diffBits, prevLabel, (slot.ownedValues & diffBits), label, (v & diffBits)
                    ));
                }
            }
            int newlyOwned = m & ~slot.ownedMask;
            for (int b = 0; b < 8; b++) {
                if ((newlyOwned & (1 << b)) != 0) {
                    slot.bitOwners[b] = label;
                }
            }
            slot.ownedMask |= m;
            slot.ownedValues = (slot.ownedValues & ~m) | v;
        }

        void recordOpaqueFunction(String label, String opaqueKey, String normalizedHex) {
            String[] prev = opaqueTargets.get(opaqueKey);
            if (prev != null) {
                if (!prev[1].equalsIgnoreCase(normalizedHex)) {
                    throw new IllegalArgumentException(
                        "Conflicting patch target '" + opaqueKey + "': " + prev[0] + " sets 0x" + prev[1]
                        + " vs " + label + " sets 0x" + normalizedHex
                    );
                }
                return;
            }
            opaqueTargets.put(opaqueKey, new String[]{label, normalizedHex});
        }

        void recordCoding1BytePatch(
                String label, String didHex, int start, int end, int mask, String maskBin, String valueHex) {
            if (start < 0 || end < start) return;
            String cleanHex = PsdzPathXmlUtils.normalizeStrictHex(valueHex, label);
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
                if (m == 0) throw new IllegalArgumentException("Zero bitmask is invalid for single-byte patching");
                int shift = Integer.numberOfTrailingZeros(m);
                int maxVal = m >>> shift;
                if ((maxVal & (maxVal + 1)) != 0) {
                    throw new IllegalArgumentException(String.format("Non-contiguous bitmask 0x%02X is not supported for shifted patching", m));
                }
                BigInteger vBig = new BigInteger(cleanHex, 16);
                if (vBig.signum() < 0 || vBig.compareTo(BigInteger.valueOf(maxVal)) > 0) {
                    throw new IllegalArgumentException(String.format("Value 0x%s exceeds max value 0x%X for mask 0x%02X", cleanHex, maxVal, m));
                }
                int v = vBig.intValue();
                recordByteBits(label, didHex, start, m, (v << shift) & m);
                return;
            }
            int span = end - start + 1;
            boolean explicitMulti = isExplicitMultiByteMask(maskBin, mask, 1);
            if (!explicitMulti && ((!hasMaskStr && (mask == 0 || mask == 0xFF))
                || (hasMaskStr && parseMaskBigIntStrict(maskBin).equals(BigInteger.valueOf(0xFF))))) {
                byte[] vb = PsdzPathXmlUtils.hexToBytes(cleanHex);
                if (vb.length != span) {
                    throw new IllegalArgumentException(
                        "Multi-byte value requires exact " + span + " bytes, got " + vb.length + " bytes (hex=" + cleanHex + ")"
                    );
                }
                for (int i = 0; i < span; i++) {
                    recordByteBits(label, didHex, start + i, 0xFF, vb[i] & 0xFF);
                }
                return;
            }
            if (explicitMulti) {
                BigInteger maskBig = parseMaskBigInt(maskBin, mask, span);
                if (maskBig.signum() <= 0 || maskBig.bitLength() > span * 8) return;
                int shift = maskBig.getLowestSetBit();
                BigInteger placed = new BigInteger(cleanHex, 16).shiftLeft(shift).and(maskBig);
                for (int i = 0; i < span; i++) {
                    int bShift = (span - 1 - i) * 8;
                    int bm = maskBig.shiftRight(bShift).intValue() & 0xFF;
                    int bv = placed.shiftRight(bShift).intValue() & 0xFF;
                    recordByteBits(label, didHex, start + i, bm, bv);
                }
                return;
            }
            int m = hasMaskStr ? (parseMaskBigIntStrict(maskBin).intValue() & 0xFF) : (mask & 0xFF);
            if (m == 0) throw new IllegalArgumentException("Zero 8-bit bitmask is invalid for multi-byte patching");
            int shift = Integer.numberOfTrailingZeros(m);
            byte[] vb = PsdzPathXmlUtils.hexToBytes(cleanHex);
            if (vb.length != span) {
                throw new IllegalArgumentException(
                    "Multi-byte masked value requires exact " + span + " bytes, got " + vb.length + " bytes"
                );
            }
            for (int i = 0; i < span; i++) {
                recordByteBits(label, didHex, start + i, m, ((vb[i] & 0xFF) << shift) & m);
            }
        }

        void recordFdlFunctionPatch(
                String label, String groupKey, Element fnEl, String rawResolvedHex, boolean isWordLayout, boolean isCoding23, int fnIndex) {
            String cleanHex = PsdzPathXmlUtils.normalizeStrictHex(rawResolvedHex, label);
            Element si = fnEl != null ? PsdzPathXmlUtils.firstChildElement(fnEl, "storageInfo") : null;
            if (si == null) {
                String fnId = fnEl != null ? fnEl.getAttribute("id") : null;
                String fnName = fnEl != null ? fnEl.getAttribute("name") : null;
                String key = (groupKey != null ? groupKey : "DATA") + "/"
                    + ((fnId != null && !fnId.isBlank()) ? ("id:" + fnId.trim())
                        : ((fnName != null && !fnName.isBlank() && !".".equals(fnName.trim())) ? fnName.trim() : ("fn#" + fnIndex)));
                recordOpaqueFunction(label, key, cleanHex);
                return;
            }
            int start = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si, "start"), -1);
            int end = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si, "end"), start);
            String maskStr = PsdzPathXmlUtils.childText(si, "mask");
            if (start < 0 || end < start) {
                String key = (groupKey != null ? groupKey : "DATA") + "/fn#" + fnIndex;
                recordOpaqueFunction(label, key, cleanHex);
                return;
            }
            if (isCoding23) {
                String blockKey = "CODING23";
                byte[] vb = PsdzPathXmlUtils.hexToBytes(cleanHex);
                int spanBytes = end - start + 1;
                if (vb.length != spanBytes) return;
                if (maskStr == null || maskStr.isBlank()) {
                    for (int i = 0; i < spanBytes; i++) {
                        recordByteBits(label, blockKey, start + i, 0xFF, vb[i] & 0xFF);
                    }
                    return;
                }
                BigInteger mb = parseCoding23MaskStrict(maskStr);
                if (mb.bitLength() <= 8) {
                    int m = mb.intValue() & 0xFF;
                    String dt = fnEl.getAttribute("ncdDataType");
                    boolean isBool = dt != null && "boolean".equalsIgnoreCase(dt.trim());
                    if (isBool && vb.length == 1) {
                        int b0 = vb[0] & 0xFF;
                        int eff = (b0 == 0x01) ? m : (b0 & m);
                        recordByteBits(label, blockKey, start, m, eff);
                    } else {
                        for (int i = 0; i < spanBytes; i++) {
                            recordByteBits(label, blockKey, start + i, m, (vb[i] & 0xFF) & m);
                        }
                    }
                } else {
                    BigInteger placed = new BigInteger(1, vb).and(mb);
                    for (int i = 0; i < spanBytes; i++) {
                        int bShift = (spanBytes - 1 - i) * 8;
                        recordByteBits(label, blockKey, start + i,
                            mb.shiftRight(bShift).intValue() & 0xFF,
                            placed.shiftRight(bShift).intValue() & 0xFF);
                    }
                }
                return;
            }
            if (!isWordLayout) {
                recordCoding1BytePatch(label, groupKey, start, end, 0xFF, maskStr, cleanHex);
                return;
            }
            // Coding 1 word layout (16-bit units)
            int spanUnits = end - start + 1;
            int spanBytes = spanUnits * 2;
            BigInteger expMask = (maskStr != null && !maskStr.isBlank()) ? parseMaskBigIntStrict(maskStr) : null;
            int maskInt = expMask != null ? expMask.intValue() : 0xFFFF;
            boolean explicitMulti = expMask != null && isExplicitMultiByteMask(maskStr, maskInt, 2);
            if (spanUnits == 1) {
                int m = (expMask != null) ? (expMask.intValue() & 0xFFFF) : 0xFFFF;
                int shift = Integer.numberOfTrailingZeros(m);
                int placed = (new BigInteger(cleanHex, 16).intValue() << shift) & m;
                recordByteBits(label, groupKey, start * 2, (m >>> 8) & 0xFF, (placed >>> 8) & 0xFF);
                recordByteBits(label, groupKey, start * 2 + 1, m & 0xFF, placed & 0xFF);
            } else if (expMask == null || (!explicitMulti && expMask.equals(BigInteger.valueOf(0xFFFF)))) {
                byte[] vb = PsdzPathXmlUtils.hexToBytes(cleanHex);
                for (int i = 0; i < Math.min(vb.length, spanBytes); i++) {
                    recordByteBits(label, groupKey, start * 2 + i, 0xFF, vb[i] & 0xFF);
                }
            } else if (explicitMulti) {
                int shift = expMask.getLowestSetBit();
                BigInteger placed = new BigInteger(cleanHex, 16).shiftLeft(shift).and(expMask);
                for (int i = 0; i < spanBytes; i++) {
                    int bShift = (spanBytes - 1 - i) * 8;
                    recordByteBits(label, groupKey, start * 2 + i,
                        expMask.shiftRight(bShift).intValue() & 0xFF,
                        placed.shiftRight(bShift).intValue() & 0xFF);
                }
            } else {
                int m = expMask.intValue() & 0xFFFF;
                int shift = Integer.numberOfTrailingZeros(m);
                byte[] vb = PsdzPathXmlUtils.hexToBytes(cleanHex);
                for (int w = 0; w < spanUnits && (w * 2 + 1) < vb.length; w++) {
                    int wv = ((vb[w * 2] & 0xFF) << 8) | (vb[w * 2 + 1] & 0xFF);
                    int placed = (wv << shift) & m;
                    recordByteBits(label, groupKey, (start + w) * 2, (m >>> 8) & 0xFF, (placed >>> 8) & 0xFF);
                    recordByteBits(label, groupKey, (start + w) * 2 + 1, m & 0xFF, placed & 0xFF);
                }
            }
        }
    }

    static Map<String, Object> applyFdlDomPatchAndRecord(
            Document doc,
            String nsUri,
            String groupKey,
            String groupName,
            int fnIndex,
            Element matchedFn,
            boolean fnIsCoding23,
            boolean isWordLayout,
            int fdlUnitHexWidth,
            String oldHex,
            String oldOpt,
            String resolvedHex,
            String resolvedOptName) {
        return PsdzFdlDiffHelper.applyFdlDomPatchAndRecord(
            doc, nsUri, groupKey, groupName, fnIndex, matchedFn, fnIsCoding23,
            isWordLayout, fdlUnitHexWidth, oldHex, oldOpt, resolvedHex, resolvedOptName
        );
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
        PsdzNcdBlocks.verifyNcdMatchesCafSgbmId(ncdA, sgbmId, "diff_ncd:ncd_file_a");
        NCD ncdB;
        if (ncdFileB != null && !ncdFileB.isBlank()) {
            ncdB = PsdzCafdInspector.loadNcdFromFile(ncdFileB);
            PsdzNcdBlocks.verifyNcdMatchesCafSgbmId(ncdB, sgbmId, "diff_ncd:ncd_file_b");
        } else if (faFileB != null && !faFileB.isBlank()) {
            FA faB = PsdzFaService.loadFaFromXml(PsdzPathXmlUtils.readXmlFileSafely(faFileB));
            PsdzFaService.applyFaMutations(faB, req);
            FP fpB = PsdzFaService.generateFpSafe(faB);
            NCD[] ncdsB = PsdzNcdPatcher.generateNoVehicleNcdSafe(new SGBMID[]{sgbmId}, faB, fpB);
            if (ncdsB == null || ncdsB.length == 0 || ncdsB[0] == null) {
                throw new IllegalStateException("PSdZ generateNoVehicleNCD returned empty result for " + sgbmId);
            }
            ncdB = ncdsB[0];
            PsdzNcdBlocks.verifyNcdMatchesCafSgbmId(ncdB, sgbmId, "diff_ncd:fa_file_b");
        } else {
            throw new IllegalArgumentException("Missing required parameter: ncd_file_b or fa_file_b");
        }

        if (PsdzCafdInspector.isAdvancedCodingNcd(ncdA) || PsdzCafdInspector.isAdvancedCodingNcd(ncdB)) {
            String diffCafGen = PsdzCafdInspector.detectCodingGenerationForCaf(cafTarget);
            String diffGen = PsdzCafdInspector.detectNcdCodingGeneration(PsdzCafdInspector.isAdvancedCodingNcd(ncdA) ? ncdA : ncdB, diffCafGen);
            Map<String, Object> fdlDiff = tryDiffAdvancedCodingViaFdl(ncdA, ncdB, sgbmId, didFilter);
            if (fdlDiff != null) {
                fdlDiff.put("coding_generation", diffGen);
                attachDiffNcdIntegrity(fdlDiff, ncdA, ncdB);
                ensureDiffNcdMetadataFields(fdlDiff);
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
                        d.put("coding_schema", diffGen != null ? diffGen : "advanced");
                        d.put("ncd_data_type", "BYTE");
                        d.put("value_a_hex", ba != null ? String.format("%02X", ba) : null);
                        d.put("value_b_hex", bb != null ? String.format("%02X", bb) : null);
                        byteDiffs.add(d);
                    }
                }
            }
            Map<String, Object> out = new LinkedHashMap<>();
            boolean hasDidFilter = (didFilter != null && !didFilter.isBlank());
            boolean hasData = maxLen > 0;
            out.put("ok", !hasDidFilter);
            out.put("caf", sgbmId.toString());
            out.put("coding_mode", "advanced");
            out.put("comparison_mode", "advanced_bytes");
            out.put("coding_generation", diffGen);
            out.put("len_a", advA.length);
            out.put("len_b", advB.length);
            out.put("compared_blocks", hasData ? 1 : 0);
            out.put("compared_config_blocks", hasData ? 1 : 0);
            out.put("compared_metadata_blocks", 0);
            out.put("defined_functions", 0);
            out.put("compared_functions", 0);
            out.put("compared_config_functions", 0);
            out.put("skipped_functions", 0);
            out.put("diff_count", diffCount);
            out.put("diff_functions_count", 0);
            out.put("diff_bytes_count", diffCount);
            out.put("diff_blocks_count", (hasData && !exactMatch) ? 1 : 0);
            out.put("functional_diffs_count", 0);
            out.put("metadata_function_diffs_count", 0);
            out.put("raw_bytes_fallback", true);
            out.put("raw_block_diff_count", (hasData && !exactMatch) ? 1 : 0);
            out.put("raw_bytes_equal", hasData && exactMatch);
            out.put("config_equal", !hasDidFilter && hasData && exactMatch);
            out.put("metadata_only_diffs", false);
            out.put("has_metadata_diffs", false);
            out.put("metadata_diff_count", 0);
            out.put("metadata_diff_blocks", List.of());
            out.put("comparison_evidence", !hasDidFilter && hasData);
            PsdzPathXmlUtils.annotateSemanticEqual(out, !hasDidFilter && hasData, 0, true, hasDidFilter, diffCount);
            if (hasDidFilter) {
                out.put("did_filter", didFilter);
                out.put("filter_matched", false);
                out.put("matches_target", false);
                out.put("error", "did_filter '" + didFilter + "' could not be applied because advanced coding FDL decoding failed.");
            } else {
                out.put("matches_target", hasData && exactMatch);
            }
            attachDiffNcdIntegrity(out, ncdA, ncdB);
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
                attachDiffNcdIntegrity(fdlDiff, ncdA, ncdB);
                ensureDiffNcdMetadataFields(fdlDiff);
                return fdlDiff;
            }
            throw new UnsupportedOperationException("Coding 2/3 CAF (" + diffCafGen + ") byte-block diff failed FDL fallback");
        }
        String diffMemLayout = (String) parsedCaf.get("memory_layout");
        if (PsdzCafdInspector.isWordMemoryLayout(diffMemLayout)) {
            Map<String, Object> fdlDiff = tryDiffAdvancedCodingViaFdl(ncdA, ncdB, sgbmId, didFilter);
            if (fdlDiff != null) {
                fdlDiff.put("memory_layout", diffMemLayout);
                attachDiffNcdIntegrity(fdlDiff, ncdA, ncdB);
                ensureDiffNcdMetadataFields(fdlDiff);
                return fdlDiff;
            }
            throw new UnsupportedOperationException("Byte-block diff for word-layout CAF (" + diffMemLayout + ") failed FDL fallback");
        }
        List<Map<String, Object>> cafGroups = (List<Map<String, Object>>) parsedCaf.get("datagroups");
        int signAddr = PsdzCafdInspector.extractCafSignBlockAddress(cafDoc);
        int tlidAddr = PsdzCafdInspector.extractCafTlidBlockAddress(cafDoc);
        String signDidHex = signAddr != 0 ? String.format("0x%04X", signAddr) : null;
        String tlidDidHex = tlidAddr != 0 ? String.format("0x%04X", tlidAddr) : null;
        Map<String, Object> diffOut = diffCoding1BlockMaps(sgbmId, blocksA, blocksB, cafGroups, didFilter, signDidHex, tlidDidHex);
        attachDiffNcdIntegrity(diffOut, ncdA, ncdB);
        return diffOut;
    }

    private static void attachDiffNcdIntegrity(Map<String, Object> out, NCD ncdA, NCD ncdB) {
        if (out == null) return;
        Map<String, Object> integrity = new LinkedHashMap<>();
        integrity.put("ncd_a_valid_flag", ncdA != null ? ncdA.isValid() : null);
        integrity.put("ncd_b_valid_flag", ncdB != null ? ncdB.isValid() : null);
        integrity.put("ncd_a_obd_crc32", ncdA != null ? ncdA.getOBDCRC32() : null);
        integrity.put("ncd_b_obd_crc32", ncdB != null ? ncdB.getOBDCRC32() : null);
        integrity.put("ncd_a_identity", PsdzNcdBlocks.embeddedIdentity(ncdA));
        integrity.put("ncd_b_identity", PsdzNcdBlocks.embeddedIdentity(ncdB));
        // Not checked here; false would read as a signature that failed.
        integrity.put("signature_verified", null);
        integrity.put("integrity_status", "unverified");
        out.put("integrity_status", "unverified");
        out.put("integrity", integrity);
    }

    private static void ensureDiffNcdMetadataFields(Map<String, Object> out) {
        if (out == null) return;
        if (!out.containsKey("compared_config_blocks")) {
            Object cb = out.get("compared_blocks");
            out.put("compared_config_blocks", cb instanceof Number ? ((Number) cb).intValue() : 0);
        }
        if (!out.containsKey("compared_metadata_blocks")) {
            out.put("compared_metadata_blocks", 0);
        }
        if (!out.containsKey("functional_diffs_count")) {
            Object dc = out.get("diff_count");
            out.put("functional_diffs_count", dc instanceof Number ? ((Number) dc).intValue() : 0);
        }
        if (!out.containsKey("compared_config_functions")) {
            Object cf = out.get("compared_functions");
            out.put("compared_config_functions", cf instanceof Number ? ((Number) cf).intValue() : 0);
        }
        if (!out.containsKey("metadata_function_diffs_count")) {
            out.put("metadata_function_diffs_count", 0);
        }
        if (!out.containsKey("config_equal")) {
            out.put("config_equal", Boolean.TRUE.equals(out.get("matches_target")));
        }
        if (!out.containsKey("metadata_only_diffs")) {
            out.put("metadata_only_diffs", false);
        }
        if (!out.containsKey("has_metadata_diffs")) {
            out.put("has_metadata_diffs", false);
        }
        if (!out.containsKey("metadata_diff_count")) {
            out.put("metadata_diff_count", 0);
        }
        if (!out.containsKey("metadata_diff_blocks")) {
            out.put("metadata_diff_blocks", List.of());
        }
    }

    static Map<String, Object> diffCoding1BlockMaps(
            SGBMID sgbmId,
            Map<String, byte[]> blocksA,
            Map<String, byte[]> blocksB,
            List<Map<String, Object>> cafGroups,
            String didFilter) {
        return diffCoding1BlockMaps(sgbmId, blocksA, blocksB, cafGroups, didFilter, null, null);
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> diffCoding1BlockMaps(
            SGBMID sgbmId,
            Map<String, byte[]> blocksA,
            Map<String, byte[]> blocksB,
            List<Map<String, Object>> cafGroups,
            String didFilter,
            String signDidHex,
            String tlidDidHex) {
        Map<String, byte[]> mapA = blocksA != null ? blocksA : Map.of();
        Map<String, byte[]> mapB = blocksB != null ? blocksB : Map.of();
        List<Map<String, Object>> groups = cafGroups != null ? cafGroups : List.of();
        List<Map<String, Object>> diffs = new ArrayList<>();
        List<Map<String, Object>> rawBlockDiffs = new ArrayList<>();
        List<Map<String, Object>> metadataDiffBlocks = new ArrayList<>();
        List<Map<String, Object>> functionalRawBlockDiffs = new ArrayList<>();
        Set<String> comparedDids = new LinkedHashSet<>();
        int comparedBlockCount = 0;
        int comparedConfigBlockCount = 0;
        int comparedMetadataBlockCount = 0;
        int definedFunctionCount = 0;
        int comparedFunctionCount = 0;
        int comparedConfigFunctionCount = 0;
        int skippedFunctionCount = 0;
        int rawBlocksDifferent = 0;
        int configRawBlocksDifferent = 0;
        int functionalDiffsCount = 0;
        int metadataFunctionDiffsCount = 0;
        for (Map<String, Object> g : groups) {
            String didHex = (String) g.get("did_hex");
            String dgName = (String) g.get("name");
            String dgClass = (String) g.get("datagroup_class");
            String metaKind = PsdzPathXmlUtils.classifyMetadataBlockKind(didHex, dgClass, dgName, signDidHex, tlidDidHex);
            boolean isMetadata = (metaKind != null);
            byte[] rawA = mapA.get(didHex);
            byte[] rawB = mapB.get(didHex);
            comparedDids.add(didHex);
            if (rawA == null && rawB == null) continue;
            comparedBlockCount++;
            if (isMetadata) {
                comparedMetadataBlockCount++;
            } else {
                comparedConfigBlockCount++;
            }
            List<Map<String, Object>> fns = (List<Map<String, Object>>) g.get("functions");
            if (fns != null) {
                definedFunctionCount += fns.size();
            }
            if (Arrays.equals(rawA, rawB)) {
                if (fns != null && rawA != null) {
                    for (Map<String, Object> fn : fns) {
                        if (!(fn.get("start") instanceof Number) || !(fn.get("end") instanceof Number) || !(fn.get("mask") instanceof Number)
                            || Boolean.TRUE.equals(fn.get("mask_invalid"))) {
                            skippedFunctionCount++;
                            continue;
                        }
                        int st = ((Number) fn.get("start")).intValue();
                        int en = ((Number) fn.get("end")).intValue();
                        int mk = ((Number) fn.get("mask")).intValue();
                        String mb = (String) fn.get("mask_bin");
                        if (st < 0 || en < st || en >= rawA.length || extractFunctionValueHex(rawA, st, en, mk, mb) == null) {
                            skippedFunctionCount++;
                            continue;
                        }
                        comparedFunctionCount++;
                        if (!isMetadata) {
                            comparedConfigFunctionCount++;
                        }
                    }
                }
                continue;
            }
            rawBlocksDifferent++;
            if (!isMetadata) {
                configRawBlocksDifferent++;
            }

            int beforeCount = diffs.size();
            boolean lengthChanged = (rawA == null ? 0 : rawA.length) != (rawB == null ? 0 : rawB.length);
            int commonLen = (rawA != null && rawB != null) ? Math.min(rawA.length, rawB.length) : 0;
            int[] coveredMask = new int[commonLen];
            if (fns != null) {
                for (Map<String, Object> fn : fns) {
                    if (!(fn.get("start") instanceof Number) || !(fn.get("end") instanceof Number) || !(fn.get("mask") instanceof Number)) {
                        skippedFunctionCount++;
                        continue;
                    }
                    int start = ((Number) fn.get("start")).intValue();
                    int end = ((Number) fn.get("end")).intValue();
                    int mask = ((Number) fn.get("mask")).intValue();
                    String maskBin = (String) fn.get("mask_bin");
                    if (Boolean.TRUE.equals(fn.get("mask_invalid"))) {
                        skippedFunctionCount++;
                        continue;
                    }
                    if (start >= 0 && end >= start && end < commonLen) {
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
                    String valA = (rawA != null && start >= 0 && end >= start && end < rawA.length)
                        ? extractFunctionValueHex(rawA, start, end, mask, maskBin) : null;
                    String valB = (rawB != null && start >= 0 && end >= start && end < rawB.length)
                        ? extractFunctionValueHex(rawB, start, end, mask, maskBin) : null;
                    if (valA == null && valB == null) {
                        skippedFunctionCount++;
                        continue;
                    }
                    comparedFunctionCount++;
                    if (!isMetadata) {
                        comparedConfigFunctionCount++;
                    }
                    boolean same = (valA != null && valA.equalsIgnoreCase(valB));
                    if (!same) {
                        Map<String, Object> d = new LinkedHashMap<>();
                        d.put("did_hex", didHex);
                        d.put("datagroup", dgName);
                        d.put("datagroup_class", dgClass);
                        d.put("metadata_block", isMetadata);
                        if (isMetadata) {
                            d.put("metadata_kind", metaKind);
                            metadataFunctionDiffsCount++;
                        } else {
                            functionalDiffsCount++;
                        }
                        d.put("function_name", fn.get("name"));
                        d.put("function_index", fn.get("index"));
                        d.put("coding_schema", fn.get("coding_schema") != null ? fn.get("coding_schema") : "coding1");
                        d.put("ncd_data_type", fn.get("ncd_data_type") != null ? fn.get("ncd_data_type") : "BYTE");
                        d.put("start", start);
                        d.put("end", end);
                        d.put("mask_hex", fn.get("mask_hex"));
                        PsdzPathXmlUtils.copyMaskMetadata(fn, d);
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
            if (isMetadata || diffs.size() == beforeCount || lengthChanged || hasUnmappedByteDiff) {
                Map<String, Object> rbd = new LinkedHashMap<>();
                rbd.put("did_hex", didHex);
                rbd.put("datagroup", dgName);
                rbd.put("datagroup_class", dgClass);
                rbd.put("metadata_block", isMetadata);
                if (isMetadata) {
                    rbd.put("metadata_kind", metaKind);
                }
                rbd.put("length_changed", lengthChanged);
                if (hasUnmappedByteDiff) {
                    rbd.put("unmapped_bytes_changed", true);
                }
                rbd.put("len_a", rawA != null ? rawA.length : 0);
                rbd.put("len_b", rawB != null ? rawB.length : 0);
                rbd.put("hex_a", PsdzPathXmlUtils.bytesToHex(rawA));
                rbd.put("hex_b", PsdzPathXmlUtils.bytesToHex(rawB));
                rawBlockDiffs.add(rbd);
                if (isMetadata) {
                    metadataDiffBlocks.add(rbd);
                } else {
                    functionalRawBlockDiffs.add(rbd);
                }
            }
        }
        // Also detect raw block differences in DIDs not covered by cafGroups (when no didFilter restricts scope)
        boolean hasFilter = (didFilter != null && !didFilter.isBlank());
        if (!hasFilter) {
            Set<String> allDids = new LinkedHashSet<>();
            allDids.addAll(mapA.keySet());
            allDids.addAll(mapB.keySet());
            for (String didHex : allDids) {
                if (comparedDids.contains(didHex)) continue;
                byte[] rawA = mapA.get(didHex);
                byte[] rawB = mapB.get(didHex);
                if (rawA == null && rawB == null) continue;
                String metaKind = PsdzPathXmlUtils.classifyMetadataBlockKind(didHex, null, null, signDidHex, tlidDidHex);
                boolean isMetadata = (metaKind != null);
                comparedBlockCount++;
                if (isMetadata) {
                    comparedMetadataBlockCount++;
                } else {
                    comparedConfigBlockCount++;
                }
                if (!Arrays.equals(rawA, rawB)) {
                    rawBlocksDifferent++;
                    if (!isMetadata) {
                        configRawBlocksDifferent++;
                    }
                    Map<String, Object> rbd = new LinkedHashMap<>();
                    rbd.put("did_hex", didHex);
                    rbd.put("unmapped_block", true);
                    rbd.put("metadata_block", isMetadata);
                    if (isMetadata) {
                        rbd.put("metadata_kind", metaKind);
                    }
                    rbd.put("len_a", rawA != null ? rawA.length : 0);
                    rbd.put("len_b", rawB != null ? rawB.length : 0);
                    rbd.put("hex_a", PsdzPathXmlUtils.bytesToHex(rawA));
                    rbd.put("hex_b", PsdzPathXmlUtils.bytesToHex(rawB));
                    rawBlockDiffs.add(rbd);
                    if (isMetadata) {
                        metadataDiffBlocks.add(rbd);
                    } else {
                        functionalRawBlockDiffs.add(rbd);
                    }
                }
            }
        }

        boolean hasComparisonEvidence = comparedBlockCount > 0;
        boolean hasConfigEvidence = comparedConfigBlockCount > 0;
        boolean rawBytesEqual = hasComparisonEvidence && rawBlocksDifferent == 0;
        boolean filterUnmatched = hasFilter && comparedBlockCount == 0;
        boolean configEqual = hasConfigEvidence && !filterUnmatched
            && functionalDiffsCount == 0 && functionalRawBlockDiffs.isEmpty() && configRawBlocksDifferent == 0;
        boolean metadataOnlyDiffs = configEqual && !metadataDiffBlocks.isEmpty();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("caf", sgbmId != null ? sgbmId.toString() : null);
        out.put("comparison_mode", "coding1_decoded");
        out.put("compared_blocks", comparedBlockCount);
        out.put("compared_config_blocks", comparedConfigBlockCount);
        out.put("compared_metadata_blocks", comparedMetadataBlockCount);
        out.put("defined_functions", definedFunctionCount);
        out.put("compared_functions", comparedFunctionCount);
        out.put("compared_config_functions", comparedConfigFunctionCount);
        out.put("skipped_functions", skippedFunctionCount);
        out.put("diff_count", diffs.size());
        out.put("diff_functions_count", diffs.size());
        out.put("diff_bytes_count", 0);
        out.put("diff_blocks_count", rawBlocksDifferent);
        out.put("functional_diffs_count", functionalDiffsCount);
        out.put("metadata_function_diffs_count", metadataFunctionDiffsCount);
        out.put("raw_block_diff_count", rawBlockDiffs.size());
        out.put("functional_raw_block_diff_count", functionalRawBlockDiffs.size());
        out.put("raw_bytes_equal", rawBytesEqual);
        out.put("config_equal", configEqual);
        out.put("metadata_only_diffs", metadataOnlyDiffs);
        out.put("has_metadata_diffs", !metadataDiffBlocks.isEmpty());
        out.put("metadata_diff_count", metadataDiffBlocks.size());
        out.put("metadata_diff_blocks", metadataDiffBlocks);
        out.put("integrity_status", "unverified");
        out.put("comparison_evidence", hasComparisonEvidence);
        PsdzPathXmlUtils.annotateSemanticEqual(out, hasConfigEvidence, comparedConfigFunctionCount, false, filterUnmatched, functionalDiffsCount);
        // Never report matches_target=true when 0 blocks compared (empty maps or unmatched did_filter) (A08 / #89)
        out.put("matches_target", hasConfigEvidence && !filterUnmatched && diffs.isEmpty() && rawBlockDiffs.isEmpty() && rawBytesEqual);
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

    static String validateFdlValueAgainstStorage(Element fnEl, Element interpEl, String resolvedHex, boolean isWordLayout, boolean isCoding23) {
        return PsdzFdlDiffHelper.validateFdlValueAgainstStorage(fnEl, interpEl, resolvedHex, isWordLayout, isCoding23);
    }

    static String extractLogicalFdlValueHex(Element fnEl, String rawHex, boolean isWordLayout, boolean isCoding23) {
        return PsdzFdlDiffHelper.extractLogicalFdlValueHex(fnEl, rawHex, isWordLayout, isCoding23);
    }

    static Map<String, Object> tryDiffAdvancedCodingViaFdl(NCD ncdA, NCD ncdB, SGBMID sgbmId, String didFilter) {
        return PsdzFdlDiffHelper.tryDiffAdvancedCodingViaFdl(ncdA, ncdB, sgbmId, didFilter);
    }

    static Map<String, Object> buildFdlDiffResult(
            SGBMID sgbmId,
            Map<String, String> mapA,
            Map<String, String> mapB,
            NCD ncdA,
            NCD ncdB,
            String didFilter) {
        return PsdzFdlDiffHelper.buildFdlDiffResult(sgbmId, mapA, mapB, ncdA, ncdB, didFilter);
    }

    static Map<String, Object> buildFdlDiffResult(
            SGBMID sgbmId,
            Map<String, String> mapA,
            Map<String, String> mapB,
            NCD ncdA,
            NCD ncdB,
            String didFilter,
            Map<String, String[]> metaByKey) {
        return PsdzFdlDiffHelper.buildFdlDiffResult(sgbmId, mapA, mapB, ncdA, ncdB, didFilter, metaByKey);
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
                    int explicitBytes = PsdzPathXmlUtils.explicitMaskWidthBytes(maskStr);
                    int minHex = Math.max(2, explicitBytes * 2);
                    return formatMaskHexBig(bi, minHex);
                }
            } catch (IllegalArgumentException ignored) {
            }
        }
        return (fallbackMask < 0 || fallbackMask > 0xFF)
            ? String.format("0x%X", fallbackMask & 0xFFFFFFFFL)
            : String.format("0x%02X", fallbackMask & 0xFF);
    }
}
