import com.bmw.psdz.api.FDL;
import com.bmw.psdz.api.data.SGBMID;
import com.bmw.psdz.api.data.caf.NCD;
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
 * FDL DOM patching, storage validation, logical value extraction, and FDL diff helpers
 * extracted from {@link PsdzNcdDiffService}.
 */
final class PsdzFdlDiffHelper {
    private PsdzFdlDiffHelper() {}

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
        Element interpEl = PsdzPathXmlUtils.firstChildElement(matchedFn, "interpretation");
        if (interpEl == null) {
            interpEl = nsUri != null ? doc.createElementNS(nsUri, "interpretation") : doc.createElement("interpretation");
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
        Element pnEl = PsdzPathXmlUtils.firstChildElement(interpEl, "paramName");
        if (pnEl == null) {
            pnEl = nsUri != null ? doc.createElementNS(nsUri, "paramName") : doc.createElement("paramName");
            interpEl.insertBefore(pnEl, interpEl.getFirstChild());
        }
        pnEl.setTextContent((resolvedOptName != null && !resolvedOptName.isBlank()) ? resolvedOptName : "WERTE");

        // Exactly one encoding of the value may remain: <value> for Coding 2/3, <values><unitVal> for Coding 1.
        String staleEncoding = fnIsCoding23 ? "values" : "value";
        for (Element stale = PsdzPathXmlUtils.firstChildElement(interpEl, staleEncoding); stale != null;
                stale = PsdzPathXmlUtils.firstChildElement(interpEl, staleEncoding)) {
            interpEl.removeChild(stale);
        }
        if (fnIsCoding23) {
            Element valEl = PsdzPathXmlUtils.firstChildElement(interpEl, "value");
            if (valEl == null) {
                valEl = nsUri != null ? doc.createElementNS(nsUri, "value") : doc.createElement("value");
                interpEl.appendChild(valEl);
            }
            valEl.setTextContent(resolvedHex.toUpperCase(Locale.ROOT));
        } else {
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

        String afterHex = PsdzCafdInspector.extractCondOrInterpHex(interpEl, fnIsCoding23, fdlUnitHexWidth);
        byte[] wantBytes = PsdzPathXmlUtils.hexToBytes(resolvedHex);
        if (!fnIsCoding23 && isWordLayout && (wantBytes.length & 1) != 0) {
            wantBytes = PsdzPathXmlUtils.hexToBytes("00" + resolvedHex.replaceFirst("(?i)^0x", ""));
        }
        if (afterHex == null || !afterHex.equalsIgnoreCase(PsdzPathXmlUtils.bytesToHex(wantBytes))) {
            throw new IllegalStateException(
                "FDL function '" + matchedFn.getAttribute("name") + "' reads back as " + afterHex + " after writing " + resolvedHex
            );
        }

        Element recSi = PsdzPathXmlUtils.firstChildElement(matchedFn, "storageInfo");
        Integer recStart = null;
        Integer recEnd = null;
        String recMaskHex = null;
        String recMaskBin = null;
        Integer recMaskWidthBytes = null;
        String recMaskRepeatMode = null;
        if (recSi != null) {
            int rSt = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(recSi, "start"), -1);
            if (rSt >= 0) {
                recStart = rSt;
                recEnd = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(recSi, "end"), rSt);
            }
            String rMs = PsdzPathXmlUtils.childText(recSi, "mask");
            int uBytes = isWordLayout ? 2 : 1;
            int stForLayout = recStart != null ? recStart : -1;
            int enForLayout = recEnd != null ? recEnd : stForLayout;
            if (rMs != null && !rMs.isBlank()) {
                try {
                    BigInteger rBi = fnIsCoding23
                        ? PsdzNcdDiffService.parseCoding23MaskStrict(rMs.trim())
                        : PsdzNcdDiffService.parseMaskBigIntStrict(rMs.trim());
                    PsdzPathXmlUtils.MaskLayoutInfo mlInfo = PsdzPathXmlUtils.resolveCafMaskLayout(
                        stForLayout, enForLayout, uBytes, rMs.trim(), rBi, fnIsCoding23
                    );
                    recMaskWidthBytes = mlInfo.widthBytes;
                    recMaskRepeatMode = mlInfo.repeatMode;
                    recMaskHex = PsdzNcdDiffService.formatMaskHexBig(rBi, mlInfo.widthHexChars);
                    recMaskBin = PsdzNcdDiffService.formatMaskBin(rBi, mlInfo.widthBits);
                } catch (IllegalArgumentException ignored) {
                }
            } else if (recStart != null) {
                BigInteger defBi = BigInteger.valueOf(isWordLayout ? 0xFFFFL : 0xFFL);
                PsdzPathXmlUtils.MaskLayoutInfo mlInfo = PsdzPathXmlUtils.resolveCafMaskLayout(
                    stForLayout, enForLayout, uBytes, null, defBi, fnIsCoding23
                );
                recMaskWidthBytes = mlInfo.widthBytes;
                recMaskRepeatMode = mlInfo.repeatMode;
                recMaskHex = PsdzNcdDiffService.formatMaskHexBig(defBi, mlInfo.widthHexChars);
                recMaskBin = PsdzNcdDiffService.formatMaskBin(defBi, mlInfo.widthBits);
            }
        }

        String logicalBeforeHex = extractLogicalFdlValueHex(matchedFn, oldHex, isWordLayout, fnIsCoding23);
        String logicalAfterHex = extractLogicalFdlValueHex(matchedFn, afterHex, isWordLayout, fnIsCoding23);
        String effBeforeHex = logicalBeforeHex != null ? logicalBeforeHex : oldHex;
        String effAfterHex = logicalAfterHex != null ? logicalAfterHex : afterHex;
        String fnDtAttr = matchedFn.getAttribute("ncdDataType");
        String effNcdDataType = (fnDtAttr != null && !fnDtAttr.isBlank())
            ? fnDtAttr.trim()
            : (fnIsCoding23 ? "UNKNOWN" : (isWordLayout ? "WORD" : "BYTE"));

        Map<String, Object> rec = new LinkedHashMap<>();
        rec.put("did_hex", groupKey);
        rec.put("datagroup", groupName);
        rec.put("function_name", matchedFn.getAttribute("name"));
        rec.put("function_index", fnIndex);
        rec.put("coding_schema", fnIsCoding23 ? "coding23" : "coding1");
        rec.put("ncd_data_type", effNcdDataType);
        if (recStart != null) rec.put("start", recStart);
        if (recEnd != null) rec.put("end", recEnd);
        if (recMaskWidthBytes != null) rec.put("mask_width_bytes", recMaskWidthBytes);
        if (recMaskRepeatMode != null) rec.put("mask_repeat_mode", recMaskRepeatMode);
        if (recMaskHex != null) rec.put("mask_hex", recMaskHex);
        if (recMaskBin != null) rec.put("mask_bin", recMaskBin);
        rec.put("before_hex", effBeforeHex);
        rec.put("before_option", oldOpt);
        rec.put("after_hex", effAfterHex);
        rec.put("after_option", resolvedOptName);
        if (oldHex != null && effBeforeHex != null && !oldHex.equalsIgnoreCase(effBeforeHex)) {
            rec.put("before_raw_hex", oldHex);
        }
        if (afterHex != null && effAfterHex != null && !afterHex.equalsIgnoreCase(effAfterHex)) {
            rec.put("after_raw_hex", afterHex);
        }
        rec.put("old_value_hex", effBeforeHex);
        rec.put("old_option", oldOpt);
        rec.put("new_value_hex", effAfterHex);
        rec.put("new_option", resolvedOptName);
        return rec;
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
        BigInteger maskBig = PsdzNcdDiffService.parseCoding23MaskStrict(maskRaw);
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
        BigInteger explicitMaskBig = (maskStr != null && !maskStr.isBlank()) ? PsdzNcdDiffService.parseMaskBigIntStrict(maskStr) : null;
        int mask = (explicitMaskBig != null) ? explicitMaskBig.intValue() : fullUnitMask;
        boolean explicitMulti = explicitMaskBig != null && PsdzNcdDiffService.isExplicitMultiByteMask(maskStr, mask, unitBytes);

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
            // <unitVal> bytes; FAIL CLOSED if baseline buffer is missing or has wrong length (no silent zero-padding!).
            if (interpEl == null) {
                throw new IllegalArgumentException(
                    "Cannot merge multi-unit masked FDL value: baseline <interpretation> buffer is missing (expected "
                    + spanBytes + " bytes)"
                );
            }
            String curHex = PsdzCafdInspector.extractCondOrInterpHex(interpEl, false, unitBytes * 2);
            if (curHex == null || curHex.isBlank()) {
                throw new IllegalArgumentException(
                    "Cannot merge multi-unit masked FDL value: baseline <interpretation> hex is empty (expected "
                    + spanBytes + " bytes)"
                );
            }
            byte[] parsedCur = PsdzPathXmlUtils.hexToBytes(curHex);
            if (parsedCur.length != spanBytes) {
                throw new IllegalArgumentException(
                    "Cannot merge multi-unit masked FDL value: baseline buffer length is " + parsedCur.length
                    + " bytes, expected exact " + spanBytes + " bytes (hex=" + curHex + ")"
                );
            }
            BigInteger curBig = new BigInteger(1, parsedCur);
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

    /**
     * Extracts the right-shifted logical hex value for an explicit multi-unit bitmask in Coding 1 FDL,
     * separating logical field value (e.g. {@code "BC"} for mask {@code 0x0FF0} on buffer {@code 0xABCD})
     * from the full raw buffer. Returns {@code rawHex} unchanged for non-explicit-multi fields.
     */
    static String extractLogicalFdlValueHex(Element fnEl, String rawHex, boolean isWordLayout, boolean isCoding23) {
        if (rawHex == null || rawHex.isBlank() || fnEl == null || isCoding23) {
            return rawHex;
        }
        Element si = PsdzPathXmlUtils.firstChildElement(fnEl, "storageInfo");
        if (si == null) return rawHex;
        int start = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si, "start"), -1);
        int end = PsdzPathXmlUtils.parseIntSafe(PsdzPathXmlUtils.childText(si, "end"), start);
        String maskStr = PsdzPathXmlUtils.childText(si, "mask");
        if (start < 0 || end <= start || maskStr == null || maskStr.isBlank()) {
            return rawHex;
        }
        int unitBytes = isWordLayout ? 2 : 1;
        int spanBytes = (end - start + 1) * unitBytes;
        BigInteger maskBig;
        try {
            maskBig = PsdzNcdDiffService.parseMaskBigIntStrict(maskStr);
        } catch (IllegalArgumentException ignored) {
            return rawHex;
        }
        if (maskBig == null || !PsdzNcdDiffService.isExplicitMultiByteMask(maskStr, maskBig.intValue(), unitBytes)) {
            return rawHex;
        }
        if (maskBig.bitLength() > spanBytes * 8) {
            return null;
        }
        byte[] rawBytes;
        try {
            rawBytes = PsdzPathXmlUtils.hexToBytes(rawHex);
        } catch (IllegalArgumentException ignored) {
            return null;
        }
        if (rawBytes.length != spanBytes) {
            return null;
        }
        int shift = maskBig.getLowestSetBit();
        BigInteger valBig = new BigInteger(1, rawBytes).and(maskBig).shiftRight(shift);
        int shiftedBits = maskBig.shiftRight(shift).bitLength();
        int hexLen = Math.max(2, ((shiftedBits + 7) / 8) * 2);
        String hex = valBig.toString(16).toUpperCase(Locale.ROOT);
        if (hex.length() < hexLen) {
            hex = "0".repeat(hexLen - hex.length()) + hex;
        }
        return hex;
    }

    static Map<String, Object> tryDiffAdvancedCodingViaFdl(NCD ncdA, NCD ncdB, SGBMID sgbmId, String didFilter) {
        try {
            FDL fdlA = PsdzSessionManager.logic.generateFDL(ncdA, sgbmId);
            FDL fdlB = PsdzSessionManager.logic.generateFDL(ncdB, sgbmId);
            if (fdlA == null || fdlB == null) return null;
            String xmlA = fdlA.getAsXML();
            String xmlB = fdlB.getAsXML();
            if (xmlA == null || xmlB == null || xmlA.isBlank() || xmlB.isBlank()) return null;

            Map<String, String[]> metaByKey = new LinkedHashMap<>();
            Map<String, String> mapA = extractFdlFunctionValues(xmlA, metaByKey);
            Map<String, String> mapB = extractFdlFunctionValues(xmlB, metaByKey);
            if (mapA.isEmpty() && mapB.isEmpty()) return null;
            return buildFdlDiffResult(sgbmId, mapA, mapB, ncdA, ncdB, didFilter, metaByKey);
        } catch (Throwable ignored) {
            return null;
        }
    }

    static Map<String, Object> buildFdlDiffResult(
            SGBMID sgbmId,
            Map<String, String> mapA,
            Map<String, String> mapB,
            NCD ncdA,
            NCD ncdB,
            String didFilter) {
        return buildFdlDiffResult(sgbmId, mapA, mapB, ncdA, ncdB, didFilter, null);
    }

    static Map<String, Object> buildFdlDiffResult(
            SGBMID sgbmId,
            Map<String, String> mapA,
            Map<String, String> mapB,
            NCD ncdA,
            NCD ncdB,
            String didFilter,
            Map<String, String[]> metaByKey) {
        Map<String, String> mA = mapA != null ? mapA : Map.of();
        Map<String, String> mB = mapB != null ? mapB : Map.of();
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
        allKeys.addAll(mA.keySet());
        allKeys.addAll(mB.keySet());
        int matchedKeyCount = 0;
        List<Map<String, Object>> diffs = new ArrayList<>();
        for (String k : allKeys) {
            if (rawDidFilter != null) {
                String kl = k.toLowerCase(Locale.ROOT);
                String[] keyMeta = metaByKey != null ? metaByKey.get(k) : null;
                String kGroup = (keyMeta != null && keyMeta.length > 2 && keyMeta[2] != null)
                    ? keyMeta[2].toLowerCase(Locale.ROOT) : fdlKeyGroup(kl);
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
            String va = mA.get(k);
            String vb = mB.get(k);
            if (!Objects.equals(va, vb)) {
                Map<String, Object> d = new LinkedHashMap<>();
                d.put("function", k);
                String[] meta = metaByKey != null ? metaByKey.get(k) : null;
                boolean isAdvAny = PsdzCafdInspector.isAdvancedCodingNcd(ncdA) || PsdzCafdInspector.isAdvancedCodingNcd(ncdB);
                d.put("coding_schema", (meta != null && meta[0] != null) ? meta[0] : (isAdvAny ? "advanced" : "coding1"));
                d.put("ncd_data_type", (meta != null && meta[1] != null) ? meta[1] : "UNKNOWN");
                d.put("value_a", va);
                d.put("value_b", vb);
                diffs.add(d);
            }
        }
        int comparedBlocks;
        int rawBlockDiffCount = 0;
        boolean rawBytesEqual;
        if (PsdzCafdInspector.isAdvancedCodingNcd(ncdA) || PsdzCafdInspector.isAdvancedCodingNcd(ncdB)) {
            byte[] advA = (ncdA != null && ncdA.getUserDataAdvancedCoding() != null) ? ncdA.getUserDataAdvancedCoding() : new byte[0];
            byte[] advB = (ncdB != null && ncdB.getUserDataAdvancedCoding() != null) ? ncdB.getUserDataAdvancedCoding() : new byte[0];
            comparedBlocks = (advA.length > 0 || advB.length > 0) ? 1 : 0;
            rawBytesEqual = comparedBlocks > 0 && Arrays.equals(advA, advB);
            if (comparedBlocks > 0 && !rawBytesEqual) {
                rawBlockDiffCount = 1;
            }
        } else {
            Map<String, byte[]> bmA = PsdzCafdInspector.ncdToBlockMap(ncdA);
            Map<String, byte[]> bmB = PsdzCafdInspector.ncdToBlockMap(ncdB);
            Set<String> allBlockDids = new LinkedHashSet<>();
            allBlockDids.addAll(bmA.keySet());
            allBlockDids.addAll(bmB.keySet());
            comparedBlocks = allBlockDids.size();
            for (String bDid : allBlockDids) {
                if (!Arrays.equals(bmA.get(bDid), bmB.get(bDid))) {
                    rawBlockDiffCount++;
                }
            }
            rawBytesEqual = comparedBlocks > 0 && rawBlockDiffCount == 0;
        }
        boolean hasFilter = (rawDidFilter != null);
        int definedFunctions = allKeys.size();
        int comparedFunctions = hasFilter ? matchedKeyCount : allKeys.size();
        int skippedFunctions = hasFilter ? Math.max(0, definedFunctions - comparedFunctions) : 0;
        boolean filterUnmatched = hasFilter && matchedKeyCount == 0;
        boolean hasComparisonEvidence = (comparedFunctions > 0) && (comparedBlocks > 0);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("caf", sgbmId != null ? sgbmId.toString() : null);
        out.put("coding_mode", "advanced_fdl");
        out.put("comparison_mode", "advanced_fdl");
        out.put("total_functions", comparedFunctions);
        out.put("defined_functions", definedFunctions);
        out.put("compared_functions", comparedFunctions);
        out.put("compared_config_functions", comparedFunctions);
        out.put("skipped_functions", skippedFunctions);
        out.put("compared_blocks", comparedBlocks);
        out.put("compared_config_blocks", comparedBlocks);
        out.put("compared_metadata_blocks", 0);
        out.put("diff_count", diffs.size());
        out.put("diff_functions_count", diffs.size());
        out.put("diff_bytes_count", 0);
        out.put("diff_blocks_count", rawBlockDiffCount);
        out.put("functional_diffs_count", diffs.size());
        out.put("metadata_function_diffs_count", 0);
        out.put("metadata_diff_count", 0);
        out.put("has_metadata_diffs", false);
        out.put("metadata_only_diffs", false);
        out.put("raw_block_diff_count", rawBlockDiffCount);
        out.put("functional_raw_block_diff_count", rawBlockDiffCount);
        out.put("raw_bytes_equal", rawBytesEqual);
        out.put("config_equal", hasComparisonEvidence && !filterUnmatched && diffs.isEmpty() && (hasFilter || rawBytesEqual));
        out.put("comparison_evidence", hasComparisonEvidence);
        PsdzPathXmlUtils.annotateSemanticEqual(out, hasComparisonEvidence, comparedFunctions, false, filterUnmatched, diffs.size());
        if (hasFilter) {
            out.put("did_filter", didFilter);
            out.put("filter_matched", !filterUnmatched);
        }
        // Never report matches_target=true when 0 blocks/functions compared or did_filter matched 0 functions (A08 / JAVA-2)
        out.put("matches_target", hasComparisonEvidence && !filterUnmatched && diffs.isEmpty() && (hasFilter || rawBytesEqual));
        out.put("diffs", diffs);
        return out;
    }

    /** Group part of a "group/function" key; "group.function" and "group:function" only while the split is unambiguous. */
    private static String fdlKeyGroup(String key) {
        int slash = key.indexOf('/');
        if (slash >= 0) return key.substring(0, slash);
        String[] parts = key.split("[.:]", -1);
        return parts.length == 2 ? parts[0] : "";
    }

    static Map<String, String> extractFdlFunctionValues(String fdlXml, Map<String, String[]> metaOut) throws Exception {
        Map<String, String> values = new LinkedHashMap<>();
        Document doc = PsdzPathXmlUtils.parseXmlSafely(PsdzPathXmlUtils.stripBom(fdlXml));
        String docCodingGen = PsdzCafdInspector.detectCafCodingGeneration(doc);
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
                    String addr = PsdzPathXmlUtils.dataGroupAddress(dg);
                    if (!addr.isBlank()) groupCtx = PsdzPathXmlUtils.normalizeDidHex(addr) + "/";
                } else {
                    groupCtx = PsdzPathXmlUtils.fdlGroupKey(el) + "/";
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
                if (metaOut != null && !metaOut.containsKey(uniqueKey)) {
                    boolean inDg = parent instanceof Element
                        && "datagroup".equalsIgnoreCase(PsdzPathXmlUtils.localName((Element) parent));
                    String fnSchema = inDg ? "coding1"
                        : (("coding2".equals(docCodingGen) || "coding3".equals(docCodingGen)) ? docCodingGen : "advanced");
                    String fnDt = el.getAttribute("ncdDataType");
                    String effDt = (fnDt != null && !fnDt.isBlank())
                        ? fnDt.trim()
                        : (inDg ? (isWordLayout ? "WORD" : "BYTE") : "UNKNOWN");
                    metaOut.put(uniqueKey, new String[]{fnSchema, effDt, groupCtx.isEmpty() ? "" : groupCtx.substring(0, groupCtx.length() - 1)});
                }
            }
        }
        return values;
    }
}
