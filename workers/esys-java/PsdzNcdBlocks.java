import com.bmw.psdz.api.data.SGBMID;
import com.bmw.psdz.api.data.caf.NCD;
import org.w3c.dom.Document;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Coding 1 block sets: {@code blocks_spec} parsing, the limits of the Motorola-S format, S-record
 * building, and the CAFD identity an NCD carries in itself.
 */
final class PsdzNcdBlocks {
    private PsdzNcdBlocks() {}

    /** S2 stores a 16-bit block address plus an 8-bit offset; S5 stores a 16-bit record count. */
    private static final int MAX_BLOCK_ADDRESS = 0xFFFF;
    private static final int MAX_BLOCK_BYTES = 256;
    private static final int S2_CHUNK_BYTES = 32;
    private static final int MAX_S2_RECORDS = 0xFFFF;

    static final String IDENTITY_VERSIONED = "versioned";
    static final String IDENTITY_ID_ONLY = "id_only";
    static final String IDENTITY_MISSING = "missing";
    static final String IDENTITY_CALLER_SUPPLIED = "caller_supplied";

    /** Parses a block DID strictly: {@code normalizeDidHex} also serves Coding 2/3 group names and accepts any width. */
    static int parseBlockAddress(String raw) {
        String clean = raw == null ? "" : raw.trim().replaceFirst("(?i)^0x", "");
        if (!clean.matches("^[0-9A-Fa-f]{1,8}$") || Long.parseLong(clean, 16) > MAX_BLOCK_ADDRESS) {
            throw new IllegalArgumentException("Block DID '" + raw + "' is not a hexadecimal address in 0x0000..0xFFFF");
        }
        return Integer.parseInt(clean, 16);
    }

    static Map<String, byte[]> parseBlocksSpec(String blocksSpec) {
        Map<String, byte[]> map = new LinkedHashMap<>();
        for (String part : blocksSpec.split(",")) {
            String p = part.trim();
            if (p.isEmpty()) continue;
            String[] kv = p.split(":");
            if (kv.length != 2) throw new IllegalArgumentException("Expected DID:HEX, got: " + p);
            String did = String.format("0x%04X", parseBlockAddress(kv[0]));
            byte[] val = PsdzPathXmlUtils.hexToBytes(kv[1].trim());
            if (val.length == 0) {
                throw new IllegalArgumentException("Block DID " + did + " has no data in blocks_spec");
            }
            byte[] prev = map.get(did);
            if (prev != null && !Arrays.equals(prev, val)) {
                throw new IllegalArgumentException("Duplicate conflicting block DID " + did + " in blocks_spec");
            }
            map.put(did, val);
        }
        if (map.isEmpty()) {
            throw new IllegalArgumentException("blocks_spec contains no blocks");
        }
        return map;
    }

    /**
     * Rejects a block set that S2/S5 records would silently truncate, merge or drop. The PSdZ serializer has the
     * same limits and does not check them, so this runs before every string build and every file write.
     * Only the signature block may be empty: {@code FDL.toNCD()} returns it that way until the NCD is signed.
     */
    static void requireSerializableBlocks(List<NCD.Coding1NcdEntry> entries, int signBlockAddr) {
        if (entries == null || entries.isEmpty()) {
            throw new IllegalArgumentException("Coding 1 NCD contains no blocks");
        }
        Set<Integer> seen = new HashSet<>();
        long records = 0;
        for (NCD.Coding1NcdEntry entry : entries) {
            if (entry == null) {
                throw new IllegalArgumentException("Missing NCD Coding 1 entry");
            }
            int addr = entry.getBlockAddress();
            if (addr < 0 || addr > MAX_BLOCK_ADDRESS) {
                throw new IllegalArgumentException(String.format("Coding 1 block address 0x%X is outside 0x0000..0xFFFF", addr));
            }
            if (!seen.add(addr)) {
                throw new IllegalArgumentException(String.format("Coding 1 block 0x%04X occurs more than once", addr));
            }
            int length = entry.getUserData() != null ? entry.getUserData().length : 0;
            if (length == 0 && signBlockAddr != 0 && addr == signBlockAddr) continue;
            if (length == 0) {
                throw new IllegalArgumentException(String.format("Coding 1 block 0x%04X has no data", addr));
            }
            if (length > MAX_BLOCK_BYTES) {
                throw new IllegalArgumentException(
                    String.format("Coding 1 block 0x%04X exceeds 256-byte Motorola-S S2 offset limit (len=%d)", addr, length)
                );
            }
            records += (length + S2_CHUNK_BYTES - 1) / S2_CHUNK_BYTES;
        }
        if (records == 0) {
            throw new IllegalArgumentException("Coding 1 NCD contains no block data");
        }
        if (records > MAX_S2_RECORDS) {
            throw new IllegalArgumentException("Coding 1 NCD needs " + records + " S2 records; the S5 record can count at most " + MAX_S2_RECORDS);
        }
    }

    static boolean hasCodingData(NCD ncd) {
        if (ncd == null) return false;
        if (PsdzCafdInspector.isAdvancedCodingNcd(ncd)) return true;
        if (ncd.getUserDataCoding1() == null) return false;
        for (NCD.Coding1NcdEntry entry : ncd.getUserDataCoding1()) {
            if (entry != null && entry.getUserData() != null && entry.getUserData().length > 0) return true;
        }
        return false;
    }

    static String buildMotorolaSString(SGBMID sgbmId, List<NCD.Coding1NcdEntry> entries, int signBlockAddr) {
        if (sgbmId == null) return null;
        requireSerializableBlocks(entries, signBlockAddr);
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
        // 3-byte S2 address = (blockAddress << 8) | offset, ending with S503<count><csum>.
        int s2Count = 0;
        for (NCD.Coding1NcdEntry entry : entries) {
            byte[] data = entry.getUserData() != null ? entry.getUserData() : new byte[0];
            for (int offset = 0; offset < data.length; offset += S2_CHUNK_BYTES) {
                int chunk = Math.min(S2_CHUNK_BYTES, data.length - offset);
                int addr = (entry.getBlockAddress() << 8) | offset;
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
            }
        }
        int s5Sum = 3 + ((s2Count >>> 8) & 0xFF) + (s2Count & 0xFF);
        sb.append(String.format("\nS503%04X%02X", s2Count, (~s5Sum) & 0xFF));
        return sb.toString();
    }

    static NCD buildNcdFromBlocks(SGBMID sgbmId, Document cafDoc, Map<String, byte[]> blocks) {
        List<NCD.Coding1NcdEntry> entries = new ArrayList<>();
        for (Map.Entry<String, byte[]> e : blocks.entrySet()) {
            int addr = parseBlockAddress(e.getKey());
            entries.add(new NCD.Coding1NcdEntry(addr, e.getValue(), true));
        }
        String codingVersion = PsdzCafdInspector.extractCafCodingVersion(cafDoc);
        byte[] cafIdBytes = PsdzCafdInspector.buildCafIdBytes(sgbmId);
        int signBlockAddr = PsdzCafdInspector.extractCafSignBlockAddress(cafDoc);
        int tlidBlockAddr = PsdzCafdInspector.extractCafTlidBlockAddress(cafDoc);
        String motorolaS = buildMotorolaSString(sgbmId, entries, signBlockAddr);
        // isValid=false: the caller supplied both the bytes and the CAFD id, so nothing here proves their origin.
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
            false,
            tlidBlockAddr,
            false
        );
    }

    /** What the NCD itself says about its CAFD: full id and version, the 4-byte id only, or nothing. */
    static String embeddedIdentity(NCD ncd) {
        byte[] embedded = ncd != null ? ncd.getCafId() : null;
        if (embedded == null || embedded.length == 0) return IDENTITY_MISSING;
        return embedded.length >= 7 ? IDENTITY_VERSIONED : IDENTITY_ID_ONLY;
    }

    static void verifyNcdMatchesCafSgbmId(NCD ncd, SGBMID expected, String label) {
        if (ncd == null || expected == null) return;
        byte[] embedded = ncd.getCafId();
        if (embedded == null || embedded.length == 0) return;
        byte[] expFull = PsdzCafdInspector.buildCafIdBytes(expected);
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

    static void verifyNcdIdentityForExport(NCD ncd, SGBMID expected, String label) {
        if (ncd == null || ncd.getCafId() == null || ncd.getCafId().length == 0) {
            throw new IllegalArgumentException(label + ": NCD CAFD identity missing");
        }
        if (expected == null || PsdzCafdInspector.buildCafIdBytes(expected).length == 0) {
            throw new IllegalArgumentException(label + ": requested CAFD identity missing");
        }
        verifyNcdMatchesCafSgbmId(ncd, expected, label);
    }

    /**
     * Gate before an output is derived from an NCD: the output is stamped with the requested CAFD id and version,
     * so the source must carry the same full identity itself; the request cannot vouch for it.
     */
    static void requireVersionedNcdIdentity(NCD ncd, SGBMID expected, String label) {
        verifyNcdIdentityForExport(ncd, expected, label);
        if (!IDENTITY_VERSIONED.equals(embeddedIdentity(ncd))) {
            throw new IllegalArgumentException(
                label + ": NCD carries only the 4-byte CAFD id " + PsdzPathXmlUtils.bytesToHex(ncd.getCafId())
                + ", which does not prove version '" + expected.toFileName("caf") + "'"
            );
        }
    }
}
