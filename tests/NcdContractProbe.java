import com.bmw.psdz.api.FDL;
import com.bmw.psdz.api.Logic;
import com.bmw.psdz.api.SecureCoding;
import com.bmw.psdz.api.data.FP;
import com.bmw.psdz.api.data.SGBMID;
import com.bmw.psdz.api.data.caf.NCD;
import com.google.gson.JsonObject;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import org.w3c.dom.Element;

/** Drives the production NCD/FDL handlers with a stand-in for the PSdZ SDK, whose replies the real one never makes on demand. */
public final class NcdContractProbe {
    private static final String CAF = "cafd_000017be.caf.062_010_112";
    private static final byte[] FULL = PsdzPathXmlUtils.hexToBytes("05000017BE3E0A70");
    private static final String CAF_XML = "<caf version='01.00.00'><sweHeader memoryLayout='ML_BYTE' codingVersion='01.00.00'><cafIdent>"
        + "<id>000017BE</id><mainVersion>62</mainVersion><subVersion>10</subVersion><patchVersion>112</patchVersion></cafIdent></sweHeader>"
        + "<datagroups><datagroup address='3000' datagroupClass='USER' name='Body' units='4'>"
        + fn("F1", "A", 0) + fn("F2", "B", 1) + fn("F3", "TWIN", 2) + fn("F4", "TWIN", 3) + "</datagroup>"
        + "<datagroup address='37FD' datagroupClass='SYSTEM' name='SIGNATURE' units='4'/></datagroups></caf>";

    private static NCD loaded;
    private static NCD factory;
    private static String fdlXml;
    private static Path dir;

    private static String fn(String id, String name, int pos) {
        return "<function id='" + id + "' name='" + name + "'><storageInfo><start>" + pos + "</start><end>" + pos + "</end><mask>FF</mask></storageInfo>"
            + "<interpretation><paramName>x</paramName><value>0" + pos + "</value></interpretation></function>";
    }

    private static NCD.Coding1NcdEntry block(int address, int... data) {
        byte[] raw = new byte[data.length];
        for (int i = 0; i < raw.length; i++) raw[i] = (byte) data[i];
        return new NCD.Coding1NcdEntry(address, raw, true);
    }

    private static NCD ncd(byte[] cafId, boolean valid, NCD.Coding1NcdEntry... entries) {
        return new NCD(new ArrayList<>(List.of(entries)), "01.00.00", null, null, cafId, "", 0, valid, 0, false);
    }

    private static NCD advanced(byte... data) {
        return new NCD(data, 0, "02.00.00", null, 0, null, FULL, false);
    }

    @SuppressWarnings("unchecked")
    private static <T> T fake(Class<T> type, InvocationHandler handler) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler);
    }

    private static void installFakeSdk() {
        PsdzSessionManager.logic = fake(Logic.class, (p, m, a) -> {
            switch (m.getName()) {
                case "decryptVerifyCAF": return PsdzPathXmlUtils.parseXmlSafely(CAF_XML);
                case "generateNoVehicleNCD": return new NCD[]{factory};
                case "generateFP": return new FP();
                case "verifyNcdAgainstCafAndFp": return true;
                case "generateFDL": return fake(FDL.class, (p2, m2, a2) -> {
                    switch (m2.getName()) {
                        case "getAsXML": return fdlXml;
                        case "parseXML": fdlXml = (String) a2[0]; return null;
                        default: // toNCD: PSdZ leaves the signature block empty until signing
                            return ncd(FULL, true, block(0x3000, 9, 9, 9, 9), block(0x37FD));
                    }
                });
                default: return null;
            }
        });
        PsdzSessionManager.secureCoding = fake(SecureCoding.class, (p, m, a) -> {
            if (m.getName().equals("deserializeNcd")) return loaded;
            if (m.getName().equals("serializeNcd")) return ((NCD) a[0]).getAsMotorolaSString();
            return null;
        });
        PsdzPathXmlUtils.addWriteRoot(PsdzPathXmlUtils.ALLOWED_WRITE_ROOTS, dir.toString());
    }

    private static String error(Callable<?> op) {
        try {
            Object res = op.call();
            throw new AssertionError("Unexpected success: " + res);
        } catch (Exception e) {
            return String.valueOf(e.getMessage());
        }
    }

    private static void has(String text, String part) {
        assert text.contains(part) : text;
    }

    private static JsonObject req(String patch) throws Exception {
        Path in = Files.writeString(dir.resolve("in.ncd"), "S00A0000000017BE3E0A705A");
        JsonObject req = new JsonObject();
        req.addProperty("caf", CAF);
        req.addProperty("ncd_file", in.toString());
        req.addProperty("out_ncd_file", dir.resolve("out.ncd").toString());
        if (patch != null) req.add("patches", PsdzPathXmlUtils.parseJsonCompat("[" + patch + "]"));
        return req;
    }

    private static void testIdentity() throws Exception {
        Path out = dir.resolve("out.ncd");
        String patch = "{\"did_hex\":\"3000\",\"function_index\":0,\"value_hex\":\"0A\"}";
        SGBMID other = PsdzSessionManager.resolveSgbmId("cafd_000017be.caf.062_010_113");
        Map<byte[], String> bad = new LinkedHashMap<>();
        bad.put(null, "identity missing");
        bad.put(new byte[0], "identity missing");
        bad.put(PsdzPathXmlUtils.hexToBytes("000017BE"), "4-byte CAFD id");
        bad.put(other.getAsBytes(), "mismatch");
        for (Map.Entry<byte[], String> e : bad.entrySet()) {
            loaded = ncd(e.getKey(), true, block(0x3000, 0, 1, 2, 3));
            fdlXml = CAF_XML;
            has(error(() -> PsdzNcdPatcher.handlePatchNcd(req(patch))), e.getValue());
            has(error(() -> PsdzNcdPatcher.handlePatchFdl(req(patch))), e.getValue());
            has(error(() -> PsdzNcdPatcher.handleNcdToFdl(req(null))), e.getValue());
            JsonObject sign = req(null);
            sign.addProperty("btld", "btld_00002418.btld.062_010_001");
            has(error(() -> PsdzNcdPatcher.handleSignNcd(sign)), e.getValue());
            assert !Files.exists(out) : e.getValue();
        }
        for (byte[] good : List.of(FULL, PsdzPathXmlUtils.hexToBytes("000017BE3E0A70"))) {
            loaded = ncd(good, false, block(0x3000, 0, 1, 2, 3));
            JsonObject include = req(patch);
            include.addProperty("include_ncd", true);
            var res = PsdzNcdPatcher.handlePatchNcd(include);
            assert Boolean.TRUE.equals(res.get("ok")) && "versioned".equals(res.get("source_identity")) : res;
            // patching cannot turn an invalid source into a valid NCD
            assert Boolean.FALSE.equals(res.get("source_valid_flag")) : res;
            assert Boolean.FALSE.equals(((Map<?, ?>) res.get("ncd")).get("valid")) : res;
            assert Files.deleteIfExists(out);
        }
        JsonObject preview = new JsonObject();
        preview.addProperty("target", CAF);
        preview.addProperty("ncd_file", dir.resolve("in.ncd").toString());
        loaded = ncd(null, true, block(0x3000, 0, 1, 2, 3));
        var decoded = PsdzCafdInspector.handleDecodeBlocks(preview);
        assert "missing".equals(decoded.get("source_identity")) && Boolean.TRUE.equals(decoded.get("ok")) : decoded;
        preview.remove("ncd_file");
        preview.addProperty("blocks_spec", "3000:00010203");
        decoded = PsdzCafdInspector.handleDecodeBlocks(preview);
        assert "caller_supplied".equals(decoded.get("source_identity")) : decoded;
    }

    private static void testBlocks() throws Exception {
        SGBMID caf = PsdzSessionManager.resolveSgbmId(CAF);
        assert PsdzNcdBlocks.parseBlocksSpec("0xFFFF:01,3000:02").keySet().equals(java.util.Set.of("0xFFFF", "0x3000"));
        for (String spec : List.of("10000:01", "013000:02", "-1:01", "zz:01", "3000:0x", "3000:", ",", " ", "3000:01,0x3000:02")) {
            error(() -> PsdzNcdBlocks.parseBlocksSpec(spec));
        }
        // An alias above 16 bits must not overwrite the file made from the block it would be truncated to.
        Path out = Files.writeString(dir.resolve("out.ncd"), "previous");
        for (NCD broken : List.of(ncd(FULL, true, block(0x13000, 1)), ncd(FULL, true, block(0x3000, 1), block(0x3000, 1)),
                ncd(FULL, true, block(0x3000, 1), block(0x3001)), ncd(FULL, true))) {
            error(() -> { PsdzCafdInspector.writeNcdToFile(broken, out.toString()); return null; });
            error(() -> PsdzNcdBlocks.buildMotorolaSString(caf, broken.getUserDataCoding1(), 0));
        }
        error(() -> PsdzNcdBlocks.buildMotorolaSString(caf, List.of(block(0x37FD)), 0x37FD));
        assert "previous".equals(Files.readString(out));
        Files.delete(out);
        List<NCD.Coding1NcdEntry> many = new ArrayList<>();
        for (int a = 0; a < 8192; a++) many.add(new NCD.Coding1NcdEntry(a, new byte[256], true));
        has(error(() -> PsdzNcdBlocks.buildMotorolaSString(caf, many, 0)), "65536 S2 records");
        many.set(0, new NCD.Coding1NcdEntry(0, new byte[224], true));
        assert PsdzNcdBlocks.buildMotorolaSString(caf, many, 0).endsWith("\nS503FFFFFE");
        String text = PsdzNcdBlocks.buildMotorolaSString(caf, List.of(block(0xFFFF, 0xAB), block(0x37FD)), 0x37FD);
        assert text.equals("S00A0000000017BE3E0A7068\nS205FFFF00AB51\nS5030001FB") : text;
        error(() -> PsdzNcdBlocks.buildMotorolaSString(caf, List.of(block(0xFFFF, 1), block(0x37FD)), 0));
    }

    private static void testFunctionSelectors() throws Exception {
        loaded = ncd(FULL, true, block(0x3000, 0, 1, 2, 3));
        String base = "{\"did_hex\":\"3000\",\"value_hex\":\"0A\",";
        Map<String, String> refused = new LinkedHashMap<>();
        refused.put("\"function_name\":\"A\",\"function_id\":\"F2\"}", "");
        refused.put("\"function_name\":\"A\",\"function_id\":\"F1\",\"id\":\"F2\"}", "conflicting function id aliases");
        refused.put("\"functionId\":\"F1\",\"id\":\"F2\"}", "conflicting function id aliases");
        refused.put("\"function_name\":\"TWIN\"}", "ambiguous");
        refused.put("\"start\":1,\"id\":\"F1\"}", "");
        refused.put("\"function_id\":\"F9\"}", "");
        Map<String, String> accepted = new LinkedHashMap<>();
        accepted.put("\"function_name\":\"A\",\"function_id\":\"F1\"}", "A");
        accepted.put("\"function_name\":\"TWIN\",\"functionId\":\"f4\"}", "TWIN");
        accepted.put("\"id\":\"F2\",\"function_id\":\"f2\"}", "B");
        for (boolean viaFdl : new boolean[]{false, true}) {
            for (Map.Entry<String, String> e : refused.entrySet()) {
                fdlXml = CAF_XML;
                String msg = error(() -> run(viaFdl, base + e.getKey()));
                has(msg, e.getValue());
                // Python's mode='auto' retries via patch_fdl on these words; a contradiction must stay an error.
                for (String kw : List.of("Coding 2/3", "ML_WORD", "Word-layout CAF", "use patch_fdl", "advanced-coding")) assert !msg.contains(kw) : msg;
            }
            for (Map.Entry<String, String> e : accepted.entrySet()) {
                fdlXml = CAF_XML;
                var res = run(viaFdl, base + e.getKey());
                Map<?, ?> applied = (Map<?, ?>) ((List<?>) res.get("applied_patches")).get(0);
                assert e.getValue().equals(applied.get("function_name")) && "0A".equals(applied.get("after_hex")) : applied;
            }
        }
    }

    private static Map<String, Object> run(boolean viaFdl, String patch) throws Exception {
        return viaFdl ? PsdzNcdPatcher.handlePatchFdl(req(patch)) : PsdzNcdPatcher.handlePatchNcd(req(patch));
    }

    private static void testFdlGroupFilter() throws Exception {
        Map<String, String> a = Map.of("Body/f.x", "1", "Body.Light/f.x", "1", "Old.fn", "1");
        Map<String, String> b = Map.of("Body/f.x", "2", "Body.Light/f.x", "2", "Old.fn", "2");
        NCD na = ncd(FULL, true, block(0x3000, 1));
        for (String[] c : new String[][]{{"Body", "Body/f.x"}, {"Body.Light", "Body.Light/f.x"}, {"body.light", "Body.Light/f.x"}, {"Old", "Old.fn"}}) {
            var res = PsdzFdlDiffHelper.buildFdlDiffResult(null, a, b, na, na, c[0]);
            List<?> diffs = (List<?>) res.get("diffs");
            assert diffs.size() == 1 && c[1].equals(((Map<?, ?>) diffs.get(0)).get("function")) : c[0] + " -> " + diffs;
        }
        // The group travels beside the key, so even a slash inside it is not a separator.
        Map<String, String[]> meta = new LinkedHashMap<>();
        var values = PsdzFdlDiffHelper.extractFdlFunctionValues(
            "<data><function groupId='Body/Light' name='f' value='AB'/><function groupId='Body' name='f' value='AB'/></data>", meta);
        var res = PsdzFdlDiffHelper.buildFdlDiffResult(null, values, Map.of(), na, na, "Body", meta);
        assert res.get("diff_count").equals(1) : res;
    }

    private static void testFdlEncodings() throws Exception {
        for (String stored : List.of("<value>00</value>", "<values><unitVal position='0'>00</unitVal></values>",
                "<values><value>00</value></values><value>00</value>")) {
            var doc = PsdzPathXmlUtils.parseXmlSafely("<function name='f' keep='yes'><storageInfo><start>0</start><end>0</end><mask>FF</mask></storageInfo>"
                + "<interpretation note='n'><paramName>x</paramName>" + stored + "</interpretation></function>");
            Element f = doc.getDocumentElement();
            for (boolean coding23 : new boolean[]{false, true, false}) {
                PsdzFdlDiffHelper.applyFdlDomPatchAndRecord(doc, null, "0x3000", "g", 0, f, coding23, false, 2, "00", null, "5A", null);
                Element back = PsdzPathXmlUtils.firstChildElement(
                    PsdzPathXmlUtils.parseXmlSafely(PsdzPathXmlUtils.documentToString(doc)).getDocumentElement(), "interpretation");
                assert "5A".equals(PsdzCafdInspector.extractCondOrInterpHex(back, coding23, 2)) && "n".equals(back.getAttribute("note"));
            }
        }
        Element mixed = PsdzPathXmlUtils.parseXmlSafely("<i><values><unitVal position='0'>01</unitVal></values><value>02</value></i>").getDocumentElement();
        has(error(() -> PsdzCafdInspector.extractCondOrInterpHex(mixed, false, 2)), "Conflicting FDL value encodings");
        var narrow = PsdzPathXmlUtils.parseXmlSafely("<function name='f'><values/></function>");
        var odd = PsdzFdlDiffHelper.applyFdlDomPatchAndRecord(narrow, null, "g", "g", 0, narrow.getDocumentElement(), false, true, 4, null, null, "5A", null);
        assert "005A".equals(odd.get("after_hex")) : odd;
    }

    private static void testFactoryReference(String faFile) throws Exception {
        NCD.Coding1NcdEntry data = block(0x3000, 0, 1, 2, 3);
        assert PsdzCafdInspector.factoryReferenceGap(ncd(FULL, true, data, block(0x37FD)), "coding1", 0x37FD, 0) == null;
        assert PsdzCafdInspector.factoryReferenceGap(advanced((byte) 1), "coding2", 0, 0) == null;
        assert PsdzCafdInspector.factoryReferenceGap(ncd(FULL, true, data), "coding2", 0, 0) != null;
        assert PsdzCafdInspector.factoryReferenceGap(advanced(), "coding3", 0, 0) != null;
        assert PsdzCafdInspector.factoryReferenceGap(advanced((byte) 1), "coding1", 0, 0) != null;

        JsonObject verify = req(null);
        verify.addProperty("fa_file", faFile);
        loaded = ncd(FULL, true, data);
        for (NCD empty : new NCD[]{null, ncd(FULL, true), ncd(FULL, true, block(0x37FD, 1)), ncd(FULL, true, data, block(0x3001))}) {
            factory = empty;
            var res = PsdzCafdInspector.handleVerifyNcd(verify);
            assert Boolean.FALSE.equals(res.get("factory_reference_ok")) && Boolean.FALSE.equals(res.get("ok")) : res;
            assert "unverified".equals(res.get("integrity_status")) && res.get("config_equal") == null : res;
        }
        factory = ncd(FULL, true, data);
        var ok = PsdzCafdInspector.handleVerifyNcd(verify);
        assert Boolean.TRUE.equals(ok.get("ok")) && "verified".equals(ok.get("integrity_status")) && Boolean.TRUE.equals(ok.get("config_equal")) : ok;
        // A block the factory NCD does not have is a difference, not a missing reference.
        loaded = ncd(FULL, true, data, block(0x3001, 1));
        var extra = PsdzCafdInspector.handleVerifyNcd(verify);
        assert Boolean.TRUE.equals(extra.get("factory_reference_ok")) && Boolean.FALSE.equals(extra.get("config_equal")) : extra;
        verify.remove("ncd_file");
        verify.addProperty("blocks_spec", "3000:00010203");
        var typed = PsdzCafdInspector.handleVerifyNcd(verify);
        assert "unverified".equals(typed.get("integrity_status")) && typed.get("ncd_valid_flag") == null
            && Boolean.TRUE.equals(typed.get("verified_against_caf_and_fp")) : typed;

        JsonObject generate = req(null);
        generate.addProperty("fa_file", faFile);
        factory = ncd(FULL, true);
        assert Boolean.FALSE.equals(PsdzNcdPatcher.handleGenerateNcd(generate).get("ok"));
        factory = ncd(null, true, data);
        has(error(() -> PsdzNcdPatcher.handleGenerateNcd(generate)), "identity missing");
        assert !Files.exists(dir.resolve("out.ncd"));
    }

    private static void testShortCafIds() {
        // Java never picks a version on its own: an id without one is refused.
        for (String id : List.of("000017BE", "cafd_000017be", "CAFD-000017BE", "cafd_000017be.caf")) {
            error(() -> PsdzSessionManager.resolveSgbmId(id));
        }
    }

    public static void main(String[] args) throws Exception {
        if (!NcdContractProbe.class.desiredAssertionStatus()) throw new AssertionError("Run with -ea");
        dir = Path.of(args[1]).toRealPath();
        if (args[0].equals("idr")) {
            try {
                PsdzLiveVehicleService.validateIdrDirForRestore(dir, args[2], dir.toString());
                System.out.println("ACCEPTED");
            } catch (SecurityException e) {
                System.out.println("REFUSED " + e.getMessage());
            }
            return;
        }
        installFakeSdk();
        switch (args[0]) {
            case "identity": testIdentity(); break;
            case "blocks": testBlocks(); break;
            case "selectors": testFunctionSelectors(); break;
            case "filter": testFdlGroupFilter(); break;
            case "encodings": testFdlEncodings(); break;
            case "factory": testFactoryReference(args[2]); break;
            case "short_ids": testShortCafIds(); break;
            default: throw new IllegalArgumentException(args[0]);
        }
    }
}
