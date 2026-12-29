import com.bmw.psdz.api.data.caf.NCD;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.w3c.dom.Element;

/** Exercise the production parsers in memory without starting PSdZ sessions. */
public final class OfflineProbe {
    private static Element parse(String xml) throws Exception {
        return PsdzPathXmlUtils.parseXmlSafely(xml).getDocumentElement();
    }

    private static Map<String, Object> row(String id) {
        return Map.of("diag_addr", "0x40", "base_variant", "TEST", "sgbmids", List.of(id));
    }

    private static void reject(Runnable op) {
        try {
            op.run();
            throw new AssertionError("Unexpected success");
        } catch (IllegalArgumentException expected) {
            // The input is ambiguous and must be rejected before selection.
        }
    }

    private static void testFdlXml() throws Exception {
        for (String attr : List.of("id", "address", "did", "groupId")) {
            String xml = "<data><datagroup " + attr + "='1234'><function name='f' value='AB'/></datagroup></data>";
            var values = PsdzFdlDiffHelper.extractFdlFunctionValues(xml, null);
            assert values.containsKey("0x1234/f") : values;
        }
        var values = PsdzFdlDiffHelper.extractFdlFunctionValues(
            "<data><function id='F1' name='f' value='AB'/></data>", null);
        assert values.containsKey("F1/f") : values;
        var bad = parse("<datagroup did='01' address='02'/>");
        reject(() -> PsdzPathXmlUtils.dataGroupAddress(bad));
        for (String xml : List.of("<value>00AB</value>",
                "<unitVal position='0'>00</unitVal><unitVal position='1'>AB</unitVal>")) {
            Element option = parse("<condParam><values>" + xml + "</values></condParam>");
            String hex = PsdzCafdInspector.extractCondOrInterpHex(option, true, 2);
            assert "00AB".equals(hex) : hex;
        }
    }

    private static void testDuplicateAddresses() {
        var a = row("SWFL_001");
        var b = row("SWFL_002");
        var c = row("SWFL_003");
        var same = PsdzSvtTalKisService.diffSvtRowLists(List.of(a, b), List.of(b, a));
        assert same.get("unchanged_count").equals(2) : same;
        var diff = PsdzSvtTalKisService.diffSvtRowLists(List.of(a, b), List.of(b, c));
        assert diff.get("software_changed_count").equals(1) : diff;
        var missing = PsdzSvtTalKisService.diffSvtRowLists(List.of(a, b), List.of(b));
        assert missing.get("unchanged_count").equals(1) : missing;
        assert ((List<?>) missing.get("removed_ecus")).size() == 1 : missing;
    }

    private static NCD syntheticNcd(List<NCD.Coding1NcdEntry> entries) {
        return new NCD(new ArrayList<>(entries), "01.00.00", null, null, new byte[8], "", 0, true, 0, false);
    }

    private static void testDuplicateDid() {
        var rw = new NCD.Coding1NcdEntry(42, new byte[]{1}, true);
        var ro = new NCD.Coding1NcdEntry(42, new byte[]{1}, false);
        var conflict = new NCD.Coding1NcdEntry(42, new byte[]{2}, true);
        for (var pair : List.of(List.of(rw, ro), List.of(ro, rw), List.of(rw, conflict), List.of(conflict, rw))) {
            NCD ncd = syntheticNcd(pair);
            reject(() -> PsdzCafdInspector.indexCoding1Entries(ncd));
        }
        assert PsdzCafdInspector.indexCoding1Entries(syntheticNcd(List.of(rw, rw))).size() == 1;
    }

    public static void main(String[] args) throws Exception {
        if (!OfflineProbe.class.desiredAssertionStatus()) throw new AssertionError("Run with -ea");
        PsdzFaService.requireConsistentVin("WBA00000XAA000001", "WBA00000XAA000001");
        reject(() -> PsdzFaService.requireConsistentVin("WBA00000XAA000001", "WBA000001AA000002"));
        testFdlXml();
        testDuplicateAddresses();
        testDuplicateDid();
    }
}

