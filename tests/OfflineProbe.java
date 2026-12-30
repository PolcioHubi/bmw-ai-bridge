import com.bmw.psdz.api.data.FA;
import com.bmw.psdz.api.data.ProcessClass;
import com.bmw.psdz.api.data.SGBMID;
import com.bmw.psdz.api.data.SVT;
import com.bmw.psdz.api.data.StandardFA;
import com.bmw.psdz.api.data.VIN;
import com.bmw.psdz.api.data.caf.NCD;
import com.bmw.psdz.api.data.ecu.DiagAddress;
import com.bmw.psdz.api.data.ecu.ECU;
import com.bmw.psdz.api.data.ecu.ECUIdentifier;
import com.bmw.psdz.api.data.ecu.ECUPdxInfos;
import com.bmw.psdz.api.data.ecu.smac.SmartActuatorECU;
import com.bmw.psdz.api.data.ecu.smac.SmartActuatorMasterECU;
import com.bmw.psdz.api.data.swt.SWTAction;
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

    private static SGBMID software(int version) {
        return new SGBMID(ProcessClass.PC_SWFL, 2L, version, 0, 0);
    }

    private static ECU ecu(int address, String variant, int version) {
        ECU ecu = address > 0xFF ? new SmartActuatorECU() : new ECU();
        ecu.addDiagAddress(new DiagAddress(address));
        ecu.setBaseVariant(variant);
        ecu.getSVK().getSGBMIDs().add(software(version));
        return ecu;
    }

    private static SVT svtWithActuator(int actuatorVersion, int masterVersion, int mirrorVersion) throws Exception {
        ECU base = ecu(0x78, "IHKA", 1);
        base.setPdxInfos(new ECUPdxInfos(parse("<pdxInfos isSmartActuatorMaster='true' mirrorProtocolSupported='true'/>")));
        SmartActuatorMasterECU master = new SmartActuatorMasterECU(base);
        master.getSmAcMasterSVK().getSGBMIDs().add(software(masterVersion));
        master.getMirrorSVK().getSGBMIDs().add(software(mirrorVersion));
        master.setSmartActuatorECUs(new ArrayList<>(List.of(ecu(0x78000B, "KLAPPE", actuatorVersion))));
        SVT svt = new SVT();
        svt.getECUs().add(master);
        return svt;
    }

    private static void testSmartActuatorSoftware() throws Exception {
        var rows = PsdzSvtTalKisService.extractSvtRows(svtWithActuator(1, 1, 1));
        assert rows.size() == 2 && "0x78000B".equals(rows.get(1).get("diag_addr")) : rows;
        assert PsdzSvtTalKisService.diffSvtRowLists(rows, rows).get("unchanged_count").equals(2) : rows;
        for (SVT other : List.of(svtWithActuator(2, 1, 1), svtWithActuator(1, 2, 1), svtWithActuator(1, 1, 2))) {
            var diff = PsdzSvtTalKisService.diffSvtRowLists(rows, PsdzSvtTalKisService.extractSvtRows(other));
            assert diff.get("software_changed_count").equals(1) && diff.get("unchanged_count").equals(1) : diff;
        }
    }

    private static void testIncompleteVehicleReplies() {
        for (String status : List.of("FORBIDDEN", "PARTIAL", "IN_PROGRESS", "ERROR", "TIMEOUT", "")) {
            assert !PsdzSecurityService.isKdsActionComplete(status) : status;
        }
        assert !PsdzSecurityService.isKdsActionComplete(null) && PsdzSecurityService.isKdsActionComplete("SUCCESS");

        SWTAction swt = new SWTAction();
        assert PsdzSecurityService.swtNonResponders(swt).isEmpty();
        swt.addNonRespondedECU(new ECUIdentifier(new DiagAddress(0x63), "HU_NBT"));
        assert PsdzSecurityService.parseSwtAction(swt).isEmpty();
        var silent = PsdzSecurityService.swtNonResponders(swt);
        assert silent.size() == 1 && "0x63".equals(silent.get(0).get("diag_addr")) : silent;

        FA empty = new FA();
        for (StandardFA fa : new StandardFA[] {null, empty}) {
            try {
                PsdzFaService.requireCompleteFa(fa);
            } catch (IllegalStateException expected) {
                continue;
            }
            throw new AssertionError("An empty FA was accepted");
        }
    }

    private static void testCodingContextOfAnotherCar() throws Exception {
        String own = "WBA00000XAA000001";
        String other = "WBA000001AA000002";
        NCD ncd = syntheticNcd(List.of());
        ncd.setCodingProofStamp(new int[7]);
        assert !PsdzNcdPatcher.stampBelongsToOtherVin(ncd, other) : "an unstamped NCD belongs to nobody";
        ncd.setCodingProofStamp(PsdzPathXmlUtils.byteArrayToIntArray(new VIN(own).getCPS()));
        assert !PsdzNcdPatcher.stampBelongsToOtherVin(ncd, own);
        assert PsdzNcdPatcher.stampBelongsToOtherVin(ncd, other);
        assert !PsdzNcdPatcher.stampBelongsToOtherVin(ncd, null) : "an FA without a VIN restamps nothing";
    }

    private static void testSalapaSpellings() {
        for (String raw : List.of("205", "0205", "S205", "S205A", "S0205A", "SA205", "SA0205", "$205", " s205a ")) {
            assert "205".equals(PsdzFaService.normalizeSalapaCode(raw)) : raw;
        }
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
        testSmartActuatorSoftware();
        testIncompleteVehicleReplies();
        testCodingContextOfAnotherCar();
        testSalapaSpellings();
    }
}
