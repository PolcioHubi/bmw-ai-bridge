import com.bmw.psdz.api.data.FA;
import com.bmw.psdz.api.data.FP;
import com.bmw.psdz.api.data.SGBMID;
import com.bmw.psdz.api.data.StandardFA;
import com.bmw.psdz.api.data.StandardFP;
import com.bmw.psdz.api.data.caf.NCD;
import com.google.gson.JsonObject;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Vehicle Order (FA/FP) parsing, XML loading/serialization, FP decoding/diffing,
 * FA mutations, and FA coding diff calculation.
 */
final class PsdzFaService {
    private PsdzFaService() {}

    static boolean trySetHeaderVin(FA fa, String rawVin) {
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

    private static boolean isVinFieldName(String localName) {
        return localName != null
            && (localName.equalsIgnoreCase("vin")
                || localName.equalsIgnoreCase("vinLong")
                || localName.equalsIgnoreCase("vin17"));
    }

    private static String localNameStripped(Node node) {
        if (node == null) return null;
        String ln = node.getLocalName() != null ? node.getLocalName() : node.getNodeName();
        if (ln != null) {
            int colon = ln.indexOf(':');
            if (colon >= 0) ln = ln.substring(colon + 1);
        }
        return ln;
    }

    private static String extractSingleVinFromElement(Element el) {
        if (el == null) return null;
        String found = null;
        org.w3c.dom.NamedNodeMap attrs = el.getAttributes();
        if (attrs != null) {
            for (int j = 0; j < attrs.getLength(); j++) {
                Node a = attrs.item(j);
                if (isVinFieldName(localNameStripped(a))) {
                    String av = a.getNodeValue() != null ? a.getNodeValue().trim().toUpperCase(Locale.ROOT) : "";
                    if (PsdzSessionManager.isUsableRealVin(av)) {
                        if (found != null && !found.equalsIgnoreCase(av)) return null;
                        found = av;
                    }
                }
            }
        }
        NodeList kids = el.getChildNodes();
        for (int i = 0; i < kids.getLength(); i++) {
            Node kn = kids.item(i);
            if (!(kn instanceof Element)) continue;
            if (isVinFieldName(localNameStripped(kn))) {
                String tv = kn.getTextContent() != null ? kn.getTextContent().trim().toUpperCase(Locale.ROOT) : "";
                if (PsdzSessionManager.isUsableRealVin(tv)) {
                    if (found != null && !found.equalsIgnoreCase(tv)) return null;
                    found = tv;
                }
            }
        }
        return found;
    }

    static String extractRawHeaderVin(String rawXml) {
        if (rawXml == null || rawXml.isBlank()) return null;
        try {
            List<String> allVins = extractAllXmlVins(rawXml);
            if (allVins.size() > 1) return null;
            Document doc = PsdzPathXmlUtils.parseXmlSafely(PsdzPathXmlUtils.stripBom(rawXml));
            Element hdr = PsdzPathXmlUtils.findFirstByLocalName(doc.getDocumentElement(), "header");
            String hdrVin = extractSingleVinFromElement(hdr);
            if (hdrVin != null) return hdrVin;
            if (allVins.size() == 1 && PsdzSessionManager.isUsableRealVin(allVins.get(0))) {
                return allVins.get(0);
            }
            return null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    static final class VinPrepResult {
        final FA faCopy;
        final String targetVin;
        final String faOriginVin;
        final boolean sdkVinApplied;

        VinPrepResult(FA faCopy, String targetVin, String faOriginVin, boolean sdkVinApplied) {
            this.faCopy = faCopy;
            this.targetVin = targetVin;
            this.faOriginVin = faOriginVin;
            this.sdkVinApplied = sdkVinApplied;
        }
    }

    static VinPrepResult prepareFaWithExplicitVin(FA fa, String faRawHeaderVin, String explicitVin) {
        if (fa == null) {
            throw new IllegalArgumentException("FA is null");
        }
        String faVin = (fa.getVIN() != null && PsdzSessionManager.isUsableRealVin(fa.getVIN()))
            ? fa.getVIN().trim().toUpperCase(Locale.ROOT)
            : ((faRawHeaderVin != null && PsdzSessionManager.isUsableRealVin(faRawHeaderVin))
                ? faRawHeaderVin.trim().toUpperCase(Locale.ROOT)
                : null);
        String cleanExplicit = null;
        if (explicitVin != null && !explicitVin.isBlank()) {
            cleanExplicit = explicitVin.trim().toUpperCase(Locale.ROOT);
            if (!PsdzSessionManager.isUsableRealVin(cleanExplicit)) {
                throw new IllegalArgumentException(
                    "Invalid or placeholder explicit VIN: '" + explicitVin + "' (must be a valid 17-character VIN)"
                );
            }
            if (faVin != null && !faVin.equalsIgnoreCase(cleanExplicit)) {
                throw new IllegalArgumentException(
                    "Explicit VIN '" + cleanExplicit + "' conflicts with FA VIN '" + faVin + "'"
                );
            }
        }
        FA faCopy = new FA(fa);
        String targetVin = cleanExplicit != null ? cleanExplicit : faVin;
        boolean sdkVinApplied = false;
        if (targetVin != null) {
            if (faCopy.getVIN() != null && faCopy.getVIN().trim().equalsIgnoreCase(targetVin)) {
                sdkVinApplied = true;
            } else {
                sdkVinApplied = trySetHeaderVin(faCopy, targetVin);
            }
        }
        return new VinPrepResult(faCopy, targetVin, faVin, sdkVinApplied);
    }

    static FA ensureNonNullVinClone(FA fa) {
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

    static FP generateFpSafe(FA fa) throws Exception {
        if (fa == null) {
            throw new IllegalArgumentException("FA is null");
        }
        return PsdzSessionManager.logic.generateFP(ensureNonNullVinClone(fa));
    }

    static Map<String, Object> handleParseFaStream(String rawHex, String vinHint) throws Exception {
        byte[] raw = PsdzPathXmlUtils.hexToBytes(rawHex);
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
        String vinFromFa = (fa.getVIN() != null && !fa.getVIN().isBlank())
            ? fa.getVIN().trim().toUpperCase(Locale.ROOT)
            : null;
        String cleanHint = (vinHint != null && !vinHint.isBlank())
            ? vinHint.trim().toUpperCase(Locale.ROOT)
            : null;
        if (cleanHint != null) {
            if (!PsdzSessionManager.isUsableRealVin(cleanHint)) {
                throw new IllegalArgumentException(
                    "Invalid vin_hint for parse_fa_stream: '" + vinHint + "' (must be a valid 17-character VIN)"
                );
            }
            if (vinFromFa != null && !vinFromFa.equalsIgnoreCase(cleanHint)) {
                throw new IllegalArgumentException(
                    "VIN conflict in parse_fa_stream: FA already contains VIN '" + vinFromFa
                    + "', which conflicts with vin_hint '" + cleanHint + "'"
                );
            }
        }
        boolean vinSdkAccepted = false;
        boolean vinXmlFallbackUsed = false;
        String faXml;
        if (vinFromFa != null) {
            vinSdkAccepted = true;
            faXml = fa.getAsXML();
        } else if (cleanHint != null) {
            vinSdkAccepted = trySetHeaderVin(fa, cleanHint);
            if (vinSdkAccepted) {
                faXml = fa.getAsXML();
            } else {
                // Valid non-US ECE/RoW VIN declined by PSdZ Header.setVIN (US NHTSA mod-11 check):
                // embed verified cleanHint into XML header and verify it below.
                faXml = serializeFaXmlWithVin(fa, cleanHint);
                vinXmlFallbackUsed = true;
            }
        } else {
            faXml = fa.getAsXML();
        }
        String verifiedXmlVin = extractRawHeaderVin(faXml);
        if (cleanHint != null && verifiedXmlVin != null && !verifiedXmlVin.equalsIgnoreCase(cleanHint)) {
            throw new IllegalStateException(
                "Serialized FA XML header VIN '" + verifiedXmlVin + "' does not match vin_hint '" + cleanHint + "'"
            );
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
        out.put("vin", verifiedXmlVin);
        out.put("vin_from_fa", vinFromFa);
        out.put("vin_hint", cleanHint);
        out.put("vin_sdk_accepted", vinSdkAccepted);
        out.put("vin_in_xml_header", verifiedXmlVin != null);
        if (vinXmlFallbackUsed) {
            out.put("vin_xml_fallback_used", true);
        }
        out.put("sa_codes", fa.getSALAPAs() != null ? fa.getSALAPAs() : List.of());
        out.put("e_codes", fa.getEWords() != null ? fa.getEWords() : List.of());
        out.put("ho_codes", fa.getHOWords() != null ? fa.getHOWords() : List.of());
        out.put("fa_xml", faXml);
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
                    FP interp = PsdzSessionManager.logic.generateFPInterpretation(fa.getEntwicklungsbaureihe(), fp);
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

    static List<String> extractAllXmlVins(String rawXml) {
        Set<String> found = new LinkedHashSet<>();
        if (rawXml == null || rawXml.isBlank()) return new ArrayList<>();
        try {
            Document doc = PsdzPathXmlUtils.parseXmlSafely(PsdzPathXmlUtils.stripBom(rawXml));
            NodeList all = doc.getElementsByTagName("*");
            for (int i = 0; i < all.getLength(); i++) {
                Node nd = all.item(i);
                if (!(nd instanceof Element)) continue;
                Element el = (Element) nd;
                String ln = localNameStripped(el);
                if (isVinFieldName(ln)) {
                    String txt = el.getTextContent() != null ? el.getTextContent().trim().toUpperCase(Locale.ROOT) : "";
                    if (StandardFA.isValidVin(txt)) found.add(txt);
                }
                org.w3c.dom.NamedNodeMap attrs = el.getAttributes();
                if (attrs != null) {
                    for (int j = 0; j < attrs.getLength(); j++) {
                        Node a = attrs.item(j);
                        String an = localNameStripped(a);
                        if (isVinFieldName(an)) {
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
            Document doc = PsdzPathXmlUtils.parseXmlSafely(PsdzPathXmlUtils.stripBom(rawXml));
            Element hdr = PsdzPathXmlUtils.findFirstByLocalName(doc.getDocumentElement(), "header");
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

    static Map<String, Object> handleDecodeFaFp(JsonObject req) throws Exception {
        String faFile = PsdzPathXmlUtils.reqString(req, "fa_file");
        String faXml = PsdzPathXmlUtils.readXmlFileSafely(faFile);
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
        String effCreatedA = rawCreatedA != null ? rawCreatedA : PsdzPathXmlUtils.formatDateIso(fa.getCreated());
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
        stdFa.put("baureihenverbund", PsdzSvtTalKisService.mapSeriesToVerbund(fa.getEntwicklungsbaureihe()));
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

        String faFileB = PsdzPathXmlUtils.optString(req, "fa_file_b");
        if (faFileB != null && !faFileB.isBlank()) {
            String faXmlB = PsdzPathXmlUtils.readXmlFileSafely(faFileB);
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
            String effCreatedB = rawCreatedB != null ? rawCreatedB : PsdzPathXmlUtils.formatDateIso(faB.getCreated());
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
            stdFaB.put("baureihenverbund", PsdzSvtTalKisService.mapSeriesToVerbund(faB.getEntwicklungsbaureihe()));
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
            out.put("criteria_by_category_b", fpResB.criteriaByCategory);
            out.put("salapa_decoded_b", fpResB.salapaDecoded);
            out.put("fp_error_b", fpResB.fpError);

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

    private static String normalizeEHoWord(String raw) {
        if (raw == null) return "";
        return raw.trim().toUpperCase(Locale.ROOT).replaceFirst("^[+-]+", "").trim();
    }

    private static Set<String> normalizeWordSet(List<String> words) {
        Set<String> out = new LinkedHashSet<>();
        if (words != null) {
            for (String w : words) {
                String nw = normalizeEHoWord(w);
                if (!nw.isEmpty()) out.add(nw);
            }
        }
        return out;
    }

    static String serializeFaXmlWithVin(FA fa, String fallbackRawVin) {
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
        if (!PsdzSessionManager.isUsableRealVin(cleanVin)) {
            return xml;
        }
        try {
            Document doc = PsdzPathXmlUtils.parseXmlSafely(PsdzPathXmlUtils.stripBom(xml));
            Element hdr = PsdzPathXmlUtils.findFirstByLocalName(doc.getDocumentElement(), "header");
            if (hdr != null) {
                String cur = hdr.getAttribute("vinLong");
                if (cur == null || cur.isBlank()) {
                    hdr.setAttribute("vinLong", cleanVin);
                    return PsdzPathXmlUtils.documentToString(doc);
                }
            }
        } catch (Throwable ignored) {
        }
        return xml;
    }

    static Map<String, Object> summarizeFa(FA fa) {
        return summarizeFa(fa, null);
    }

    static Map<String, Object> summarizeFa(FA fa, String fallbackRawVin) {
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

    static void applyFaMutations(FA fa, JsonObject req) {
        String ovSeries = PsdzPathXmlUtils.optString(req, "override_series");
        if (ovSeries != null && !ovSeries.isBlank()) fa.setEntwicklungsbaureihe(ovSeries.trim().toUpperCase(Locale.ROOT));
        String ovType = PsdzPathXmlUtils.optString(req, "override_type_key");
        if (ovType != null && !ovType.isBlank()) fa.setType(ovType.trim().toUpperCase(Locale.ROOT));
        String ovTime = PsdzPathXmlUtils.optString(req, "override_time_criteria");
        if (ovTime != null && !ovTime.isBlank()) fa.setZeitkriterium(ovTime.trim());

        List<String> addSa = PsdzPathXmlUtils.optStringList(req, "add_sa");
        List<String> remSa = PsdzPathXmlUtils.optStringList(req, "remove_sa");
        if (!addSa.isEmpty() || !remSa.isEmpty()) {
            Set<String> normRem = new LinkedHashSet<>();
            for (String r : remSa) {
                String nr = normalizeSalapaCode(r);
                if (nr.isEmpty()) {
                    throw new IllegalArgumentException("Empty or invalid SA code in remove_sa: '" + r + "'");
                }
                normRem.add(nr);
            }
            Set<String> normAdd = new LinkedHashSet<>();
            for (String a : addSa) {
                String na = normalizeSalapaCode(a);
                if (na.isEmpty()) {
                    throw new IllegalArgumentException("Empty or invalid SA code in add_sa: '" + a + "'");
                }
                if (normRem.contains(na)) {
                    throw new IllegalArgumentException(
                        "Contradictory FA mutation: SA code '" + na + "' appears in both add_sa and remove_sa"
                    );
                }
                normAdd.add(na);
            }
            List<String> sas = fa.getSALAPAs() != null ? new ArrayList<>(fa.getSALAPAs()) : new ArrayList<>();
            for (String nr : normRem) {
                sas.removeIf(x -> normalizeSalapaCode(x).equalsIgnoreCase(nr));
            }
            for (String na : normAdd) {
                if (sas.stream().noneMatch(x -> normalizeSalapaCode(x).equalsIgnoreCase(na))) {
                    sas.add(na);
                }
            }
            fa.setSALAPAs(sas);
        }

        List<String> addE = PsdzPathXmlUtils.optStringList(req, "add_e_words");
        List<String> remE = PsdzPathXmlUtils.optStringList(req, "remove_e_words");
        if (!addE.isEmpty() || !remE.isEmpty()) {
            fa.setEWords(applyNormalizedEHoMutations(fa.getEWords(), addE, remE, "E-Wort"));
        }

        List<String> addHo = PsdzPathXmlUtils.optStringList(req, "add_ho_words");
        List<String> remHo = PsdzPathXmlUtils.optStringList(req, "remove_ho_words");
        if (!addHo.isEmpty() || !remHo.isEmpty()) {
            fa.setHOWords(applyNormalizedEHoMutations(fa.getHOWords(), addHo, remHo, "HO-Wort"));
        }
    }

    private static List<String> applyNormalizedEHoMutations(
            List<String> current, List<String> addRaw, List<String> remRaw, String kindLabel) {
        Set<String> normRem = new LinkedHashSet<>();
        for (String r : remRaw) {
            String nr = normalizeEHoWord(r);
            if (nr.isEmpty()) {
                throw new IllegalArgumentException("Empty or invalid " + kindLabel + " code in remove list: '" + r + "'");
            }
            normRem.add(nr);
        }
        Set<String> normAdd = new LinkedHashSet<>();
        for (String a : addRaw) {
            String na = normalizeEHoWord(a);
            if (na.isEmpty()) {
                throw new IllegalArgumentException("Empty or invalid " + kindLabel + " code in add list: '" + a + "'");
            }
            if (normRem.contains(na)) {
                throw new IllegalArgumentException(
                    "Contradictory FA mutation: " + kindLabel + " code '" + na + "' appears in both add and remove lists"
                );
            }
            normAdd.add(na);
        }
        List<String> updated = current != null ? new ArrayList<>(current) : new ArrayList<>();
        for (String nr : normRem) {
            updated.removeIf(x -> normalizeEHoWord(x).equals(nr));
        }
        for (String na : normAdd) {
            if (updated.stream().noneMatch(x -> normalizeEHoWord(x).equals(na))) {
                updated.add(na);
            }
        }
        return updated;
    }

    static String normalizeSalapaCode(String code) {
        if (code == null) return "";
        String c = code.trim().toUpperCase(Locale.ROOT).replaceFirst("^[$+-]+", "");
        if (c.length() == 6 && c.startsWith("S0") && c.endsWith("A")) {
            c = c.substring(2, 5);
        } else if (c.length() == 6 && c.startsWith("SA0")) {
            c = c.substring(3);
        } else if (c.length() == 5 && (c.startsWith("S0") || c.startsWith("SA"))) {
            c = c.substring(2);
        } else if (c.length() == 5 && c.startsWith("S") && c.endsWith("A")) {
            c = c.substring(1, 4);
        } else if (c.length() == 4 && (c.startsWith("S") || c.startsWith("0"))) {
            c = c.substring(1);
        }
        return c;
    }

    static void propagateFdlDiffFields(Map<String, Object> target, Map<String, Object> fdlDiff, String didFilter) {
        if (target == null || fdlDiff == null) return;
        target.put("changed_function_count", fdlDiff.get("diff_count"));
        target.put("diff_count", fdlDiff.get("diff_count"));
        if (fdlDiff.containsKey("compared_blocks")) {
            target.put("compared_blocks", fdlDiff.get("compared_blocks"));
        }
        if (fdlDiff.containsKey("compared_config_blocks")) {
            target.put("compared_config_blocks", fdlDiff.get("compared_config_blocks"));
        }
        if (fdlDiff.containsKey("compared_metadata_blocks")) {
            target.put("compared_metadata_blocks", fdlDiff.get("compared_metadata_blocks"));
        }
        if (fdlDiff.containsKey("comparison_mode")) {
            target.put("comparison_mode", fdlDiff.get("comparison_mode"));
        }
        if (fdlDiff.containsKey("defined_functions")) {
            target.put("defined_functions", fdlDiff.get("defined_functions"));
        }
        if (fdlDiff.containsKey("compared_functions")) {
            target.put("compared_functions", fdlDiff.get("compared_functions"));
        }
        if (fdlDiff.containsKey("compared_config_functions")) {
            target.put("compared_config_functions", fdlDiff.get("compared_config_functions"));
        }
        if (fdlDiff.containsKey("skipped_functions")) {
            target.put("skipped_functions", fdlDiff.get("skipped_functions"));
        }
        if (fdlDiff.containsKey("diff_functions_count")) {
            target.put("diff_functions_count", fdlDiff.get("diff_functions_count"));
        }
        if (fdlDiff.containsKey("diff_bytes_count")) {
            target.put("diff_bytes_count", fdlDiff.get("diff_bytes_count"));
        }
        if (fdlDiff.containsKey("diff_blocks_count")) {
            target.put("diff_blocks_count", fdlDiff.get("diff_blocks_count"));
        }
        if (fdlDiff.containsKey("functional_diffs_count")) {
            target.put("functional_diffs_count", fdlDiff.get("functional_diffs_count"));
        }
        if (fdlDiff.containsKey("raw_block_diff_count")) {
            target.put("raw_block_diff_count", fdlDiff.get("raw_block_diff_count"));
        }
        if (fdlDiff.containsKey("raw_bytes_equal")) {
            target.put("raw_bytes_equal", fdlDiff.get("raw_bytes_equal"));
        }
        if (fdlDiff.containsKey("comparison_evidence")) {
            target.put("comparison_evidence", fdlDiff.get("comparison_evidence"));
        }
        if (fdlDiff.containsKey("semantic_equal")) {
            target.put("semantic_equal", fdlDiff.get("semantic_equal"));
        }
        if (fdlDiff.containsKey("semantic_equal_reason")) {
            target.put("semantic_equal_reason", fdlDiff.get("semantic_equal_reason"));
        }
        if (fdlDiff.containsKey("matches_target")) {
            target.put("matches_target", fdlDiff.get("matches_target"));
        }
        if (didFilter != null && !didFilter.isBlank()) {
            target.put("did_filter", didFilter);
            target.put("filter_matched", !Boolean.FALSE.equals(fdlDiff.get("filter_matched")));
        }
        target.put("diffs", fdlDiff.get("diffs"));
    }

    static Map<String, Object> handleDiffFaCoding(JsonObject req) throws Exception {
        String faFileA = PsdzPathXmlUtils.reqString(req, "fa_file_a");
        String cafTarget = PsdzPathXmlUtils.reqString(req, "caf");
        String faFileB = PsdzPathXmlUtils.optString(req, "fa_file_b");
        String didFilter = PsdzPathXmlUtils.optString(req, "did_filter");
        String normFilter = (didFilter != null && !didFilter.isBlank()) ? PsdzPathXmlUtils.normalizeDidHex(didFilter) : null;

        String faXmlA = PsdzPathXmlUtils.readXmlFileSafely(faFileA);
        String rawVinA = extractRawHeaderVin(faXmlA);
        FA faA = loadFaFromXml(faXmlA);
        String rawVinB = rawVinA;
        FA faB;
        if (faFileB != null && !faFileB.isBlank()) {
            String faXmlB = PsdzPathXmlUtils.readXmlFileSafely(faFileB);
            rawVinB = extractRawHeaderVin(faXmlB);
            faB = loadFaFromXml(faXmlB);
        } else {
            faB = new FA(faA);
        }

        applyFaMutations(faB, req);

        SGBMID sgbmId = PsdzSessionManager.resolveSgbmId(cafTarget);
        FP fpA = generateFpSafe(faA);
        FP fpB = generateFpSafe(faB);
        NCD[] ncdsA = PsdzNcdPatcher.generateNoVehicleNcdSafe(new SGBMID[]{sgbmId}, faA, fpA);
        NCD[] ncdsB = PsdzNcdPatcher.generateNoVehicleNcdSafe(new SGBMID[]{sgbmId}, faB, fpB);
        if (ncdsA == null || ncdsA.length == 0 || ncdsA[0] == null || ncdsB == null || ncdsB.length == 0 || ncdsB[0] == null) {
            throw new IllegalStateException("PSdZ generateNoVehicleNCD returned empty result for " + sgbmId);
        }

        if (PsdzCafdInspector.isAdvancedCodingNcd(ncdsA[0]) || PsdzCafdInspector.isAdvancedCodingNcd(ncdsB[0])) {
            Map<String, Object> fdlDiff = PsdzNcdDiffService.tryDiffAdvancedCodingViaFdl(ncdsA[0], ncdsB[0], sgbmId, didFilter);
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
                propagateFdlDiffFields(advOut, fdlDiff, didFilter);
            } else {
                byte[] advA = ncdsA[0].getUserDataAdvancedCoding() != null ? ncdsA[0].getUserDataAdvancedCoding() : new byte[0];
                byte[] advB = ncdsB[0].getUserDataAdvancedCoding() != null ? ncdsB[0].getUserDataAdvancedCoding() : new byte[0];
                boolean hasData = (advA.length > 0 || advB.length > 0);
                boolean bytesEq = hasData && Arrays.equals(advA, advB);
                int byteDiffCount = 0;
                if (hasData && !bytesEq) {
                    int maxLen = Math.max(advA.length, advB.length);
                    for (int i = 0; i < maxLen; i++) {
                        Integer ba = (i < advA.length) ? (advA[i] & 0xFF) : null;
                        Integer bb = (i < advB.length) ? (advB[i] & 0xFF) : null;
                        if (!java.util.Objects.equals(ba, bb)) byteDiffCount++;
                    }
                }
                advOut.put("comparison_mode", "advanced_bytes");
                advOut.put("len_a", advA.length);
                advOut.put("len_b", advB.length);
                advOut.put("bytes_equal", bytesEq);
                advOut.put("raw_bytes_equal", bytesEq);
                advOut.put("compared_blocks", hasData ? 1 : 0);
                advOut.put("compared_config_blocks", hasData ? 1 : 0);
                advOut.put("compared_metadata_blocks", 0);
                advOut.put("defined_functions", 0);
                advOut.put("compared_functions", 0);
                advOut.put("skipped_functions", 0);
                advOut.put("diff_functions_count", 0);
                advOut.put("diff_bytes_count", byteDiffCount);
                advOut.put("diff_blocks_count", (hasData && !bytesEq) ? 1 : 0);
                advOut.put("raw_bytes_fallback", true);
                advOut.put("raw_block_diff_count", (hasData && !bytesEq) ? 1 : 0);
                advOut.put("comparison_evidence", !hasDidFilter && hasData);
                PsdzPathXmlUtils.annotateSemanticEqual(advOut, !hasDidFilter && hasData, 0, true, hasDidFilter, bytesEq ? 0 : 1);
                advOut.put("matches_target", !hasDidFilter && bytesEq);
                advOut.put("changed_function_count", bytesEq ? 0 : -1);
                if (hasDidFilter) {
                    advOut.put("did_filter", didFilter);
                }
            }
            return advOut;
        }

        Map<String, byte[]> blocksA = PsdzCafdInspector.ncdToBlockMap(ncdsA[0]);
        Map<String, byte[]> blocksB = PsdzCafdInspector.ncdToBlockMap(ncdsB[0]);

        Document cafDoc = PsdzCafdInspector.loadCafDoc(cafTarget);
        Map<String, Object> parsedCaf = PsdzCafdInspector.extractCafStructure(cafDoc, normFilter);
        String faDiffMemLayout = (String) parsedCaf.get("memory_layout");
        if (PsdzCafdInspector.isWordMemoryLayout(faDiffMemLayout)) {
            Map<String, Object> fdlDiff = PsdzNcdDiffService.tryDiffAdvancedCodingViaFdl(ncdsA[0], ncdsB[0], sgbmId, didFilter);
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
                propagateFdlDiffFields(wordOut, fdlDiff, didFilter);
                return wordOut;
            }
            throw new UnsupportedOperationException("Byte-block FA diff for word-layout CAF (" + faDiffMemLayout + ") failed FDL fallback");
        }
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> cafGroups = (List<Map<String, Object>>) parsedCaf.get("datagroups");
        int signAddr = PsdzCafdInspector.extractCafSignBlockAddress(cafDoc);
        int tlidAddr = PsdzCafdInspector.extractCafTlidBlockAddress(cafDoc);
        String signDidHex = signAddr != 0 ? String.format("0x%04X", signAddr) : null;
        String tlidDidHex = tlidAddr != 0 ? String.format("0x%04X", tlidAddr) : null;

        List<Map<String, Object>> diffGroups = new ArrayList<>();
        Set<String> seenDids = new LinkedHashSet<>();
        int totalBlocksCompared = 0;
        int comparedConfigBlocks = 0;
        int comparedMetadataBlocks = 0;
        int totalFunctionsDefined = 0;
        int totalFunctionsCompared = 0;
        int comparedConfigFunctions = 0;
        int configDiffFunctions = 0;
        int totalFunctionsSkipped = 0;
        int totalDiffFunctions = 0;

        for (Map<String, Object> g : cafGroups) {
            String didHex = (String) g.get("did_hex");
            String dgName = (String) g.get("name");
            String dgClass = (String) g.get("datagroup_class");
            String metaKind = PsdzPathXmlUtils.classifyMetadataBlockKind(didHex, dgClass, dgName, signDidHex, tlidDidHex);
            boolean isMetadata = (metaKind != null);
            seenDids.add(didHex);
            byte[] rawA = blocksA.get(didHex);
            byte[] rawB = blocksB.get(didHex);
            if (rawA == null && rawB == null) continue;
            totalBlocksCompared++;
            if (isMetadata) {
                comparedMetadataBlocks++;
            } else {
                comparedConfigBlocks++;
            }
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> fns = (List<Map<String, Object>>) g.get("functions");
            if (fns != null) {
                totalFunctionsDefined += fns.size();
            }
            if (Arrays.equals(rawA, rawB)) {
                if (fns != null && rawA != null) {
                    for (Map<String, Object> fn : fns) {
                        if (!(fn.get("start") instanceof Number) || !(fn.get("end") instanceof Number) || !(fn.get("mask") instanceof Number)
                            || Boolean.TRUE.equals(fn.get("mask_invalid"))) {
                            totalFunctionsSkipped++;
                            continue;
                        }
                        int start = ((Number) fn.get("start")).intValue();
                        int end = ((Number) fn.get("end")).intValue();
                        int mask = ((Number) fn.get("mask")).intValue();
                        String maskBin = (String) fn.get("mask_bin");
                        if (start < 0 || end < start || end >= rawA.length
                            || PsdzNcdDiffService.extractFunctionValueHex(rawA, start, end, mask, maskBin) == null) {
                            totalFunctionsSkipped++;
                            continue;
                        }
                        totalFunctionsCompared++;
                        if (!isMetadata) comparedConfigFunctions++;
                    }
                }
                continue;
            }

            Map<String, Object> dg = new LinkedHashMap<>();
            dg.put("did_hex", didHex);
            dg.put("group_name", dgName);
            dg.put("datagroup_class", dgClass);
            dg.put("metadata_block", isMetadata);
            if (isMetadata) {
                dg.put("metadata_kind", metaKind);
            }
            dg.put("units", g.get("units"));
            dg.put("len_a", rawA != null ? rawA.length : 0);
            dg.put("len_b", rawB != null ? rawB.length : 0);
            dg.put("hex_a", PsdzPathXmlUtils.bytesToHex(rawA));
            dg.put("hex_b", PsdzPathXmlUtils.bytesToHex(rawB));

            List<Map<String, Object>> diffFns = new ArrayList<>();
            if (fns != null) {
                if (rawA == null || rawB == null) {
                    totalFunctionsSkipped += fns.size();
                } else {
                    for (Map<String, Object> fn : fns) {
                        if (!(fn.get("start") instanceof Number) || !(fn.get("end") instanceof Number) || !(fn.get("mask") instanceof Number)
                            || Boolean.TRUE.equals(fn.get("mask_invalid"))) {
                            totalFunctionsSkipped++;
                            continue;
                        }
                        int start = ((Number) fn.get("start")).intValue();
                        int end = ((Number) fn.get("end")).intValue();
                        int mask = ((Number) fn.get("mask")).intValue();
                        String maskBin = (String) fn.get("mask_bin");
                        if (start < 0 || end < start || end >= rawA.length || end >= rawB.length) {
                            totalFunctionsSkipped++;
                            continue;
                        }
                        String valA = PsdzNcdDiffService.extractFunctionValueHex(rawA, start, end, mask, maskBin);
                        String valB = PsdzNcdDiffService.extractFunctionValueHex(rawB, start, end, mask, maskBin);
                        if (valA == null || valB == null) {
                            totalFunctionsSkipped++;
                            continue;
                        }
                        totalFunctionsCompared++;
                        if (!isMetadata) comparedConfigFunctions++;
                        if (!valA.equalsIgnoreCase(valB)) {
                            Map<String, Object> df = new LinkedHashMap<>(fn);
                            df.put("value_a_hex", valA);
                            df.put("option_a", PsdzNcdDiffService.matchOptionName(fn, valA));
                            df.put("value_b_hex", valB);
                            df.put("option_b", PsdzNcdDiffService.matchOptionName(fn, valB));
                            diffFns.add(df);
                            totalDiffFunctions++;
                            if (!isMetadata) configDiffFunctions++;
                        }
                    }
                }
            }
            dg.put("diff_function_count", diffFns.size());
            dg.put("diff_functions", diffFns);
            diffGroups.add(dg);
        }

        int unmappedRawDiffCount = 0;
        if (normFilter == null) {
            Set<String> extraDids = new LinkedHashSet<>();
            extraDids.addAll(blocksA.keySet());
            extraDids.addAll(blocksB.keySet());
            for (String extraDid : extraDids) {
                if (seenDids.contains(extraDid)) continue;
                byte[] rA = blocksA.get(extraDid);
                byte[] rB = blocksB.get(extraDid);
                if (rA == null && rB == null) continue;
                String metaKind = PsdzPathXmlUtils.classifyMetadataBlockKind(extraDid, null, null, signDidHex, tlidDidHex);
                boolean isMetadata = (metaKind != null);
                totalBlocksCompared++;
                if (isMetadata) {
                    comparedMetadataBlocks++;
                } else {
                    comparedConfigBlocks++;
                }
                if (!Arrays.equals(rA, rB)) {
                    unmappedRawDiffCount++;
                    Map<String, Object> rawDg = new LinkedHashMap<>();
                    rawDg.put("did_hex", extraDid);
                    rawDg.put("group_name", null);
                    rawDg.put("raw_only", true);
                    rawDg.put("unmapped_block", true);
                    rawDg.put("metadata_block", isMetadata);
                    if (isMetadata) {
                        rawDg.put("metadata_kind", metaKind);
                    }
                    rawDg.put("len_a", rA != null ? rA.length : 0);
                    rawDg.put("len_b", rB != null ? rB.length : 0);
                    rawDg.put("hex_a", PsdzPathXmlUtils.bytesToHex(rA));
                    rawDg.put("hex_b", PsdzPathXmlUtils.bytesToHex(rB));
                    rawDg.put("diff_function_count", 0);
                    rawDg.put("diff_functions", List.of());
                    diffGroups.add(rawDg);
                }
            }
        }

        if (didFilter != null && !didFilter.isBlank() && totalBlocksCompared == 0) {
            Map<String, Object> errOut = new LinkedHashMap<>();
            errOut.put("ok", false);
            errOut.put("error", "DID filter '" + didFilter + "' matched 0 data blocks in CAFD " + sgbmId + ".");
            errOut.put("caf", sgbmId.toString());
            errOut.put("comparison_mode", "coding1_decoded");
            errOut.put("did_filter", didFilter);
            errOut.put("filter_matched", false);
            errOut.put("total_blocks_compared", 0);
            errOut.put("compared_blocks", 0);
            errOut.put("compared_config_blocks", 0);
            errOut.put("compared_metadata_blocks", 0);
            errOut.put("defined_functions", 0);
            errOut.put("compared_functions", 0);
            errOut.put("skipped_functions", 0);
            errOut.put("diff_functions_count", 0);
            errOut.put("diff_bytes_count", 0);
            errOut.put("diff_blocks_count", 0);
            errOut.put("changed_block_count", 0);
            errOut.put("raw_block_diff_count", 0);
            errOut.put("raw_bytes_equal", false);
            errOut.put("comparison_evidence", false);
            PsdzPathXmlUtils.annotateSemanticEqual(errOut, false, 0, false, true, 0);
            errOut.put("matches_target", false);
            errOut.put("changed_function_count", 0);
            errOut.put("diff_groups", List.of());
            return errOut;
        }

        // P1-28: diffGroups already includes unmapped raw_only DIDs; do not double-count them.
        int rawBlockDiffCount = diffGroups.size();
        boolean hasEvidence = totalBlocksCompared > 0;
        boolean rawBytesEqual = hasEvidence && rawBlockDiffCount == 0;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("caf", sgbmId.toString());
        out.put("comparison_mode", "coding1_decoded");
        out.put("caf_id", parsedCaf.get("caf_id"));
        out.put("caf_version", parsedCaf.get("caf_version"));
        out.put("is_trimmed", parsedCaf.get("is_trimmed"));
        out.put("fa_a", summarizeFa(faA, rawVinA));
        out.put("fa_b", summarizeFa(faB, rawVinB));
        out.put("total_blocks_compared", totalBlocksCompared);
        out.put("compared_blocks", totalBlocksCompared);
        out.put("compared_config_blocks", comparedConfigBlocks);
        out.put("compared_metadata_blocks", comparedMetadataBlocks);
        out.put("defined_functions", totalFunctionsDefined);
        out.put("compared_functions", totalFunctionsCompared);
        out.put("compared_config_functions", comparedConfigFunctions);
        out.put("functional_diffs_count", configDiffFunctions);
        out.put("skipped_functions", totalFunctionsSkipped);
        out.put("diff_functions_count", totalDiffFunctions);
        out.put("diff_bytes_count", 0);
        out.put("diff_blocks_count", rawBlockDiffCount);
        out.put("changed_block_count", diffGroups.size());
        out.put("unmapped_raw_diff_count", unmappedRawDiffCount);
        out.put("raw_block_diff_count", rawBlockDiffCount);
        out.put("raw_bytes_equal", rawBytesEqual);
        out.put("comparison_evidence", hasEvidence);
        PsdzPathXmlUtils.annotateSemanticEqual(out, comparedConfigBlocks > 0, comparedConfigFunctions, false, false, configDiffFunctions);
        out.put("matches_target", comparedConfigBlocks > 0 && totalDiffFunctions == 0 && rawBlockDiffCount == 0);
        if (didFilter != null && !didFilter.isBlank()) {
            out.put("did_filter", didFilter);
            out.put("filter_matched", true);
        }
        out.put("changed_function_count", totalDiffFunctions);
        out.put("diff_groups", diffGroups);
        return out;
    }

    static final class VinConflict extends IllegalArgumentException {
        VinConflict() { super("Conflicting VINs returned by VCM/FA. Refusing to combine vehicle identities."); }
    }

    static boolean vinsConflict(String first, String second) {
        return PsdzSessionManager.isUsableRealVin(first) && PsdzSessionManager.isUsableRealVin(second)
            && !first.trim().equalsIgnoreCase(second.trim());
    }

    static void requireConsistentVin(String first, String second) {
        if (vinsConflict(first, second)) throw new VinConflict();
    }

    /** PSdZ returns an empty StandardFA object when the VCM did not deliver one; that is a failed read, not an FA. */
    static StandardFA requireCompleteFa(StandardFA sfa) {
        if (sfa == null || !sfa.isValid()) {
            throw new IllegalStateException("The VCM returned an empty or incomplete FA; it was not used.");
        }
        return sfa;
    }

    static FA standardFaToFa(StandardFA sfa, String vin) {
        requireConsistentVin(vin, sfa.getVIN());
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

    static FA loadFaFromXml(String rawXml) throws Exception {
        return loadFaFromXml(rawXml, true);
    }

    static FA loadFaFromXml(String rawXml, boolean requireValid) throws Exception {
        String faXml = PsdzPathXmlUtils.stripBom(rawXml);
        // XXE defense FIRST — before any PSdZ direct.parseXML call!
        Document doc = PsdzPathXmlUtils.parseXmlSafely(faXml);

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

        // Reject ambiguous multi-entry FAList files instead of silently ignoring 2nd+ <fa> / <standardFA> entries (#232)
        int faCount = 0;
        int stdFaCount = 0;
        NodeList allNodes = doc.getElementsByTagName("*");
        for (int i = 0; i < allNodes.getLength(); i++) {
            Node nd = allNodes.item(i);
            String ln = nd.getLocalName() != null ? nd.getLocalName() : nd.getNodeName();
            if (ln != null) {
                int colon = ln.indexOf(':');
                if (colon >= 0) ln = ln.substring(colon + 1);
                if ("fa".equalsIgnoreCase(ln)) {
                    faCount++;
                } else if ("standardFA".equalsIgnoreCase(ln)) {
                    stdFaCount++;
                }
            }
        }
        if (faCount > 1) {
            throw new IllegalArgumentException(
                "Ambiguous FAList XML contains " + faCount + " <fa> entries; provide a single-entry FA XML."
            );
        }
        if (stdFaCount > 1) {
            throw new IllegalArgumentException(
                "Ambiguous FA XML contains " + stdFaCount + " <standardFA> blocks; provide a single <standardFA>."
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
        // Strip vinLong/vin/vin17 from <header> and retry official FA.parseXML so <vpc>, <created>, and extended FA metadata are preserved!
        Element hdrStrip = PsdzPathXmlUtils.findFirstByLocalName(doc.getDocumentElement(), "header");
        if (hdrStrip != null) {
            List<String[]> savedVinAttrs = new ArrayList<>();
            org.w3c.dom.NamedNodeMap hAttrs = hdrStrip.getAttributes();
            if (hAttrs != null) {
                for (int i = 0; i < hAttrs.getLength(); i++) {
                    Node a = hAttrs.item(i);
                    if (isVinFieldName(localNameStripped(a))) {
                        savedVinAttrs.add(new String[]{a.getNamespaceURI(), a.getNodeName(), a.getNodeValue()});
                    }
                }
            }
            if (!savedVinAttrs.isEmpty()) {
                try {
                    for (String[] sa : savedVinAttrs) {
                        if (sa[0] != null) {
                            String ln = sa[1].contains(":") ? sa[1].substring(sa[1].indexOf(':') + 1) : sa[1];
                            hdrStrip.removeAttributeNS(sa[0], ln);
                        } else {
                            hdrStrip.removeAttribute(sa[1]);
                        }
                    }
                    String sanitizedFaXml = PsdzPathXmlUtils.documentToString(doc);
                    FA sanitized = new FA();
                    sanitized.parseXML(sanitizedFaXml);
                    if (sanitized.isValid() || !requireValid) {
                        if (sanitized.getEntwicklungsbaureihe() != null || sanitized.isValid()) {
                            return sanitized;
                        }
                    }
                } catch (Throwable ignored) {
                } finally {
                    for (String[] sa : savedVinAttrs) {
                        if (sa[0] != null) {
                            hdrStrip.setAttributeNS(sa[0], sa[1], sa[2]);
                        } else {
                            hdrStrip.setAttribute(sa[1], sa[2]);
                        }
                    }
                }
            }
        }

        Element faEl = PsdzPathXmlUtils.findFirstByLocalName(doc.getDocumentElement(), "fa");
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
            stdEl = PsdzPathXmlUtils.findFirstByLocalName(faEl, "standardFA");
        } else if ("standardFA".equalsIgnoreCase(rootLocal)) {
            stdEl = doc.getDocumentElement();
        }
        if (stdEl == null) {
            throw new IllegalArgumentException("No <fa> or <standardFA> element found in FA XML");
        }
        FA fa = new FA();
        fa.setVersion(PsdzPathXmlUtils.parseIntSafe(stdEl.getAttribute("faVersion"), 3));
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

        Element hdrEl = PsdzPathXmlUtils.findFirstByLocalName(faEl, "header");
        if (hdrEl != null) {
            if (extractAllXmlVins(faXml).size() <= 1) {
                String vin = extractSingleVinFromElement(hdrEl);
                if (vin != null && !vin.isBlank()) {
                    trySetHeaderVin(fa, vin);
                }
            }
            String createdBy = hdrEl.getAttribute("createdBy");
            if (createdBy != null && !createdBy.isBlank()) {
                fa.setCreatedBy(createdBy.trim());
            }
        }

        List<String> saCodes = PsdzPathXmlUtils.collectTextsByLocalName(stdEl, "saCode");
        if (!saCodes.isEmpty()) fa.setSALAPAs(saCodes);
        List<String> eCodes = PsdzPathXmlUtils.collectTextsByLocalName(stdEl, "eCode");
        if (!eCodes.isEmpty()) fa.setEWords(eCodes);
        List<String> hoCodes = PsdzPathXmlUtils.collectTextsByLocalName(stdEl, "hoCode");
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
}
