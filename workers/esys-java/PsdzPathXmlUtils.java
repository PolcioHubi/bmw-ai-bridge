import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import java.io.File;
import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.UUID;

/**
 * Path canonicalization (NTFS junction/reparse-point defense and write-root confinement),
 * XXE-hardened XML DOM helpers, atomic file writes, strict Gson/JSON helpers, and low-level
 * hex/formatting utilities for {@link EsysPsdzWorker}.
 */
final class PsdzPathXmlUtils {
    private PsdzPathXmlUtils() {}

    static final Gson GSON = new GsonBuilder().disableHtmlEscaping().create();

    static final List<java.nio.file.Path> ALLOWED_WRITE_ROOTS = buildDefaultWriteRoots();

    private static List<java.nio.file.Path> buildDefaultWriteRoots() {
        List<java.nio.file.Path> roots = new ArrayList<>();
        addWriteRoot(roots, System.getProperty("java.io.tmpdir"));
        return roots;
    }

    private static java.nio.file.Path canonicalizeNonReparsePath(java.nio.file.Path p) {
        if (p == null) return null;
        java.nio.file.Path norm = p.toAbsolutePath().normalize();
        java.nio.file.Path rootComp = norm.getRoot();
        if (rootComp == null) return norm;
        // Walk TOP-DOWN so we never resolve through an NTFS junction/symlink ancestor,
        // while still expanding Windows 8.3 short names AND benign non-redirecting OneDrive placeholders.
        java.nio.file.Path cur = rootComp;
        int nameCount = norm.getNameCount();
        for (int i = 0; i < nameCount; i++) {
            java.nio.file.Path seg = norm.getName(i);
            java.nio.file.Path candidate = cur.resolve(seg);
            try {
                java.nio.file.attribute.BasicFileAttributes attrs = java.nio.file.Files.readAttributes(
                    candidate,
                    java.nio.file.attribute.BasicFileAttributes.class,
                    java.nio.file.LinkOption.NOFOLLOW_LINKS
                );
                if (attrs.isSymbolicLink()) {
                    return norm;
                }
                if (attrs.isOther()) {
                    // Benign OneDrive/Cloud Files placeholder resolves to the exact same path as NOFOLLOW_LINKS;
                    // redirecting NTFS junctions/mount points (even to a sibling dir!) resolve to a different target.
                    java.nio.file.Path noFollowCand = candidate.toRealPath(java.nio.file.LinkOption.NOFOLLOW_LINKS);
                    java.nio.file.Path realCand = candidate.toRealPath();
                    if (!realCand.toString().equalsIgnoreCase(noFollowCand.toString())) {
                        return norm;
                    }
                    cur = realCand;
                } else {
                    cur = candidate.toRealPath();
                }
            } catch (java.nio.file.NoSuchFileException nsfe) {
                for (int j = i; j < nameCount; j++) {
                    cur = cur.resolve(norm.getName(j));
                }
                return cur.normalize();
            } catch (Throwable ignored) {
                return norm;
            }
        }
        return cur.normalize();
    }

    static void addWriteRoot(List<java.nio.file.Path> roots, String rawDir) {
        if (rawDir == null || rawDir.isBlank()) return;
        try {
            java.nio.file.Path p = canonicalizeNonReparsePath(java.nio.file.Paths.get(rawDir.trim()));
            String pStr = p.toString().replace('/', '\\').replaceAll("\\\\+$", "");
            if (pStr.isEmpty()) return;
            for (java.nio.file.Path existing : roots) {
                String eStr = existing.toString().replace('/', '\\').replaceAll("\\\\+$", "");
                if (eStr.equalsIgnoreCase(pStr)) return;
            }
            roots.add(p);
        } catch (Throwable ignored) {
        }
    }

    static boolean isRedirectingReparsePoint(
        java.nio.file.Path path,
        java.nio.file.Path expectedRealPath,
        java.nio.file.attribute.BasicFileAttributes attrs
    ) {
        if (attrs == null) return true;
        if (attrs.isSymbolicLink()) return true;
        if (!attrs.isOther()) return false;
        try {
            // Windows Cloud Files / OneDrive placeholders set FILE_ATTRIBUTE_REPARSE_POINT (isOther()==true)
            // without redirecting the filesystem target: toRealPath() (GetFinalPathNameByHandleW) resolves to the
            // exact same path, whereas NTFS junctions / mount points resolve to a different target (or fail).
            java.nio.file.Path real = path.toRealPath();
            return !real.toString().equalsIgnoreCase(expectedRealPath.toString());
        } catch (Throwable t) {
            return true; // fail-closed on dangling junction, APPEXECLINK, device, or access error
        }
    }

    private static boolean hasReparseOrSymlinkUnderRoot(java.nio.file.Path root, java.nio.file.Path target) {
        try {
            java.nio.file.Path expectedRootReal = root.toAbsolutePath().normalize();
            java.nio.file.Path realRoot = expectedRootReal;
            // Check the root itself first (reject symlink/NTFS junction write-roots; allow benign OneDrive placeholders)
            try {
                java.nio.file.attribute.BasicFileAttributes rootAttrs = java.nio.file.Files.readAttributes(
                    root,
                    java.nio.file.attribute.BasicFileAttributes.class,
                    java.nio.file.LinkOption.NOFOLLOW_LINKS
                );
                if (isRedirectingReparsePoint(root, expectedRootReal, rootAttrs)) {
                    return true;
                }
                realRoot = root.toRealPath();
            } catch (java.nio.file.NoSuchFileException ignored) {
                // Root not created yet; segments below will be checked once created
            }
            if (root.toString().equalsIgnoreCase(target.toString())) {
                return false;
            }
            java.nio.file.Path rel = root.relativize(target);
            java.nio.file.Path cur = root;
            java.nio.file.Path curExpectedReal = realRoot;
            for (java.nio.file.Path seg : rel) {
                cur = cur.resolve(seg);
                curExpectedReal = curExpectedReal.resolve(seg).normalize();
                try {
                    java.nio.file.attribute.BasicFileAttributes attrs = java.nio.file.Files.readAttributes(
                        cur,
                        java.nio.file.attribute.BasicFileAttributes.class,
                        java.nio.file.LinkOption.NOFOLLOW_LINKS
                    );
                    if (isRedirectingReparsePoint(cur, curExpectedReal, attrs)) {
                        return true;
                    }
                } catch (java.nio.file.NoSuchFileException nsfe) {
                    break;
                }
            }
            return false;
        } catch (Throwable t) {
            return true; // fail-closed (e.g. AccessDeniedException or invalid path)
        }
    }

    static void assertPathUnderAllowedWriteRoots(String rawPath) {
        assertPathUnderAllowedWriteRoots(rawPath, false);
    }

    static void assertPathUnderAllowedWriteRoots(String rawPath, boolean requireStrictDescendant) {
        java.nio.file.Path target;
        try {
            target = canonicalizeNonReparsePath(java.nio.file.Paths.get(rawPath.trim()));
        } catch (Throwable t) {
            throw new IllegalArgumentException("Invalid write path: " + rawPath, t);
        }
        String tStr = target.toString().replace('/', '\\').replaceAll("\\\\+$", "");
        for (java.nio.file.Path root : ALLOWED_WRITE_ROOTS) {
            String rStr = root.toString().replace('/', '\\').replaceAll("\\\\+$", "");
            if (rStr.isEmpty()) continue;
            boolean isExact = tStr.equalsIgnoreCase(rStr);
            boolean isStrictChild = tStr.length() > rStr.length()
                && tStr.regionMatches(true, 0, rStr, 0, rStr.length())
                && tStr.charAt(rStr.length()) == '\\';
            if ((isExact && !requireStrictDescendant) || isStrictChild) {
                if (hasReparseOrSymlinkUnderRoot(root, target)) {
                    throw new IllegalArgumentException(
                        "Write path traverses a symlink/junction or unreadable directory under allowed root: " + rawPath
                    );
                }
                return;
            }
        }
        throw new IllegalArgumentException(
            "Write path is outside allowed write roots (exports/backups/temp): " + rawPath
        );
    }

    static String validateSafePath(String rawPath, boolean forWrite) {
        if (rawPath == null || rawPath.isBlank()) {
            throw new IllegalArgumentException("File path is empty");
        }
        if (rawPath.indexOf('\0') >= 0 || rawPath.indexOf('\r') >= 0 || rawPath.indexOf('\n') >= 0) {
            throw new IllegalArgumentException("Illegal control character in path: " + rawPath);
        }
        String p = rawPath.trim();
        // Normalize '/' -> '\' FIRST so mixed-slash UNC/device paths like `/\host\share` or `/\.\NUL` are caught!
        String norm = p.replace('/', '\\');
        if (norm.startsWith("\\\\")) {
            throw new IllegalArgumentException("UNC or Win32 device paths are not allowed: " + rawPath);
        }
        int searchStart = 0;
        if (norm.length() >= 2 && Character.isLetter(norm.charAt(0)) && norm.charAt(1) == ':') {
            if (norm.length() < 3 || norm.charAt(2) != '\\') {
                throw new IllegalArgumentException("Drive-relative path is not allowed: " + rawPath);
            }
            searchStart = 2;
        }
        if (norm.indexOf(':', searchStart) >= 0) {
            throw new IllegalArgumentException("NTFS Alternate Data Stream (':') is not allowed in path: " + rawPath);
        }
        // Block reserved Windows device names in ANY path segment on BOTH read and write (reading CON/NUL can hang forever!)
        String tail = searchStart > 0 ? norm.substring(searchStart) : norm;
        for (String seg : tail.split("\\\\")) {
            if (seg.isEmpty()) continue;
            if (forWrite && "..".equals(seg)) {
                throw new IllegalArgumentException("Path traversal ('..') is not allowed in write path: " + rawPath);
            }
            String cleanSeg = seg.replaceAll("[ .]+$", "").toUpperCase(Locale.ROOT);
            int dot = cleanSeg.indexOf('.');
            String stem = dot >= 0 ? cleanSeg.substring(0, dot) : cleanSeg;
            if (stem.equals("CON") || stem.equals("PRN") || stem.equals("AUX") || stem.equals("NUL")
                || stem.matches("^COM[1-9]$") || stem.matches("^LPT[1-9]$")) {
                throw new IllegalArgumentException("Reserved Windows device name is not allowed: " + rawPath);
            }
        }
        // Second-line write-root confinement (mirrors C# IstaOperationBridge.IsPathUnderAllowedWriteRoots)
        if (forWrite) {
            assertPathUnderAllowedWriteRoots(p);
        }
        return p;
    }

    static String readXmlFileSafely(String filePath) throws Exception {
        String safePath = validateSafePath(filePath, false);
        File f = new File(safePath);
        if (!f.exists() || !f.isFile()) {
            throw new IllegalArgumentException("XML file does not exist: " + filePath);
        }
        long len = f.length();
        if (len > 64L * 1024L * 1024L) {
            throw new IllegalArgumentException("XML file exceeds 64MB safety limit: " + filePath);
        }
        byte[] raw = Files.readAllBytes(f.toPath());
        Charset cs = StandardCharsets.UTF_8;
        if (raw.length >= 2 && ((raw[0] == (byte) 0xFE && raw[1] == (byte) 0xFF) || (raw[0] == (byte) 0xFF && raw[1] == (byte) 0xFE))) {
            cs = StandardCharsets.UTF_16;
        } else {
            int headLen = Math.min(raw.length, 256);
            String head = new String(raw, 0, headLen, StandardCharsets.ISO_8859_1);
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("encoding\\s*=\\s*[\"']([^\"']+)[\"']", java.util.regex.Pattern.CASE_INSENSITIVE).matcher(head);
            if (m.find()) {
                try {
                    cs = Charset.forName(m.group(1).trim());
                } catch (Throwable ignored) {
                    cs = StandardCharsets.UTF_8;
                }
            }
        }
        String text;
        if (StandardCharsets.UTF_8.equals(cs)) {
            try {
                text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(raw))
                    .toString();
            } catch (java.nio.charset.CharacterCodingException cce) {
                text = new String(raw, StandardCharsets.ISO_8859_1);
            }
        } else {
            text = new String(raw, cs);
        }
        return stripBom(text);
    }

    static Document parseXmlSafely(String rawXml) throws Exception {
        String xml = stripBom(rawXml);
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        dbf.setXIncludeAware(false);
        dbf.setExpandEntityReferences(false);
        dbf.setFeature(javax.xml.XMLConstants.FEATURE_SECURE_PROCESSING, true);
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        dbf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        try { dbf.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_DTD, ""); } catch (Throwable ignored) {}
        try { dbf.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); } catch (Throwable ignored) {}
        return dbf.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
    }

    static void moveFileAtomically(File src, File dst) throws IOException {
        try {
            Files.move(src.toPath(), dst.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
        } catch (java.nio.file.AtomicMoveNotSupportedException amnse) {
            Files.move(src.toPath(), dst.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
    }

    static void moveFileAtomicallyExclusive(File src, File dst) throws IOException {
        if (Files.exists(dst.toPath())) {
            throw new java.nio.file.FileAlreadyExistsException(dst.getAbsolutePath());
        }
        try {
            Files.move(src.toPath(), dst.toPath(), java.nio.file.StandardCopyOption.ATOMIC_MOVE);
        } catch (java.nio.file.AtomicMoveNotSupportedException amnse) {
            Files.move(src.toPath(), dst.toPath());
        }
    }

    static void writeStringAtomically(File target, String content) throws Exception {
        writeStringAtomically(target, content, false);
    }

    static void writeStringAtomicallyExclusive(File target, String content) throws Exception {
        writeStringAtomically(target, content, true);
    }

    static void writeStringAtomically(File target, String content, boolean failIfExists) throws Exception {
        String safePath = validateSafePath(target.getPath(), true);
        assertPathUnderAllowedWriteRoots(safePath, true); // file writes must stay strictly INSIDE an allowed write root!
        File abs = new File(safePath).getAbsoluteFile();
        File parent = abs.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs() && !parent.isDirectory()) {
            throw new IOException("Failed to create parent directory: " + parent.getAbsolutePath());
        }
        if (failIfExists && Files.exists(abs.toPath())) {
            throw new java.nio.file.FileAlreadyExistsException(abs.getAbsolutePath());
        }
        File tmp = new File(parent, "." + abs.getName() + "." + UUID.randomUUID().toString().replace("-", "").substring(0, 8) + ".tmp");
        try {
            Files.writeString(tmp.toPath(), content, StandardCharsets.UTF_8);
            if (failIfExists) {
                moveFileAtomicallyExclusive(tmp, abs);
            } else {
                moveFileAtomically(tmp, abs);
            }
        } catch (Throwable t) {
            try { Files.deleteIfExists(tmp.toPath()); } catch (Throwable ignored) {}
            throw t;
        }
    }

    @SuppressWarnings("deprecation")
    static JsonElement parseJsonCompat(String raw) {
        return new JsonParser().parse(raw);
    }

    static int parseHexOrInt(String s, int fallback) {
        if (s == null || s.isBlank()) return fallback;
        String clean = s.trim();
        try {
            if (clean.startsWith("0x") || clean.startsWith("0X")) {
                return Integer.parseInt(clean.substring(2), 16);
            }
            if (clean.matches("^[0-9A-Fa-f]+$")) {
                return Integer.parseInt(clean, 16);
            }
            return Integer.parseInt(clean);
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    static NodeList elementsByLocalName(Document doc, String localName) {
        if (doc == null || localName == null) return null;
        NodeList nl = doc.getElementsByTagNameNS("*", localName);
        if (nl == null || nl.getLength() == 0) {
            nl = doc.getElementsByTagName(localName);
        }
        return nl;
    }

    static int[] byteArrayToIntArray(byte[] bytes) {
        if (bytes == null) return new int[0];
        int[] out = new int[bytes.length];
        for (int i = 0; i < bytes.length; i++) {
            out[i] = bytes[i] & 0xFF;
        }
        return out;
    }

    static List<String> applyLimit(List<String> list, int limit) {
        if (limit > 0 && list.size() > limit) {
            return new ArrayList<>(list.subList(0, limit));
        }
        return list;
    }

    static List<String> optStringList(JsonObject obj, String key) {
        List<String> out = new ArrayList<>();
        if (obj != null && obj.has(key) && obj.get(key).isJsonArray()) {
            for (JsonElement el : obj.getAsJsonArray(key)) {
                if (el.isJsonPrimitive()) {
                    String s = el.getAsString().trim();
                    if (!s.isEmpty()) out.add(s);
                }
            }
        }
        return out;
    }

    static boolean hasChildElements(Element el) {
        if (el == null) return false;
        NodeList kids = el.getChildNodes();
        for (int i = 0; i < kids.getLength(); i++) {
            if (kids.item(i).getNodeType() == Node.ELEMENT_NODE) return true;
        }
        return false;
    }

    static String enumName(Object e) {
        return e != null ? e.toString() : null;
    }

    static String formatDateIso(Date d) {
        if (d == null) return null;
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.ROOT);
        sdf.setTimeZone(TimeZone.getTimeZone("UTC"));
        return sdf.format(d);
    }

    static Element findFirstByLocalName(Element root, String targetLocal) {
        if (root == null) return null;
        if (targetLocal.equalsIgnoreCase(localName(root))) {
            return root;
        }
        NodeList kids = root.getChildNodes();
        for (int i = 0; i < kids.getLength(); i++) {
            if (kids.item(i).getNodeType() == Node.ELEMENT_NODE) {
                Element found = findFirstByLocalName((Element) kids.item(i), targetLocal);
                if (found != null) return found;
            }
        }
        return null;
    }

    static List<String> collectTextsByLocalName(Element root, String targetLocal) {
        List<String> out = new ArrayList<>();
        if (root == null) return out;
        NodeList all = root.getElementsByTagName("*");
        for (int i = 0; i < all.getLength(); i++) {
            if (all.item(i).getNodeType() != Node.ELEMENT_NODE) continue;
            Element el = (Element) all.item(i);
            if (targetLocal.equalsIgnoreCase(localName(el))) {
                String txt = el.getTextContent();
                if (txt != null && !txt.trim().isEmpty()) {
                    out.add(txt.trim());
                }
            }
        }
        return out;
    }

    static String reqString(JsonObject req, String key) {
        if (req == null || !req.has(key) || req.get(key).isJsonNull()) {
            throw new IllegalArgumentException("Missing required parameter: " + key);
        }
        String val = req.get(key).getAsString();
        if (val == null || val.isBlank()) {
            throw new IllegalArgumentException("Missing required parameter: " + key);
        }
        return val;
    }

    static String optString(JsonObject obj, String key) {
        return obj != null && obj.has(key) && !obj.get(key).isJsonNull() ? obj.get(key).getAsString() : null;
    }

    static Integer optInt(JsonObject obj, String key) {
        if (obj == null || !obj.has(key) || obj.get(key).isJsonNull()) {
            return null;
        }
        JsonElement el = obj.get(key);
        if (!el.isJsonPrimitive()) {
            throw new IllegalArgumentException("Expected integer for '" + key + "', got non-primitive JSON value: " + el);
        }
        com.google.gson.JsonPrimitive prim = el.getAsJsonPrimitive();
        if (prim.isBoolean()) {
            throw new IllegalArgumentException("Expected integer for '" + key + "', got boolean: " + el);
        }
        java.math.BigInteger bi;
        if (prim.isNumber()) {
            try {
                bi = prim.getAsBigDecimal().toBigIntegerExact();
            } catch (ArithmeticException | NumberFormatException ex) {
                throw new IllegalArgumentException("Expected exact integer for '" + key + "', got non-integer number: " + el);
            }
        } else {
            String s = prim.getAsString().trim();
            if (s.isEmpty()) {
                return null;
            }
            if (!s.matches("^[+-]?[0-9]+$")) {
                throw new IllegalArgumentException("Expected integer for '" + key + "', got string: '" + prim.getAsString() + "'");
            }
            bi = new java.math.BigInteger(s, 10);
        }
        if (bi.compareTo(java.math.BigInteger.valueOf(Integer.MIN_VALUE)) < 0
            || bi.compareTo(java.math.BigInteger.valueOf(Integer.MAX_VALUE)) > 0) {
            throw new IllegalArgumentException("Integer out of 32-bit range for '" + key + "': " + el);
        }
        return bi.intValue();
    }

    static Integer optNonNegativeInt(JsonObject obj, String key) {
        Integer v = optInt(obj, key);
        if (v != null && v < 0) {
            throw new IllegalArgumentException("Parameter '" + key + "' must be >= 0, got: " + v);
        }
        return v;
    }

    static Integer resolvePatchIndexAlias(JsonObject po, int patchIdx) {
        Integer fnIdx = optNonNegativeInt(po, "function_index");
        Integer idx = optNonNegativeInt(po, "index");
        if (fnIdx != null && idx != null && !fnIdx.equals(idx)) {
            throw new IllegalArgumentException(
                "Patch[" + patchIdx + "] has conflicting function_index (" + fnIdx + ") and index (" + idx + ")"
            );
        }
        return fnIdx != null ? fnIdx : idx;
    }

    /** One function id out of its accepted spellings; two different ids in one patch select nothing. */
    static String resolvePatchFunctionIdAlias(JsonObject po, int patchIdx) {
        String firstKey = null;
        String first = null;
        for (String key : new String[]{"function_id", "functionId", "id"}) {
            String raw = optString(po, key);
            if (raw == null || raw.isBlank()) continue;
            if (first == null) {
                firstKey = key;
                first = raw.trim();
            } else if (!first.equalsIgnoreCase(raw.trim())) {
                throw new IllegalArgumentException(
                    "Patch[" + patchIdx + "] has conflicting function id aliases: "
                    + firstKey + "='" + first + "' vs " + key + "='" + raw.trim() + "'"
                );
            }
        }
        return first;
    }

    static String resolvePatchGroupAlias(JsonObject po, boolean allowNonHexGroup, int patchIdx) {
        if (po == null) return null;
        String[] keys = new String[]{"did_hex", "group_id", "group", "did", "storage_did"};
        String firstKey = null;
        String firstRaw = null;
        String firstCmp = null;
        for (String k : keys) {
            String raw = optString(po, k);
            if (raw == null || raw.isBlank()) continue;
            String trimmed = raw.trim();
            String cmp = canonicalGroupAliasForCompare(trimmed, allowNonHexGroup);
            if (firstKey == null) {
                firstKey = k;
                firstRaw = trimmed;
                firstCmp = cmp;
            } else if (!firstCmp.equalsIgnoreCase(cmp)) {
                throw new IllegalArgumentException(
                    "Patch[" + patchIdx + "] has conflicting group/DID aliases: "
                    + firstKey + "='" + firstRaw + "' vs " + k + "='" + trimmed + "'"
                );
            }
        }
        return firstRaw;
    }

    private static String canonicalGroupAliasForCompare(String raw, boolean allowNonHexGroup) {
        String clean = raw.trim();
        String bare = clean.replaceFirst("(?i)^0x", "");
        if (!bare.isEmpty() && bare.matches("^[0-9A-Fa-f]{1,8}$")) {
            return normalizeDidHex(clean);
        }
        if (!allowNonHexGroup) {
            return normalizeDidHex(clean);
        }
        return clean.toUpperCase(Locale.ROOT);
    }

    static String normalizeStrictHex(String hex, String contextLabel) {
        if (hex == null || hex.isBlank()) {
            throw new IllegalArgumentException(contextLabel + " hex value is empty");
        }
        String s = hex.trim();
        if (s.startsWith("-")) {
            throw new IllegalArgumentException(contextLabel + " invalid negative hex value: '" + hex + "'");
        }
        if (s.startsWith(",") || s.endsWith(",") || s.startsWith(";") || s.endsWith(";") || s.matches(".*[,;]\\s*[,;].*")) {
            throw new IllegalArgumentException(contextLabel + " malformed separated hex value: '" + hex + "'");
        }
        String[] rawToks = s.split("[\\s,;]+");
        List<String> toks = new ArrayList<>();
        for (String t : rawToks) {
            if (!t.isEmpty()) toks.add(t);
        }
        if (toks.isEmpty()) {
            throw new IllegalArgumentException(contextLabel + " hex value is empty");
        }
        if (toks.size() == 1) {
            String clean = toks.get(0).replaceFirst("(?i)^0x", "").toUpperCase(Locale.ROOT);
            if (clean.isEmpty() || !clean.matches("^[0-9A-F]+$")) {
                throw new IllegalArgumentException(contextLabel + " invalid hex value: '" + hex + "'");
            }
            if ((clean.length() & 1) != 0) {
                clean = "0" + clean;
            }
            return clean;
        }
        StringBuilder sb = new StringBuilder(toks.size() * 2);
        for (String t : toks) {
            String clean = t.replaceFirst("(?i)^0x", "").toUpperCase(Locale.ROOT);
            if (clean.length() != 2 || !clean.matches("^[0-9A-F]{2}$")) {
                throw new IllegalArgumentException(
                    contextLabel + " ambiguous multi-token hex value (each separated token must be a 2-digit hex byte): '" + hex + "'"
                );
            }
            sb.append(clean);
        }
        return sb.toString();
    }

    static void verifyExpectedCafdPrefix(com.bmw.psdz.api.data.SGBMID sgbmId, JsonObject obj, String contextLabel) {
        if (sgbmId == null || obj == null) return;
        String exp1 = optString(obj, "expected_cafd_prefix");
        String exp2 = optString(obj, "cafd_prefix");
        String c1 = canonicalCafdPrefix(exp1);
        String c2 = canonicalCafdPrefix(exp2);
        if (c1 != null && c2 != null && !c1.equals(c2)) {
            throw new IllegalArgumentException(
                contextLabel + ": conflicting expected_cafd_prefix ('" + exp1 + "') and cafd_prefix ('" + exp2 + "')"
            );
        }
        String expected = c1 != null ? c1 : c2;
        String rawExpected = c1 != null ? exp1 : exp2;
        if (expected == null) return;
        String actualId = String.format("%08X", sgbmId.getIDAsLong() & 0xFFFFFFFFL);
        if (!actualId.startsWith(expected)) {
            throw new IllegalArgumentException(
                contextLabel + ": CAFD family mismatch — expected prefix '" + rawExpected
                + "' (canonical '" + expected + "'), got CAFD " + sgbmId + " (ID " + actualId + ")"
            );
        }
    }

    private static String canonicalCafdPrefix(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String s = raw.trim().toUpperCase(Locale.ROOT);
        if (s.startsWith("CAFD_") || s.startsWith("CAFD-")) {
            s = s.substring(5);
        } else if (s.startsWith("CAFD")) {
            s = s.substring(4);
        }
        if (s.startsWith("0X")) {
            s = s.substring(2);
        }
        int dotIdx = s.indexOf('.');
        if (dotIdx > 0) s = s.substring(0, dotIdx);
        int usIdx = s.indexOf('_');
        if (usIdx > 0) s = s.substring(0, usIdx);
        if (s.isEmpty() || s.length() > 8 || !s.matches("^[0-9A-F]+$")) {
            throw new IllegalArgumentException("Invalid cafd_prefix: '" + raw + "'");
        }
        return s;
    }

    static java.math.BigInteger parseMaskHexStrict(String maskStr) {
        if (maskStr == null || maskStr.isBlank()) return null;
        String t = maskStr.trim().replaceAll("\\s+", "");
        String hx = (t.startsWith("0x") || t.startsWith("0X")) ? t.substring(2)
            : ((t.endsWith("h") || t.endsWith("H")) ? t.substring(0, t.length() - 1) : t);
        if (hx.isEmpty() || !hx.matches("^[0-9A-Fa-f]+$")) {
            throw new IllegalArgumentException("Malformed hex bitmask: '" + maskStr + "'");
        }
        java.math.BigInteger val = new java.math.BigInteger(hx, 16);
        if (val.signum() <= 0) {
            throw new IllegalArgumentException("Zero or negative bitmask is invalid: '" + maskStr + "'");
        }
        return val;
    }

    static java.math.BigInteger parseMaskBinStrict(String maskStr) {
        if (maskStr == null || maskStr.isBlank()) return null;
        String t = maskStr.trim().replaceAll("\\s+", "");
        String bits = (t.startsWith("0b") || t.startsWith("0B")) ? t.substring(2)
            : ((t.endsWith("b") || t.endsWith("B")) ? t.substring(0, t.length() - 1) : t);
        if (bits.isEmpty() || !bits.matches("^[01]+$")) {
            throw new IllegalArgumentException("Malformed binary bitmask: '" + maskStr + "'");
        }
        java.math.BigInteger val = new java.math.BigInteger(bits, 2);
        if (val.signum() <= 0) {
            throw new IllegalArgumentException("Zero or negative binary bitmask is invalid: '" + maskStr + "'");
        }
        return val;
    }

    static java.math.BigInteger parsePatchMaskStringStrict(String maskStr) {
        if (maskStr == null || maskStr.isBlank()) return null;
        String t = maskStr.trim().replaceAll("\\s+", "");
        if (t.startsWith("0x") || t.startsWith("0X") || t.endsWith("h") || t.endsWith("H")) {
            return parseMaskHexStrict(t);
        }
        if (t.startsWith("0b") || t.startsWith("0B") || t.matches("^[01]{2,}[bB]$") || t.matches("^[01]{4,}$")) {
            return parseMaskBinStrict(t);
        }
        if (t.matches("^[0-9]+$")) {
            java.math.BigInteger val = new java.math.BigInteger(t, 10);
            if (val.signum() <= 0) {
                throw new IllegalArgumentException("Zero or negative bitmask is invalid: '" + maskStr + "'");
            }
            return val;
        }
        if (t.matches("^[0-9A-Fa-f]+$")) {
            return parseMaskHexStrict(t);
        }
        throw new IllegalArgumentException("Unparseable bitmask in 'mask': '" + maskStr + "'");
    }

    static java.math.BigInteger parseMaskBigIntStrict(String maskStr) {
        if (maskStr == null || maskStr.isBlank()) return null;
        String t = maskStr.trim().replaceAll("\\s+", "");
        java.math.BigInteger val;
        if (t.startsWith("0x") || t.startsWith("0X")) {
            String hx = t.substring(2);
            if (hx.isEmpty() || !hx.matches("^[0-9A-Fa-f]+$")) {
                throw new IllegalArgumentException("Malformed hex bitmask: '" + maskStr + "'");
            }
            val = new java.math.BigInteger(hx, 16);
        } else if (t.endsWith("h") || t.endsWith("H")) {
            String hx = t.substring(0, t.length() - 1);
            if (hx.isEmpty() || !hx.matches("^[0-9A-Fa-f]+$")) {
                throw new IllegalArgumentException("Malformed hex bitmask: '" + maskStr + "'");
            }
            val = new java.math.BigInteger(hx, 16);
        } else if (t.matches("^[01]{2,}b$")) {
            val = new java.math.BigInteger(t.substring(0, t.length() - 1), 2);
        } else if (t.matches("^[0-9A-Fa-f]+$")) {
            val = new java.math.BigInteger(t, 16);
        } else {
            throw new IllegalArgumentException("Unparseable bitmask: '" + maskStr + "'");
        }
        if (val.signum() <= 0) {
            throw new IllegalArgumentException("Zero or negative bitmask is invalid: '" + maskStr + "'");
        }
        return val;
    }

    static java.math.BigInteger parsePatchMaskField(JsonElement el, String fieldName) {
        if (el == null || el.isJsonNull()) return null;
        if (!el.isJsonPrimitive()) {
            throw new IllegalArgumentException("Invalid non-primitive mask value in '" + fieldName + "': " + el);
        }
        com.google.gson.JsonPrimitive prim = el.getAsJsonPrimitive();
        if (prim.isBoolean()) {
            throw new IllegalArgumentException("Invalid boolean mask value in '" + fieldName + "': " + el);
        }
        if ("mask_bin".equals(fieldName)) {
            if (!prim.isString()) {
                throw new IllegalArgumentException("mask_bin must be a binary string, got: " + el);
            }
            return parseMaskBinStrict(prim.getAsString());
        }
        if ("mask_hex".equals(fieldName) || "mask_canonical_hex".equals(fieldName)) {
            if (prim.isNumber()) {
                return requirePositiveExactBigInt(prim, fieldName, el);
            }
            return parseMaskHexStrict(prim.getAsString());
        }
        if ("mask_int".equals(fieldName)) {
            if (prim.isNumber()) {
                return requirePositiveExactBigInt(prim, fieldName, el);
            }
            String s = prim.getAsString().trim();
            if (s.isEmpty()) return null;
            if (!s.matches("^[0-9]+$")) {
                throw new IllegalArgumentException("Invalid mask_int string: '" + prim.getAsString() + "'");
            }
            java.math.BigInteger bi = new java.math.BigInteger(s, 10);
            if (bi.signum() <= 0) throw new IllegalArgumentException("mask_int must be strictly positive: " + el);
            return bi;
        }
        if (prim.isNumber()) {
            return requirePositiveExactBigInt(prim, fieldName, el);
        }
        String s = prim.getAsString().trim();
        return s.isEmpty() ? null : parsePatchMaskStringStrict(s);
    }

    private static java.math.BigInteger requirePositiveExactBigInt(com.google.gson.JsonPrimitive prim, String fieldName, JsonElement el) {
        java.math.BigInteger bi;
        try {
            bi = prim.getAsBigDecimal().toBigIntegerExact();
        } catch (ArithmeticException | NumberFormatException ex) {
            throw new IllegalArgumentException("Invalid non-integer numeric mask in '" + fieldName + "': " + el);
        }
        if (bi.signum() <= 0) {
            throw new IllegalArgumentException("Mask value must be strictly positive in '" + fieldName + "': " + el);
        }
        return bi;
    }

    static java.math.BigInteger extractPatchMaskSpec(JsonObject po) {
        if (po == null) return null;
        String[] fields = new String[]{"mask_canonical_hex", "mask_int", "mask", "mask_hex", "mask_bin"};
        java.math.BigInteger agreed = null;
        String agreedField = null;
        java.math.BigInteger preferred = null;
        for (String f : fields) {
            if (!po.has(f) || po.get(f).isJsonNull()) continue;
            JsonElement el = po.get(f);
            if (el.isJsonPrimitive() && el.getAsJsonPrimitive().isString() && el.getAsString().trim().isEmpty()) {
                continue;
            }
            java.math.BigInteger parsed = parsePatchMaskField(el, f);
            if (parsed == null) continue;
            if (agreed == null) {
                agreed = parsed;
                agreedField = f;
            } else if (!agreed.equals(parsed)) {
                throw new IllegalArgumentException(
                    "Conflicting mask specifications on patch: " + agreedField + "=0x"
                    + agreed.toString(16).toUpperCase(Locale.ROOT) + " vs " + f + "=0x"
                    + parsed.toString(16).toUpperCase(Locale.ROOT)
                );
            }
            if (preferred == null && ("mask_canonical_hex".equals(f) || "mask_int".equals(f))) {
                preferred = parsed;
            }
        }
        return preferred != null ? preferred : agreed;
    }

    private static Integer parseExplicitMaskWidthBytes(JsonElement el, String fieldName) {
        if (el == null || el.isJsonNull() || !el.isJsonPrimitive()) return null;
        com.google.gson.JsonPrimitive prim = el.getAsJsonPrimitive();
        if (!prim.isString()) return null;
        String s = prim.getAsString().trim().replaceAll("\\s+", "");
        if (s.isEmpty()) return null;
        if ("mask_bin".equals(fieldName)) {
            String bits = (s.startsWith("0b") || s.startsWith("0B")) ? s.substring(2)
                : ((s.endsWith("b") || s.endsWith("B")) ? s.substring(0, s.length() - 1) : s);
            return bits.isEmpty() ? null : Math.max(1, (bits.length() + 7) / 8);
        }
        if ("mask_hex".equals(fieldName) || "mask_canonical_hex".equals(fieldName)) {
            String hx = (s.startsWith("0x") || s.startsWith("0X")) ? s.substring(2)
                : ((s.endsWith("h") || s.endsWith("H")) ? s.substring(0, s.length() - 1) : s);
            return hx.isEmpty() ? null : Math.max(1, (hx.length() + 1) / 2);
        }
        if ("mask".equals(fieldName)) {
            if (s.startsWith("0x") || s.startsWith("0X")) {
                String hx = s.substring(2);
                return hx.isEmpty() ? null : Math.max(1, (hx.length() + 1) / 2);
            }
            if (s.endsWith("h") || s.endsWith("H")) {
                String hx = s.substring(0, s.length() - 1);
                return hx.isEmpty() ? null : Math.max(1, (hx.length() + 1) / 2);
            }
            if (s.startsWith("0b") || s.startsWith("0B")) {
                String bits = s.substring(2);
                return bits.isEmpty() ? null : Math.max(1, (bits.length() + 7) / 8);
            }
            if (s.matches("^[01]{2,}[bB]$")) {
                return Math.max(1, (s.length() - 1 + 7) / 8);
            }
            if (s.matches("^[01]{4,}$")) {
                return Math.max(1, (s.length() + 7) / 8);
            }
            if (!s.matches("^[0-9]+$") && s.matches("^[0-9A-Fa-f]+$")) {
                return Math.max(1, (s.length() + 1) / 2);
            }
        }
        return null;
    }

    static Integer extractPatchMaskExplicitBytes(JsonObject po) {
        if (po == null) return null;
        Integer agreed = null;
        String agreedField = null;
        Integer explicitField = optNonNegativeInt(po, "mask_width_bytes");
        if (explicitField != null) {
            if (explicitField <= 0) {
                throw new IllegalArgumentException("mask_width_bytes must be strictly positive, got " + explicitField);
            }
            agreed = explicitField;
            agreedField = "mask_width_bytes";
        }
        String[] fields = new String[]{"mask_canonical_hex", "mask_hex", "mask_bin", "mask"};
        for (String f : fields) {
            if (!po.has(f) || po.get(f).isJsonNull()) continue;
            Integer w = parseExplicitMaskWidthBytes(po.get(f), f);
            if (w == null) continue;
            if (agreed == null) {
                agreed = w;
                agreedField = f;
            } else if (!agreed.equals(w)) {
                throw new IllegalArgumentException(
                    "Conflicting explicit mask widths on patch: " + agreedField + "=" + agreed
                    + " byte(s) vs " + f + "=" + w + " byte(s)"
                );
            }
        }
        return agreed;
    }

    static String checkPatchMaskWidthAgainstCaf(
            int start, int end, int unitBytes, String cafMaskStr, Integer reqExplicitBytes, String contextLabel) {
        if (reqExplicitBytes == null || start < 0 || end < start) return null;
        int uBytes = unitBytes >= 2 ? 2 : 1;
        int spanBytes = (end - start + 1) * uBytes;
        if (end == start) {
            if (reqExplicitBytes > uBytes) {
                return contextLabel + ": conflicting mask byte width — patch specifies " + reqExplicitBytes
                    + " byte(s) but single-unit CAF function [" + start + ".." + end + "] has unit width "
                    + uBytes + " byte(s) (caf_mask=" + cafMaskStr + ")";
            }
            return null;
        }
        int cafMaskInt = 0;
        if (cafMaskStr != null && !cafMaskStr.isBlank()) {
            try {
                cafMaskInt = parseMaskBigIntStrict(cafMaskStr).intValue();
            } catch (IllegalArgumentException ignored) {
            }
        }
        boolean cafExplicitMulti = PsdzNcdDiffService.isExplicitMultiByteMask(cafMaskStr, cafMaskInt, uBytes);
        int cafWidthBytes = cafExplicitMulti ? spanBytes : uBytes;
        boolean reqExplicitMulti = reqExplicitBytes > uBytes;
        if (reqExplicitMulti != cafExplicitMulti || (reqExplicitMulti && reqExplicitBytes != spanBytes)) {
            return contextLabel + ": conflicting mask byte width — patch specifies " + reqExplicitBytes
                + " byte(s) but CAF function [" + start + ".." + end + "] has mask width "
                + cafWidthBytes + " byte(s) (caf_mask=" + cafMaskStr + ")";
        }
        return null;
    }

    static String checkPatchCoordinateConstraints(
            Integer reqIndex, int cafIndex,
            Integer reqStart, int cafStart,
            Integer reqEnd, int cafEnd,
            java.math.BigInteger reqMask, java.math.BigInteger cafMask,
            Integer reqMaskWidthBytes, String cafMaskStr,
            int unitBytes, boolean isCoding23, String contextLabel) {
        if (reqIndex != null && cafIndex != reqIndex) {
            return contextLabel + " selector contradiction: function_index=" + reqIndex + " vs CAF index=" + cafIndex;
        }
        if (reqStart != null && cafStart != reqStart) {
            return contextLabel + " selector contradiction: start=" + reqStart + " vs CAF start=" + cafStart;
        }
        if (reqEnd != null && cafEnd != reqEnd) {
            return contextLabel + " selector contradiction: end=" + reqEnd + " vs CAF end=" + cafEnd;
        }
        if (reqMask != null && (cafMask == null || !cafMask.equals(reqMask))) {
            return contextLabel + " selector contradiction: mask=0x" + reqMask.toString(16).toUpperCase(Locale.ROOT)
                + (cafMask != null ? (" vs CAF mask=0x" + cafMask.toString(16).toUpperCase(Locale.ROOT)) : " vs invalid CAF mask");
        }
        if (reqMaskWidthBytes != null) {
            if (isCoding23) {
                return reqMaskWidthBytes > 1
                    ? (contextLabel + ": Coding 2/3 mask width must be 1 byte, got " + reqMaskWidthBytes)
                    : null;
            }
            return checkPatchMaskWidthAgainstCaf(cafStart, cafEnd, unitBytes, cafMaskStr, reqMaskWidthBytes, contextLabel);
        }
        return null;
    }

    static final class MaskLayoutInfo {
        final int widthBytes;
        final int widthBits;
        final int widthHexChars;
        final String repeatMode;

        MaskLayoutInfo(int widthBytes, String repeatMode) {
            this.widthBytes = Math.max(1, widthBytes);
            this.widthBits = this.widthBytes * 8;
            this.widthHexChars = this.widthBytes * 2;
            this.repeatMode = repeatMode;
        }
    }

    static int explicitMaskWidthBytes(String maskStr) {
        if (maskStr == null || maskStr.isBlank()) return 0;
        String t = maskStr.trim().replaceAll("\\s+", "");
        if (t.startsWith("0x") || t.startsWith("0X")) {
            String hx = t.substring(2);
            return hx.isEmpty() ? 0 : Math.max(1, (hx.length() + 1) / 2);
        }
        if (t.endsWith("h") || t.endsWith("H")) {
            String hx = t.substring(0, t.length() - 1);
            return hx.isEmpty() ? 0 : Math.max(1, (hx.length() + 1) / 2);
        }
        if (t.startsWith("0b") || t.startsWith("0B")) {
            String bits = t.substring(2);
            return bits.isEmpty() ? 0 : Math.max(1, (bits.length() + 7) / 8);
        }
        if (t.matches("^[01]{2,}[bB]$")) {
            return Math.max(1, (t.length() - 1 + 7) / 8);
        }
        if (t.matches("^[0-9A-Fa-f]+$")) {
            return Math.max(1, (t.length() + 1) / 2);
        }
        return 0;
    }

    static MaskLayoutInfo resolveCafMaskLayout(
            int start, int end, int unitBytes, String rawMaskStr, java.math.BigInteger maskBi, boolean isCoding23) {
        if (isCoding23) {
            int biBytes = (maskBi != null && maskBi.signum() > 0) ? Math.max(1, (maskBi.bitLength() + 7) / 8) : 1;
            int rawBytes = explicitMaskWidthBytes(rawMaskStr);
            int eff = Math.max(1, Math.max(biBytes, rawBytes));
            return new MaskLayoutInfo(eff, "per_byte_unshifted");
        }
        int uBytes = unitBytes >= 2 ? 2 : 1;
        int spanUnits = (start >= 0 && end >= start) ? (end - start + 1) : 1;
        int spanBytes = spanUnits * uBytes;
        int maskInt = maskBi != null ? maskBi.intValue() : 0;
        boolean explicitMulti = (spanUnits > 1)
            && rawMaskStr != null && !rawMaskStr.isBlank()
            && PsdzNcdDiffService.isExplicitMultiByteMask(rawMaskStr, maskInt, uBytes);
        int rawBytes = explicitMaskWidthBytes(rawMaskStr);
        int biBytes = (maskBi != null && maskBi.signum() > 0) ? ((maskBi.bitLength() + 7) / 8) : 0;
        if (explicitMulti) {
            int effBytes = Math.max(spanBytes, Math.max(rawBytes, biBytes));
            return new MaskLayoutInfo(effBytes, "span");
        }
        int effBytes = Math.max(uBytes, Math.max(rawBytes > uBytes ? rawBytes : uBytes, biBytes));
        String mode = (effBytes > uBytes) ? "span" : (spanUnits > 1 ? "per_unit" : "single_unit");
        return new MaskLayoutInfo(effBytes, mode);
    }

    static void copyMaskMetadata(Map<String, Object> src, Map<String, Object> dst) {
        if (src == null || dst == null) return;
        if (src.get("mask_width_bytes") != null) dst.put("mask_width_bytes", src.get("mask_width_bytes"));
        if (src.get("mask_bin") != null) dst.put("mask_bin", src.get("mask_bin"));
        if (src.get("mask_repeat_mode") != null) dst.put("mask_repeat_mode", src.get("mask_repeat_mode"));
    }

    static void assertDistinctInputOutputPaths(String inputPath, String outputPath, String inputLabel, String outputLabel) {
        if (inputPath == null || inputPath.isBlank() || outputPath == null || outputPath.isBlank()) {
            return;
        }
        java.nio.file.Path pIn;
        java.nio.file.Path pOut;
        try {
            pIn = java.nio.file.Paths.get(inputPath.trim()).toAbsolutePath().normalize();
            pOut = java.nio.file.Paths.get(outputPath.trim()).toAbsolutePath().normalize();
        } catch (Throwable t) {
            return;
        }
        String normIn = pIn.toString().replace('/', '\\');
        String normOut = pOut.toString().replace('/', '\\');
        boolean same = normIn.equalsIgnoreCase(normOut);
        if (!same) {
            java.nio.file.Path cIn = resolveBestEffortRealPath(pIn);
            java.nio.file.Path cOut = resolveBestEffortRealPath(pOut);
            if (cIn != null && cOut != null) {
                same = cIn.toString().replace('/', '\\').equalsIgnoreCase(cOut.toString().replace('/', '\\'));
            }
        }
        if (!same) {
            try {
                if (Files.exists(pIn) && Files.exists(pOut) && Files.isSameFile(pIn, pOut)) {
                    same = true;
                }
            } catch (Throwable ignored) {
            }
        }
        if (same) {
            throw new IllegalArgumentException(
                "Refusing in-place overwrite: " + outputLabel + " ('" + outputPath
                + "') resolves to the same path as " + inputLabel + " ('" + inputPath + "')"
            );
        }
    }

    private static java.nio.file.Path resolveBestEffortRealPath(java.nio.file.Path p) {
        if (p == null) return null;
        try {
            if (Files.exists(p)) {
                return p.toRealPath();
            }
        } catch (Throwable ignored) {
        }
        try {
            java.nio.file.Path parent = p.getParent();
            java.nio.file.Path fileName = p.getFileName();
            if (parent != null && fileName != null && Files.exists(parent)) {
                return parent.toRealPath().resolve(fileName).normalize();
            }
        } catch (Throwable ignored) {
        }
        return canonicalizeNonReparsePath(p);
    }

    static boolean optBool(JsonObject obj, String key, boolean fallback) {
        if (obj == null || !obj.has(key) || obj.get(key).isJsonNull()) {
            return fallback;
        }
        JsonElement el = obj.get(key);
        if (!el.isJsonPrimitive()) {
            throw new IllegalArgumentException("Expected boolean parameter for '" + key + "', got non-primitive JSON value.");
        }
        com.google.gson.JsonPrimitive prim = el.getAsJsonPrimitive();
        if (prim.isBoolean()) {
            return prim.getAsBoolean();
        }
        if (prim.isNumber()) {
            return prim.getAsBigDecimal().signum() != 0;
        }
        String s = prim.getAsString().trim().toLowerCase(Locale.ROOT);
        if (s.isEmpty()) {
            return fallback;
        }
        if ("true".equals(s) || "1".equals(s) || "yes".equals(s)) {
            return true;
        }
        if ("false".equals(s) || "0".equals(s) || "no".equals(s)) {
            return false;
        }
        throw new IllegalArgumentException("Invalid boolean value for '" + key + "': '" + prim.getAsString() + "'");
    }

    static String compactErrorMessage(Throwable t) {
        if (t == null) return "Unknown error";
        String msg = t.getMessage();
        if (msg == null) return t.getClass().getSimpleName();
        int ncdDump = msg.indexOf(" :NCD [");
        if (ncdDump < 0) ncdDump = msg.indexOf(":NCD [");
        if (ncdDump > 0) {
            msg = msg.substring(0, ncdDump).trim();
        }
        if (msg.length() > 280) {
            msg = msg.substring(0, 280) + "...";
        }
        return t.getClass().getSimpleName() + ": " + msg;
    }

    static String stripBom(String s) {
        if (s == null) return "";
        int i = 0;
        while (i < s.length() && s.charAt(i) == '\uFEFF') {
            i++;
        }
        return i > 0 ? s.substring(i) : s;
    }

    static String normalizeEcuHex(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String clean = raw.trim().replace("0x", "").replace("0X", "");
        try {
            int v = Integer.parseInt(clean, 16);
            return String.format("0x%02X", v);
        } catch (NumberFormatException e) {
            return raw.trim().toUpperCase(Locale.ROOT);
        }
    }

    static Set<String> normalizeHexFilterSet(List<String> hexList) {
        Set<String> out = new LinkedHashSet<>();
        if (hexList != null) {
            for (String h : hexList) {
                String n = normalizeEcuHex(h);
                if (n != null) out.add(n);
            }
        }
        return out;
    }

    static String localName(Element el) {
        return el.getLocalName() != null ? el.getLocalName() : el.getTagName();
    }

    static Element firstChildElement(Element parent, String tag) {
        if (parent == null) return null;
        NodeList kids = parent.getChildNodes();
        for (int i = 0; i < kids.getLength(); i++) {
            if (kids.item(i).getNodeType() == Node.ELEMENT_NODE) {
                Element e = (Element) kids.item(i);
                if (tag.equalsIgnoreCase(localName(e))) return e;
            }
        }
        return null;
    }

    static String childText(Element parent, String tag) {
        Element c = firstChildElement(parent, tag);
        return c != null && c.getTextContent() != null ? c.getTextContent().trim() : null;
    }

    static int parseIntSafe(String s, int fallback) {
        if (s == null || s.isBlank()) return fallback;
        try {
            return Integer.parseInt(s.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    static String dataGroupAddress(Element group) {
        String address = "";
        for (String field : new String[]{"address", "did", "groupId", "id"}) {
            String value = group.getAttribute(field).trim();
            if (value.isEmpty()) continue;
            if (address.isEmpty()) address = value;
            else if (!normalizeDidHex(address).equalsIgnoreCase(normalizeDidHex(value))) {
                throw new IllegalArgumentException("Conflicting CAFD datagroup address fields");
            }
        }
        return address;
    }

    static String fdlGroupKey(Element function) {
        // A standalone function's id identifies the function when groupId is present.
        String key = function.getAttribute("groupId").trim();
        if (key.isEmpty()) key = function.getAttribute("id").trim();
        return key.isEmpty() ? "DATA" : key;
    }

    static String normalizeDidHex(String raw) {
        if (raw == null) return "0x0000";
        String clean = raw.trim().replace("0x", "").replace("0X", "");
        try {
            int v = Integer.parseInt(clean, 16);
            return String.format("0x%04X", v);
        } catch (NumberFormatException e) {
            return raw.trim().toUpperCase(Locale.ROOT);
        }
    }

    static String documentToString(Document doc) throws Exception {
        TransformerFactory tf = TransformerFactory.newInstance();
        try { tf.setFeature(javax.xml.XMLConstants.FEATURE_SECURE_PROCESSING, true); } catch (Throwable ignored) {}
        try { tf.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_DTD, ""); } catch (Throwable ignored) {}
        try { tf.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_STYLESHEET, ""); } catch (Throwable ignored) {}
        Transformer t = tf.newTransformer();
        t.setOutputProperty(OutputKeys.INDENT, "yes");
        t.setOutputProperty(OutputKeys.ENCODING, "UTF-8");
        StringWriter sw = new StringWriter();
        t.transform(new DOMSource(doc), new StreamResult(sw));
        return sw.toString();
    }

    static String bytesToHex(byte[] b) {
        if (b == null) return null;
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte v : b) sb.append(String.format("%02X", v & 0xFF));
        return sb.toString();
    }

    private static java.lang.reflect.Method findPublicMethodInInterfaces(
        Class<?>[] ifaces,
        String methodName,
        Class<?>[] paramTypes,
        Set<Class<?>> visited
    ) {
        for (Class<?> iface : ifaces) {
            if (iface == null || !visited.add(iface)) continue;
            if (java.lang.reflect.Modifier.isPublic(iface.getModifiers())) {
                try {
                    java.lang.reflect.Method m = iface.getMethod(methodName, paramTypes);
                    if (java.lang.reflect.Modifier.isPublic(m.getDeclaringClass().getModifiers())) {
                        return m;
                    }
                } catch (NoSuchMethodException ignored) {
                }
            }
            java.lang.reflect.Method nested = findPublicMethodInInterfaces(iface.getInterfaces(), methodName, paramTypes, visited);
            if (nested != null) return nested;
        }
        return null;
    }

    private static java.lang.reflect.Method findPublicMethod(Class<?> cls, String methodName, Class<?>[] paramTypes) throws NoSuchMethodException {
        if (cls == null || methodName == null) {
            throw new NoSuchMethodException(String.valueOf(methodName));
        }
        Set<Class<?>> visitedIfaces = new java.util.HashSet<>();
        for (Class<?> cur = cls; cur != null; cur = cur.getSuperclass()) {
            if (java.lang.reflect.Modifier.isPublic(cur.getModifiers())) {
                try {
                    java.lang.reflect.Method m = cur.getMethod(methodName, paramTypes);
                    if (java.lang.reflect.Modifier.isPublic(m.getDeclaringClass().getModifiers())) {
                        return m;
                    }
                } catch (NoSuchMethodException ignored) {
                }
            }
            java.lang.reflect.Method im = findPublicMethodInInterfaces(cur.getInterfaces(), methodName, paramTypes, visitedIfaces);
            if (im != null) return im;
        }
        throw new NoSuchMethodException(cls.getName() + "." + methodName);
    }

    static boolean hasMethod(Object target, String methodName, Class<?>... paramTypes) {
        if (target == null || methodName == null) return false;
        try {
            findPublicMethod(target.getClass(), methodName, paramTypes);
            return true;
        } catch (NoSuchMethodException e) {
            return false;
        }
    }

    static Object invokeMethod(Object target, String methodName, Class<?>[] paramTypes, Object... args) throws Throwable {
        if (target == null) {
            throw new NullPointerException("Cannot invoke '" + methodName + "' on null target");
        }
        java.lang.reflect.Method m = findPublicMethod(target.getClass(), methodName, paramTypes);
        try {
            return m.invoke(target, args);
        } catch (java.lang.reflect.InvocationTargetException ite) {
            throw ite.getCause() != null ? ite.getCause() : ite;
        }
    }

    static Object invokeOptionalNoArg(Object target, String... methodNames) {
        if (target == null || methodNames == null) return null;
        Class<?> cls = target.getClass();
        Class<?>[] empty = new Class<?>[0];
        for (String name : methodNames) {
            if (name == null || name.isBlank()) continue;
            java.lang.reflect.Method m;
            try {
                m = findPublicMethod(cls, name, empty);
            } catch (NoSuchMethodException ignored) {
                continue;
            }
            try {
                return m.invoke(target);
            } catch (java.lang.reflect.InvocationTargetException ite) {
                Throwable cause = ite.getCause() != null ? ite.getCause() : ite;
                if (cause instanceof RuntimeException) throw (RuntimeException) cause;
                if (cause instanceof Error) throw (Error) cause;
                throw new RuntimeException(cause);
            } catch (IllegalAccessException iae) {
                throw new RuntimeException(iae);
            }
        }
        return null;
    }

    static String readSecOcStatus(Object secOcState) {
        return enumName(invokeOptionalNoArg(secOcState, "getSecOcStatus", "getSecocStatus"));
    }

    static byte[] hexToBytes(String hex) {
        if (hex == null) throw new IllegalArgumentException("Hex string is null");
        String s = hex.replaceAll("\\s+", "");
        if (s.startsWith("0x") || s.startsWith("0X")) s = s.substring(2);
        if ((s.length() & 1) != 0) throw new IllegalArgumentException("Odd hex length");
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(s.charAt(i * 2), 16);
            int lo = Character.digit(s.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("Invalid hex character at offset " + (i * 2));
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    static String classifyMetadataBlockKind(
            String didHex,
            String datagroupClass,
            String datagroupName,
            String signDidHex,
            String tlidDidHex) {
        if (didHex != null) {
            if (signDidHex != null && signDidHex.equalsIgnoreCase(didHex)) return "SIGNATURE";
            if (tlidDidHex != null && tlidDidHex.equalsIgnoreCase(didHex)) return "TL_ID";
        }
        if (datagroupClass != null) {
            String cls = datagroupClass.trim().toUpperCase(Locale.ROOT);
            if ("SIGNATURE".equals(cls) || "TL_ID".equals(cls)) return cls;
        }
        if (datagroupName != null) {
            String nm = datagroupName.trim().toUpperCase(Locale.ROOT);
            if ("SIGNATURE".equals(nm) || "TL_ID".equals(nm)) return nm;
        }
        return null;
    }

    /**
     * P1-27: Compute semantic_equal ONLY when comparison_evidence is true AND real decoded functions
     * were compared (never from byte-only advanced fallback, 0 compared functions, or unmatched filter).
     */
    static void annotateSemanticEqual(
            Map<String, Object> out,
            boolean hasComparisonEvidence,
            int comparedFunctions,
            boolean rawBytesFallbackOnly,
            boolean filterUnmatched,
            int functionalDiffsCount) {
        if (out == null) return;
        if (filterUnmatched) {
            out.put("semantic_equal", null);
            out.put("semantic_equal_reason", "did_filter_unmatched");
            return;
        }
        if (!hasComparisonEvidence) {
            out.put("semantic_equal", null);
            out.put("semantic_equal_reason", "no_comparison_evidence");
            return;
        }
        if (rawBytesFallbackOnly) {
            out.put("semantic_equal", null);
            out.put("semantic_equal_reason", "raw_bytes_only_no_function_decoder");
            return;
        }
        if (comparedFunctions <= 0) {
            out.put("semantic_equal", null);
            out.put("semantic_equal_reason", "no_compared_functions");
            return;
        }
        out.put("semantic_equal", functionalDiffsCount == 0);
        out.remove("semantic_equal_reason");
    }
}
