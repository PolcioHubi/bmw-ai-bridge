import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;
import java.io.File;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The message contract with the Python client: protocol version, command classes, the `hello` reply and the check of every
 * request before its command runs. Keep identical to worker_contract.py and contracts/worker/ (a test compares them).
 */
final class PsdzWorkerContract {
    static final int PROTOCOL_VERSION = 1;
    static final int MIN_PROTOCOL_VERSION = 1;
    // Doctor looks for this text in the class file to recognise an outdated build.
    private static final String CONTRACT_MARKER = "bmw-ai-bridge-worker-contract/1";
    private static final String VERSION_FIELD = "_protocol_version";

    static final Map<String, String> COMMANDS = buildCommands();

    private PsdzWorkerContract() {
    }

    private static Map<String, String> buildCommands() {
        Map<String, String> m = new LinkedHashMap<>();
        for (String c : new String[] {"hello", "quit", "exit"}) m.put(c, "lifecycle");
        for (String c : new String[] {
            "info", "list_targets", "decrypt_caf", "inspect_caf", "decode_blocks", "ncd_to_fdl", "detect_caf_for_swe", "verify_ncd",
            "diff_ncd", "odx_inspect", "parse_fa_stream", "decode_fa_fp", "diff_fa_coding", "inspect_tal", "diff_svt", "kis_lookup",
            "programming_protection", "find_swe_files"
        }) m.put(c, "offline_read");
        for (String c : new String[] {"generate_ncd", "fwl_to_ncd", "sign_ncd", "patch_ncd", "patch_fdl", "calculate_svt_tal"}) {
            m.put(c, "offline_write");
        }
        for (String c : new String[] {
            "live_discover_vehicles", "live_read_vcm", "live_read_ncds", "live_ecu_health", "live_kds_check", "live_programming_token_request"
        }) m.put(c, "live_read");
        for (String c : new String[] {"live_secure_diagnostics", "idr_tal"}) m.put(c, "mutating");
        return m;
    }

    static Map<String, Object> hello() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("contract", CONTRACT_MARKER);
        out.put("worker", "esys-java");
        out.put("build", buildId());
        out.put("protocol_min", MIN_PROTOCOL_VERSION);
        out.put("protocol_max", PROTOCOL_VERSION);
        out.put("commands", COMMANDS);
        return out;
    }

    /**
     * Returns null when the request may run, otherwise the refusal. A session or process may always end, so lifecycle commands
     * need neither id nor version. Without a version only offline_read commands run, because an old client cannot know what a
     * newer worker does with anything stronger.
     */
    static Map<String, Object> refuse(JsonObject req) {
        String cmd = asString(req.get("cmd"));
        if (cmd == null || cmd.isEmpty()) {
            return refusal("ERR_WORKER_REQUEST_INVALID", "The request has no command.");
        }
        String commandClass = COMMANDS.get(cmd);
        if ("lifecycle".equals(commandClass)) {
            return null;
        }
        String reqId = asString(req.get("_req_id"));
        if (reqId == null || !reqId.matches("[A-Za-z0-9_-]{1,64}")) {
            return refusal("ERR_WORKER_REQUEST_INVALID", "The request for '" + cmd + "' has no valid id, so its reply could not be matched.");
        }
        boolean hasVersion = req.has(VERSION_FIELD);
        if (hasVersion && !isInteger(req.get(VERSION_FIELD))) {
            return refusal("ERR_WORKER_REQUEST_INVALID", "The protocol version of the request for '" + cmd + "' is not an integer.");
        }
        if (hasVersion && !isSupported(req.get(VERSION_FIELD).getAsString())) {
            return refusal("ERR_WORKER_PROTOCOL_INCOMPATIBLE", "The request for '" + cmd + "' uses protocol version "
                + req.get(VERSION_FIELD).getAsString() + "; this worker supports " + MIN_PROTOCOL_VERSION + " to " + PROTOCOL_VERSION + ".");
        }
        if (commandClass == null) {
            return refusal("ERR_WORKER_COMMAND_UNKNOWN", "Unsupported command: " + cmd);
        }
        if (!hasVersion && !"offline_read".equals(commandClass)) {
            return refusal("ERR_WORKER_PROTOCOL_INCOMPATIBLE", "The request for '" + cmd + "' states no protocol version.");
        }
        return null;
    }

    /** Copies the envelope of the request into its reply. */
    static void stamp(Map<String, Object> resp, JsonObject req) {
        if (req.has(VERSION_FIELD) && isInteger(req.get(VERSION_FIELD))) {
            resp.put(VERSION_FIELD, req.get(VERSION_FIELD));
            resp.put("_cmd", asString(req.get("cmd")));
        }
    }

    static Map<String, Object> refusal(String errorCode, String error) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", false);
        out.put("blocked_by_worker_guard", true);
        out.put("error_code", errorCode);
        out.put("execution_outcome", "NOT_SENT");
        out.put("error", error);
        return out;
    }

    /** The value of a JSON string, or null for every other type. */
    static String asString(JsonElement el) {
        return el != null && el.isJsonPrimitive() && el.getAsJsonPrimitive().isString() ? el.getAsString() : null;
    }

    private static boolean isInteger(JsonElement el) {
        if (el == null || !el.isJsonPrimitive()) return false;
        JsonPrimitive p = el.getAsJsonPrimitive();
        return p.isNumber() && p.getAsString().matches("-?[0-9]+");
    }

    private static boolean isSupported(String digits) {
        if (digits.length() > 9) return false;
        int v = Integer.parseInt(digits);
        return v >= MIN_PROTOCOL_VERSION && v <= PROTOCOL_VERSION;
    }

    /** Short hash over all class files of this worker, so that a log shows which build answered. */
    private static String buildId() {
        try {
            File dir = new File(PsdzWorkerContract.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            File[] classes = dir.listFiles((d, name) -> name.endsWith(".class"));
            if (classes == null) return "";
            Arrays.sort(classes);
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            for (File f : classes) sha.update(Files.readAllBytes(f.toPath()));
            StringBuilder sb = new StringBuilder();
            for (byte b : Arrays.copyOf(sha.digest(), 6)) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }
}
