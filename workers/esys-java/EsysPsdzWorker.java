import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Local JSON-over-stdio / CLI bridge to an installed BMW E-Sys PSdZ API (psdz-api.jar).
 * Uses ONLY the official public com.bmw.psdz.api interfaces via ServiceLocator.
 *
 * Slim entrypoint responsible for CLI flag parsing, stdio JSON-RPC loop, command routing,
 * and clean PSdZ shutdown. Domain logic is modularized across:
 *   - PsdzWorkerContract
 *   - PsdzPathXmlUtils
 *   - PsdzSessionManager
 *   - PsdzCafdInspector
 *   - PsdzNcdPatcher
 *   - PsdzNcdDiffService
 *   - PsdzFaService
 *   - PsdzSvtTalKisService
 *   - PsdzKisService
 *   - PsdzLiveVehicleService
 *   - PsdzSecurityService
 */
public final class EsysPsdzWorker {
    private static PrintStream PROTO_OUT;

    public static void main(String[] args) throws Exception {
        // JDK 17/21 enforces default XPath operator limit of 100 (JAXP0801002), which breaks
        // BMW CAF XSLT rules during PSdZ generateNoVehicleNCD / generateNCD.
        System.setProperty("jdk.xml.xpathExprOpLimit", "0");
        System.setProperty("jdk.xml.xpathExprGrpLimit", "0");
        System.setProperty("jdk.xml.xpathTotalOpLimit", "0");

        PROTO_OUT = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        System.setOut(System.err);

        String psdzRoot = null;
        String dealerId = null;
        String plantId = null;
        String testerSerial = null;
        String testerUsageCode = null;
        String programmingUseCase = null;
        boolean serverMode = false;
        String cmd = null;
        List<String> cmdArgs = new ArrayList<>();

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if ("--psdz-root".equals(arg) || "--dealer-id".equals(arg) || "--plant-id".equals(arg)
                || "--tester-serial".equals(arg) || "--tester-usage-code".equals(arg) || "--programming-use-case".equals(arg)
                || "--write-root".equals(arg) || "--exports-dir".equals(arg) || "--backups-dir".equals(arg)) {
                if (i + 1 >= args.length) {
                    throw new IllegalArgumentException("Missing value for CLI flag: " + arg);
                }
                String val = args[++i];
                if ("--psdz-root".equals(arg)) psdzRoot = val;
                else if ("--dealer-id".equals(arg)) dealerId = val;
                else if ("--plant-id".equals(arg)) plantId = val;
                else if ("--tester-serial".equals(arg)) testerSerial = val;
                else if ("--tester-usage-code".equals(arg)) testerUsageCode = val;
                else if ("--programming-use-case".equals(arg)) programmingUseCase = val;
                else PsdzPathXmlUtils.addWriteRoot(PsdzPathXmlUtils.ALLOWED_WRITE_ROOTS, val);
            } else if ("--stdio".equals(arg)) {
                serverMode = true;
            } else if (cmd == null) {
                cmd = arg;
            } else {
                cmdArgs.add(arg);
            }
        }

        int exitCode = 0;
        try {
            final String[] id = {psdzRoot, dealerId, plantId, testerSerial, testerUsageCode, programmingUseCase};
            PsdzStart startPsdz = () -> PsdzSessionManager.initPsdz(id[0], id[1], id[2], id[3], id[4], id[5]);
            if (serverMode) {
                runStdioLoop(startPsdz);
            } else {
                startPsdz.run();
                if (cmd == null) {
                    cmd = "info";
                }
                Map<String, Object> resp = dispatchCli(cmd, cmdArgs);
                PROTO_OUT.println(PsdzPathXmlUtils.GSON.toJson(resp));
            }
        } catch (Throwable fatal) {
            exitCode = 1;
            fatal.printStackTrace(System.err);
            if (!serverMode) {
                try {
                    Map<String, Object> errResp = new LinkedHashMap<>();
                    errResp.put("ok", false);
                    errResp.put("error", fatal.getClass().getSimpleName() + ": " + fatal.getMessage());
                    PROTO_OUT.println(PsdzPathXmlUtils.GSON.toJson(errResp));
                } catch (Throwable ignored) {
                }
            }
        } finally {
            PsdzSessionManager.shutdownPsdz();
            try {
                PROTO_OUT.flush();
            } catch (Throwable ignored) {
            }
        }
        System.exit(exitCode);
    }

    private static String extractReqIdFallback(String rawLine) {
        if (rawLine == null || rawLine.isEmpty()) return null;
        java.util.regex.Matcher m = java.util.regex.Pattern
            .compile("\"_req_id\"\\s*:\\s*\"([^\"]{1,128})\"")
            .matcher(rawLine);
        String last = null;
        while (m.find()) {
            last = m.group(1);
        }
        return last;
    }

    private interface PsdzStart {
        void run() throws Exception;
    }

    /** PSdZ starts with the first command that needs it: `hello` and refused requests must have no side effects. */
    private static void runStdioLoop(PsdzStart startPsdz) throws Exception {
        BufferedReader br = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        boolean psdzStarted = false;
        String line;
        while ((line = br.readLine()) != null) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            Map<String, Object> resp = new LinkedHashMap<>();
            String reqId = extractReqIdFallback(trimmed);
            try {
                JsonObject obj = null;
                String badRequest = null;
                try {
                    obj = PsdzPathXmlUtils.parseJsonCompat(trimmed).getAsJsonObject();
                } catch (RuntimeException ex) {
                    badRequest = ex.getClass().getSimpleName() + ": " + ex.getMessage();
                }
                String cmd = "";
                if (obj != null) {
                    String parsedReqId = PsdzWorkerContract.asString(obj.get("_req_id"));
                    reqId = (parsedReqId != null && !parsedReqId.isBlank()) ? parsedReqId : null;
                    cmd = PsdzWorkerContract.asString(obj.get("cmd"));
                }
                if ("quit".equals(cmd) || "exit".equals(cmd)) {
                    resp.put("ok", true);
                    resp.put("bye", true);
                    if (reqId != null) resp.put("_req_id", reqId);
                    PROTO_OUT.println(PsdzPathXmlUtils.GSON.toJson(resp));
                    break;
                }
                Map<String, Object> refusal = obj == null
                    ? PsdzWorkerContract.refusal("ERR_WORKER_REQUEST_INVALID", "Invalid JSON request: " + badRequest)
                    : PsdzWorkerContract.refuse(obj);
                if (refusal != null) {
                    resp = refusal;
                } else if ("hello".equals(cmd)) {
                    resp = PsdzWorkerContract.hello();
                } else {
                    Throwable startError = null;
                    if (!psdzStarted) {
                        try {
                            startPsdz.run();
                            psdzStarted = true;
                        } catch (Exception | LinkageError ex) {
                            startError = ex;
                            ex.printStackTrace(System.err);
                        }
                    }
                    resp = startError == null
                        ? dispatchJson(cmd, obj)
                        : PsdzWorkerContract.refusal("ERR_PSDZ_INIT_FAILED",
                            "PSdZ did not start: " + startError.getClass().getSimpleName() + ": " + startError.getMessage());
                    PsdzWorkerContract.stamp(resp, obj);
                }
                if (reqId != null && !resp.containsKey("_req_id")) {
                    resp.put("_req_id", reqId);
                }
            } catch (LinkageError | AssertionError linkErr) {
                resp = new LinkedHashMap<>();
                resp.put("ok", false);
                resp.put("error", linkErr.getClass().getSimpleName() + ": " + linkErr.getMessage());
                if (reqId != null) {
                    resp.put("_req_id", reqId);
                }
            } catch (Error err) {
                try {
                    Map<String, Object> fatalErr = new LinkedHashMap<>();
                    fatalErr.put("ok", false);
                    fatalErr.put("error", err.getClass().getSimpleName() + ": " + err.getMessage());
                    if (reqId != null) {
                        fatalErr.put("_req_id", reqId);
                    }
                    PROTO_OUT.println(PsdzPathXmlUtils.GSON.toJson(fatalErr));
                    PROTO_OUT.flush();
                } catch (Throwable ignored) {
                }
                Runtime.getRuntime().halt(1);
            } catch (Throwable t) {
                resp = new LinkedHashMap<>();
                resp.put("ok", false);
                resp.put("error", t.getClass().getSimpleName() + ": " + t.getMessage());
                if (reqId != null) {
                    resp.put("_req_id", reqId);
                }
            }
            try {
                PROTO_OUT.println(PsdzPathXmlUtils.GSON.toJson(resp));
                PROTO_OUT.flush();
            } catch (Throwable serErr) {
                Map<String, Object> fallbackErr = new LinkedHashMap<>();
                fallbackErr.put("ok", false);
                fallbackErr.put("error", "JSON serialization failed: " + serErr.getClass().getSimpleName() + ": " + serErr.getMessage());
                if (reqId != null) {
                    fallbackErr.put("_req_id", reqId);
                }
                PROTO_OUT.println(PsdzPathXmlUtils.GSON.toJson(fallbackErr));
                PROTO_OUT.flush();
            }
            if (PROTO_OUT.checkError()) {
                break;
            }
        }
        try {
            PROTO_OUT.flush();
        } catch (Throwable ignored) {
        }
    }

    private static Map<String, Object> dispatchCli(String cmd, List<String> args) throws Exception {
        JsonObject obj = new JsonObject();
        obj.addProperty("cmd", cmd);
        switch (cmd) {
            case "info":
            case "list_targets":
            case "live_discover_vehicles":
                break;
            case "decrypt_caf":
            case "inspect_caf":
                if (args.isEmpty()) {
                    throw new IllegalArgumentException("usage: " + cmd + " <caf_file_or_sgbmid> [--did 3000] [--xml]");
                }
                obj.addProperty("target", args.get(0));
                obj.addProperty("include_xml", args.contains("--xml") || "decrypt_caf".equals(cmd));
                for (int i = 1; i < args.size(); i++) {
                    if ("--did".equals(args.get(i)) && i + 1 < args.size()) {
                        obj.addProperty("did_filter", args.get(++i));
                    }
                }
                break;
            case "decode_blocks":
                if (args.size() < 2) {
                    throw new IllegalArgumentException("usage: decode_blocks <caf_file_or_sgbmid> <did_hex:data_hex,...>");
                }
                obj.addProperty("target", args.get(0));
                obj.addProperty("blocks_spec", args.get(1));
                break;
            case "generate_ncd":
                if (args.size() < 2) {
                    throw new IllegalArgumentException("usage: generate_ncd <fa_xml_file> <caf_sgbmid_or_filename> [out_ncd_file]");
                }
                obj.addProperty("fa_file", args.get(0));
                obj.addProperty("caf", args.get(1));
                if (args.size() >= 3) obj.addProperty("out_ncd_file", args.get(2));
                break;
            case "fwl_to_ncd":
                if (args.isEmpty()) {
                    throw new IllegalArgumentException("usage: fwl_to_ncd <fwl_file> [fa_file] [out_ncd_file]");
                }
                obj.addProperty("fwl_file", args.get(0));
                if (args.size() >= 2) obj.addProperty("fa_file", args.get(1));
                if (args.size() >= 3) obj.addProperty("out_ncd_file", args.get(2));
                break;
            case "ncd_to_fdl":
                if (args.size() < 2) {
                    throw new IllegalArgumentException("usage: ncd_to_fdl <caf_sgbmid_or_filename> <did_hex:data_hex,...>");
                }
                obj.addProperty("caf", args.get(0));
                obj.addProperty("blocks_spec", args.get(1));
                break;
            case "detect_caf_for_swe":
                if (args.size() < 2) {
                    throw new IllegalArgumentException("usage: detect_caf_for_swe <swe_sgbmid> <ecu_hex_addr> [istep] [btld_sgbmid]");
                }
                obj.addProperty("swe", args.get(0));
                obj.addProperty("ecu_addr", args.get(1));
                if (args.size() >= 3) obj.addProperty("istep", args.get(2));
                if (args.size() >= 4) obj.addProperty("btld", args.get(3));
                break;
            case "verify_ncd":
                if (args.size() < 3) {
                    throw new IllegalArgumentException("usage: verify_ncd <fa_xml_file> <caf_sgbmid> <did_hex:data_hex,...>");
                }
                obj.addProperty("fa_file", args.get(0));
                obj.addProperty("caf", args.get(1));
                obj.addProperty("blocks_spec", args.get(2));
                break;
            case "sign_ncd":
                if (args.size() < 3) {
                    throw new IllegalArgumentException("usage: sign_ncd <caf_sgbmid> <did_hex:data_hex,...> <btld_sgbmid> [out_ncd_file]");
                }
                obj.addProperty("caf", args.get(0));
                obj.addProperty("blocks_spec", args.get(1));
                obj.addProperty("btld", args.get(2));
                if (args.size() >= 4) obj.addProperty("out_ncd_file", args.get(3));
                break;
            case "parse_fa_stream":
                if (args.isEmpty()) {
                    throw new IllegalArgumentException("usage: parse_fa_stream <raw_fa_hex> [vin]");
                }
                obj.addProperty("raw_hex", args.get(0));
                if (args.size() >= 2) obj.addProperty("vin", args.get(1));
                break;
            case "decode_fa_fp":
                if (args.isEmpty()) {
                    throw new IllegalArgumentException("usage: decode_fa_fp <fa_file> [fa_file_b]");
                }
                obj.addProperty("fa_file", args.get(0));
                if (args.size() >= 2) obj.addProperty("fa_file_b", args.get(1));
                break;
            case "diff_fa_coding":
                if (args.size() < 2) {
                    throw new IllegalArgumentException("usage: diff_fa_coding <fa_file_a> <caf> [fa_file_b]");
                }
                obj.addProperty("fa_file_a", args.get(0));
                obj.addProperty("caf", args.get(1));
                if (args.size() >= 3) obj.addProperty("fa_file_b", args.get(2));
                break;
            case "diff_ncd":
                if (args.size() < 3) {
                    throw new IllegalArgumentException("usage: diff_ncd <caf> <ncd_file_a> <ncd_file_b>");
                }
                obj.addProperty("caf", args.get(0));
                obj.addProperty("ncd_file_a", args.get(1));
                obj.addProperty("ncd_file_b", args.get(2));
                break;
            case "calculate_svt_tal":
                if (args.isEmpty()) {
                    throw new IllegalArgumentException("usage: calculate_svt_tal <fa_file> [svt_ist_file] [istep_shipment] [istep_target]");
                }
                obj.addProperty("fa_file", args.get(0));
                if (args.size() >= 2) obj.addProperty("svt_ist_file", args.get(1));
                if (args.size() >= 3) obj.addProperty("istep_shipment", args.get(2));
                if (args.size() >= 4) obj.addProperty("istep_target", args.get(3));
                break;
            case "inspect_tal":
                if (args.isEmpty()) {
                    throw new IllegalArgumentException("usage: inspect_tal <tal_file>");
                }
                obj.addProperty("tal_file", args.get(0));
                break;
            case "diff_svt":
                if (args.size() < 2) {
                    throw new IllegalArgumentException("usage: diff_svt <svt_file_a> <svt_file_b>");
                }
                obj.addProperty("svt_file_a", args.get(0));
                obj.addProperty("svt_file_b", args.get(1));
                break;
            case "kis_lookup":
                if (args.isEmpty()) {
                    throw new IllegalArgumentException("usage: kis_lookup <action> [series_or_istep]");
                }
                obj.addProperty("action", args.get(0));
                if (args.size() >= 2) {
                    if ("istep_swes".equals(args.get(0))) {
                        obj.addProperty("istep", args.get(1));
                    } else {
                        obj.addProperty("series", args.get(1));
                    }
                }
                break;
            case "live_read_vcm":
                if (args.isEmpty()) {
                    throw new IllegalArgumentException("usage: live_read_vcm <gateway_ip_or_uri> [project] [vehicle_info]");
                }
                obj.addProperty("gateway_uri", args.get(0));
                if (args.size() >= 2) obj.addProperty("project", args.get(1));
                if (args.size() >= 3) obj.addProperty("vehicle_info", args.get(2));
                break;
            case "live_read_ncds":
                if (args.size() < 2) {
                    throw new IllegalArgumentException("usage: live_read_ncds <gateway_ip_or_uri> <out_dir> [project] [vehicle_info]");
                }
                obj.addProperty("gateway_uri", args.get(0));
                obj.addProperty("out_dir", args.get(1));
                if (args.size() >= 3) obj.addProperty("project", args.get(2));
                if (args.size() >= 4) obj.addProperty("vehicle_info", args.get(3));
                break;
            case "live_ecu_health":
                if (args.isEmpty()) {
                    throw new IllegalArgumentException("usage: live_ecu_health <gateway_ip_or_uri> [project] [vehicle_info]");
                }
                obj.addProperty("gateway_uri", args.get(0));
                if (args.size() >= 2) obj.addProperty("project", args.get(1));
                if (args.size() >= 3) obj.addProperty("vehicle_info", args.get(2));
                break;
            case "programming_protection":
                if (args.size() < 2) {
                    throw new IllegalArgumentException("usage: programming_protection <tal_file> <svt_file> [--rsu-test-mode]");
                }
                obj.addProperty("tal_file", args.get(0));
                obj.addProperty("svt_file", args.get(1));
                if (args.contains("--rsu-test-mode")) {
                    obj.addProperty("rsu_test_mode", true);
                }
                break;
            case "find_swe_files":
                if (args.isEmpty()) {
                    throw new IllegalArgumentException("usage: find_swe_files <technical_id_csv> [base_path]");
                }
                JsonArray tids = new JsonArray();
                for (String tok : args.get(0).split(",")) {
                    String t = tok.trim();
                    if (!t.isEmpty()) tids.add(t);
                }
                obj.add("technical_ids", tids);
                if (args.size() >= 2) obj.addProperty("base_path", args.get(1));
                break;
            default:
                throw new IllegalArgumentException("Unknown command: " + cmd);
        }
        return dispatchJson(cmd, obj);
    }

    private static Map<String, Object> dispatchJson(String cmd, JsonObject req) throws Exception {
        Map<String, Object> res;
        switch (cmd) {
            case "info":
                res = PsdzSessionManager.handleInfo();
                break;
            case "list_targets":
                res = PsdzSessionManager.handleListTargets();
                break;
            case "decrypt_caf":
            case "inspect_caf":
                res = PsdzCafdInspector.handleCaf(
                    PsdzPathXmlUtils.reqString(req, "target"),
                    PsdzPathXmlUtils.optBool(req, "include_xml", "decrypt_caf".equals(cmd)),
                    PsdzPathXmlUtils.optString(req, "did_filter")
                );
                break;
            case "decode_blocks":
                res = PsdzCafdInspector.handleDecodeBlocks(req);
                break;
            case "generate_ncd":
                res = PsdzNcdPatcher.handleGenerateNcd(req);
                break;
            case "fwl_to_ncd":
                res = PsdzNcdPatcher.handleFwlToNcd(req);
                break;
            case "ncd_to_fdl":
                res = PsdzNcdPatcher.handleNcdToFdl(req);
                break;
            case "detect_caf_for_swe":
                res = PsdzCafdInspector.handleDetectCafForSwe(
                    PsdzPathXmlUtils.reqString(req, "swe"),
                    PsdzPathXmlUtils.optString(req, "ecu_addr"),
                    PsdzPathXmlUtils.optString(req, "istep"),
                    PsdzPathXmlUtils.optString(req, "btld")
                );
                break;
            case "verify_ncd":
                res = PsdzCafdInspector.handleVerifyNcd(req);
                break;
            case "calculate_svt_tal":
                res = PsdzSvtTalKisService.handleCalculateSvtTal(req);
                break;
            case "sign_ncd":
                res = PsdzNcdPatcher.handleSignNcd(req);
                break;
            case "patch_ncd":
                res = PsdzNcdPatcher.handlePatchNcd(req);
                break;
            case "patch_fdl":
                res = PsdzNcdPatcher.handlePatchFdl(req);
                break;
            case "diff_ncd":
                res = PsdzNcdDiffService.handleDiffNcd(req);
                break;
            case "odx_inspect":
                res = PsdzSvtTalKisService.handleOdxInspect(req);
                break;
            case "idr_tal":
                res = PsdzLiveVehicleService.handleIdrTal(req);
                break;
            case "live_kds_check":
                res = PsdzSecurityService.handleLiveKdsCheck(req);
                break;
            case "live_programming_token_request":
                res = PsdzSecurityService.handleLiveProgrammingTokenRequest(req);
                break;
            case "parse_fa_stream":
                res = PsdzFaService.handleParseFaStream(
                    PsdzPathXmlUtils.reqString(req, "raw_hex"),
                    PsdzPathXmlUtils.optString(req, "vin")
                );
                break;
            case "decode_fa_fp":
                res = PsdzFaService.handleDecodeFaFp(req);
                break;
            case "diff_fa_coding":
                res = PsdzFaService.handleDiffFaCoding(req);
                break;
            case "inspect_tal":
                res = PsdzSvtTalKisService.handleInspectTal(req);
                break;
            case "diff_svt":
                res = PsdzSvtTalKisService.handleDiffSvt(req);
                break;
            case "kis_lookup":
                res = PsdzKisService.handleKisLookup(req);
                break;
            case "live_discover_vehicles":
                res = PsdzLiveVehicleService.handleLiveDiscoverVehicles(req);
                break;
            case "live_read_vcm":
                res = PsdzLiveVehicleService.handleLiveReadVcm(req);
                break;
            case "live_read_ncds":
                res = PsdzLiveVehicleService.handleLiveReadNcds(req);
                break;
            case "live_ecu_health":
                res = PsdzLiveVehicleService.handleLiveEcuHealth(req);
                break;
            case "live_secure_diagnostics":
                res = PsdzSecurityService.handleLiveSecureDiagnostics(req);
                break;
            case "programming_protection":
                res = PsdzSecurityService.handleProgrammingProtection(req);
                break;
            case "find_swe_files":
                res = PsdzSecurityService.handleFindSweFiles(req);
                break;
            default:
                throw new IllegalArgumentException("Unsupported command: " + cmd);
        }
        String reqId = PsdzPathXmlUtils.optString(req, "_req_id");
        if (reqId != null && !res.containsKey("_req_id")) {
            res.put("_req_id", reqId);
        }
        return res;
    }

    private static BigInteger parseMaskHexStrict(String maskStr) {
        return PsdzNcdDiffService.parseMaskHexStrict(maskStr);
    }

    private static boolean isPlaceholderZeroCps(int[] cps) {
        return PsdzNcdPatcher.isPlaceholderZeroCps(cps);
    }

    private static boolean cpsMatchesVin(int[] cps, String rawVin, boolean isAdvanced) {
        return PsdzNcdPatcher.cpsMatchesVin(cps, rawVin, isAdvanced);
    }
}
