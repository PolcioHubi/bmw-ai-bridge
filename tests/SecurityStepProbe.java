import com.bmw.psdz.api.Connection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Runs PsdzSecurityService.runSecurityStep against fake PSdZ services that fail the way the real one does. */
public class SecurityStepProbe {
    public static class Working { public void unlockGateway(Connection c) { } }
    public static class OldEsys { }
    public static class Failing {
        final RuntimeException error;
        Failing(RuntimeException error) { this.error = error; }
        public void unlockGateway(Connection c) { throw error; }
    }

    static Map<String, Object> run(Object service, String... earlier) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (earlier.length > 0) out.put("completed_steps", List.of((Object[]) earlier));
        Map<String, String> errors = new LinkedHashMap<>();
        boolean ok = PsdzSecurityService.runSecurityStep(
            service, "unlockGateway", null, "unlock_gateway", "secure_diagnostics_unlock", "Gateway unlock", out, errors);
        assert ok == errors.isEmpty() : errors;
        out.put("_ok", ok);
        out.put("_error", errors.get("secure_diagnostics_unlock"));
        return out;
    }

    static void assertNotSent(Map<String, Object> out) {
        assert Boolean.FALSE.equals(out.get("_ok")) && !out.containsKey("unresolved") && !out.containsKey("execution_state") : out;
    }

    static void assertUnknown(Map<String, Object> out) {
        assert Boolean.FALSE.equals(out.get("_ok")) && Boolean.TRUE.equals(out.get("unresolved")) : out;
        assert "UNKNOWN".equals(out.get("execution_state")) && "unlock_gateway".equals(out.get("unresolved_step")) : out;
    }

    public static void main(String[] args) {
        String certificate = "Authentication Service 0x29 certificate cannot be retireved. Secure diagnostics callback handler must not be null.";
        String challenge = "Authentication Service 0x29 challenge cannot be signed. Secure diagnostics callback handler must not be null.";
        assertNotSent(run(new OldEsys()));
        assertNotSent(run(new Failing(new IllegalStateException(certificate))));
        assertUnknown(run(new Failing(new IllegalStateException(challenge))));
        assertUnknown(run(new Failing(new RuntimeException("SEND_AUTH_SERV_CERT_FAILED"))));
        assertUnknown(run(new Failing(new NullPointerException())));
        Map<String, Object> done = run(new Working(), "auth_service29");
        assert Boolean.TRUE.equals(done.get("_ok")) && !done.containsKey("unresolved") : done;
        assert List.of("auth_service29", "unlock_gateway").equals(done.get("completed_steps")) : done;
        Map<String, Object> half = run(new Failing(new RuntimeException("SEND_POO_FAILED")), "auth_service29");
        assertUnknown(half);
        assert List.of("auth_service29").equals(half.get("completed_steps")) : half;
    }
}
