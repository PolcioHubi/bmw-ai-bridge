package e2e

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/playwright-community/playwright-go"
)

// The AI-Priority-Yield banner is the one surface the localization suite could not reach.
//
// Every code path that writes it needs real bus state -- an engaged shield, a latched bus, or two
// ENET vehicles answering discovery. tests/e2e drives the UI server against a throwaway data dir
// with no vehicle, so /api/live/sample never returns a 409. The suite was 100% green while four
// server payloads and one client write rendered Polish to an EN operator (#9).
//
// The server-arm test drives a genuine 409 by booting the server with a real in-flight MCP call
// (--seed-ai-active); only the pre-flight test fakes its input, since that writer reads /api/state
// and never issues a request at all.
//
// Both pin /api/state's shield explicitly rather than relying on whatever the host happens to
// report: the real verdict depends on the processes running on the build machine (a bare container
// reports EXTERNAL_BMW_TOOL often enough), and which of the two writers fires is decided entirely by
// that field. Leaving it to the environment makes the test assert a different code path from run to
// run -- the first draft of the server-arm test did exactly that.

const (
	plYieldReason = "Magistrala zablokowana (stan UNKNOWN lub uszkodzony plik stanu szyny) — odczyt live zablokowany do czasu weryfikacji."
	enYieldReason = "Bus latched (UNKNOWN state or corrupt bus state file) — live read blocked until verified."
)

// blockedShield is the verdict check_ai_priority_shield returns when it refuses polling.
func blockedShield() map[string]any {
	return map[string]any{
		"live_polling_allowed": false,
		"shield_state":         "UNRESOLVED_LATCH",
		"reason_pl":            plYieldReason,
		"reason_en":            enYieldReason,
		"cooldown_remaining_s": 0.0,
	}
}

// clearShield lets the pre-flight check fall through so a request actually reaches the server.
func clearShield() map[string]any {
	return map[string]any{
		"live_polling_allowed": true,
		"shield_state":         "CLEAR",
		"reason_pl":            "Magistrala wolna — odczyt Live Gauges (Read-Only) dozwolony.",
		"reason_en":            "Bus free — Live Gauges read (Read-Only) permitted.",
		"cooldown_remaining_s": 0.0,
	}
}

// routeStateWithShield serves the server's real /api/state with one field swapped, so the payload
// stays valid in every other respect and a failure means the language is wrong, not that a key is
// missing. Must be installed before the page loads. Returns the shield it replaced, which is the
// server's genuine verdict -- the server-arm test asserts against that rather than guessing which
// branch fired, since the verdict depends on what else is running on the build machine.
func routeStateWithShield(t *testing.T, b *browser, srv *uiServer, shield map[string]any) map[string]any {
	t.Helper()
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(srv.baseURL + "/api/state")
	if err != nil {
		t.Fatalf("GET /api/state: %v", err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read /api/state: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/state returned HTTP %d: %s", resp.StatusCode, string(raw))
	}
	var state map[string]any
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatalf("decode /api/state (%d bytes): %v", len(raw), err)
	}
	real, ok := state["shield"].(map[string]any)
	if !ok {
		t.Fatalf("/api/state has no `shield` object; this test targets the wrong payload")
	}
	state["shield"] = shield
	patched, err := json.Marshal(state)
	if err != nil {
		t.Fatalf("marshal patched state: %v", err)
	}
	if err := b.page.Route("**/api/state*", func(route playwright.Route) {
		_ = route.Fulfill(playwright.RouteFulfillOptions{
			Status:      playwright.Int(200),
			ContentType: playwright.String("application/json"),
			Body:        string(patched),
		})
	}); err != nil {
		t.Fatalf("route /api/state: %v", err)
	}
	// Pin /api/events/stream too: boot() connects SSE after 1200ms and an unpinned SSE heartbeat
	// would overwrite state.latest.shield with the real server verdict on slow runners.
	// retry: 60000 prevents EventSource from reconnecting and flapping #yield-banner mid-assertion.
	sseBody := "retry: 60000\nevent: state\ndata: " + string(patched) + "\n\n"
	if err := b.page.Route("**/api/events/stream*", func(route playwright.Route) {
		_ = route.Fulfill(playwright.RouteFulfillOptions{
			Status:      playwright.Int(200),
			ContentType: playwright.String("text/event-stream"),
			Body:        sseBody,
		})
	}); err != nil {
		t.Fatalf("route /api/events/stream: %v", err)
	}
	return real
}

func (b *browser) yieldBannerText(t *testing.T, desc string) string {
	t.Helper()
	b.waitFor(t, "the yield banner to become visible",
		`() => { const el = document.querySelector('#yield-banner');
		         return !!el && !el.classList.contains('hidden'); }`, 20*time.Second)
	got := b.evalString(t, `() => document.querySelector('#yield-banner-text').textContent.trim()`)
	assertNoPolish(t, desc, []string{got})
	if !strings.Contains(got, "Bus latched") {
		t.Errorf("%s did not render the English arm.\n got: %q\nwant containing: %q",
			desc, got, "Bus latched")
	}
	return got
}

// TestYieldBannerRendersEnglishOnServerYield covers the server-arm path end to end: the UI server
// is booted with a real in-flight MCP call (--seed-ai-active), so /api/live/sample returns a genuine
// 409 ERR_AI_PRIORITY_YIELD produced by check_ai_priority_shield -- not a fixture.
//
// That distinction is the whole point. An intercepted 409 carrying a hand-written error_en passes
// against the pre-fix code, because the pre-fix client already rendered error_en correctly whenever
// one was present; what was missing was ui/routes_live.py *emitting* it. Only the real response proves it.
//
// /api/state is still pinned CLEAR, because the pre-flight short-circuit would otherwise fire on the
// same blocked shield and this test would silently become a second copy of the pre-flight test. The
// combination is a real race the cockpit hits: the shield engages between a state poll and a sample.
func TestYieldBannerRendersEnglishOnServerYield(t *testing.T) {
	srv := startUI(t, "pl", false, "--seed-ai-active")
	b := newBrowser(t)
	realShield := routeStateWithShield(t, b, srv, clearShield())
	if allowed, _ := realShield["live_polling_allowed"].(bool); allowed {
		t.Fatalf("--seed-ai-active left the shield permissive (%v), so /api/live/sample will not "+
			"return a 409 and this test would prove nothing", realShield["shield_state"])
	}
	wantEn, _ := realShield["reason_en"].(string)
	if wantEn == "" {
		t.Fatalf("server shield %v carries no reason_en", realShield["shield_state"])
	}
	// The 409 is the server's real verdict; Chromium logs every failed response to the console.
	b.allowPageError("status of 409")

	var server409 atomic.Bool
	b.page.On("response", func(resp playwright.Response) {
		if strings.Contains(resp.URL(), "/api/live/sample") && resp.Status() == http.StatusConflict {
			server409.Store(true)
		}
	})

	b.openPL(t, srv)
	b.selectLang(t, "en")
	b.gotoView(t, "telemetry")
	b.click(t, "#btn-gauge-start")

	b.waitFor(t, "the yield banner to become visible",
		`() => { const el = document.querySelector('#yield-banner');
		         return !!el && !el.classList.contains('hidden'); }`, 20*time.Second)
	if !server409.Load() {
		t.Error("expected a real HTTP 409 from POST /api/live/sample; the pre-flight short-circuit fired instead")
	}
	got := b.evalString(t, `() => document.querySelector('#yield-banner-text').textContent.trim()`)
	assertNoPolish(t, "#yield-banner-text (real server 409)", []string{got})

	// Matching the server's own reason_en confirms the text travelled from the server rather than
	// coming from the client's L() fallback. Which branch produced it does not matter; that it is the
	// English arm of whatever the server decided is exactly the contract #9 broke.
	if !strings.Contains(got, wantEn) {
		t.Errorf("banner did not render the server's error_en (shield %v).\n got: %q\nwant containing: %q",
			realShield["shield_state"], got, wantEn)
	}
	b.assertNoPageErrors(t)
}

// TestYieldBannerRendersEnglishOnPreflightShield covers the *other* writer: the pre-flight check in
// pollLiveSample(), which short-circuits on the shield already present in /api/state and never
// issues a request. That line assigned `state.latest.shield.reason_pl` with no language check at
// all, so it rendered Polish even once the server's own arms were both populated. It is also the
// path an operator hits most often, since it fires before any request goes out.
func TestYieldBannerRendersEnglishOnPreflightShield(t *testing.T) {
	srv := startUI(t, "pl", false)
	b := newBrowser(t)
	routeStateWithShield(t, b, srv, blockedShield())

	// Fail loudly rather than pass quietly if the pre-flight is bypassed and a request escapes.
	var escaped atomic.Bool
	if err := b.page.Route("**/api/live/sample", func(route playwright.Route) {
		escaped.Store(true)
		_ = route.Abort()
	}); err != nil {
		t.Fatalf("route /api/live/sample: %v", err)
	}

	b.openPL(t, srv)
	b.selectLang(t, "en")
	b.gotoView(t, "telemetry")
	b.click(t, "#btn-gauge-start")

	b.yieldBannerText(t, "#yield-banner-text (pre-flight shield)")
	if escaped.Load() {
		t.Error("a /api/live/sample request escaped despite a blocked shield; the pre-flight " +
			"short-circuit did not fire, so this test exercised the server-yield writer instead")
	}
	b.assertNoPageErrors(t)
}
