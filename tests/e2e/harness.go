// Package e2e drives the Zero-Write Cockpit UI in a real browser via playwright-go.
//
// It exists because the localization defects tracked in issues #3 through #7 were all invisible to
// the Python suite: the bugs live in index.html, ui_static/js/*.js and in how they consume the
// server's narration payload, and none of that is executed in a real DOM by the core Python suites
// (tests/test_mcp_and_core.py, tests/test_invariants_*.py, etc.). Those suites also import winreg
// at module scope (doctor.py), so they cannot run anywhere but Windows — this suite only needs the
// platform-neutral bmw_ai_bridge.ui package (ui/server.py, re-exported via ui_server.py), so it
// runs on Linux and macOS.
package e2e

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/playwright-community/playwright-go"
)

// polishChars matches any Polish-specific letter. Any match inside rendered text while the cockpit
// is in EN mode is a localization defect by definition: no English string in this product contains
// one, and the two product nouns that might (none do today) would be caught by review, not by this.
var polishChars = regexp.MustCompile(`[ąćęłńóśźżĄĆĘŁŃÓŚŹŻ]`)

// polishWordsNoDiacritics catches the Polish strings a diacritic scan misses. Issue #5 documented
// several (`Brak pliku SVT`, `Aktywny`, `Backup`-adjacent badges, `Tak`/`Nie`, table headers), and a
// diacritic-only assertion would have passed while they were still on screen.
var polishWordsNoDiacritics = regexp.MustCompile(
	`\b(Brak|Wyniki|Szukaj|Zamknij|Aktywny|Aktywna|Aktywne|Nieaktywny|Dozwolony|Zablokowany|` +
		`Kod|Kody|Nazwa|Opis|Status|Stan|Czas|Zdarzenie|Faza|Parametr|Wartosc|Adres|Sterownik|` +
		`Komentarz|Grupa|Przed|Przyklady|Czuwanie|Sprawdzanie|Filtruj|Odswiez|Wolna|Zajeta|Tak|Nie)\b`,
)

// englishSentinels are EN-only strings whose presence proves the PL arm did not render. Used for the
// EN -> PL switch-back assertion, which is the direction issue #6 showed is equally broken and which
// a one-way test would miss entirely.
// Each must be absent from the Polish copy. Deliberately avoids "Safety" (a substring of the Polish
// copy's "SafetyGate" / "Limity SafetyGate") and "Read-Only" (verbatim in the Polish preset label
// "Zestawy szybkich wskaznikow (Read-Only)"), both of which produced false failures.
var englishSentinels = []string{
	"Overview", "Telemetry", "Results", "Document preview", "No SVT file",
	"Backups & exports", "AI Diagnostic Workbench", "ECU Topology Matrix",
	"Fault descriptions", "Control unit", "Bus free", "Observer",
}

// uiServer is a running cockpit instance plus the browser context pointed at it.
type uiServer struct {
	cmd     *exec.Cmd
	baseURL string
	logMu   sync.Mutex
	logBuf  strings.Builder
}

// freePort asks the kernel for an unused loopback port. The UI server refuses non-loopback binds, so
// a fixed port would make parallel runs (and CI reruns after a crash) flaky.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	// tests/e2e -> repo root
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func pythonBin(t *testing.T) string {
	t.Helper()
	if env := os.Getenv("BMW_UI_E2E_PYTHON"); env != "" {
		return env
	}
	root := repoRoot(t)
	for _, cand := range []string{
		filepath.Join(root, ".venv", "bin", "python"),
		filepath.Join(root, ".venv", "Scripts", "python.exe"),
	} {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	if runtime.GOOS == "windows" {
		return "python"
	}
	return "python3"
}

// startUI boots the production UI server via the Python harness and blocks until it is serving.
// startUI boots the real UI server. extraArgs are passed through to serve_test_ui.py, which is how
// a test asks for a specific server-side precondition (e.g. --seed-ai-active) rather than faking the
// response it wants to see.
func startUI(t *testing.T, uiLanguage string, seedEvents bool, extraArgs ...string) *uiServer {
	t.Helper()
	root := repoRoot(t)
	port := freePort(t)

	args := []string{
		filepath.Join(root, "tests", "e2e", "serve_test_ui.py"),
		"--port", fmt.Sprintf("%d", port),
		"--ui-language", uiLanguage,
	}
	hasDataDir := false
	for _, a := range extraArgs {
		if a == "--data-dir" || strings.HasPrefix(a, "--data-dir=") {
			hasDataDir = true
			break
		}
	}
	if !hasDataDir {
		args = append(args, "--data-dir", t.TempDir())
	}
	if seedEvents {
		args = append(args, "--seed-events")
	}
	args = append(args, extraArgs...)

	cmd := exec.Command(pythonBin(t), args...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "PYTHONUNBUFFERED=1", "PYTHONDONTWRITEBYTECODE=1")
	configureProcessGroup(cmd)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("StderrPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting UI harness: %v", err)
	}

	srv := &uiServer{cmd: cmd}
	var pipeWg sync.WaitGroup
	pipeWg.Add(2)
	drain := func(r io.Reader, tag string) {
		defer pipeWg.Done()
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			srv.logMu.Lock()
			srv.logBuf.WriteString(tag + " " + sc.Text() + "\n")
			srv.logMu.Unlock()
		}
	}

	ready := make(chan string, 1)
	go func() {
		defer pipeWg.Done()
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := sc.Text()
			srv.logMu.Lock()
			srv.logBuf.WriteString("out " + line + "\n")
			srv.logMu.Unlock()
			if strings.HasPrefix(line, "BMW_UI_READY ") {
				select {
				case ready <- strings.TrimSpace(strings.TrimPrefix(line, "BMW_UI_READY ")):
				default:
				}
			}
		}
	}()
	go drain(stderr, "err")

	exited := make(chan error, 1)
	go func() {
		pipeWg.Wait()
		exited <- cmd.Wait()
	}()

	t.Cleanup(func() {
		if cmd.Process != nil {
			if runtime.GOOS == "windows" {
				killProcessGroup(cmd)
			} else {
				terminateProcessGroup(cmd)
			}
			select {
			case <-exited:
			case <-time.After(5 * time.Second):
				killProcessGroup(cmd)
				select {
				case <-exited:
				case <-time.After(5 * time.Second):
				}
			}
		}
		if t.Failed() {
			srv.logMu.Lock()
			t.Logf("UI harness output:\n%s", srv.logBuf.String())
			srv.logMu.Unlock()
		}
	})

	select {
	case url := <-ready:
		srv.baseURL = strings.TrimSuffix(url, "/")
		return srv
	case err := <-exited:
		srv.logMu.Lock()
		out := srv.logBuf.String()
		srv.logMu.Unlock()
		t.Fatalf("UI harness exited before reporting ready (%v). Output:\n%s", err, out)
		return nil
	case <-time.After(60 * time.Second):
		srv.logMu.Lock()
		out := srv.logBuf.String()
		srv.logMu.Unlock()
		t.Fatalf("UI harness never reported ready within 60s. Output:\n%s", out)
		return nil
	}
}

// waitFor polls a JS predicate from Go until it returns true.
//
// Playwright's own page.WaitForFunction cannot be used against this app: the UI server sends
// `Content-Security-Policy: default-src 'self'` with no 'unsafe-eval', and WaitForFunction's polling
// path evaluates a string as JavaScript, which the page then refuses. page.Evaluate is delivered
// through the Playwright binding rather than eval, so it works — hence a Go-side loop.
func (b *browser) waitFor(t *testing.T, desc, predicate string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		raw, err := b.page.Evaluate(predicate)
		if err != nil {
			lastErr = err
		} else if ok, _ := raw.(bool); ok {
			return
		}
		b.page.WaitForTimeout(100)
	}
	if lastErr != nil {
		t.Fatalf("timed out after %s waiting for %s (last evaluate error: %v)", timeout, desc, lastErr)
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, desc)
}

// browser is a per-test Playwright browser plus page, with console errors captured.
type browser struct {
	pw          *playwright.Playwright
	br          playwright.Browser
	ctx         playwright.BrowserContext
	page        playwright.Page
	errMu       sync.Mutex
	pageErrs    []string
	allowedErrs []string
}

func newBrowser(t *testing.T, opts ...func(*playwright.BrowserNewContextOptions)) *browser {
	t.Helper()
	pw, err := playwright.Run()
	if err != nil {
		t.Fatalf("playwright.Run (did you run `go run github.com/playwright-community/playwright-go/cmd/playwright@latest install --with-deps chromium`?): %v", err)
	}
	t.Cleanup(func() { _ = pw.Stop() })

	br, err := pw.Chromium.Launch(playwright.BrowserTypeLaunchOptions{
		Headless: playwright.Bool(os.Getenv("BMW_UI_E2E_HEADED") != "1"),
	})
	if err != nil {
		t.Fatalf("Chromium.Launch: %v", err)
	}
	t.Cleanup(func() { _ = br.Close() })

	ctxOpts := playwright.BrowserNewContextOptions{
		Viewport: &playwright.Size{Width: 1600, Height: 1000},
	}
	for _, o := range opts {
		o(&ctxOpts)
	}
	ctx, err := br.NewContext(ctxOpts)
	if err != nil {
		t.Fatalf("NewContext: %v", err)
	}
	t.Cleanup(func() { _ = ctx.Close() })

	page, err := ctx.NewPage()
	if err != nil {
		t.Fatalf("NewPage: %v", err)
	}

	b := &browser{pw: pw, br: br, ctx: ctx, page: page}
	// A JS exception inside applyUiLang() would leave half the DOM translated and every text
	// assertion below could still pass by luck, so surface them explicitly.
	page.On("pageerror", func(err error) {
		b.errMu.Lock()
		b.pageErrs = append(b.pageErrs, err.Error())
		b.errMu.Unlock()
	})
	page.On("console", func(msg playwright.ConsoleMessage) {
		if msg.Type() == "error" {
			b.errMu.Lock()
			b.pageErrs = append(b.pageErrs, "console: "+msg.Text())
			b.errMu.Unlock()
		}
	})

	return b
}

// allowPageError whitelists console entries a test provokes on purpose. Chromium logs every failed
// HTTP response to the console, so a test that deliberately fulfills a 409 would otherwise trip
// assertNoPageErrors on its own fixture. Keep the substrings narrow -- the point of the check is to
// catch a JS exception inside applyUiLang() that would leave half the DOM translated.
func (b *browser) allowPageError(substrs ...string) {
	b.errMu.Lock()
	defer b.errMu.Unlock()
	b.allowedErrs = append(b.allowedErrs, substrs...)
}

func (b *browser) assertNoPageErrors(t *testing.T) {
	t.Helper()
	b.errMu.Lock()
	defer b.errMu.Unlock()
	unexpected := make([]string, 0, len(b.pageErrs))
	for _, e := range b.pageErrs {
		allowed := false
		for _, a := range b.allowedErrs {
			if strings.Contains(e, a) {
				allowed = true
				break
			}
		}
		if !allowed {
			unexpected = append(unexpected, e)
		}
	}
	if len(unexpected) > 0 {
		t.Errorf("page reported %d JS error(s), so any DOM assertion above is unreliable:\n  %s",
			len(unexpected), strings.Join(unexpected, "\n  "))
	}
}

// openPL navigates to the cockpit and forces Polish, for tests whose premise is "start in PL, switch
// to EN". Playwright's default context locale is en-US, so boot-lang.js resolves EN unaided (#7) and
// an unforced baseline would make an EN assertion pass before the switch had happened at all.
func (b *browser) openPL(t *testing.T, srv *uiServer) {
	t.Helper()
	b.open(t, srv, "lang=pl")
	if got := b.evalString(t, `() => document.documentElement.lang`); got != "pl" {
		t.Fatalf("could not establish a Polish baseline: <html lang> = %q", got)
	}
}

// open navigates to the cockpit and waits for boot() to have painted the first state snapshot.
func (b *browser) open(t *testing.T, srv *uiServer, query string) {
	t.Helper()
	url := srv.baseURL + "/"
	if query != "" {
		url += "?" + query
	}
	if _, err := b.page.Goto(url, playwright.PageGotoOptions{
		WaitUntil: playwright.WaitUntilStateNetworkidle,
		Timeout:   playwright.Float(30000),
	}); err != nil {
		t.Fatalf("Goto %s: %v", url, err)
	}
	// boot() awaits /api/state then calls drawAllCharts(); the preset dropdown is the last thing to
	// arrive, so wait on it rather than on a fixed sleep.
	b.waitFor(t, "boot() to populate the telemetry presets",
		`() => document.querySelectorAll('#gauge-preset option').length > 0`, 20*time.Second)
}

func (b *browser) click(t *testing.T, selector string) {
	t.Helper()
	if err := b.page.Locator(selector).Click(playwright.LocatorClickOptions{
		Timeout: playwright.Float(10000),
	}); err != nil {
		t.Fatalf("click %s: %v", selector, err)
	}
}

func (b *browser) selectLang(t *testing.T, lang string) {
	t.Helper()
	b.click(t, "#btn-lang-"+lang)
	b.waitFor(t, fmt.Sprintf("documentElement.lang to become %q", lang),
		fmt.Sprintf(`() => document.documentElement.lang === %q`, lang), 10*time.Second)
	// applyUiLang() kicks off async repaints (the spotlight refetches its document); give them a
	// turn to settle so assertions do not race the repaint they are meant to verify.
	b.page.WaitForTimeout(350)
}

// evalStrings runs a JS expression that must return an array of strings.
func (b *browser) evalStrings(t *testing.T, expr string) []string {
	t.Helper()
	raw, err := b.page.Evaluate(expr)
	if err != nil {
		t.Fatalf("Evaluate(%s): %v", expr, err)
	}
	items, ok := raw.([]any)
	if !ok {
		t.Fatalf("Evaluate(%s) returned %T, want array", expr, raw)
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		if s, ok := it.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func (b *browser) evalString(t *testing.T, expr string) string {
	t.Helper()
	raw, err := b.page.Evaluate(expr)
	if err != nil {
		t.Fatalf("Evaluate(%s): %v", expr, err)
	}
	s, _ := raw.(string)
	return s
}

// allViews are the five primary views plus, for E-Sys, its five sub-tabs. Issue #4 showed four of the
// five views had Polish headings, so every one must be visited.
var allViews = []struct {
	Tab    string
	SubIDs []string
}{
	{Tab: "overview"},
	{Tab: "ista"},
	{Tab: "telemetry"},
	{Tab: "esys", SubIDs: []string{"svt", "cheats", "ocm", "files", "dicts"}},
	{Tab: "safety"},
}

// gotoView activates one view by its rail tab and waits for it to be the active pane. Controls in an
// inactive view are not clickable, so any test touching one (#btn-gauge-start, for instance) must go
// through here first.
func (b *browser) gotoView(t *testing.T, tab string) {
	t.Helper()
	b.click(t, fmt.Sprintf(`.rail-btn[data-tab=%q]`, tab))
	b.waitFor(t, fmt.Sprintf("view %q to become active", tab),
		fmt.Sprintf(`() => !!document.querySelector('#view-%s')?.classList.contains('active')`, tab),
		10*time.Second)
}

// visitEveryView walks all views and sub-tabs, calling fn after each is made visible.
func (b *browser) visitEveryView(t *testing.T, fn func(label string)) {
	t.Helper()
	for _, v := range allViews {
		b.gotoView(t, v.Tab)
		if len(v.SubIDs) == 0 {
			fn(v.Tab)
			continue
		}
		for _, sub := range v.SubIDs {
			b.click(t, fmt.Sprintf(`.subnav-btn[data-sub=%q]`, sub))
			fn(v.Tab + "/" + sub)
		}
	}
}

// visibleTextJS collects the rendered text of every visible element that owns a text node, keeping
// the owning element's id/class so a failure names the offending node instead of dumping the page.
//
// It reads textContent of leaf-ish nodes rather than body.innerText because innerText collapses
// hidden views, and the whole point is to catch Polish in a panel the operator can navigate to.
const visibleTextJS = `() => {
  const out = [];
  const seen = new Set();
  document.querySelectorAll('body *').forEach((el) => {
    if (el.closest('#view-overview, #view-ista, #view-telemetry, #view-esys, #view-safety') &&
        !el.closest('.view.active') && el.closest('.view')) return;
    if (el.closest('.subview') && !el.closest('.subview.active')) return;
    if (el.tagName === 'SCRIPT' || el.tagName === 'STYLE') return;
    const direct = Array.from(el.childNodes)
      .filter((n) => n.nodeType === Node.TEXT_NODE)
      .map((n) => n.textContent.trim())
      .filter(Boolean)
      .join(' ');
    if (!direct) return;
    const key = el.tagName + '|' + (el.id || '') + '|' + direct;
    if (seen.has(key)) return;
    seen.add(key);
    const where = el.tagName.toLowerCase() +
      (el.id ? '#' + el.id : '') +
      (el.className && typeof el.className === 'string' ? '.' + el.className.trim().split(/\s+/).join('.') : '');
    out.push(where + ' :: ' + direct);
  });
  return out;
}`

// localizableAttrsJS collects every title / aria-label / placeholder / alt value in the document.
// Issue #4 part B: these had no translation path at all, which is a WCAG 3.1.2 failure on top of the
// localization bug, and they are invisible to any innerText-based assertion.
const localizableAttrsJS = `() => {
  const out = [];
  for (const attr of ['title', 'aria-label', 'placeholder', 'alt']) {
    document.querySelectorAll('[' + attr + ']').forEach((el) => {
      const v = (el.getAttribute(attr) || '').trim();
      if (!v) return;
      out.push(el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') + '[' + attr + '] :: ' + v);
    });
  }
  return out;
}`

// optionTextJS collects every <option> and <optgroup> label, which no innerText walk reaches.
// Issue #6: the telemetry preset dropdown was permanently Polish for the lifetime of the page.
const optionTextJS = `() => {
  const out = [];
  document.querySelectorAll('optgroup').forEach((og) => out.push('optgroup :: ' + og.label));
  document.querySelectorAll('option').forEach((o) => {
    out.push('option[' + (o.value || '') + '] :: ' + (o.textContent || '').trim());
    if (o.title) out.push('option[' + (o.value || '') + '][title] :: ' + o.title);
  });
  return out;
}`

// assertNoPolish fails with the specific offending strings rather than a bare boolean.
func assertNoPolish(t *testing.T, where string, samples []string) {
	t.Helper()
	var offenders []string
	for _, s := range samples {
		payload := s
		if idx := strings.Index(s, " :: "); idx >= 0 {
			payload = s[idx+4:]
		}
		if polishChars.MatchString(payload) {
			offenders = append(offenders, "diacritic: "+s)
			continue
		}
		if m := polishWordsNoDiacritics.FindString(payload); m != "" {
			offenders = append(offenders, "polish word "+m+": "+s)
		}
	}
	if len(offenders) > 0 {
		if len(offenders) > 25 {
			offenders = append(offenders[:25], fmt.Sprintf("... and %d more", len(offenders)-25))
		}
		t.Errorf("%s: %d Polish string(s) still rendered in EN mode:\n  %s",
			where, len(offenders), strings.Join(offenders, "\n  "))
	}
}

func assertContainsAny(t *testing.T, where string, samples []string, wanted []string) {
	t.Helper()
	joined := strings.Join(samples, "\n")
	for _, w := range wanted {
		if strings.Contains(joined, w) {
			return
		}
	}
	t.Errorf("%s: none of %v present; sampled %d strings", where, wanted, len(samples))
}

func assertContainsNone(t *testing.T, where string, samples []string, forbidden []string) {
	t.Helper()
	joined := strings.Join(samples, "\n")
	var hits []string
	for _, f := range forbidden {
		if strings.Contains(joined, f) {
			hits = append(hits, f)
		}
	}
	if len(hits) > 0 {
		t.Errorf("%s: English string(s) %v still rendered after switching back to PL", where, hits)
	}
}

var _ = context.Background
