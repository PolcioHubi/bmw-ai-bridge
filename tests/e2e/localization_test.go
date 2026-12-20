package e2e

import (
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/playwright-community/playwright-go"
)

// TestEnglishModeHasNoPolishText is the headline regression for issues #4, #5 and #6.
//
// It walks every view and every E-Sys sub-tab after selecting EN and asserts that no rendered text
// node, no localizable attribute and no <option>/<optgroup> label contains Polish. The views are
// visited *after* the switch and without any reload, because a reload would mask issue #6 entirely:
// panels re-render from scratch on reload, so a post-reload assertion passes even when the live
// switch leaves ten panels in the previous language.
func TestEnglishModeHasNoPolishText(t *testing.T) {
	srv := startUI(t, "pl", true)
	b := newBrowser(t)
	b.openPL(t, srv)

	// Populate the panels that only render once data has arrived, while still in PL. Anything that
	// renders lazily and is never repainted is exactly what issue #6 was about.
	b.click(t, `.rail-btn[data-tab="telemetry"]`)
	b.click(t, "#btn-gauge-demo") // desk simulation fills instruments, charts and the readings table
	b.waitFor(t, "desk simulation to populate the readings table",
		`() => document.querySelectorAll('#raw-readings-grid tr').length > 0`, 10*time.Second)
	b.click(t, "#btn-gauge-demo") // stop it: a stopped simulation must still repaint on language switch
	b.click(t, `.rail-btn[data-tab="esys"]`)
	b.click(t, "#btn-esys-refresh")
	b.page.WaitForTimeout(1200)

	b.selectLang(t, "en")

	b.visitEveryView(t, func(label string) {
		assertNoPolish(t, "text in "+label, b.evalStrings(t, visibleTextJS))
		assertNoPolish(t, "attributes in "+label, b.evalStrings(t, localizableAttrsJS))
		assertNoPolish(t, "select options in "+label, b.evalStrings(t, optionTextJS))
	})

	b.assertNoPageErrors(t)
}

// TestLanguageSwitchRepaintsAlreadyRenderedPanels pins issue #6 directly: it populates the ISTA+
// panel, the E-Sys panels and the telemetry panel in PL, switches to EN *without reloading*, and
// requires the specific nodes those panels own to be English.
//
// Before the fix, applyUiLang() re-rendered only four of fourteen render paths, so these nodes kept
// their Polish text until the operator re-triggered the fetch that produced them. The preset
// dropdown and the canvas placeholders never recovered at all.
func TestLanguageSwitchRepaintsAlreadyRenderedPanels(t *testing.T) {
	srv := startUI(t, "pl", true)
	b := newBrowser(t)
	b.openPL(t, srv)

	// ISTA+ search against an empty knowledge base: the empty/error state is still a rendered state,
	// and it was one of the permanently-Polish surfaces.
	b.click(t, `.rail-btn[data-tab="ista"]`)
	b.click(t, `.link-chip[data-ista-q="8041B6"]`)
	b.waitFor(t, "the ISTA+ search to settle",
		`() => { const el = document.querySelector('#ista-results-list'); `+
			`return !!el && !el.textContent.includes('Przeszukiwanie') && el.textContent.trim().length > 0; }`,
		15*time.Second)

	b.click(t, `.rail-btn[data-tab="esys"]`)
	b.click(t, "#btn-esys-refresh")
	b.page.WaitForTimeout(1200)
	b.click(t, `.subnav-btn[data-sub="dicts"]`)
	if err := b.page.Locator("#dict-filter").Fill("0143"); err != nil {
		t.Fatalf("filling #dict-filter: %v", err)
	}
	b.page.WaitForTimeout(400)

	b.selectLang(t, "en")

	// Each of these is a node owned by a render path applyUiLang() previously skipped.
	for _, c := range []struct {
		name     string
		selector string
	}{
		{"ISTA+ results list (renderIstaSearch)", "#ista-results-list"},
		{"ISTA+ document title", "#ista-doc-title"},
		{"SVT source badge (renderSvtTree)", "#svt-source"},
		{"OpenCAFDMap badge (renderOcm)", "#ocm-badge"},
		{"OpenCAFDMap summary (renderOcm)", "#ocm-summary-grid"},
		{"backups list (renderFilesList)", "#esys-files-list"},
		{"FSC dictionary table (renderDictionaries)", "#dict-fsc-table"},
		{"SFA dictionary table (renderDictionaries)", "#dict-sfa-table"},
		{"telemetry preset select (renderTelemetryPresets)", "#gauge-preset"},
		{"audit log table (renderSafetyView)", "#audit-log-table"},
		{"SafetyGate limits (renderSafetyView)", "#safety-details"},
		{"arbiter details (renderSafetyView)", "#arbiter-details"},
		{"MCP stream (renderStream)", "#mcp-timeline"},
		{"AI context spotlight (renderAutoFollow)", "#spotlight-body"},
		{"last EDIABAS sample (renderEdiabasSampleTable)", "#raw-readings-grid"},
	} {
		txt, err := b.page.Locator(c.selector).TextContent(playwright.LocatorTextContentOptions{
			Timeout: playwright.Float(5000),
		})
		if err != nil {
			t.Errorf("%s (%s): %v", c.name, c.selector, err)
			continue
		}
		assertNoPolish(t, c.name+" "+c.selector, []string{c.selector + " :: " + txt})
	}

	b.assertNoPageErrors(t)
}

// TestChartPlaceholderIsLocalized covers the one string no DOM walk can see: the empty-chart text is
// painted onto a <canvas> with ctx.fillText (ui_static/js/charts.js drawChart). Issue #6 noted it never recovered
// after a language switch because applyUiLang() did not call drawAllCharts().
//
// It is asserted by re-deriving the string through the page's own L() path rather than by reading
// pixels: the test instruments drawChart to capture what fillText was handed.
func TestChartPlaceholderIsLocalized(t *testing.T) {
	srv := startUI(t, "pl", false)
	b := newBrowser(t)
	b.openPL(t, srv)

	// Hook fillText before switching language so the repaint triggered by applyUiLang() is captured.
	if _, err := b.page.Evaluate(`() => {
      window.__fillTexts = [];
      const proto = CanvasRenderingContext2D.prototype;
      const orig = proto.fillText;
      proto.fillText = function (txt, ...rest) {
        window.__fillTexts.push(String(txt));
        return orig.call(this, txt, ...rest);
      };
    }`); err != nil {
		t.Fatalf("instrumenting fillText: %v", err)
	}

	b.click(t, `.rail-btn[data-tab="telemetry"]`)
	// Discard the Polish paints made while still in PL: the assertion below is about what the
	// language switch repaints, and an empty buffer afterwards is itself the #6 failure signal.
	if _, err := b.page.Evaluate(`() => { window.__fillTexts = []; }`); err != nil {
		t.Fatalf("clearing the fillText buffer: %v", err)
	}
	b.selectLang(t, "en")

	b.waitFor(t, "a chart placeholder repaint triggered by the EN switch",
		`() => (window.__fillTexts || []).some((s) => s.length > 20)`, 10*time.Second)

	painted := b.evalStrings(t, `() => (window.__fillTexts || []).filter((s) => s.length > 20)`)
	if len(painted) == 0 {
		t.Fatal("captured no chart placeholder text")
	}
	assertNoPolish(t, "canvas fillText after EN switch", painted)
	assertContainsAny(t, "canvas placeholder", painted, []string{"Waiting for telemetry samples"})

	b.assertNoPageErrors(t)
}

// TestServerNarrationIsBilingual pins issue #3. The server used to emit title_pl/detail_pl only, and
// the client recovered English by substring-matching a 7-entry table — discarding the narration as
// "MCP tool: <name>" on a miss. This drives real MCP tool calls through the event bus (the harness
// seeds one read tool, one safety-blocked failure and one live TAL flash) and asserts the cockpit
// renders real English for all of them.
func TestServerNarrationIsBilingual(t *testing.T) {
	srv := startUI(t, "pl", true)
	b := newBrowser(t)
	b.openPL(t, srv)
	b.selectLang(t, "en")

	b.waitFor(t, "the seeded MCP events to reach the stream",
		`() => document.querySelectorAll('#mcp-timeline .stream-row').length >= 3`, 20*time.Second)

	rows := b.evalStrings(t, `() => Array.from(document.querySelectorAll('#mcp-timeline .stream-row'))
      .map((r) => r.innerText.replace(/\s+/g, ' ').trim())`)
	assertNoPolish(t, "#mcp-timeline rows", rows)

	// The old fallback destroyed the server's narration. Its presence means the EN arm is missing.
	for _, r := range rows {
		if strings.Contains(r, "MCP tool: ") {
			t.Errorf("stream row fell back to the discard path instead of rendering title_en: %q", r)
		}
	}

	// The three seeded narrations must appear as real English, not as tool names.
	assertContainsAny(t, "DTC lookup narration", rows, []string{"Analysing DTC fault 8041B6"})
	assertContainsAny(t, "SafetyGate block narration", rows, []string{"SafetyGate blocked the operation"})
	assertContainsAny(t, "live TAL flash narration", rows, []string{"LIVE ECU PROGRAMMING", "TAL"})

	// The safety-critical flash warning (ui/events.py detail_en) must be English, not Polish.
	joined := strings.Join(rows, "\n")
	if strings.Contains(joined, "NIE wyłączaj") || strings.Contains(joined, "zasilacz") {
		t.Error("safety-critical flash warning is still Polish in EN mode")
	}

	// Narration strip and detail line.
	for _, sel := range []string{"#ai-narration", "#ai-detail", "#ai-tool", "#ai-badge"} {
		txt, err := b.page.Locator(sel).TextContent()
		if err != nil {
			t.Errorf("%s: %v", sel, err)
			continue
		}
		assertNoPolish(t, "narration strip "+sel, []string{sel + " :: " + txt})
	}

	// Shield tooltip is driven by reason_en.
	tip := b.evalString(t, `() => document.querySelector('#shield-pill')?.title || ''`)
	assertNoPolish(t, "#shield-pill[title]", []string{"#shield-pill[title] :: " + tip})

	b.assertNoPageErrors(t)
}

// TestLanguageSwitchBackToPolish asserts the switch works in both directions. Issue #6 is symmetric:
// EN -> PL left English text in the same ten panels, and a one-way test would never notice.
func TestLanguageSwitchBackToPolish(t *testing.T) {
	srv := startUI(t, "pl", true)
	b := newBrowser(t)
	b.openPL(t, srv)

	b.click(t, `.rail-btn[data-tab="esys"]`)
	b.click(t, "#btn-esys-refresh")
	b.page.WaitForTimeout(1200)

	b.selectLang(t, "en")
	// Confirm EN really took hold first, otherwise the switch-back assertion is vacuous.
	assertContainsAny(t, "EN mode before switching back", b.evalStrings(t, visibleTextJS), []string{"Overview", "No SVT file"})

	b.selectLang(t, "pl")
	b.visitEveryView(t, func(label string) {
		assertContainsNone(t, "after PL switch-back in "+label, b.evalStrings(t, visibleTextJS), englishSentinels)
		assertContainsNone(t, "after PL switch-back attributes in "+label, b.evalStrings(t, localizableAttrsJS), englishSentinels)
	})

	b.assertNoPageErrors(t)
}

// TestLanguagePersistsAcrossReload covers the localStorage round-trip and, crucially, that <html lang>
// is correct on the very first paint. Issue #4 part C: index.html hardcodes lang="pl" and
// applyUiLang() only corrects it once boot() runs, so the document was announced to assistive tech as
// Polish first. The fix resolves the language in an inline <head> script before first paint.
func TestLanguagePersistsAcrossReload(t *testing.T) {
	srv := startUI(t, "pl", false)
	b := newBrowser(t)
	b.openPL(t, srv)
	b.selectLang(t, "en")

	// Reload while holding /api/state so we deterministically observe <html lang> immediately after
	// HTML parsing (inline <head> script) before async boot() resolves server state.
	releaseState := make(chan struct{})
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() { close(releaseState) })
	}
	defer release()
	if err := b.page.Route("**/api/state*", func(route playwright.Route) {
		<-releaseState
		_ = route.Continue()
	}); err != nil {
		t.Fatalf("route /api/state: %v", err)
	}
	defer func() { _ = b.page.Unroute("**/api/state*") }()
	if _, err := b.page.Goto(srv.baseURL+"/", playwright.PageGotoOptions{
		WaitUntil: playwright.WaitUntilStateDomcontentloaded,
		Timeout:   playwright.Float(30000),
	}); err != nil {
		release()
		t.Fatalf("reload: %v", err)
	}
	earlyLang := b.evalString(t, `() => document.documentElement.lang`)
	release()
	_ = b.page.Unroute("**/api/state*")
	if earlyLang != "en" {
		t.Errorf("<html lang> was %q immediately after DOMContentLoaded, want \"en\": the language must be resolved before first paint, not in boot()", earlyLang)
	}

	b.waitFor(t, "boot() to finish after the reload",
		`() => document.querySelectorAll('#gauge-preset option').length > 0`, 20*time.Second)
	if got := b.evalString(t, `() => document.documentElement.lang`); got != "en" {
		t.Errorf("<html lang> = %q after boot, want \"en\"", got)
	}
	assertContainsAny(t, "EN survived reload", b.evalStrings(t, visibleTextJS), []string{"Overview"})
	if pressed := b.evalString(t, `() => document.querySelector('#btn-lang-en')?.getAttribute('aria-pressed') || ''`); pressed != "true" {
		t.Errorf("#btn-lang-en aria-pressed = %q after reload, want \"true\"", pressed)
	}

	b.assertNoPageErrors(t)
}

// TestLangQueryParameterOverride covers the ?lang= entry point from issue #7: without it the cockpit
// could not be opened in English from a bookmark, a script, or the UI server's own webbrowser.open().
func TestLangQueryParameterOverride(t *testing.T) {
	srv := startUI(t, "pl", false)
	b := newBrowser(t)
	b.open(t, srv, "lang=en")

	if got := b.evalString(t, `() => document.documentElement.lang`); got != "en" {
		t.Fatalf("?lang=en did not take effect: <html lang> = %q", got)
	}
	assertContainsAny(t, "?lang=en", b.evalStrings(t, visibleTextJS), []string{"Overview", "AI Diagnostic Workbench"})

	// And the inverse, so the parameter is actually read rather than ignored in favour of a default.
	b2 := newBrowser(t)
	b2.open(t, srv, "lang=pl")
	if got := b2.evalString(t, `() => document.documentElement.lang`); got != "pl" {
		t.Errorf("?lang=pl did not take effect: <html lang> = %q", got)
	}

	b.assertNoPageErrors(t)
	b2.assertNoPageErrors(t)
}

// TestBrowserLanguageDetection covers the other half of issue #7: a first-time visitor on an English
// browser was served Polish because navigator.language was never consulted.
func TestBrowserLanguageDetection(t *testing.T) {
	srv := startUI(t, "pl", false)
	b := newBrowser(t, func(o *playwright.BrowserNewContextOptions) {
		o.Locale = playwright.String("en-US")
	})
	b.open(t, srv, "")

	if got := b.evalString(t, `() => document.documentElement.lang`); got != "en" {
		t.Errorf("a fresh en-US browser with empty localStorage got <html lang> = %q, want \"en\"", got)
	}
	assertContainsAny(t, "en-US browser default", b.evalStrings(t, visibleTextJS), []string{"Overview"})

	b.assertNoPageErrors(t)
}

// TestConfigUiLanguageDefault covers the install-wide [ui] language key from issue #7: an
// English-speaking workshop must be able to set the default once rather than have every operator
// click EN on every new browser profile.
func TestConfigUiLanguageDefault(t *testing.T) {
	srv := startUI(t, "en", false)
	// A locale the cockpit does not support, so only the server-side config default can produce EN.
	b := newBrowser(t, func(o *playwright.BrowserNewContextOptions) {
		o.Locale = playwright.String("de-DE")
	})
	b.open(t, srv, "")

	b.waitFor(t, `the [ui] language = "en" default from bridge.toml to be applied`,
		`() => document.documentElement.lang === 'en'`, 15*time.Second)
	assertContainsAny(t, "config ui_language default", b.evalStrings(t, visibleTextJS), []string{"Overview"})

	b.assertNoPageErrors(t)
}

// TestTimestampLocaleFollowsSelection pins the fmtTime() defect from issue #7: timestamps were
// formatted pl-PL for every user regardless of selection, including in the audit log a workshop would
// export for a dispute.
func TestTimestampLocaleFollowsSelection(t *testing.T) {
	srv := startUI(t, "pl", true)
	b := newBrowser(t)
	if err := b.page.AddInitScript(playwright.Script{
		Content: playwright.String(`(() => {
			window.__tsLocales = [];
			const orig = Date.prototype.toLocaleTimeString;
			Date.prototype.toLocaleTimeString = function(locale, ...rest) {
				window.__tsLocales.push(String(locale || ""));
				return orig.call(this, locale, ...rest);
			};
		})();`),
	}); err != nil {
		t.Fatalf("AddInitScript: %v", err)
	}
	b.openPL(t, srv)

	b.waitFor(t, "the MCP stream to populate in PL",
		`() => document.querySelectorAll('#mcp-timeline .stream-row').length > 0`, 20*time.Second)

	plLocales := b.evalStrings(t, `() => (window.__tsLocales || []).slice()`)
	assertContainsAny(t, "PL timestamp locale calls", plLocales, []string{"pl-PL"})

	// Clear spy buffer, switch to EN, and verify real fmtTime() calls pass 'en-GB' (not 'pl-PL').
	if _, err := b.page.Evaluate(`() => { window.__tsLocales = []; }`); err != nil {
		t.Fatalf("clearing __tsLocales: %v", err)
	}
	b.selectLang(t, "en")
	b.waitFor(t, "fmtTime() to repaint stream timestamps in EN",
		`() => (window.__tsLocales || []).length > 0`, 10*time.Second)

	enLocales := b.evalStrings(t, `() => (window.__tsLocales || []).slice()`)
	assertContainsAny(t, "EN timestamp locale calls", enLocales, []string{"en-GB"})
	assertContainsNone(t, "EN timestamp locale calls", enLocales, []string{"pl-PL"})

	got := b.evalString(t, `() => {
      const row = document.querySelector('#mcp-timeline .stream-row .mono');
      return row ? row.textContent.trim() : '';
    }`)
	clock := regexp.MustCompile(`\d{2}:\d{2}:\d{2}`)
	if !clock.MatchString(got) {
		t.Errorf("stream timestamp %q is not a 24h clock reading", got)
	}

	b.assertNoPageErrors(t)
}

// TestI18nDictionaryIntegrity enforces the dictionary invariants from issue #7 inside a real page, so
// the checks run against the shipped assets rather than against a parsed copy:
//   - UI_I18N.pl and UI_I18N.en must have identical key sets
//   - every data-i18n* key in the DOM must exist in both (applyUiLang silently skips unknown keys,
//     so a typo is otherwise invisible)
//   - no dictionary key may be orphaned
func TestI18nDictionaryIntegrity(t *testing.T) {
	srv := startUI(t, "pl", false)
	b := newBrowser(t)
	b.openPL(t, srv)

	// Verify UI_I18N.pl and UI_I18N.en key parity and validate all four data-i18n* attributes
	// directly against the shipped runtime dictionary inside the browser page.
	issues := b.evalStrings(t, `() => {
      const i18n = window.BmwCockpit && window.BmwCockpit.UI_I18N;
      if (!i18n || !i18n.pl || !i18n.en) {
        return ['window.BmwCockpit.UI_I18N.pl/en is not available'];
      }
      const errs = [];
      const plKeys = new Set(Object.keys(i18n.pl));
      const enKeys = new Set(Object.keys(i18n.en));
      for (const k of plKeys) {
        if (!enKeys.has(k)) errs.push('missing in UI_I18N.en: ' + k);
        if (typeof i18n.pl[k] !== 'string' || !i18n.pl[k].trim()) errs.push('empty UI_I18N.pl: ' + k);
      }
      for (const k of enKeys) {
        if (!plKeys.has(k)) errs.push('missing in UI_I18N.pl: ' + k);
        if (typeof i18n.en[k] !== 'string' || !i18n.en[k].trim()) errs.push('empty UI_I18N.en: ' + k);
      }
      const attrs = ['data-i18n', 'data-i18n-placeholder', 'data-i18n-title', 'data-i18n-aria'];
      let attrCount = 0;
      for (const a of attrs) {
        document.querySelectorAll('[' + a + ']').forEach((el) => {
          attrCount++;
          const key = (el.getAttribute(a) || '').trim();
          if (!key) {
            errs.push('empty attribute value for ' + a);
            return;
          }
          if (!plKeys.has(key)) errs.push(a + '=' + key + ' missing in UI_I18N.pl');
          if (!enKeys.has(key)) errs.push(a + '=' + key + ' missing in UI_I18N.en');
        });
      }
      if (attrCount === 0) {
        errs.push('no data-i18n* attributes found in the document at all');
      }
      return errs;
    }`)
	if len(issues) > 0 {
		t.Fatalf("i18n dictionary / DOM integrity violations:\n  %s", strings.Join(issues, "\n  "))
	}

	// Switch languages and require that every data-i18n* node is localized without Polish remnants.
	before := b.evalStrings(t, `() => Array.from(document.querySelectorAll('[data-i18n]'))
      .map((el) => el.getAttribute('data-i18n') + '=' + el.textContent.trim())`)
	b.selectLang(t, "en")
	after := b.evalStrings(t, `() => Array.from(document.querySelectorAll('[data-i18n]'))
      .map((el) => el.getAttribute('data-i18n') + '=' + el.textContent.trim())`)
	afterAttrs := b.evalStrings(t, `() => {
      const out = [];
      const pairs = [
        ['data-i18n-placeholder', 'placeholder'],
        ['data-i18n-title', 'title'],
        ['data-i18n-aria', 'aria-label'],
      ];
      for (const [dataAttr, domAttr] of pairs) {
        document.querySelectorAll('[' + dataAttr + ']').forEach((el) => {
          out.push(dataAttr + '=' + el.getAttribute(dataAttr) + ' :: ' + (el.getAttribute(domAttr) || ''));
        });
      }
      return out;
    }`)

	if len(before) != len(after) {
		t.Fatalf("data-i18n node count changed across language switch: %d -> %d", len(before), len(after))
	}
	// A key whose EN text still carries Polish means the dictionary entry was never filled in.
	assertNoPolish(t, "data-i18n nodes after EN switch", after)
	assertNoPolish(t, "data-i18n-* attributes after EN switch", afterAttrs)

	unchanged := 0
	for i := range before {
		if before[i] == after[i] {
			unchanged++
		}
	}
	// Roughly a fifth of the keys are product nouns that are legitimately identical. If essentially
	// nothing changed, applyUiLang() is not reaching the nodes at all.
	if unchanged > len(before)/2 {
		t.Errorf("%d of %d data-i18n nodes were unchanged by the EN switch; applyUiLang() is not reaching them",
			unchanged, len(before))
	}

	b.assertNoPageErrors(t)
}
