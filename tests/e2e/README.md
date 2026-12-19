# Browser E2E suite (playwright-go)

Localization regression suite for the Zero-Write Cockpit UI, covering issues #3–#7.

## Why this exists separately from `tests/`

The core Windows Python suites (`tests/test_mcp_and_core.py`, `tests/test_invariants_contracts.py`,
`tests/test_invariants_waves.py`, etc.) import `bmw_ai_bridge.server`, which imports `doctor.py`,
which does `import winreg` at module scope — so those Python suites only run on Windows. The
localization defects, however, live in `index.html`, `ui_static/js/*.js` and in how those consume
the server's narration payload, none of which the browser-less Python tests execute in a real DOM.

This suite only needs the platform-neutral `bmw_ai_bridge.ui` package (`ui/server.py`,
`ui/routes_live.py`, `ui/events.py`, re-exported by `ui_server.py`), so it runs on Linux and macOS.

## Running

```sh
# once: Python deps for the UI server, and the Chromium build Playwright drives
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]" starlette uvicorn
cd tests/e2e
go mod tidy
go run github.com/playwright-community/playwright-go/cmd/playwright@latest install --with-deps chromium

go test ./... -v
```

Environment:

| Variable | Effect |
|---|---|
| `BMW_UI_E2E_PYTHON` | Python interpreter used for the UI harness (default: repo `.venv`, else `python3`) |
| `BMW_UI_E2E_HEADED=1` | Run Chromium headed, for debugging |
| `BMW_UI_E2E_KEEP_DATA=1` | Keep the harness's throwaway data dir for inspection |

## What each test pins

| Test | Issue | Defect it reproduces |
|---|---|---|
| `TestEnglishModeHasNoPolishText` | #4, #5, #6 | Any Polish text node, `title`/`aria-label`/`placeholder`/`alt` value, or `<option>`/`<optgroup>` label surviving in EN mode, across all 5 views and all 5 E-Sys sub-tabs |
| `TestLanguageSwitchRepaintsAlreadyRenderedPanels` | #6 | `applyUiLang()` re-rendered only 4 of 14 render paths; asserts 15 specific panel nodes **without a reload**, because a reload masks the defect |
| `TestChartPlaceholderIsLocalized` | #5, #6 | The `<canvas>` `ctx.fillText` empty-state, unreachable by any DOM walk, which never repainted because `applyUiLang()` did not call `drawAllCharts()` |
| `TestServerNarrationIsBilingual` | #3 | Server emitted `title_pl` only; client string-matched 7 of ~60 Polish strings and discarded the rest as `MCP tool: <name>`. Also asserts the safety-critical live-flash warning is English |
| `TestLanguageSwitchBackToPolish` | #6 | The symmetric EN→PL direction |
| `TestLanguagePersistsAcrossReload` | #4C, #7 | `localStorage` round-trip, and that `<html lang>` is correct at commit time rather than only after `boot()` |
| `TestLangQueryParameterOverride` | #7 | `?lang=` entry point (both directions) |
| `TestBrowserLanguageDetection` | #7 | A fresh `en-US` browser was served Polish |
| `TestConfigUiLanguageDefault` | #7 | Install-wide `[ui] language` in `bridge.toml` |
| `TestTimestampLocaleFollowsSelection` | #7 | `fmtTime()` hardcoded `pl-PL` for all users |
| `TestI18nDictionaryIntegrity` | #7 | `UI_I18N.pl`/`.en` key parity and that every `data-i18n*` node is actually reached (`applyUiLang` silently skips unknown keys) |
| `TestYieldBannerRendersEnglishOnServerYield` | #9 | `ui/routes_live.py` sent `error` (Polish) with no `error_en` on 3 of 4 yield paths, so the client's `|| data.error` fallback rendered Polish |
| `TestYieldBannerRendersEnglishOnPreflightShield` | #9 | The pre-flight short-circuit in `pollLiveSample()` assigned `shield.reason_pl` with no language check at all |

## Note on the yield-banner tests

Both `#yield-banner` writers need real bus state, which this harness has none of: no vehicle, so
`/api/live/sample` never returns a 409. They are reached by request interception instead.

Both pin `/api/state`'s `shield` explicitly via `routeStateWithShield`, rather than using whatever
the host reports. Which of the two writers fires is decided entirely by `shield.live_polling_allowed`
— and a bare build container reports `EXTERNAL_BMW_TOOL` (blocked) often enough that leaving it to
the environment makes the test assert a different code path from run to run. Each test also asserts
that the *other* writer did not fire (`sampleCalls == 0` / `escaped`), so a test whose premise
silently inverts fails instead of passing against the wrong code.

## Note on the Polish detectors

`harness.go` matches both Polish diacritics **and** a list of diacritic-free Polish words. The second
list matters: issue #5 documented several Polish strings with no diacritic (`Brak pliku SVT`,
`Aktywny`, `Tak`/`Nie`, `Dozwolony`/`Zablokowany`, the audit-log table headers), and a diacritic-only
assertion would have passed while they were still on screen.
