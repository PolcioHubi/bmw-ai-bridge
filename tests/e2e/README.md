# Browser E2E suite (playwright-go)

Localization regression suite for the Zero-Write Cockpit UI, covering issues #3–#7.

## Why this exists separately from `tests/`

`tests/test_bridge.py` and `tests/test_invariant_matrix.py` import `bmw_ai_bridge.server`, which
imports `doctor.py`, which does `import winreg` at module scope — so the Python suite only runs on
Windows. The localization defects, however, live in `index.html`, `app.js` and in how those consume
the server's narration payload, none of which the Python suite touches at all.

This suite only needs `ui_server.py` (platform-neutral), so it runs on Linux and macOS.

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

## Note on the Polish detectors

`harness.go` matches both Polish diacritics **and** a list of diacritic-free Polish words. The second
list matters: issue #5 documented several Polish strings with no diacritic (`Brak pliku SVT`,
`Aktywny`, `Tak`/`Nie`, `Dozwolony`/`Zablokowany`, the audit-log table headers), and a diacritic-only
assertion would have passed while they were still on screen.
