"""Localization invariants for the Zero-Write Cockpit UI (issues #3-#7).

These are deliberately import-light: they touch only `ui_events`, `config` and the static UI assets,
never `bmw_ai_bridge.server` (which pulls in `doctor.py` and its module-scope `import winreg`). That
keeps the suite runnable on Linux and macOS, which is where the browser E2E suite in `tests/e2e`
runs. The browser-level assertions live there; these are the cheap structural guards that fail fast.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bmw_ai_bridge.config import UiConfig  # noqa: E402
from bmw_ai_bridge.ui_events import narrate_mcp_event  # noqa: E402

UI_STATIC = SRC / "bmw_ai_bridge" / "ui_static"
INDEX_HTML = UI_STATIC / "index.html"
JS_DIR = UI_STATIC / "js"
UI_PKG_DIR = SRC / "bmw_ai_bridge" / "ui"


def _all_js_files() -> list[Path]:
    files = sorted(JS_DIR.glob("*.js"))
    assert files, f"no split JS modules found under {JS_DIR}"
    return files


def _all_js_text() -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in _all_js_files())


def _all_ui_backend_files() -> list[Path]:
    files = sorted(UI_PKG_DIR.glob("*.py"))
    assert files, f"no backend UI modules found under {UI_PKG_DIR}"
    return files


def _all_ui_backend_text() -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in _all_ui_backend_files())

POLISH_CHARS = re.compile(r"[ąćęłńóśźżĄĆĘŁŃÓŚŹŻ]")

# Every tool name the narrator dispatches on, plus the generic fallback. Kept explicit rather than
# scraped so that adding a tool without adding its EN arm fails here instead of silently passing.
NARRATED_TOOLS = [
    "bridge_doctor",
    "bridge_setup",
    "vehicle_discover_enet",
    "vehicle_connect",
    "vehicle_safety_preflight",
    "vehicle_health_report",
    "vehicle_pre_purchase_audit",
    "vehicle_snapshot_backup",
    "vehicle_backups_manage",
    "ista_fault_lookup",
    "ista_get_document",
    "ista_wiring_diagram",
    "ista_search_documents",
    "ista_component_lookup",
    "ista_torques_and_specs",
    "ista_vin_decode",
    "ista_vehicle_test",
    "ista_calculate_test_plan",
    "ista_measures_plan",
    "ista_service_functions_list",
    "ista_abl_session",
    "ista_test_automation_workflow",
    "esys_cafd_inspect_search",
    "esys_fdl_patch_ncd",
    "esys_diff_compare",
    "esys_coding_plan_diff",
    "esys_kis_explorer",
    "esys_coding_execute",
    "esys_tal_execute",
    "esys_read_vcm",
    "esys_fa_edit",
    "esys_svt_tal_calculate",
    "esys_fsc_swt",
    "esys_ecu_advanced",
    "esys_secure_diagnostics",
    "ediabas_live_telemetry",
    "ediabas_run_job",
    "ediabas_clear_faults",
    "ediabas_sgbd_catalog",
    "ediabas_sgbd_inspect_deep",
    "some_tool_added_after_this_test_was_written",
]

# Kwarg shapes that steer the narrator down each of its internal branches.
KWARG_SHAPES = [
    {},
    {
        "dry_run": False,
        "vin": "WBXHT3C30G5E48324",
        "sgbd": "g_motor",
        "job": "STATUS_LESEN",
        "mode": "save_name",
        "vcm_target": "WRITE_FA",
        "idr_mode": "backup_live",
        "caf_id": "CAFD_00000001",
        "doc_id": "D1",
        "query": "BDC",
        "search_cheatsheets": "carplay",
        "workflow": "wf",
        "fault_code": "8041B6",
        "export_stream_id": "77",
    },
    {"dry_run": True, "save_cheatsheet": True, "mode": "inspect_svg", "doc_id": "D2"},
]

# Result shapes covering every stage/outcome override in narrate_mcp_event.
RESULT_SHAPES = [
    None,
    {"ok": True},
    {"ok": False, "error": "device not responding", "error_code": "ERR_NO_RESPONSE"},
    {"blocked_by_safety": True, "error": "KL30 11.4 V below 12.2 V"},
    {"ok": False, "error_code": "ERR_SAFETY_BLOCKED", "error": "engine running"},
    {"bus_latched_unresolved": True, "error": "unknown response to coding write"},
    {"ok": True, "plan_registered": True, "plan_hash": "0123456789abcdef0123"},
]


def _load_ui_i18n() -> dict[str, dict[str, str]]:
    """Parses the UI_I18N object literal out of ui_static/js/i18n.js without a JS engine.

    The dictionary is plain `key: "value",` lines inside `pl: { ... }` / `en: { ... }`, so a line
    scanner is sufficient and avoids making the test suite depend on node being installed.
    """
    text = (JS_DIR / "i18n.js").read_text(encoding="utf-8")
    start = text.index("const UI_I18N = {")
    body = text[start:]
    out: dict[str, dict[str, str]] = {}
    current: str | None = None
    entry = re.compile(r"^\s{6}([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.+?),\s*(?://.*)?$")
    for line in body.splitlines()[1:]:
        stripped = line.strip()
        if stripped in ("pl: {", "en: {"):
            current = stripped[:2]
            out[current] = {}
            continue
        if stripped == "};":
            break
        if current is None:
            continue
        m = entry.match(line)
        if not m:
            continue
        key, raw = m.group(1), m.group(2).strip()
        if len(raw) >= 2 and raw[0] in "\"'" and raw[-1] == raw[0]:
            try:
                value = json.loads('"' + raw[1:-1].replace('\\"', '"').replace('"', '\\"') + '"')
            except json.JSONDecodeError:
                value = raw[1:-1]
        else:
            value = raw
        out[current][key] = value
    return out


def _dom_i18n_keys() -> dict[str, set[str]]:
    html = INDEX_HTML.read_text(encoding="utf-8")
    return {
        attr: set(re.findall(rf'{attr}="([^"]+)"', html))
        for attr in ("data-i18n", "data-i18n-placeholder", "data-i18n-title", "data-i18n-aria")
    }


# --------------------------------------------------------------------------------------------------
# #3: the server narrator must emit an English arm for every tool, stage and outcome.
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("tool", NARRATED_TOOLS)
def test_narrator_emits_en_arm_for_every_branch(tool: str) -> None:
    """Before the fix, narrate_mcp_event returned title_pl/detail_pl only, and the frontend tried to
    recover English by substring-matching 7 of ~60 Polish strings — discarding the narration as
    `MCP tool: <name>` on a miss. Parity has to be enforced at the source or the gap silently returns
    the next time a tool is added."""
    for kwargs in KWARG_SHAPES:
        for result in RESULT_SHAPES:
            stage = "start" if result is None else "end"
            narr = narrate_mcp_event(tool, kwargs, stage=stage, result=result, duration_ms=42.0)
            for field in ("title", "detail"):
                assert f"{field}_pl" in narr, f"{tool}/{stage}: missing {field}_pl"
                assert f"{field}_en" in narr, f"{tool}/{stage}: missing {field}_en"
            assert narr["title_en"], f"{tool}/{stage}: title_en is empty"
            assert not POLISH_CHARS.search(narr["title_en"]), (
                f"{tool}/{stage}: title_en contains Polish: {narr['title_en']!r}"
            )
            assert not POLISH_CHARS.search(narr["detail_en"] or ""), (
                f"{tool}/{stage}: detail_en contains Polish: {narr['detail_en']!r}"
            )


def test_narrator_auto_follow_titles_are_bilingual() -> None:
    """auto_follow.title is rendered straight into #spotlight-type, so a Polish-only title leaves the
    AI Context Spotlight header untranslated even once the narration itself is fixed."""
    offenders: list[str] = []
    for tool in NARRATED_TOOLS:
        for kwargs in KWARG_SHAPES:
            for result in RESULT_SHAPES:
                stage = "start" if result is None else "end"
                narr = narrate_mcp_event(tool, kwargs, stage=stage, result=result)
                af = narr.get("auto_follow")
                if not isinstance(af, dict):
                    continue
                title = af.get("title") or ""
                if POLISH_CHARS.search(title) and not af.get("title_en"):
                    offenders.append(f"{tool}/{stage}: {title!r} has no title_en")
    assert not offenders, "auto_follow titles missing an English arm:\n  " + "\n  ".join(offenders)


def test_live_flash_and_coding_warnings_are_translated() -> None:
    """The highest-stakes strings in the product: the operator instructions shown while an ECU is
    being coded or flashed. An EN operator must not be told in Polish not to cut the ignition."""
    flash = narrate_mcp_event("esys_tal_execute", {"dry_run": False}, stage="start")
    coding = narrate_mcp_event("esys_coding_execute", {"dry_run": False, "sgbd": "g_bdc"}, stage="start")
    for narr, label in ((flash, "esys_tal_execute"), (coding, "esys_coding_execute")):
        assert not POLISH_CHARS.search(narr["detail_en"]), f"{label}: Polish in detail_en"
        assert not POLISH_CHARS.search(narr["title_en"]), f"{label}: Polish in title_en"
        assert narr["detail_en"] != narr["detail_pl"], f"{label}: detail_en is a copy of the Polish arm"
    assert "ignition" in flash["detail_en"].lower() or "power supply" in flash["detail_en"].lower()


def test_shield_reasons_are_bilingual() -> None:
    """check_ai_priority_shield emitted reason_pl only, and the consumer passed it into L() as both
    arms — so the English branch was dead code and the yield banner rendered Polish."""
    from bmw_ai_bridge.ui_events import check_ai_priority_shield  # local import: keeps module light

    src = UI_PKG_DIR / "shield.py"
    text = src.read_text(encoding="utf-8")
    pl_count = text.count('"reason_pl"')
    en_count = text.count('"reason_en"')
    assert pl_count > 0, "no reason_pl branches found; this test is targeting the wrong function"
    assert en_count == pl_count, (
        f"check_ai_priority_shield has {pl_count} reason_pl branches but {en_count} reason_en"
    )
    assert callable(check_ai_priority_shield)


def test_live_state_default_is_bilingual() -> None:
    """The idle default is what every operator sees before the first tool call."""
    text = (UI_PKG_DIR / "events.py").read_text(encoding="utf-8")
    assert '"narration_en"' in text, "read_live_state default is missing narration_en"
    assert '"detail_en"' in text, "read_live_state default is missing detail_en"


# --------------------------------------------------------------------------------------------------
# #7: gauge preset catalog and the [ui] language config key.
# --------------------------------------------------------------------------------------------------


def test_gauge_presets_have_english_names() -> None:
    """UI_GAUGE_PRESETS is served verbatim and rendered as <option> text, so a Polish-only name makes
    the control that selects which EDIABAS jobs are polled untranslatable from the frontend."""
    from bmw_ai_bridge.ui_server import UI_GAUGE_PRESETS

    for key, preset in UI_GAUGE_PRESETS.items():
        assert "name_en" in preset, f"{key}: missing name_en"
        assert "description_en" in preset, f"{key}: missing description_en"
        assert not POLISH_CHARS.search(preset["name_en"]), f"{key}: Polish in name_en"
        assert not POLISH_CHARS.search(preset["description_en"]), f"{key}: Polish in description_en"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("pl", "pl"), ("en", "en"), ("EN", "en"), ("en-GB", "en"), ("pl_PL", "pl"), ("  En  ", "en")],
)
def test_ui_config_normalizes_language(raw: str, expected: str) -> None:
    assert UiConfig(language=raw).language == expected


@pytest.mark.parametrize("raw", ["de", "fr", "", "english", "xx-YY"])
def test_ui_config_rejects_unsupported_language(raw: str) -> None:
    with pytest.raises(ValueError, match="ui.language"):
        UiConfig(language=raw)


def test_ui_config_default_is_polish() -> None:
    """The product's default stays Polish; EN is opt-in. Pinned so a refactor cannot silently flip
    the default for existing installs."""
    assert UiConfig().language == "pl"


def test_api_state_exposes_ui_language() -> None:
    text = _all_ui_backend_text()
    assert '"ui_language"' in text, "/api/state must expose ui_language so the client can honour it"


def test_config_templates_document_ui_language() -> None:
    root = Path(__file__).resolve().parents[1]
    for rel in ("config/bridge.example.toml", "src/bmw_ai_bridge/default_bridge.toml"):
        text = (root / rel).read_text(encoding="utf-8")
        assert "[ui]" in text, f"{rel}: missing [ui] section"
        assert "language" in text, f"{rel}: missing ui.language key"


# --------------------------------------------------------------------------------------------------
# #4, #7: the UI_I18N dictionary and the DOM keys that consume it.
# --------------------------------------------------------------------------------------------------


def test_ui_i18n_dictionaries_parse() -> None:
    dicts = _load_ui_i18n()
    assert set(dicts) == {"pl", "en"}, f"expected pl and en sections, got {sorted(dicts)}"
    assert len(dicts["pl"]) > 100, f"only parsed {len(dicts['pl'])} pl keys; the parser is out of date"


def test_ui_i18n_key_sets_are_identical() -> None:
    """applyUiLang() skips unknown keys silently (`dict[key] !== undefined`), so a key present in one
    language and absent in the other produces an untranslated node with no error anywhere."""
    dicts = _load_ui_i18n()
    pl, en = set(dicts["pl"]), set(dicts["en"])
    assert pl == en, (
        f"dictionary key sets differ.\n  pl-only: {sorted(pl - en)}\n  en-only: {sorted(en - pl)}"
    )


def test_every_dom_key_exists_in_both_dictionaries() -> None:
    dicts = _load_ui_i18n()
    used = set().union(*_dom_i18n_keys().values())
    missing = sorted(k for k in used if k not in dicts["pl"] or k not in dicts["en"])
    assert not missing, f"data-i18n keys used in index.html but absent from UI_I18N: {missing}"


def test_no_orphan_dictionary_keys() -> None:
    """An orphan is usually the fossil of a renamed attribute, i.e. a node that is no longer being
    translated at all."""
    dicts = _load_ui_i18n()
    used = set().union(*_dom_i18n_keys().values())
    orphans = sorted(k for k in dicts["pl"] if k not in used)
    assert not orphans, f"UI_I18N keys with no consumer in index.html: {orphans}"


def test_english_dictionary_has_no_polish() -> None:
    dicts = _load_ui_i18n()
    offenders = {k: v for k, v in dicts["en"].items() if POLISH_CHARS.search(v)}
    assert not offenders, f"UI_I18N.en entries containing Polish: {offenders}"


def test_dom_attribute_i18n_hooks_are_handled() -> None:
    """index.html carries data-i18n-title and data-i18n-aria; applyUiLang() must have a loop for each,
    or those attributes are tagged but never translated (the pre-fix state for all 20 of them)."""
    js = _all_js_text()
    dom = _dom_i18n_keys()
    for attr in ("data-i18n-title", "data-i18n-aria"):
        if dom[attr]:
            assert f'$$("[{attr}]")' in js, f"index.html uses {attr} but ui_static/js/*.js never queries it"


# --------------------------------------------------------------------------------------------------
# #4, #5: no user-visible Polish may remain outside the dictionary or an L() call.
# --------------------------------------------------------------------------------------------------


def _strip_l_calls(line: str) -> str:
    """Removes the contents of every L( ... ) call, so what remains is unlocalized text."""
    out: list[str] = []
    i = 0
    while True:
        m = re.search(r"\bL\(", line[i:])
        if not m:
            out.append(line[i:])
            break
        j = i + m.end()
        out.append(line[i:j])
        depth, k, quote = 1, j, None
        while k < len(line) and depth:
            c = line[k]
            if quote:
                if c == "\\":
                    k += 2
                    continue
                if c == quote:
                    quote = None
            elif c in "\"'`":
                quote = c
            elif c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
            k += 1
        i = k
    return "".join(out)


def test_app_js_has_no_polish_outside_l_calls() -> None:
    """94 Polish literals used to bypass L() entirely, covering every dynamically rendered panel.

    Two lines are legitimately exempt: the Polish fallback arms inside `pickNarration(pl, en)`, which
    are the PL side of a server payload rather than UI copy.
    """
    allowed_fragments = ("shield.reason_pl ||", "ai.detail_pl ||", "ai.narration_pl ||")
    offenders: list[str] = []
    for js_file in _all_js_files():
        lines = js_file.read_text(encoding="utf-8").splitlines()
        start = next((i for i, line in enumerate(lines, 1) if "const UI_I18N" in line), None)
        end = (
            next(i for i, line in enumerate(lines, 1) if i > start and line.rstrip() == "  };")
            if start is not None
            else None
        )
        for num, line in enumerate(lines, 1):
            if start is not None and end is not None and start <= num <= end:
                continue
            if "labelEn" in line or any(frag in line for frag in allowed_fragments):
                continue
            if POLISH_CHARS.search(_strip_l_calls(line)):
                offenders.append(f"{js_file.name}:{num}: {line.strip()[:140]}")
    assert not offenders, (
        f"{len(offenders)} Polish literal(s) in ui_static/js/*.js bypass L() and UI_I18N:\n  "
        + "\n  ".join(offenders)
    )


def test_index_html_has_no_untagged_polish() -> None:
    """Every Polish line in index.html must carry a data-i18n* attribute. HTML comments are exempt:
    they are not rendered."""
    offenders: list[str] = []
    for num, line in enumerate(INDEX_HTML.read_text(encoding="utf-8").splitlines(), 1):
        if not POLISH_CHARS.search(line):
            continue
        stripped = line.strip()
        if stripped.startswith("<!--") or stripped.startswith("VIEW ") or "-->" in stripped:
            continue
        if "data-i18n" in line:
            continue
        offenders.append(f"index.html:{num}: {stripped[:140]}")
    assert not offenders, (
        f"{len(offenders)} Polish string(s) in index.html have no data-i18n key:\n  "
        + "\n  ".join(offenders)
    )


def test_fmt_time_locale_follows_selected_language() -> None:
    """fmtTime() hardcoded pl-PL for every user, including in the audit log a workshop would export."""
    js = _all_js_text()
    block = js[js.index("function fmtTime("):]
    block = block[: block.index("\n  }") + 4]
    assert "state.lang" in block, "fmtTime() does not consult state.lang"
    assert "pl-PL" in block and "en-GB" in block, "fmtTime() must pick a locale per language"


def test_localize_narration_heuristic_is_gone() -> None:
    """The 7-entry Polish substring table and its `MCP tool: <name>` discard path must not come back;
    they are what capped narration coverage at ~12%."""
    js = _all_js_text()
    assert "localizeNarration" not in js, "the Polish substring-matching narration shim is back"
    assert "MCP tool: ${toolName}" not in js, "the narration discard fallback is back"
    assert "function pickNarration(" in js, "pickNarration() (the server-field picker) is missing"


def test_language_is_resolved_before_first_paint() -> None:
    """index.html hardcoded lang="pl" and only applyUiLang() corrected it, so the document was
    announced to assistive tech as Polish first (WCAG 3.1.2)."""
    html = INDEX_HTML.read_text(encoding="utf-8")
    head = html[: html.index("</head>")]
    assert 'src="boot-lang.js"' in head, "<head> does not load the pre-paint language resolver"

    resolver = (UI_STATIC / "boot-lang.js").read_text(encoding="utf-8")
    assert "__BMW_BOOT_LANG__" in resolver, "resolver does not publish the boot language"
    assert "document.documentElement.lang" in resolver, "resolver does not set documentElement.lang"
    assert "navigator.languages" in resolver, "resolver does not consult the browser language"
    assert "URLSearchParams" in resolver, "resolver does not honour ?lang="


def test_pre_paint_resolver_is_not_inline() -> None:
    """The UI server sends `Content-Security-Policy: default-src 'self'`, which blocks inline scripts.
    An inline resolver fails silently: the console logs a CSP violation, `<html lang>` stays wrong,
    and ?lang= plus browser detection quietly stop working. Caught by the browser suite the first
    time it ran, so pin it here where it is cheap to check."""
    html = INDEX_HTML.read_text(encoding="utf-8")
    head = html[: html.index("</head>")]
    assert "<script>" not in head, (
        "inline <script> in <head> will be blocked by the UI server's CSP; use an external file"
    )
    body = html[html.index("<body"):]
    assert "<script>" not in body, "inline <script> in <body> will be blocked by the UI server's CSP"


def test_resolver_asset_is_servable() -> None:
    """A static asset absent from _ALLOWED_STATIC_FILES is answered with a 404, so the resolver would
    404 and the language would silently fall back to Polish."""
    from bmw_ai_bridge.ui_server import _ALLOWED_STATIC_FILES

    html = INDEX_HTML.read_text(encoding="utf-8")
    referenced = set(re.findall(r'(?:src|href)="([A-Za-z0-9._/-]+\.(?:js|css))"', html))
    styles_text = (UI_STATIC / "styles.css").read_text(encoding="utf-8")
    referenced |= set(re.findall(r'@import\s+url\("([A-Za-z0-9._/-]+\.css)"\)', styles_text))
    assert referenced, "no local js/css assets referenced from index.html"
    missing = sorted(referenced - set(_ALLOWED_STATIC_FILES))
    assert not missing, f"index.html/styles.css references assets the UI server will not serve: {missing}"
    for name in referenced:
        assert (UI_STATIC / name).is_file(), f"{name} is referenced but does not exist on disk"


def test_applyuilang_rerenders_every_cached_panel() -> None:
    """applyUiLang() re-rendered only 4 of 14 render paths. Each of these must be reachable from the
    language switch, or the corresponding panel keeps the previous language until it is refetched."""
    js = (JS_DIR / "boot.js").read_text(encoding="utf-8")
    block = js[js.index("function rerenderLocalizedPanels()"):]
    block = block[: block.index("\n  function applyUiLang")]
    for fn in (
        "initInstruments",
        "renderPeaks",
        "renderTelemetryPresets",
        "drawAllCharts",
        "applyStateSnapshot",
        "renderIstaSearch",
        "renderSvtTree",
        "renderCheatSheets",
        "renderOcm",
        "renderFilesList",
        "renderDictionaries",
        "renderEdiabasSampleTable",
        "renderSampleMeta",
        "renderAutoFollow",
    ):
        assert fn in block, f"rerenderLocalizedPanels() never calls {fn}()"
    assert "rerenderLocalizedPanels()" in js[js.index("function applyUiLang"):], (
        "applyUiLang() does not call rerenderLocalizedPanels()"
    )


# --------------------------------------------------------------------------------------------------
# #9: ui_server.py must forward the bilingual shield verdict, not just its Polish arm.
#
# These guards are source-level on purpose. Every payload below requires real bus state to produce --
# an engaged AI-priority shield, a latched bus, or two ENET vehicles answering discovery -- so the
# browser suite in tests/e2e cannot reach any of them: it drives the UI server against a throwaway
# data dir with no vehicle, and /api/live/sample never returns a 409 yield. The suite was 100% green
# while all four paths rendered Polish to an EN operator.
# --------------------------------------------------------------------------------------------------

UI_SERVER_PY = SRC / "bmw_ai_bridge" / "ui_server.py"

# Polish that a diacritic scan cannot see. Three of the four #9 sites hold no Polish in the source at
# all (it arrives at runtime via shield["reason_pl"]), and the fourth -- "Wykryto N pojazdy po ENET --
# podaj konkretne IP pojazdu." -- is a Polish literal with zero Polish diacritics, so POLISH_CHARS
# returns nothing for it. tests/e2e/harness.go documents the same blind spot for the DOM assertions
# (`Brak pliku SVT`, `Aktywny`, `Tak`/`Nie`); this is its server-side counterpart.
POLISH_WORDS_NO_DIACRITICS = re.compile(
    r"\b(Wykryto|pojazdy|pojazdu|podaj|konkretne|Magistrala|Brak|Sprawdz|Nie|Tak|Blad|"
    r"zajeta|wolna|Dozwolony|Zablokowany|Sterownik|Zdarzenie|Odswiez|Aktywny|Nieaktywny)\b"
)


def test_ui_server_forwards_both_shield_arms() -> None:
    """ui.shield.check_ai_priority_shield returns reason_pl AND reason_en on all 7 branches, but
    ui_server.py read reason_en zero times -- it piped reason_pl straight into the operator-facing
    `error` field. The English text already existed and was simply never read."""
    text = (UI_PKG_DIR / "routes_live.py").read_text(encoding="utf-8")
    pl_uses = text.count('reason_pl"]')
    en_uses = text.count('reason_en"]')
    assert pl_uses > 0, "no shield reason is forwarded at all; this test targets the wrong module"
    assert en_uses == pl_uses, (
        f"routes_live.py forwards reason_pl {pl_uses}x but reason_en {en_uses}x -- "
        f"{pl_uses - en_uses} yield payload(s) are Polish-only (#9)"
    )


def test_every_ai_priority_yield_payload_is_bilingual() -> None:
    """ERR_AI_PRIORITY_YIELD rendered English on one code path and Polish on three others, into the
    same DOM node (#yield-banner-text). Same error code, same banner, different language."""
    offenders: list[str] = []
    for py_file in _all_ui_backend_files():
        lines = py_file.read_text(encoding="utf-8").splitlines()
        for idx, line in enumerate(lines):
            if "ERR_AI_PRIORITY_YIELD" not in line:
                continue
            window = "\n".join(lines[max(0, idx - 4): idx + 8])
            if '"error"' not in window:
                continue
            if '"error_en"' not in window:
                offenders.append(f"{py_file.name}:{idx + 1}")
    assert not offenders, (
        "ERR_AI_PRIORITY_YIELD payloads with no error_en arm: " + ", ".join(offenders)
    )


def test_no_polish_error_payload_lacks_an_english_arm() -> None:
    """Catches a Polish `error` string shipped without error_en, using both detectors -- diacritics
    and the diacritic-free word list. A diacritics-only scan passes while ERR_AMBIGUOUS_VEHICLE is
    still Polish-only, which is exactly how #9 survived the #3-#7 pass."""
    offenders: list[str] = []
    for py_file in _all_ui_backend_files():
        lines = py_file.read_text(encoding="utf-8").splitlines()
        for idx, line in enumerate(lines):
            if '"error":' not in line and '"error_en":' in line:
                continue
            if '"error":' not in line:
                continue
            if not (POLISH_CHARS.search(line) or POLISH_WORDS_NO_DIACRITICS.search(line)):
                continue
            window = "\n".join(lines[idx: idx + 3])
            if '"error_en"' not in window:
                offenders.append(f"{py_file.name}:{idx + 1}: {line.strip()[:110]}")
    assert not offenders, "Polish error payload(s) with no error_en arm (#9):\n" + "\n".join(offenders)


def test_client_picks_error_arm_through_the_shared_helper() -> None:
    """The client was correct but duplicated: two copies of `state.lang === "en" ? (x_en || x) : x`,
    which is precisely what pickNarration() already does. One code path, not three."""
    js = _all_js_text()
    assert 'pickNarration(data.error, data.error_en)' in js, (
        "the yield banner / raw-readings pane no longer route the error arms through pickNarration()"
    )
    assert js.count('pickNarration(data.error, data.error_en)') == 2, (
        "expected both error-rendering sites (yield banner, raw-readings pane) to use the helper"
    )
    assert 'error_en || data.error' not in js, (
        "the hand-rolled error_en ternary is back; use pickNarration() so the fallback lives in one place"
    )
