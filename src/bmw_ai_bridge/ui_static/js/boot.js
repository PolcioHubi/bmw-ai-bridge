/* ==========================================================================
   BMW AI Bridge Cockpit — Localization Switch, SSE Lifecycle, Event Wiring & Boot
   ========================================================================== */
(() => {
  "use strict";

  const C = (window.BmwCockpit = window.BmwCockpit || {});
  const {
    state,
    $,
    $$,
    UI_I18N,
    esc,
    L,
    pickNarration,
    fetchJson,
    renderKvTable,
    renderPeaks,
    renderSampleMeta,
    TAB_ORDER,
    switchTab,
    setMode,
    initInstruments,
    updateInstrument,
    drawAllCharts,
    applyStateSnapshot,
    renderAutoFollow,
    renderSseStatus,
    renderUnknownBusShield,
    mediaDialog,
    renderIstaSearch,
    renderOpenIstaItem,
    bindIstaEvents,
    renderSvtTree,
    renderCheatSheets,
    renderOcm,
    renderFilesList,
    openEsysFile,
    renderDictionaries,
    bindEsysEvents,
    renderTelemetryPresets,
    loadTelemetryPresets,
    renderEdiabasSampleTable,
    bindTelemetryEvents,
  } = C;

  /* #6: repaint every panel that was already rendered so switching PL/EN never leaves stale copy. */
  function rerenderLocalizedPanels() {
    initInstruments();
    if (state.samples && state.samples.length > 0) {
      const lastPt = state.samples[state.samples.length - 1];
      updateInstrument("inst-rpm", lastPt.rpm, 0, 7500, 0);
      updateInstrument("inst-speed", lastPt.speed, 0, 280, 0);
      updateInstrument("inst-boost", lastPt.boost, -0.8, 2.2, 2);
      updateInstrument("inst-volt", lastPt.volt, 10.0, 15.5, 2);
      updateInstrument("inst-temp", lastPt.oil, 40, 140, 0);
    }
    renderPeaks();
    renderTelemetryPresets();
    renderSampleMeta();
    drawAllCharts();
    if (state.demoTimer != null) {
      $("#btn-gauge-demo").textContent = L("Zatrzymaj symulację", "Stop Simulation");
    }
    if (state.latest) {
      applyStateSnapshot(state.latest, { repaint: true });
    }
    if (state.sseState === "error") {
      renderUnknownBusShield(true);
    } else if (state.bootStateFailed) {
      renderUnknownBusShield(false);
    }
    if (state.pollingYielded && state.lastYieldReason) {
      $("#yield-banner-text").textContent =
        pickNarration(state.lastYieldReason.error, state.lastYieldReason.error_en) ||
        L("AI przejęło magistralę. Odczyt live wstrzymany.", "AI acquired the vehicle bus. Live read paused.");
      $("#yield-banner").classList.remove("hidden");
    } else if (!state.pollingActive) {
      $("#yield-banner").classList.add("hidden");
    }
    if (state.lastAutoFollowPayload) renderAutoFollow(state.lastAutoFollowPayload);
    if (state.istaLast) renderIstaSearch();
    if (state.istaOpenItem) renderOpenIstaItem();
    if (state.esysLoaded && state.esysData) {
      const esys = state.esysData;
      renderSvtTree(esys.latest_svt);
      renderCheatSheets(state.csLast || esys.cheatsheets);
      renderOcm(esys.opencafdmap);
      renderFilesList(esys.backups || [], esys.exports || []);
      renderDictionaries(esys.dictionaries || {}, state.dictFilter);
    }
    if (state.esysFileLast) {
      openEsysFile(state.esysFileLast.scope, state.esysFileLast.rel).catch(() => {});
    }
    if (state.lastLiveError) {
      const errRepaint =
        pickNarration(state.lastLiveError.error, state.lastLiveError.error_en) ||
        L("Błąd odczytu EDIABAS.", "EDIABAS read error.");
      $("#raw-readings-grid").innerHTML = `<div class="empty-box" style="color:var(--danger);"><p>${esc(errRepaint)}</p></div>`;
    } else if (state.lastEdiabasScalars) {
      renderEdiabasSampleTable();
    } else if (state.lastRawReadingRows) {
      $("#raw-readings-grid").innerHTML = renderKvTable(state.lastRawReadingRows());
    }
  }

  function applyUiLang(lang, { persist = false } = {}) {
    const eff = lang === "en" ? "en" : "pl";
    state.lang = eff;
    if (persist) {
      try { localStorage.setItem("bmw_bridge_lang", eff); } catch (_) {}
    }
    document.documentElement.lang = eff;
    const dict = UI_I18N[eff];
    $$("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (key && dict[key] !== undefined) el.textContent = dict[key];
    });
    $$("[data-i18n-placeholder]").forEach((el) => {
      const key = el.getAttribute("data-i18n-placeholder");
      if (key && dict[key] !== undefined) el.setAttribute("placeholder", dict[key]);
    });
    $$("[data-i18n-title]").forEach((el) => {
      const key = el.getAttribute("data-i18n-title");
      if (key && dict[key] !== undefined) el.setAttribute("title", dict[key]);
    });
    $$("[data-i18n-aria]").forEach((el) => {
      const key = el.getAttribute("data-i18n-aria");
      if (key && dict[key] !== undefined) el.setAttribute("aria-label", dict[key]);
    });
    const bPl = $("#btn-lang-pl");
    const bEn = $("#btn-lang-en");
    if (bPl && bEn) {
      bPl.classList.toggle("active", eff === "pl");
      bPl.setAttribute("aria-pressed", String(eff === "pl"));
      bEn.classList.toggle("active", eff === "en");
      bEn.setAttribute("aria-pressed", String(eff === "en"));
    }
    if (state.sseState) {
      renderSseStatus();
    }
    rerenderLocalizedPanels();
  }

  let sseBootTimer = null;
  let sseRetryTimer = null;
  let sseRetryAttempts = 0;
  let pageHidden = false;

  function clearSseTimers() {
    if (sseBootTimer !== null) {
      clearTimeout(sseBootTimer);
      sseBootTimer = null;
    }
    if (sseRetryTimer !== null) {
      clearTimeout(sseRetryTimer);
      sseRetryTimer = null;
    }
  }

  function connectSse() {
    clearSseTimers();
    if (state.sseSource) {
      try { state.sseSource.close(); } catch (_) {}
      state.sseSource = null;
    }
    state.sseState = "connecting";
    renderSseStatus();
    const es = new EventSource("/api/events/stream");
    state.sseSource = es;
    es.addEventListener("state", (ev) => {
      try {
        const parsed = JSON.parse(ev.data);
        sseRetryAttempts = 0;
        state.sseState = "connected";
        state.bootStateFailed = false;
        renderSseStatus();
        applyStateSnapshot(parsed);
      } catch (_) {}
    });
    es.onerror = () => {
      if (state.sseSource !== es) return;
      state.sseState = "error";
      renderSseStatus();
      renderUnknownBusShield(true);
      if (es.readyState === EventSource.CLOSED && !pageHidden) {
        state.sseSource = null;
        const delayMs = Math.min(30000, 1000 * Math.pow(2, Math.min(sseRetryAttempts, 5)));
        sseRetryAttempts += 1;
        clearSseTimers();
        sseRetryTimer = setTimeout(connectSse, delayMs);
      }
    };
  }

  function hasExplicitLangChoice() {
    try {
      const q = new URLSearchParams(window.location.search).get("lang");
      if (q && ["pl", "en"].includes(String(q).trim().toLowerCase().split(/[-_]/)[0])) return true;
    } catch (_) {}
    try {
      return ["pl", "en"].includes(String(localStorage.getItem("bmw_bridge_lang") || "").trim().toLowerCase());
    } catch (_) {
      return false;
    }
  }

  function bindGlobalEvents() {
    $$(".rail-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $$(".subnav-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const sub = btn.dataset.sub;
        $$(".subnav-btn").forEach((b) => {
          const active = b.dataset.sub === sub;
          b.classList.toggle("active", active);
          b.setAttribute("aria-selected", active ? "true" : "false");
        });
        $$(".subview").forEach((p) => p.classList.toggle("active", p.id === `sub-${sub}`));
      });
    });

    document.addEventListener("keydown", (e) => {
      if (mediaDialog?.open) return;
      const tag = (document.activeElement?.tagName || "").toLowerCase();
      if (tag === "input" || tag === "textarea" || tag === "select") return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const idx = Number(e.key) - 1;
      if (idx >= 0 && idx < TAB_ORDER.length) {
        switchTab(TAB_ORDER[idx]);
      } else if (e.key === "/") {
        e.preventDefault();
        switchTab("ista");
        $("#ista-query").focus();
      }
    });

    $("#btn-mode-observer").addEventListener("click", () => setMode("observer"));
    $("#btn-mode-live").addEventListener("click", () => setMode("live"));
    $("#btn-lang-pl")?.addEventListener("click", () => applyUiLang("pl", { persist: true }));
    $("#btn-lang-en")?.addEventListener("click", () => applyUiLang("en", { persist: true }));

    window.addEventListener("resize", drawAllCharts);
    window.addEventListener("pagehide", () => {
      pageHidden = true;
      clearSseTimers();
      if (state.sseSource) {
        try { state.sseSource.close(); } catch (_) {}
        state.sseSource = null;
      }
    });
    window.addEventListener("pageshow", (e) => {
      pageHidden = false;
      if (e.persisted && !state.sseSource) {
        sseRetryAttempts = 0;
        connectSse();
      }
    });
  }

  async function boot() {
    bindGlobalEvents();
    bindIstaEvents();
    bindEsysEvents();
    bindTelemetryEvents();

    const explicit = hasExplicitLangChoice();
    applyUiLang(window.__BMW_BOOT_LANG__ || "pl");
    // Load presets asynchronously without blocking initial /api/state or SSE connection (#343)
    loadTelemetryPresets().catch(() => {});
    const initial = await fetchJson("/api/state");
    if (initial && initial.ok) {
      if (!explicit && !window.__BMW_BOOT_LANG__ && ["pl", "en"].includes(initial.ui_language)) {
        applyUiLang(initial.ui_language);
      }
      applyStateSnapshot(initial);
    } else {
      state.bootStateFailed = true;
      renderUnknownBusShield(false);
    }
    drawAllCharts();
    if (!pageHidden) {
      sseBootTimer = setTimeout(() => {
        sseBootTimer = null;
        connectSse();
      }, 1200);
    }
  }

  Object.assign(C, {
    rerenderLocalizedPanels,
    applyUiLang,
    connectSse,
    hasExplicitLangChoice,
    boot,
  });

  boot();
})();
