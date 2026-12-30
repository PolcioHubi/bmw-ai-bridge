/* ==========================================================================
   BMW AI Bridge Cockpit — Shared State, DOM Utilities & Navigation Helpers
   ========================================================================== */
(() => {
  "use strict";

  const C = (window.BmwCockpit = window.BmwCockpit || {});
  const { esc, L } = C;

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function fmtBytes(n) {
    const v = Number(n || 0);
    if (v < 1024) return `${v} B`;
    if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
    return `${(v / (1024 * 1024)).toFixed(2)} MB`;
  }

  async function fetchJson(url, opts) {
    try {
      const r = await fetch(url, opts);
      const data = await r.json();
      data._http_status = r.status;
      return data;
    } catch (e) {
      return { ok: false, error: String(e) };
    }
  }

  function renderKvTable(rows) {
    return `<table class="kv-table"><tbody>${rows.map(([k, v]) => `<tr><th>${esc(k)}</th><td class="mono">${esc(v)}</td></tr>`).join("")}</tbody></table>`;
  }

  function renderIstaDocRow(d, forceWiring = false, snippetLen = 170) {
    const did = d.doc_id || d.id || "";
    const dtype = String(d.info_type || d.doc_type || "DOC");
    const isSvg = forceWiring || dtype.toUpperCase().includes("SSP");
    return `
      <button class="list-row" type="button" data-open-doc="${esc(did)}" data-open-kind="${isSvg ? "wiring" : "doc"}" data-source-db="${esc(d.source_db || "")}">
        <span class="list-row-title"><span class="tag tag-accent">${esc(dtype)}</span> ${esc(d.title || did)}</span>
        <span class="list-row-sub mono">ID ${esc(did)} ${d.validity ? `(${esc(d.validity)})` : ""}</span>
        ${d.snippet ? `<span class="list-row-snippet">${esc(String(d.snippet).slice(0, snippetLen))}</span>` : ""}
      </button>
    `;
  }

  function makeEmptyPeaks() {
    return { rpm: 0, speed: 0, boost: null, oil: null, minVolt: null, zero100: null };
  }

  const state = Object.assign((C.state = C.state || {}), {
    lang: (C.state && C.state.lang) || window.__BMW_BOOT_LANG__ || "pl",
    mode: "observer",
    latest: null,
    lastAutoFollowKey: "",
    lastAutoFollowPayload: null,
    esysLoaded: false,
    esysData: null,
    // #6: caches that let applyUiLang() repaint already-rendered panels without a refetch
    presets: null,
    istaLast: null,
    dictFilter: "",
    esysFileLast: null,
    lastEdiabasScalars: null,
    lastRawReadingRows: null,

    pollingTimer: null,
    pollingActive: false,
    pollingYielded: false,
    demoTimer: null,
    demoTick: 0,
    samples: [],
    peaks: makeEmptyPeaks(),
    zero100StartTs: null,
    zero100Armed: false,
    lastLiveVin: "",
    autoFollowGen: 0,
    esysFileGen: 0,
    csSearchGen: 0,

    svgScale: 1,
    svgX: 0,
    svgY: 0,
    svgDragging: false,
    svgDragStart: { x: 0, y: 0 },
  });

  function renderPeaks() {
    const na = L("brak", "N/A");
    $("#pk-rpm").textContent = `${Math.round(state.peaks.rpm)} rpm`;
    $("#pk-speed").textContent = `${Math.round(state.peaks.speed)} km/h`;
    $("#pk-boost").textContent = state.peaks.boost != null ? `${state.peaks.boost.toFixed(2)} bar` : na;
    $("#pk-oil").textContent = state.peaks.oil != null ? `${Math.round(state.peaks.oil)} °C` : na;
    $("#pk-volt").textContent = state.peaks.minVolt != null ? `${state.peaks.minVolt.toFixed(2)} V` : na;
    $("#pk-0100").textContent = state.peaks.zero100 != null ? `${state.peaks.zero100.toFixed(2)} s` : na;
  }

  // #6: single writer for the sample-count badge, so applyUiLang() can repaint it from state rather
  // than waiting for the next sample — which never arrives once polling stops or in Observer mode.
  function renderSampleMeta() {
    const n = state.samples.length;
    $("#gauge-sample-meta").textContent = L(`${n} próbek`, `${n} samples`);
  }

  function resetPeaks() {
    state.peaks = makeEmptyPeaks();
    state.zero100StartTs = null;
    state.zero100Armed = false;
    renderPeaks();
  }

  const TAB_ORDER = ["overview", "ista", "telemetry", "esys", "safety"];

  function switchTab(tabId) {
    $$(".rail-btn").forEach((b) => {
      const active = b.dataset.tab === tabId;
      b.classList.toggle("active", active);
      if (active) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    });
    $$(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${tabId}`));
    if (tabId === "esys" && !state.esysLoaded && C.loadEsysOverview) C.loadEsysOverview();
    if (tabId === "telemetry" && C.drawAllCharts) C.drawAllCharts();
  }

  function setMode(mode) {
    state.mode = mode;
    const obs = mode === "observer";
    $("#btn-mode-observer").classList.toggle("active", obs);
    $("#btn-mode-observer").setAttribute("aria-pressed", obs ? "true" : "false");
    $("#btn-mode-live").classList.toggle("active", !obs);
    $("#btn-mode-live").setAttribute("aria-pressed", !obs ? "true" : "false");
    if (obs) {
      if (C.stopLivePolling) C.stopLivePolling();
      $("#yield-banner").classList.add("hidden");
    } else {
      switchTab("telemetry");
    }
  }

  Object.assign(C, {
    $,
    $$,
    state,
    fmtBytes,
    fetchJson,
    renderKvTable,
    renderIstaDocRow,
    makeEmptyPeaks,
    renderPeaks,
    renderSampleMeta,
    resetPeaks,
    TAB_ORDER,
    switchTab,
    setMode,
  });
})();
