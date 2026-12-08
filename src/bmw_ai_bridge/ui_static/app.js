/* ==========================================================================
   BMW Bridge — Diagnostic Workbench Frontend (Zero-Write, 100% Offline)
   ========================================================================== */
(() => {
  "use strict";

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function esc(v) {
    return String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtTime(ts) {
    if (!ts) return "";
    return new Date(Number(ts) * 1000).toLocaleTimeString("pl-PL", { hour12: false });
  }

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

  function L(pl, en) {
    return state.lang === "en" ? en : pl;
  }

  function localizeNarration(plText, toolName) {
    if (state.lang !== "en") return cleanUiCopy(plText || "");
    const raw = cleanUiCopy(plText || "");
    const map = [
      ["Obliczanie różnic planu kodowania (VO/FA vs aktualne NCD)", "Computing coding plan diff (VO/FA vs current NCD)"],
      ["Dekodowanie i przeszukiwanie CAFD przez OpenCAFDMap", "Decoding & searching CAFD via OpenCAFDMap"],
      ["Analiza bazy PSdZ KIS / I-Level / SWE", "Inspecting PSdZ KIS / I-Level / SWE database"],
      ["Analiza offline plików E-Sys.", "Offline E-Sys file analysis."],
      ["Rozwiązywanie skróconych nazw ('.') i mapowanie opcji FDL offline.", "Resolving trimmed names ('.') and mapping FDL options offline."],
      ["Gotowy. Oczekiwanie na polecenie MCP.", "Ready. Waiting for MCP command."],
      ["Nasłuch strumienia MCP w trybie pasywnym.", "Passive MCP event stream monitor."],
    ];
    let out = raw;
    for (const [p, e] of map) {
      if (out.includes(p)) out = out.replace(p, e);
    }
    if (out === raw && /[ąćęłńóśźżĄĆĘŁŃÓŚŹŻ]/.test(out) && toolName) {
      return `MCP tool: ${toolName}`;
    }
    return out;
  }

  function renderPeaks() {
    const na = L("brak", "N/A");
    $("#pk-rpm").textContent = `${Math.round(state.peaks.rpm)} rpm`;
    $("#pk-speed").textContent = `${Math.round(state.peaks.speed)} km/h`;
    $("#pk-boost").textContent = state.peaks.boost != null ? `${state.peaks.boost.toFixed(2)} bar` : na;
    $("#pk-oil").textContent = state.peaks.oil != null ? `${Math.round(state.peaks.oil)} °C` : na;
    $("#pk-volt").textContent = state.peaks.minVolt != null ? `${state.peaks.minVolt.toFixed(2)} V` : na;
    $("#pk-0100").textContent = state.peaks.zero100 != null ? `${state.peaks.zero100.toFixed(2)} s` : na;
  }

  function resetPeaks() {
    state.peaks = makeEmptyPeaks();
    state.zero100StartTs = null;
    state.zero100Armed = false;
    renderPeaks();
  }

  // ------------------------------------------------------------------------
  // State
  // ------------------------------------------------------------------------
  const state = {
    mode: "observer",
    latest: null,
    lastAutoFollowKey: "",
    esysLoaded: false,
    esysData: null,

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
  };

  // ------------------------------------------------------------------------
  // Navigation & Keyboard Shortcuts
  // ------------------------------------------------------------------------
  const TAB_ORDER = ["overview", "ista", "telemetry", "esys", "safety"];

  function switchTab(tabId) {
    $$(".rail-btn").forEach((b) => {
      const active = b.dataset.tab === tabId;
      b.classList.toggle("active", active);
      if (active) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    });
    $$(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${tabId}`));
    if (tabId === "esys" && !state.esysLoaded) loadEsysOverview();
    if (tabId === "telemetry") drawAllCharts();
  }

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

  function setMode(mode) {
    state.mode = mode;
    const obs = mode === "observer";
    $("#btn-mode-observer").classList.toggle("active", obs);
    $("#btn-mode-observer").setAttribute("aria-pressed", obs ? "true" : "false");
    $("#btn-mode-live").classList.toggle("active", !obs);
    $("#btn-mode-live").setAttribute("aria-pressed", !obs ? "true" : "false");
    if (obs) {
      stopLivePolling();
      $("#yield-banner").classList.add("hidden");
    } else {
      switchTab("telemetry");
    }
  }

  $("#btn-mode-observer").addEventListener("click", () => setMode("observer"));
  $("#btn-mode-live").addEventListener("click", () => setMode("live"));

  // ------------------------------------------------------------------------
  // Native <dialog> Media Viewer (zero broken <img> in initial DOM)
  // ------------------------------------------------------------------------
  const mediaDialog = $("#media-dialog");
  function openMediaDialog(url, caption) {
    const stage = $("#media-dialog-stage");
    stage.innerHTML = "";
    const img = document.createElement("img");
    img.src = url;
    img.alt = caption || "Ilustracja ISTA+";
    stage.appendChild(img);
    $("#media-dialog-cap").textContent = caption || "Podgląd grafiki ISTA+";
    mediaDialog.showModal();
  }
  function closeMediaDialog() {
    mediaDialog.close();
    $("#media-dialog-stage").innerHTML = "";
  }
  $("#media-dialog-close").addEventListener("click", closeMediaDialog);
  mediaDialog.addEventListener("click", (e) => {
    if (e.target === mediaDialog) closeMediaDialog();
  });

  function wireMediaClicks(root) {
    root.querySelectorAll("[data-media-url]").forEach((el) => {
      el.addEventListener("click", () => openMediaDialog(el.dataset.mediaUrl, el.dataset.mediaCap || ""));
    });
  }

  function wireDocOpenClicks(root) {
    root.querySelectorAll("[data-open-doc]").forEach((el) => {
      el.addEventListener("click", () => {
        const docId = el.dataset.openDoc;
        const kind = el.dataset.openKind || "doc";
        const sourceDb = el.dataset.sourceDb || "";
        switchTab("ista");
        if (kind === "wiring") openIstaWiring(docId, sourceDb);
        else openIstaDocument(docId, sourceDb);
      });
    });
  }

  // ------------------------------------------------------------------------
  // Topbar, AI Strip, ECU Matrix, MCP Stream & Safety Render
  // ------------------------------------------------------------------------
  function applyStateSnapshot(st) {
    if (!st || !st.ok) return;
    state.latest = st;

    const ai = st.ai_state || {};
    const shield = st.shield || {};
    const vctx = st.vehicle_context || {};
    const arb = st.arbiter || {};
    const scfg = st.safety_config || {};

    // Top instrument bar
    const na = L("brak", "N/A");
    const vin = vctx.vin || ai.vin || "";
    $("#top-vin").textContent = vin || L("Brak sesji", "No session");
    if (state.telemetryMode === "live" && state.lastLiveVin && vin && vin !== state.lastLiveVin) {
      resetTelemetryBuffer("live", true);
    }
    if (vin) state.lastLiveVin = vin;
    const iface = vctx.interface || scfg.default_interface || "ENET";
    const ip = vctx.target_ip || scfg.default_enet_ip || "";
    $("#top-iface").textContent = ip ? `${iface} ${ip}` : iface;
    $("#top-volt").textContent = vctx.voltage_v != null ? `${Number(vctx.voltage_v).toFixed(2)} V` : na;
    $("#top-rpm").textContent = vctx.rpm != null ? `${Math.round(Number(vctx.rpm))} rpm` : na;
    $("#top-speed").textContent = vctx.vehicle_speed_kmh != null ? `${Math.round(Number(vctx.vehicle_speed_kmh))} km/h` : na;

    // Shield pill
    const sp = $("#shield-pill");
    const shState = shield.shield_state || "CLEAR";
    sp.classList.remove("state-ok", "state-warn", "state-danger");
    if (shState === "CLEAR") {
      sp.classList.add("state-ok");
      $("#shield-text").textContent = L("Magistrala wolna", "Bus free");
    } else if (shState === "UNRESOLVED_LATCH") {
      sp.classList.add("state-danger");
      $("#shield-text").textContent = L("Blokada UNKNOWN", "UNKNOWN Latch");
    } else {
      sp.classList.add("state-warn");
      const rem = shield.cooldown_remaining_s ? ` (${shield.cooldown_remaining_s} s)` : "";
      const labels = {
        AI_ACTIVE: L("AI aktywne", "AI active"),
        AI_COOLDOWN: L("Wyciszanie po AI", "AI cooldown"),
        PLAN_PENDING: L("Aktywny plan_hash", "Pending plan_hash"),
        BUS_LOCKED: L("Magistrala zajęta", "Bus locked"),
        EXTERNAL_BMW_TOOL: L("Zewnętrzne narzędzie BMW", "External BMW tool"),
      };
      $("#shield-text").textContent = `${labels[shState] || shState}${rem}`;
    }
    sp.title = shield.reason_pl || "";

    // AI-Priority Yield banner
    if (state.pollingActive && !shield.live_polling_allowed) {
      state.pollingYielded = true;
      $("#yield-banner-text").textContent = L(shield.reason_pl || "Odczyt live wstrzymany. AI przejęło magistralę.", "Live read paused. AI acquired the vehicle bus.");
      $("#yield-banner").classList.remove("hidden");
    } else if (state.pollingActive && shield.live_polling_allowed && state.pollingYielded) {
      state.pollingYielded = false;
      $("#yield-banner").classList.add("hidden");
    } else if (!state.pollingActive) {
      $("#yield-banner").classList.add("hidden");
    }

    // AI status strip
    const strip = $("#ai-strip");
    strip.classList.toggle("is-active", Boolean(ai.ai_active));
    strip.classList.toggle("is-danger", ai.severity === "danger" || shState === "UNRESOLVED_LATCH");
    $("#ai-phase").textContent = ai.current_phase || "IDLE";
    $("#ai-narration").textContent = localizeNarration(ai.narration_pl || "Gotowy. Oczekiwanie na polecenie MCP.", ai.current_tool);
    $("#ai-detail").textContent = localizeNarration(ai.detail_pl || "Nasłuch strumienia MCP w trybie pasywnym.", "");
    $("#ai-tool").textContent = ai.current_tool || L("brak narzędzia", "no tool");
    const badge = $("#ai-badge");
    badge.textContent = ai.badge || L("Czuwanie", "Standby");
    badge.className = `tag tag-${ai.severity || "info"}`;
    const callsN = ai.tool_call_count || 0;
    $("#ai-call-count").textContent = L(`${callsN} wywołań`, `${callsN} calls`);

    const dmes = (scfg.protected_dme_addresses || ["0x12", "0x13"]).join(" / ");
    const dmeLockEl = $("#hero-dme-lock");
    if (scfg.dme_protection_enabled) {
      dmeLockEl.textContent = L(`DME ${dmes} chronione`, `DME ${dmes} protected`);
      dmeLockEl.className = "tag tag-danger mono";
    } else {
      dmeLockEl.textContent = L("DME: pełny dostęp (odblokowane)", "DME: full access (unlocked)");
      dmeLockEl.className = "tag tag-ok mono";
    }

    const planBadge = $("#ai-plan-badge");
    if (ai.pending_plan_hash_prefix) {
      planBadge.textContent = `Plan ${ai.pending_plan_hash_prefix}`;
      planBadge.classList.remove("hidden");
    } else {
      planBadge.classList.add("hidden");
    }

    // ECU Topology Matrix (VIN-scoped so previous vehicle faults never bleed into new VIN, #54)
    renderEcuMatrix(st.ecu_catalog || [], ai, scfg, vin);

    // MCP Stream
    renderStream(st.recent_events || []);

    // Auto-Follow Inspector
    if ($("#chk-autofollow").checked && ai.last_auto_follow) {
      const afKey = `${ai.last_auto_follow.ts}:${ai.last_auto_follow.type}:${ai.last_auto_follow.doc_id || ai.last_auto_follow.stream_id || ai.last_auto_follow.query || ai.last_auto_follow.fault_hex || ""}`;
      if (afKey !== state.lastAutoFollowKey) {
        state.lastAutoFollowKey = afKey;
        renderAutoFollow(ai.last_auto_follow);
      }
    }

    // Piggyback readings into instruments when idle (also clear stale readings when absent, #56)
    if (!state.demoTimer && !state.pollingActive) {
      updateInstrument("inst-volt", vctx.voltage_v ?? null, 10, 15.5, 2);
      updateInstrument("inst-rpm", vctx.rpm ?? null, 0, 7500, 0);
      updateInstrument("inst-speed", vctx.vehicle_speed_kmh ?? null, 0, 280, 0);
    }

    // Safety & Arbiter view
    renderSafetyView(arb, scfg, shield, st.audit_tail || []);
  }

  function cleanUiCopy(txt) {
    return String(txt || "").replace(/[\u{1F300}-\u{1FAFF}\u26A1\u26D4\u26A0\uFE0F]/gu, "").trim();
  }

  function renderEcuMatrix(catalog, ai, scfg, currentVin) {
    const grid = $("#ecu-topology-grid");
    const rawHealth = ai.last_health_snapshot || {};
    const curV = String(currentVin || "").trim().toUpperCase();
    const hV = String(rawHealth.vin || "").trim().toUpperCase();
    const health = (curV && hV && curV !== hV) ? {} : rawHealth;
    const faultEcus = new Set();
    const okEcus = new Set();

    (health.fault_ecu_ids || []).forEach((tok) => {
      const s = String(tok || "").toUpperCase();
      if (s) faultEcus.add(s);
    });
    (health.dtcs || []).forEach((d) => {
      [d.group, d.ecu, d.sgbd, d.module].forEach((tok) => {
        const s = String(tok || "").toUpperCase();
        if (s) faultEcus.add(s);
      });
    });
    (health.ecus || []).forEach((e) => {
      if (!e || e.responding === false || e.dtc_read_ok === false) return;
      [e.group, e.name, e.ecu, e.sgbd].forEach((tok) => {
        const s = String(tok || "").toUpperCase();
        if (s) okEcus.add(s);
      });
    });
    const activeTarget = String(ai.target_ecu || "").toUpperCase();

    grid.innerHTML = catalog.map((ec) => {
      const nameU = String(ec.name || "").toUpperCase();
      const grpU = String(ec.grp || "").toUpperCase();
      const hexU = String(ec.diag_hex || "").toUpperCase();
      let cls = "ecu-cell";
      if (ec.protected && scfg.dme_protection_enabled) cls += " state-protected";
      if (faultEcus.has(nameU) || faultEcus.has(grpU)) cls += " state-fault";
      else if (okEcus.has(nameU) || okEcus.has(grpU)) cls += " state-ok";
      if (activeTarget && (nameU.includes(activeTarget) || grpU.includes(activeTarget) || hexU.includes(activeTarget))) {
        cls += " state-active";
      }
      const shortQuery = String(ec.name || "").split("/")[0].trim();
      return `
        <button class="${cls}" type="button" data-ecu-query="${esc(shortQuery)}" title="${esc(ec.role)} (${esc(ec.grp)}). Kliknij, aby wyszukać schematy w ISTA+.">
          <span class="ecu-row-top">
            <span class="ecu-name">${esc(ec.name)}</span>
            <span class="ecu-hex mono">${esc(ec.diag_hex)}</span>
          </span>
          <span class="ecu-role">${esc(ec.role)}</span>
        </button>
      `;
    }).join("");

    grid.querySelectorAll("[data-ecu-query]").forEach((btn) => {
      btn.addEventListener("click", () => {
        switchTab("ista");
        $("#ista-mode").value = "wiring";
        $("#ista-query").value = btn.dataset.ecuQuery;
        runIstaSearch();
      });
    });
  }

  function renderStream(events) {
    const el = $("#mcp-timeline");
    const visible = events.slice(0, 50);
    $("#timeline-count").textContent = events.length > 50
      ? L(`50 z ${events.length} zdarzeń`, `50 of ${events.length} events`)
      : L(`${events.length} zdarzeń`, `${events.length} events`);
    if (!events.length) {
      el.innerHTML = `<div class="empty-box"><p>${esc(L("Brak zarejestrowanych wywołań w tej sesji. Uruchom narzędzie MCP w czacie, aby zobaczyć jego przebieg i czas wykonania.", "No recorded tool calls in this session yet. Invoke an MCP tool in chat to watch its progress and latency."))}</p></div>`;
      return;
    }
    const endedIds = new Set(events.filter((e) => e && e.stage === "end" && e.id).map((e) => e.id));
    el.innerHTML = visible.map((ev) => {
      const sev = ev.severity || "info";
      const dur = ev.duration_ms != null
        ? `${Math.round(ev.duration_ms)} ms`
        : (ev.stage === "start" ? (endedIds.has(ev.id) ? L("zakończone", "completed") : L("w toku", "running")) : "");
      return `
        <div class="stream-row">
          <div class="stream-top">
            <span class="tag tag-${esc(sev)}">${esc(ev.badge || ev.phase || "MCP")}</span>
            <span class="mono" style="font-size:11.5px;color:var(--fg-muted);">${esc(fmtTime(ev.ts))}${dur ? ` (${esc(dur)})` : ""}</span>
          </div>
          <div class="stream-title">${esc(localizeNarration(ev.title_pl || ev.tool, ev.tool))}</div>
          ${ev.detail_pl ? `<div class="stream-detail">${esc(localizeNarration(ev.detail_pl, ev.tool))}</div>` : ""}
          <div class="stream-meta mono">
            <span>${esc(ev.tool || "")}</span>
            ${ev.target_ecu ? `<span>ECU ${esc(ev.target_ecu)}</span>` : ""}
            ${ev.vin ? `<span>VIN ${esc(ev.vin)}</span>` : ""}
          </div>
        </div>
      `;
    }).join("");
  }

  async function renderAutoFollow(af) {
    const myGen = (state.autoFollowGen = (state.autoFollowGen || 0) + 1);
    const body = $("#spotlight-body");
    $("#spotlight-type").textContent = af.title || af.type || "Kontekst";

    if (af.type === "fault" && af.fault_hex) {
      body.innerHTML = `<div class="empty-box"><p>Wczytywanie opisu błędu ${esc(af.fault_hex)}...</p></div>`;
      const data = await fetchJson(`/api/ista/fault/${encodeURIComponent(af.fault_hex)}`);
      if (myGen !== state.autoFollowGen) return;
      body.innerHTML = buildFaultHtml(data, true);
      wireDocOpenClicks(body);
    } else if (af.type === "document" && af.doc_id) {
      body.innerHTML = `<div class="empty-box"><p>Wczytywanie dokumentu ${esc(af.doc_id)}...</p></div>`;
      const data = await fetchJson(`/api/ista/document/${encodeURIComponent(af.doc_id)}`);
      if (myGen !== state.autoFollowGen) return;
      body.innerHTML = buildDocumentHtml(data);
      wireMediaClicks(body);
    } else if (af.type === "wiring" && af.doc_id) {
      body.innerHTML = `<div class="empty-box"><p>Wczytywanie schematu ${esc(af.doc_id)}...</p></div>`;
      const data = await fetchJson(`/api/ista/wiring/${encodeURIComponent(af.doc_id)}`);
      if (myGen !== state.autoFollowGen) return;
      if (data.svg_url) {
        body.innerHTML = `
          <div style="margin-bottom:10px;">
            <button class="btn btn-sm btn-primary" id="btn-af-wiring" type="button">Otwórz schemat z powiększeniem w ISTA+</button>
          </div>
          <div class="media-item" data-media-url="${esc(data.svg_url)}" data-media-cap="${esc(af.title)}">
            <img src="${esc(data.svg_url)}" alt="${esc(af.title)}" style="height:260px;" />
          </div>
        `;
        wireMediaClicks(body);
        body.querySelector("#btn-af-wiring").addEventListener("click", () => {
          switchTab("ista");
          openIstaWiring(af.doc_id);
        });
      } else {
        body.innerHTML = `<div class="empty-box"><p>Schemat ${esc(af.doc_id)} nie zawiera grafiki SVG.</p></div>`;
      }
    } else if (af.type === "wiring") {
      if (af.media_filename || af.stream_id) {
        const fname = af.media_filename || `ista_stream_${af.stream_id}.svg`;
        const sUrl = `/api/media/${encodeURIComponent(fname)}`;
        body.innerHTML = `
          <div class="media-item" data-media-url="${esc(sUrl)}" data-media-cap="${esc(af.title || `Stream ${af.stream_id || fname}`)}">
            <img src="${esc(sUrl)}" alt="${esc(af.title || `Stream ${af.stream_id || fname}`)}" style="height:260px;" />
          </div>
        `;
        wireMediaClicks(body);
      } else if (af.query) {
        body.innerHTML = `<div class="empty-box"><p>Wyszukiwanie schematów SSP dla „${esc(af.query)}”...</p></div>`;
        const data = await fetchJson(`/api/ista/search?info_type=SSP&q=${encodeURIComponent(af.query)}&limit=8`);
        if (myGen !== state.autoFollowGen) return;
        const hits = data.results || [];
        if (hits.length) {
          body.innerHTML = hits.map((h) => `
            <div class="doc-card">
              <div class="doc-title">${esc(h.title || h.doc_id)}</div>
              <div class="doc-meta"><span class="badge">${esc(h.doc_type || "SSP")}</span><span class="mono">${esc(h.doc_id || "")}</span></div>
              <button class="btn btn-sm" data-open-doc="${esc(h.doc_id || "")}" data-open-kind="wiring" data-source-db="${esc(h.source_db || "")}" type="button">Otwórz w ISTA+</button>
            </div>
          `).join("");
          wireDocOpenClicks(body);
        } else {
          body.innerHTML = `<div class="empty-box"><p>Brak schematów SSP pasujących do „${esc(af.query)}”.</p></div>`;
        }
      } else {
        body.innerHTML = `<div class="empty-box"><p>Oczekiwanie na szczegóły schematu elektrycznego SSP...</p></div>`;
      }
    } else if (af.type === "health_report") {
      const s = af.summary || {};
      const dtcRows = (af.dtcs || []).slice(0, 15).map((d) => {
        const hex = d.fault_hex || d.code_hex || d.code || d.hex || "";
        return `<tr>
          <td class="mono">${esc(hex)}</td>
          <td>${esc(d.sgbd || d.ecu || d.group || "")}</td>
          <td>${esc(d.ecu_text || d.description || d.text || "")}</td>
          <td>${hex ? `<button class="btn btn-sm" data-open-fault="${esc(hex)}" type="button">ISTA+</button>` : ""}</td>
        </tr>`;
      }).join("");
      body.innerHTML = `
        <div class="summary-bar" style="margin-bottom:10px;">
          <div class="sum-item"><span>Błędy DTC</span><strong class="mono">${esc(s.dtc_count ?? 0)}</strong></div>
          <div class="sum-item"><span>Sterowniki</span><strong class="mono">${esc(s.ecus_scanned ?? 0)}</strong></div>
          <div class="sum-item"><span>Napięcie KL30</span><strong class="mono">${s.voltage_v != null ? `${Number(s.voltage_v).toFixed(2)} V` : "brak"}</strong></div>
        </div>
        ${dtcRows
          ? `<table class="grid-table"><thead><tr><th>Kod</th><th>ECU</th><th>Opis</th><th>Akcja</th></tr></thead><tbody>${dtcRows}</tbody></table>`
          : (Number(s.dtc_count || 0) > 0
            ? `<div class="empty-box"><p>Wykryto ${esc(s.dtc_count)} błędów DTC (szczegóły w pełnym raporcie).</p></div>`
            : `<div class="empty-box"><p>Nie wykryto błędów DTC.</p></div>`)}
      `;
      body.querySelectorAll("[data-open-fault]").forEach((btn) => {
        btn.addEventListener("click", () => {
          switchTab("ista");
          $("#ista-mode").value = "fault";
          $("#ista-query").value = btn.dataset.openFault;
          runIstaSearch();
        });
      });
    } else if (af.type === "diff") {
      const rows = (af.differences || []).slice(0, 25).map((d) => `
        <tr>
          <td class="mono">${esc(d.did_hex || d.datagroup || d.did || d.group || d.ecu || "")}</td>
          <td>${esc(d.function_name || d.function || d.name || d.key || "")}</td>
          <td class="mono" style="color:var(--danger);">${esc(d.option_a || d.value_a_hex || (d.before ?? d.old ?? ""))}</td>
          <td class="mono" style="color:var(--ok);">${esc(d.option_b || d.value_b_hex || (d.after ?? d.new ?? ""))}</td>
        </tr>
      `).join("");
      body.innerHTML = rows
        ? `<table class="grid-table"><thead><tr><th>Grupa</th><th>Parametr</th><th>Przed</th><th>Po</th></tr></thead><tbody>${rows}</tbody></table>`
        : `<div class="empty-box"><p>Liczba wykrytych różnic: ${esc(af.diff_count ?? 0)}.</p></div>`;
    }
  }

  function renderSafetyView(arb, scfg, shield, auditTail) {
    const unres = arb.unresolved_operation || {};
    const rawOwner = String(arb.owner || "");
    const holder = (arb.locked && rawOwner && rawOwner.toLowerCase() !== "none") ? rawOwner : "";
    const esysOpen = Boolean(arb.esys_server_connection_open);

    const badge = $("#arb-state-badge");
    const shState = shield.shield_state || "CLEAR";
    if (unres.active || shState === "UNRESOLVED_LATCH") {
      badge.textContent = "Blokada UNKNOWN";
      badge.className = "tag tag-danger";
    } else if (shState === "EXTERNAL_BMW_TOOL") {
      badge.textContent = "Zewnętrzne narzędzie BMW";
      badge.className = "tag tag-warn";
    } else if (arb.locked || holder || esysOpen || shState !== "CLEAR") {
      const shLabel = holder || (esysOpen ? "esys_server" : shState);
      badge.textContent = `Zajęta (${shLabel})`;
      badge.className = "tag tag-warn";
    } else {
      badge.textContent = "Wolna";
      badge.className = "tag tag-ok";
    }

    const extProcs = Array.isArray(arb.external_bmw_processes) ? arb.external_bmw_processes : [];
    const extState = arb.external_bus_state?.state || "clear";
    const arbRows = [
      ["Tarcza priorytetu AI", shield.shield_state || "CLEAR"],
      ["Posiadacz magistrali", holder || "brak (wolna)"],
      ["Sesja E-Sys Server", esysOpen ? "Aktywna" : "Zamknięta"],
      ["Zewnętrzne procesy BMW", extProcs.length ? extProcs.join(", ") : extState],
      ["Blokada unresolved", unres.active ? `Aktywna (${unres.operation || "nieznana"})` : "Brak"],
      ["Tryb serwera UI", "Zero-Write (brak endpointów zapisu)"],
    ];
    $("#arbiter-details").innerHTML = renderKvTable(arbRows);

    const safRows = [
      [
        L("Ochrona DME / DDE", "DME / DDE protection"),
        scfg.dme_protection_enabled
          ? L(`Aktywna (${(scfg.protected_dme_addresses || []).join(", ")})`, `Active (${(scfg.protected_dme_addresses || []).join(", ")})`)
          : L("Wyłączona — pełny dostęp", "Disabled — full access"),
      ],
      ["Minimalne napięcie (kodowanie)", `${scfg.min_voltage_coding_v ?? 12.2} V`],
      ["Minimalne napięcie (flash)", `${scfg.min_voltage_flash_v ?? 13.2} V`],
      ["Wymagany Golden Backup", scfg.require_golden_backup ? "Tak" : "Nie"],
      ["Wymagana świeża telemetria", scfg.require_measured_telemetry_for_live_writes ? "Tak (RPM=0, 0 km/h)" : "Nie"],
      ["Mutujący TestAutomation", scfg.allow_mutating_test_automation ? "Dozwolony" : "Zablokowany"],
    ];
    $("#safety-details").innerHTML = renderKvTable(safRows);

    $("#audit-count").textContent = `${auditTail.length} wpisów`;
    if (!auditTail.length) {
      $("#audit-log-table").innerHTML = `<div class="empty-box"><p>Brak wpisów w dzienniku audytu.</p></div>`;
    } else {
      $("#audit-log-table").innerHTML = `
        <table class="grid-table">
          <thead><tr><th>Czas</th><th>Zdarzenie</th><th>Faza</th><th>VIN</th><th>Szczegóły</th></tr></thead>
          <tbody>
            ${auditTail.map((r) => {
              const p = (r && typeof r.payload === "object" && r.payload) ? r.payload : {};
              const phase = p.phase || p.risk || r.phase || r.risk || "audit";
              const vin = p.vin || r.vin || "";
              const detail = p.reason || p.op || p.operation || p.action || p.cmd || p.procedure || p.target || r.reason || r.op || r.operation || JSON.stringify(p && Object.keys(p).length ? p : r).slice(0, 150);
              return `
              <tr>
                <td class="mono">${esc(r.ts || r.timestamp || r.timestamp_utc || "")}</td>
                <td class="mono">${esc(r.event || r.audit_event || r._source || "")}</td>
                <td><span class="tag tag-accent">${esc(phase)}</span></td>
                <td class="mono">${esc(vin)}</td>
                <td>${esc(detail)}</td>
              </tr>`;
            }).join("")}
          </tbody>
        </table>
      `;
    }
  }

  // ------------------------------------------------------------------------
  // VIEW 2: ISTA+ SEARCH, REPAIR IMAGES & SVG PAN/ZOOM
  // ------------------------------------------------------------------------
  function buildFaultHtml(data, compact = false) {
    if (!data || !data.ok) {
      return `<div class="empty-box"><p>Brak wyników w lokalnej bazie ISTA+: ${esc(data?.error || "nie znaleziono")}.</p></div>`;
    }
    const faults = data.fault_matches || data.faults || [];
    const docs = data.related_documents || data.documents || data.results || [];
    let html = "";
    if (faults.length) {
      html += `<h3>Opisy błędu (${faults.length})</h3>`;
      html += faults.slice(0, compact ? 5 : 20).map((f) => `
        <div class="list-row" style="cursor:default;">
          <div class="list-row-title mono">${esc(f.fault_code_hex || f.code || data.fault_hex || "")} ${esc(f.title || f.description || "")}</div>
          <div class="list-row-sub">${esc(f.ecu_group || f.ecu || "")}</div>
          ${f.explanation || f.repair_note ? `<div class="list-row-snippet">${esc(f.explanation || f.repair_note)}</div>` : ""}
        </div>
      `).join("");
    }
    if (docs.length) {
      html += `<h3>Powiązane dokumenty i procedury (${docs.length})</h3>`;
      html += docs.slice(0, compact ? 8 : 30).map((d) => renderIstaDocRow(d, false, 170)).join("");
    }
    if (!html) {
      html = `<div class="empty-box"><p>Brak bezpośrednich dokumentów dla kodu ${esc(data.fault_hex || "")} (dec ${esc(data.fault_decimal ?? "")}). Wyszukaj opis usterki w trybie Instrukcje i procedury.</p></div>`;
    }
    return html;
  }

  function buildDocumentHtml(data) {
    if (!data || !data.ok) {
      return `<div class="empty-box"><p>Nie udało się otworzyć dokumentu: ${esc(data?.error || "błąd odczytu")}.</p></div>`;
    }
    const media = (data.exported_media || []).filter((m) => m.url);
    if (!media.length && data.exported_url) {
      media.push({ url: data.exported_url });
    }
    const meta = [
      data.doc_type ? `<span class="tag tag-accent">${esc(data.doc_type)}</span>` : "",
      data.doc_id ? `<span class="tag tag-neutral mono">ID ${esc(data.doc_id)}</span>` : "",
      data.aw_number ? `<span class="tag tag-info mono">AW ${esc(data.aw_number)}</span>` : "",
      data.validity ? `<span class="tag tag-neutral">${esc(data.validity)}</span>` : "",
    ].join(" ");

    const mediaHtml = media.length
      ? `
        <h3>Ilustracje krok po kroku (${media.length}). Kliknij, aby powiększyć.</h3>
        <div class="media-grid">
          ${media.map((m, idx) => `
            <button class="media-item" type="button" data-media-url="${esc(m.url)}" data-media-cap="${esc(data.title || data.doc_id)} (Ilustracja ${idx + 1})">
              <img src="${esc(m.url)}" alt="Ilustracja ${idx + 1}" />
              <span class="media-label">Ilustracja ${idx + 1}</span>
            </button>
          `).join("")}
        </div>
      `
      : "";

    const bodyText = data.text || data.text_content || data.content || "";
    return `
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px;">${meta}</div>
      ${mediaHtml}
      <h3>Treść procedury</h3>
      <div class="prose-doc">${esc(bodyText || "Dokument nie zawiera warstwy tekstowej. Zobacz ilustracje powyżej.")}</div>
    `;
  }

  async function openIstaDocument(docId, sourceDb = "") {
    const gen = (state.istaViewGen = (state.istaViewGen || 0) + 1);
    $("#svg-controls").classList.add("hidden");
    $("#ista-doc-title").textContent = `Wczytywanie ${docId}...`;
    $("#ista-viewer-body").innerHTML = `<div class="empty-box"><p>Pobieranie dokumentu i eksportowanie ilustracji z ISTA+ SQLite...</p></div>`;
    const qs = sourceDb ? `?source_db=${encodeURIComponent(sourceDb)}` : "";
    const data = await fetchJson(`/api/ista/document/${encodeURIComponent(docId)}${qs}`);
    if (gen !== state.istaViewGen) return;
    $("#ista-doc-title").textContent = data.title || `Dokument ${docId}`;
    $("#ista-viewer-body").innerHTML = buildDocumentHtml(data);
    wireMediaClicks($("#ista-viewer-body"));
  }

  function updateSvgTransform() {
    const st = $("#svg-stage");
    if (st) st.style.transform = `translate(${state.svgX}px, ${state.svgY}px) scale(${state.svgScale})`;
  }

  window.addEventListener("mousemove", (e) => {
    if (!state.svgDragging) return;
    if ((e.buttons & 1) === 0) { state.svgDragging = false; return; }
    state.svgX = e.clientX - state.svgDragStart.x;
    state.svgY = e.clientY - state.svgDragStart.y;
    updateSvgTransform();
  });
  window.addEventListener("mouseup", () => { state.svgDragging = false; });

  function initSvgPanZoom() {
    const vp = $("#svg-viewport");
    if (!vp) return;
    vp.addEventListener("wheel", (e) => {
      if (e.deltaY === 0) return;
      e.preventDefault();
      state.svgScale = Math.max(0.4, Math.min(8, state.svgScale * (e.deltaY < 0 ? 1.15 : 0.87)));
      updateSvgTransform();
    }, { passive: false });
    vp.addEventListener("mousedown", (e) => {
      if (e.button !== 0) return;
      state.svgDragging = true;
      state.svgDragStart = { x: e.clientX - state.svgX, y: e.clientY - state.svgY };
    });
  }

  $("#btn-svg-zoom-in").addEventListener("click", () => { state.svgScale = Math.min(8, state.svgScale * 1.25); updateSvgTransform(); });
  $("#btn-svg-zoom-out").addEventListener("click", () => { state.svgScale = Math.max(0.4, state.svgScale * 0.8); updateSvgTransform(); });
  $("#btn-svg-reset").addEventListener("click", () => { state.svgScale = 1; state.svgX = 0; state.svgY = 0; updateSvgTransform(); });

  async function openIstaWiring(docId, sourceDb = "") {
    const gen = (state.istaViewGen = (state.istaViewGen || 0) + 1);
    $("#ista-doc-title").textContent = `Wczytywanie schematu ${docId}...`;
    $("#ista-viewer-body").innerHTML = `<div class="empty-box"><p>Eksportowanie schematu elektrycznego SSP...</p></div>`;
    const qs = sourceDb ? `?source_db=${encodeURIComponent(sourceDb)}` : "";
    const data = await fetchJson(`/api/ista/wiring/${encodeURIComponent(docId)}${qs}`);
    if (gen !== state.istaViewGen) return;
    $("#ista-doc-title").textContent = data.title || `Schemat ${docId}`;
    if (data.ok && data.svg_url) {
      $("#svg-controls").classList.remove("hidden");
      state.svgDragging = false;
      state.svgScale = 1;
      state.svgX = 0;
      state.svgY = 0;
      const allComps = (
        data.components
        || data.component_ids
        || [...(data.control_units || []), ...(data.fuses || []), ...(data.connectors || []), ...(data.splices || [])]
      );
      const comps = allComps.slice(0, 40);
      const hiddenComps = Math.max(0, allComps.length - comps.length);
      $("#ista-viewer-body").innerHTML = `
        <div class="svg-viewport" id="svg-viewport">
          <div class="svg-stage" id="svg-stage">
            <img src="${esc(data.svg_url)}" alt="Schemat SSP ${esc(docId)}" draggable="false" />
          </div>
        </div>
        ${comps.length ? `<h3>Komponenty na schemacie</h3><div style="display:flex;gap:5px;flex-wrap:wrap;">${comps.map((c) => `<span class="tag tag-neutral mono">${esc(c)}</span>`).join("")}${hiddenComps > 0 ? `<span class="tag tag-warn mono">+${hiddenComps} więcej (łącznie ${allComps.length})</span>` : ""}</div>` : ""}
      `;
      initSvgPanZoom();
    } else {
      $("#svg-controls").classList.add("hidden");
      $("#ista-viewer-body").innerHTML = `<div class="empty-box"><p>Ten wpis nie zawiera warstwy graficznej SVG. ${esc(data.error || "")}</p></div>`;
    }
  }

  async function runIstaSearch() {
    const mode = $("#ista-mode").value;
    const q = ($("#ista-query").value || "").trim();
    const model = ($("#ista-model").value || "").trim();
    if (!q) return;

    const gen = (state.istaViewGen = (state.istaViewGen || 0) + 1);
    const listEl = $("#ista-results-list");
    const viewerEl = $("#ista-viewer-body");
    $("#svg-controls").classList.add("hidden");
    listEl.innerHTML = `<div class="empty-box"><p>Przeszukiwanie lokalnej bazy ISTA+...</p></div>`;

    if (mode === "vin") {
      const data = await fetchJson(`/api/ista/vin/${encodeURIComponent(q)}`);
      if (gen !== state.istaViewGen) return;
      const tci = data.type_code_info || {};
      $("#ista-results-count").textContent = data.ok ? "1" : "0";
      listEl.innerHTML = `<button class="list-row selected" type="button"><span class="list-row-title mono">${esc(q.toUpperCase())}</span><span class="list-row-sub">${esc(`${tci.chassis || ""} ${tci.model || data.manufacturer || ""}`.trim())}</span></button>`;
      $("#ista-doc-title").textContent = `Dekoder VIN ${q.toUpperCase()}`;
      const flat = { ...data, ...tci };
      const rows = Object.entries(flat).filter(([k, v]) => k !== "ok" && v !== null && v !== "" && typeof v !== "object");
      viewerEl.innerHTML = renderKvTable(rows);
      return;
    }

    if (mode === "fault") {
      const data = await fetchJson(`/api/ista/fault/${encodeURIComponent(q)}?model=${encodeURIComponent(model)}`);
      if (gen !== state.istaViewGen) return;
      if (data.ok === false) {
        $("#ista-results-count").textContent = "0";
        listEl.innerHTML = `<div class="empty-box" style="color:var(--danger);"><p>Błąd wyszukiwania błędu DTC: ${esc(data.error || "nieznany błąd")}</p></div>`;
        return;
      }
      const docs = data.related_documents || data.documents || data.results || [];
      $("#ista-results-count").textContent = String(docs.length || (data.fault_matches || []).length);
      listEl.innerHTML = buildFaultHtml(data, false);
      wireDocOpenClicks(listEl);
      $("#ista-doc-title").textContent = `Błąd DTC ${q.toUpperCase()}`;
      viewerEl.innerHTML = docs.length
        ? `<div class="empty-box"><p>Znaleziono ${docs.length} dokumentów. Wybierz wpis po lewej, aby otworzyć instrukcję naprawy i ilustracje.</p></div>`
        : buildFaultHtml(data, false);
      return;
    }

    if (mode === "torques") {
      const data = await fetchJson(`/api/ista/torques?q=${encodeURIComponent(q)}&model=${encodeURIComponent(model)}`);
      if (gen !== state.istaViewGen) return;
      const isPartial = Boolean(data.partial_ok || data.partial);
      if (data.ok === false && !isPartial) {
        $("#ista-results-count").textContent = "0";
        listEl.innerHTML = `<div class="empty-box" style="color:var(--danger);"><p>Błąd wyszukiwania specyfikacji: ${esc(data.error || "nieznany błąd")}</p></div>`;
        return;
      }
      const warnText = (Array.isArray(data.warnings) && data.warnings.length ? data.warnings.join(" | ") : "") || data.error || "jedna z baz (momenty/płyny) zwróciła błąd";
      const partialBanner = isPartial
        ? `<div class="empty-box" style="color:var(--warn,#e0a030);margin-bottom:8px;padding:8px;"><p>Wyniki częściowe: ${esc(warnText)}</p></div>`
        : "";
      const tItems = (Array.isArray(data.torques?.torques) && data.torques.torques.length ? data.torques.torques : null)
        || (Array.isArray(data.torques?.documents) && data.torques.documents.length ? data.torques.documents : null)
        || data.torques?.results || [];
      const fItems = (Array.isArray(data.fluids_and_specs?.specs) && data.fluids_and_specs.specs.length ? data.fluids_and_specs.specs : null)
        || (Array.isArray(data.fluids_and_specs?.results) && data.fluids_and_specs.results.length ? data.fluids_and_specs.results : null)
        || data.fluids_and_specs?.documents || [];
      const all = [...tItems.map((x) => ({ ...x, _cat: "Moment" })), ...fItems.map((x) => ({ ...x, _cat: "Specyfikacja" }))];
      $("#ista-results-count").textContent = String(all.length);
      if (!all.length) {
        listEl.innerHTML = `${partialBanner}<div class="empty-box"><p>Brak momentów dokręcania lub płynów dla zapytania "${esc(q)}".</p></div>`;
        return;
      }
      listEl.innerHTML = partialBanner + all.map((it) => `
        <button class="list-row" type="button" data-open-doc="${esc(it.doc_id || it.id || "")}" data-open-kind="doc" data-source-db="${esc(it.source_db || "")}">
          <span class="list-row-title"><span class="tag tag-accent">${esc(it._cat)}</span> ${esc(it.title || it.component || it.parameter || it.doc_title || it.doc_id || "")}</span>
          <span class="list-row-sub">${esc((Array.isArray(it.torque_values) ? it.torque_values.join(", ") : it.torque) || it.value || it.snippet || it.validity || "")}</span>
        </button>
      `).join("");
      wireDocOpenClicks(listEl);
      $("#ista-doc-title").textContent = `Momenty dokręcania (${q})`;
      viewerEl.innerHTML = `<div class="empty-box"><p>Wybierz wpis po lewej, aby wyświetlić pełny dokument z momentami i ilustracjami.</p></div>`;
      return;
    }

    const infoType = mode === "wiring" ? "SSP" : "";
    const data = await fetchJson(`/api/ista/search?q=${encodeURIComponent(q)}&info_type=${encodeURIComponent(infoType)}&model=${encodeURIComponent(model)}&limit=30`);
    if (gen !== state.istaViewGen) return;
    if (data.ok === false || (data._http_status && data._http_status >= 400)) {
      $("#ista-results-count").textContent = "0";
      listEl.innerHTML = `<div class="empty-box" style="color:var(--danger);"><p>Błąd wyszukiwania w bazie ISTA+: ${esc(data.error || `HTTP ${data._http_status}`)}</p></div>`;
      return;
    }
    const rows = data.results || data.documents || data.matches || [];
    $("#ista-results-count").textContent = String(rows.length);
    if (!rows.length) {
      listEl.innerHTML = `<div class="empty-box"><p>Brak dokumentów dla zapytania "${esc(q)}".</p></div>`;
      return;
    }
    listEl.innerHTML = rows.map((d) => renderIstaDocRow(d, mode === "wiring", 140)).join("");
    wireDocOpenClicks(listEl);
  }

  $("#ista-search-form").addEventListener("submit", (e) => { e.preventDefault(); runIstaSearch(); });
  $$("[data-ista-q]").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("#ista-mode").value = btn.dataset.istaM;
      $("#ista-query").value = btn.dataset.istaQ;
      runIstaSearch();
    });
  });

  // ------------------------------------------------------------------------
  // VIEW 3: PRECISION INSTRUMENTS & MULTI-SERIES CANVAS CHARTS
  // ------------------------------------------------------------------------
  const INSTRUMENTS = {
    "inst-rpm":   { label: "Obroty silnika", labelEn: "Engine RPM",   unit: "rpm",  min: 0,    max: 7500, warn: 6000, danger: 6700, cls: "" },
    "inst-speed": { label: "Prędkość",       labelEn: "Speed",        unit: "km/h", min: 0,    max: 280,  warn: 220,  danger: 260,  cls: "zone-cyan" },
    "inst-boost": { label: "Doładowanie",    labelEn: "Boost",        unit: "bar",  min: -0.8, max: 2.2,  warn: 1.7,  danger: 2.0,  cls: "" },
    "inst-volt":  { label: "Napięcie KL30",  labelEn: "KL30 Voltage", unit: "V",    min: 10.0, max: 15.5, warnLow: 12.2, dangerLow: 11.8, cls: "zone-ok" },
    "inst-temp":  { label: "Temp. oleju",    labelEn: "Oil Temp",     unit: "°C",   min: 40,   max: 140,  warn: 115,  danger: 128,  cls: "zone-warn" },
  };

  function initInstruments() {
    Object.entries(INSTRUMENTS).forEach(([id, cfg]) => {
      const el = document.getElementById(id);
      if (!el) return;
      el.innerHTML = `
        <div class="inst-head">
          <span>${esc(L(cfg.label, cfg.labelEn))}</span>
          <span class="mono" id="status-${id}" style="font-size:11.5px;color:var(--fg-muted);">OK</span>
        </div>
        <div class="inst-reading">
          <span class="inst-num mono" id="val-${id}">0</span>
          <span class="inst-unit">${esc(cfg.unit)}</span>
        </div>
        <div class="inst-bar-track">
          <div class="inst-bar-fill ${cfg.cls}" id="bar-${id}"></div>
        </div>
        <div class="inst-scale mono">
          <span>${cfg.min}</span>
          <span>${cfg.max} ${esc(cfg.unit)}</span>
        </div>
      `;
    });
  }

  function updateInstrument(id, val, min, max, decimals = 0) {
    const cfg = INSTRUMENTS[id];
    const numEl = document.getElementById(`val-${id}`);
    const barEl = document.getElementById(`bar-${id}`);
    const stEl = document.getElementById(`status-${id}`);
    if (!cfg || !numEl || !barEl) return;
    if (val == null || Number.isNaN(Number(val))) {
      numEl.textContent = "brak";
      barEl.style.width = "0%";
      if (stEl) stEl.textContent = "brak";
      return;
    }
    const n = Number(val);
    const pct = Math.max(0, Math.min(100, ((n - min) / (max - min)) * 100));
    numEl.textContent = decimals > 0 ? n.toFixed(decimals) : String(Math.round(n));
    barEl.style.width = `${pct.toFixed(1)}%`;

    let zone = cfg.cls;
    let stText = "OK";
    if (cfg.danger != null && n >= cfg.danger) { zone = "zone-danger"; stText = "WYSOKIE"; }
    else if (cfg.warn != null && n >= cfg.warn) { zone = "zone-warn"; stText = "UWAGA"; }
    else if (cfg.dangerLow != null && n <= cfg.dangerLow) { zone = "zone-danger"; stText = "NISKIE"; }
    else if (cfg.warnLow != null && n <= cfg.warnLow) { zone = "zone-warn"; stText = "UWAGA"; }

    barEl.className = `inst-bar-fill ${zone}`;
    if (stEl) stEl.textContent = stText;
  }

  initInstruments();

  function pushTelemetryPoint(pt) {
    state.samples.push(pt);
    if (state.samples.length > 120) state.samples.shift();

    updateInstrument("inst-rpm", pt.rpm, 0, 7500, 0);
    updateInstrument("inst-speed", pt.speed, 0, 280, 0);
    updateInstrument("inst-boost", pt.boost, -0.8, 2.2, 2);
    updateInstrument("inst-volt", pt.volt, 10.0, 15.5, 2);
    updateInstrument("inst-temp", pt.oil, 40, 140, 0);

    if (pt.rpm != null && pt.rpm > state.peaks.rpm) state.peaks.rpm = pt.rpm;
    if (pt.speed != null && pt.speed > state.peaks.speed) state.peaks.speed = pt.speed;
    if (pt.boost != null && (state.peaks.boost == null || pt.boost > state.peaks.boost)) state.peaks.boost = pt.boost;
    if (pt.oil != null && (state.peaks.oil == null || pt.oil > state.peaks.oil)) state.peaks.oil = pt.oil;
    if (pt.volt != null && pt.volt > 5 && (state.peaks.minVolt == null || pt.volt < state.peaks.minVolt)) state.peaks.minVolt = pt.volt;

    if (pt.speed != null) {
      if (pt.speed <= 1) {
        state.zero100StartTs = null;
        state.zero100Armed = true;
      } else if (state.zero100Armed && pt.speed > 3 && pt.speed < 100 && state.zero100StartTs == null) {
        state.zero100StartTs = pt.ts;
      } else if (pt.speed >= 100 && state.zero100StartTs != null) {
        const dt = pt.ts - state.zero100StartTs;
        if (dt > 1.5 && dt < 30 && (state.peaks.zero100 == null || dt < state.peaks.zero100)) state.peaks.zero100 = dt;
        state.zero100StartTs = null;
        state.zero100Armed = false;
      }
    }

    renderPeaks();
    $("#gauge-sample-meta").textContent = L(`${state.samples.length} próbek`, `${state.samples.length} samples`);

    drawAllCharts();
  }

  function drawChart(canvasId, seriesList) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return;
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(300, Math.floor(rect.width || 560));
    const h = 230;
    if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
      canvas.width = w * dpr;
      canvas.height = h * dpr;
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    // Subtle horizontal gridlines with axis ticks
    ctx.strokeStyle = "#1e1c30";
    ctx.lineWidth = 1;
    ctx.setLineDash([]);
    for (let i = 1; i <= 4; i++) {
      const y = Math.round((h / 5) * i) + 0.5;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    const pts = state.samples;
    if (pts.length < 2) {
      ctx.fillStyle = "#948db3";
      ctx.font = '13px "IBM Plex Sans", sans-serif';
      ctx.fillText("Oczekiwanie na próbki telemetrii (uruchom odczyt lub symulację biurkową).", 16, h / 2);
      return;
    }

    const padX = 14;
    const padY = 16;
    const plotW = w - padX * 2 - 74; // space on right for direct current value readout
    const plotH = h - padY * 2;

    seriesList.forEach((s, sIdx) => {
      const hasAny = pts.some((p) => p[s.key] != null);
      if (!hasAny) return;

      // Break chart line across null gaps instead of interpolating across missing samples (#145)
      ctx.beginPath();
      ctx.setLineDash(s.dash || []);
      let inSegment = false;
      const tMin = Number(pts[0]?.ts || 0);
      const tMax = Number(pts[pts.length - 1]?.ts || 0);
      const tSpan = tMax - tMin;
      pts.forEach((p, idx) => {
        const v = p[s.key];
        if (v == null) {
          inSegment = false;
          return;
        }
        const frac = (tSpan > 0.001 && Number.isFinite(Number(p.ts)))
          ? Math.max(0, Math.min(1, (Number(p.ts) - tMin) / tSpan))
          : (idx / Math.max(1, pts.length - 1));
        const x = padX + frac * plotW;
        const norm = Math.max(0, Math.min(1, (v - s.min) / (s.max - s.min)));
        const y = padY + plotH * (1 - norm);
        if (!inSegment) {
          ctx.moveTo(x, y);
          inSegment = true;
        } else {
          ctx.lineTo(x, y);
        }
      });
      ctx.strokeStyle = s.color;
      ctx.lineWidth = 2;
      ctx.stroke();
      ctx.setLineDash([]);

      // Direct numeric readout on right margin: show "brak" if latest sample is null (#145)
      const latestVal = pts[pts.length - 1][s.key];
      ctx.fillStyle = s.color;
      ctx.font = '600 11.5px "IBM Plex Mono", monospace';
      if (latestVal == null) {
        ctx.fillText("brak", padX + plotW + 8, padY + 14 + sIdx * 20);
      } else {
        const formatted = s.decimals ? Number(latestVal).toFixed(s.decimals) : String(Math.round(Number(latestVal)));
        ctx.fillText(`${formatted} ${s.unit}`, padX + plotW + 8, padY + 14 + sIdx * 20);
      }
    });
  }

  function drawAllCharts() {
    drawChart("chart-speed-rpm", [
      { key: "rpm",   min: 0, max: 7500, color: "#a78bfa", unit: "rpm",  dash: [] },
      { key: "speed", min: 0, max: 280,  color: "#38bdf8", unit: "km/h", dash: [6, 4] },
    ]);
    drawChart("chart-boost-temp", [
      { key: "boost",   min: -0.8, max: 2.2, color: "#a78bfa", unit: "bar", decimals: 2, dash: [] },
      { key: "oil",     min: 40,   max: 140, color: "#fbbf24", unit: "°C",  decimals: 0, dash: [6, 4] },
      { key: "coolant", min: 40,   max: 140, color: "#34d399", unit: "°C",  decimals: 0, dash: [2, 3] },
    ]);
  }
  window.addEventListener("resize", drawAllCharts);

  async function loadTelemetryPresets() {
    const data = await fetchJson("/api/telemetry/presets");
    if (!data.ok) return;
    const sel = $("#gauge-preset");
    sel.innerHTML = "";
    const addGroup = (label, mapObj) => {
      const og = document.createElement("optgroup");
      og.label = label;
      Object.entries(mapObj || {}).forEach(([k, v]) => {
        const opt = document.createElement("option");
        opt.value = k;
        opt.textContent = v.name || `${k} (${(v.description || "").slice(0, 52)})`;
        og.appendChild(opt);
      });
      sel.appendChild(og);
    };
    addGroup("Zestawy szybkich wskaźników (Read-Only)", data.gauge_presets);
    addGroup("Presety EDIABAS mostka", data.bridge_presets);
  }

  function stopDemoMode() {
    if (state.demoTimer) {
      clearInterval(state.demoTimer);
      state.demoTimer = null;
      $("#btn-gauge-demo").textContent = L("Symulacja biurkowa", "Desk Simulation");
    }
  }

  function resetTelemetryBuffer(newMode, force = false) {
    if (force || (state.telemetryMode && state.telemetryMode !== newMode)) {
      state.samples = [];
      resetPeaks();
      $("#gauge-sample-meta").textContent = L("0 próbek", "0 samples");
      drawAllCharts();
    }
    state.telemetryMode = newMode;
  }

  function toggleDemoMode() {
    if (state.demoTimer) {
      stopDemoMode();
      return;
    }
    stopLivePolling();
    resetTelemetryBuffer("demo");
    state.demoTick = 0;
    $("#btn-gauge-demo").textContent = L("Zatrzymaj symulację", "Stop Simulation");
    state.demoTimer = setInterval(() => {
      state.demoTick += 1;
      const t = state.demoTick;
      const phase = t % 85;
      let speed = 0;
      let rpm = 780;
      let boost = -0.55;
      let gear = "D1";
      if (phase < 8) {
        speed = 0; rpm = 780 + Math.sin(phase) * 18; boost = -0.55; gear = "N";
      } else if (phase < 24) {
        const p = (phase - 8) / 16;
        speed = p * 58; rpm = 1800 + p * 4900; boost = 0.25 + p * 1.4; gear = "D1";
      } else if (phase < 42) {
        const p = (phase - 24) / 18;
        speed = 58 + p * 54; rpm = 4100 + p * 2700; boost = 1.1 + p * 0.62; gear = "D2";
      } else if (phase < 62) {
        const p = (phase - 42) / 20;
        speed = 112 + p * 58; rpm = 4500 + p * 2150; boost = 1.2 + Math.sin(p * 3) * 0.35; gear = "D3";
      } else {
        const p = (phase - 62) / 23;
        speed = Math.max(0, 170 * (1 - p)); rpm = Math.max(810, 4800 * (1 - p * 0.8)); boost = -0.62; gear = p > 0.7 ? "D2" : "D4";
      }
      const oil = 94 + Math.min(18, speed * 0.08 + Math.sin(t / 12) * 1.5);
      const coolant = 89 + Math.sin(t / 15) * 1.6;
      const volt = 14.26 + Math.sin(t / 7) * 0.12;
      pushTelemetryPoint({ ts: Date.now() / 1000, rpm, speed, boost, volt, oil, coolant });

      const rows = [
        [L("Źródło", "Source"), L("Symulacja biurkowa (0 pakietów na magistrali)", "Desk Simulation (0 bus packets)")],
        [L("Bieg (ZF 8HP)", "Gear (ZF 8HP)"), gear],
        [L("Obroty silnika", "Engine RPM"), `${Math.round(rpm)} rpm`],
        [L("Prędkość", "Speed"), `${Math.round(speed)} km/h`],
        [L("Doładowanie", "Boost Pressure"), `${boost.toFixed(2)} bar`],
        [L("Temperatura oleju / cieczy", "Oil / Coolant Temp"), `${oil.toFixed(1)} °C / ${coolant.toFixed(1)} °C`],
        [L("Napięcie KL30", "KL30 Voltage"), `${volt.toFixed(2)} V`],
      ];
      $("#raw-readings-grid").innerHTML = renderKvTable(rows);
    }, 220);
  }

  async function pollLiveOnce(expectedGen) {
    const myGen = expectedGen ?? (state.pollingGen || 0);
    if (!state.pollingActive || myGen !== state.pollingGen) return;
    if (state.pollingInFlight && state.pollingInFlightGen === myGen) return;
    state.pollingInFlight = true;
    state.pollingInFlightGen = myGen;
    let ac = null;
    let pollStartMs = null;
    try {
      if (state.latest?.shield && !state.latest.shield.live_polling_allowed) {
        state.pollingYielded = true;
        $("#yield-banner-text").textContent = state.latest.shield.reason_pl;
        $("#yield-banner").classList.remove("hidden");
        return;
      }
      pollStartMs = Date.now();
      const preset = $("#gauge-preset").value || "cockpit_sport_gauges";
      ac = new AbortController();
      state.pollingAbort = ac;
      const data = await fetchJson("/api/live/sample", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ preset }),
        signal: ac.signal,
      });
      if (ac.signal.aborted || !state.pollingActive || myGen !== state.pollingGen) return;
      if (data._http_status === 409 || data.error_code === "ERR_AI_PRIORITY_YIELD") {
        state.pollingYielded = true;
        $("#yield-banner-text").textContent = data.error || "AI przejęło magistralę. Odczyt live wstrzymany.";
        $("#yield-banner").classList.remove("hidden");
        return;
      }
      if (!data.ok) {
        // Clear current live gauge displays so stale values never masquerade as live readings after error (#288)
        updateInstrument("inst-rpm", null, 0, 7500, 0);
        updateInstrument("inst-speed", null, 0, 280, 0);
        updateInstrument("inst-boost", null, -0.8, 2.2, 2);
        updateInstrument("inst-volt", null, 10.0, 15.5, 2);
        updateInstrument("inst-temp", null, 40, 140, 0);
        $("#raw-readings-grid").innerHTML = `<div class="empty-box" style="color:var(--danger);"><p>${esc(data.error || "Błąd odczytu EDIABAS.")}</p></div>`;
        if (data.bus_latched_unresolved) stopLivePolling();
        return;
      }
      state.pollingYielded = false;
      $("#yield-banner").classList.add("hidden");

      const sc = data.scalars || {};
      const findObjFiltered = (hints, excludeHints = []) => {
        for (const h of hints) {
          for (const [k, obj] of Object.entries(sc)) {
            const kl = k.toLowerCase();
            const keyL = String(obj?.key || "").toLowerCase();
            if (excludeHints.some((ex) => kl.includes(ex) || keyL.includes(ex))) continue;
            if (
              kl.includes(h) &&
              obj?.ok &&
              obj.value != null &&
              typeof obj.value !== "boolean" &&
              String(obj.value).trim() !== "" &&
              Number.isFinite(Number(obj.value))
            ) return obj;
          }
        }
        return null;
      };
      // Prefer explicit KL30/UBATT before generic IBS, excluding recharge/HV channels (#286)
      const kl30Obj = findObjFiltered(
        ["kl30", "klemme_30", "klemme30", "ubatt", "u_batt", "volt", "spannung", "ibs"],
        ["hv", "hochvolt", "traction", "traktion", "sme", "eme", "cell", "zell", "pack", "recharge", "charge", "lade", "soc", "soh"],
      );
      const kl30Val = (kl30Obj && Number(kl30Obj.value) <= 30.0) ? Number(kl30Obj.value) : null;
      // Engine oil temperature only (exclude ATF, gearbox, and oil pressure, #17, #283)
      const engineOilObj = findObjFiltered(
        ["oil_c", "oil_temp", "oel_temp", "itoel", "oil", "oel"],
        ["atf", "getriebe", "trans", "gear", "egs", "press", "druck", "level", "stand", "qual"],
      );
      const engineOilVal = engineOilObj ? Number(engineOilObj.value) : null;
      // Engine RPM only (exclude gearbox input/output/turbine RPM, #282)
      const rpmObj = findObjFiltered(
        ["engine_rpm", "inmot", "rpm", "drehzahl"],
        ["input", "output", "io_", "gear", "trans", "atf", "turb", "wheel", "rad", "abtrieb", "einausgang"],
      );
      const rpmVal = rpmObj ? Number(rpmObj.value) : null;
      // Vehicle speed only (exclude individual wheel speeds, #284) + unit normalization m/s -> km/h (#285)
      const speedObj = findObjFiltered(
        ["v_fzg", "vehicle_speed", "speed", "geschw"],
        ["wheel", "rad", "fl", "fr", "rl", "rr", "fan", "luefter"],
      );
      let speedKmh = null;
      if (speedObj) {
        const rawSpd = Number(speedObj.value);
        const uSpd = String(speedObj.unit || "").trim().toLowerCase();
        speedKmh = (uSpd === "m/s" || uSpd === "mps") ? rawSpd * 3.6 : (uSpd === "mph" ? rawSpd * 1.60934 : rawSpd);
      }
      // Actual boost only (exclude boost_target / soll, #281) + unit normalization kPa/hPa/mbar -> bar (#285)
      const boostObj = findObjFiltered(
        ["boost_actual", "boost", "lade"],
        ["target", "soll", "setpoint", "desired", "wunsch", "req"],
      );
      let boostBar = null;
      if (boostObj) {
        const rawB = Number(boostObj.value);
        const uB = String(boostObj.unit || "").trim().toLowerCase();
        const kB = String(boostObj.key || "").trim().toUpperCase();
        if (uB === "hpa" || uB === "mbar") {
          boostBar = (kB.includes("LADEDRUCK") || kB.includes("ABS"))
            ? (rawB - 1013.25) / 1000.0
            : rawB / 1000.0;
        } else if (uB === "kpa") {
          boostBar = (kB.includes("LADEDRUCK") || kB.includes("ABS"))
            ? (rawB - 101.325) / 100.0
            : rawB / 100.0;
        } else if (uB === "psi") {
          boostBar = rawB * 0.0689476;
        } else {
          boostBar = rawB;
        }
      }
      const coolantObj = findObjFiltered(["coolant", "itkum", "kuehl"], ["press", "druck", "level", "pump"]);
      const coolantVal = coolantObj ? Number(coolantObj.value) : null;
      // Preserve all extra scalar channels in point for dynamic CSV export (#294)
      const extraScalars = {};
      for (const [k, obj] of Object.entries(sc)) {
        if (obj?.ok && obj.value != null) extraScalars[k] = obj.value;
      }
      pushTelemetryPoint({
        ts: data.ts || Date.now() / 1000,
        rpm: rpmVal,
        speed: speedKmh,
        boost: boostBar,
        volt: kl30Val,
        oil: engineOilVal,
        coolant: coolantVal,
        extras: extraScalars,
      });

      $("#raw-readings-grid").innerHTML = `
        <table class="grid-table">
          <thead><tr><th>Parametr</th><th>Klucz EDIABAS</th><th>Wartość</th></tr></thead>
          <tbody>
            ${Object.entries(sc).map(([label, obj]) => {
              const hasVal = obj?.ok && obj.value != null;
              const dispVal = hasVal
                ? (typeof obj.value === "number" ? `${obj.value.toFixed(2)} ${esc(obj.unit || "")}` : `${esc(String(obj.value))} ${esc(obj.unit || "")}`)
                : esc(obj?.error || "brak");
              return `
              <tr>
                <td>${esc(label)}</td>
                <td class="mono" style="color:var(--fg-muted);">${esc(obj?.key || "")}</td>
                <td class="mono">${dispVal}</td>
              </tr>`;
            }).join("")}
          </tbody>
        </table>
      `;
    } finally {
      if (state.pollingInFlightGen === myGen) {
        state.pollingInFlight = false;
      }
      if (ac && state.pollingAbort === ac) {
        state.pollingAbort = null;
      }
      if (state.pollingActive && myGen === state.pollingGen && (!ac || !ac.signal.aborted)) {
        const intervalMs = Math.max(400, Number($("#gauge-interval").value || 1000));
        const elapsedMs = typeof pollStartMs === "number" ? (Date.now() - pollStartMs) : 0;
        const delayMs = Math.max(50, intervalMs - elapsedMs);
        state.pollingTimer = setTimeout(() => pollLiveOnce(myGen), delayMs);
      }
    }
  }

  function startLivePolling() {
    stopDemoMode();
    stopLivePolling();
    resetTelemetryBuffer("live");
    setMode("live");
    state.pollingGen = (state.pollingGen || 0) + 1;
    state.pollingActive = true;
    $("#btn-gauge-start").classList.add("hidden");
    $("#btn-gauge-stop").classList.remove("hidden");
    pollLiveOnce(state.pollingGen);
  }

  function stopLivePolling() {
    state.pollingGen = (state.pollingGen || 0) + 1;
    state.pollingActive = false;
    state.pollingYielded = false;
    if (state.pollingTimer) {
      clearTimeout(state.pollingTimer);
      state.pollingTimer = null;
    }
    if (state.pollingAbort) {
      try { state.pollingAbort.abort(); } catch (_) {}
      state.pollingAbort = null;
    }
    $("#btn-gauge-start").classList.remove("hidden");
    $("#btn-gauge-stop").classList.add("hidden");
    $("#yield-banner").classList.add("hidden");
  }

  $("#btn-gauge-start").addEventListener("click", startLivePolling);
  $("#btn-gauge-stop").addEventListener("click", stopLivePolling);
  $("#btn-gauge-demo").addEventListener("click", toggleDemoMode);
  $("#btn-gauge-reset").addEventListener("click", () => {
    // Reset ONLY peak statistics; keep sample history intact for chart & CSV export (#293)
    resetPeaks();
  });
  $("#btn-gauge-csv").addEventListener("click", () => {
    if (!state.samples.length) return;
    const baseCols = ["timestamp", "rpm", "speed_kmh", "boost_bar", "voltage_v", "oil_c", "coolant_c"];
    const extraKeys = [];
    const seenExtra = new Set(baseCols);
    state.samples.forEach((p) => {
      if (p && p.extras && typeof p.extras === "object") {
        Object.keys(p.extras).forEach((k) => {
          if (!seenExtra.has(k)) { seenExtra.add(k); extraKeys.push(k); }
        });
      }
    });
    const csvCell = (v) => {
      if (v == null) return "";
      const s = String(v);
      return (s.includes(",") || s.includes('"') || s.includes("\n")) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const header = [...baseCols, ...extraKeys].map(csvCell).join(",") + "\n";
    const rows = state.samples.map((p) => {
      const baseVals = [p.ts, p.rpm ?? "", p.speed ?? "", p.boost ?? "", p.volt ?? "", p.oil ?? "", p.coolant ?? ""];
      const extVals = extraKeys.map((k) => (p.extras && p.extras[k] != null ? p.extras[k] : ""));
      return [...baseVals, ...extVals].map(csvCell).join(",");
    }).join("\n");
    const blob = new Blob([header + rows], { type: "text/csv;charset=utf-8" });
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.download = `bmw_bridge_telemetry_${Date.now()}.csv`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(objUrl), 2000);
  });

  // ------------------------------------------------------------------------
  // VIEW 4: E-SYS OFFLINE EXPLORER
  // ------------------------------------------------------------------------
  async function loadEsysOverview() {
    const gen = (state.esysOverviewGen = (state.esysOverviewGen || 0) + 1);
    const data = await fetchJson("/api/esys/overview");
    if (gen !== state.esysOverviewGen) return;
    if (!data.ok) return;
    state.esysLoaded = true;
    state.esysData = data;
    renderSvtTree(data.latest_svt);
    renderCheatSheets(data.cheatsheets);
    renderOcm(data.opencafdmap);
    renderFilesList(data.backups || [], data.exports || []);
    renderDictionaries(data.dictionaries || {}, "");
  }

  function renderSvtTree(svt) {
    const el = $("#svt-tree-container");
    if (!svt || !svt.ecus || !svt.ecus.length) {
      $("#svt-source").textContent = "Brak pliku SVT";
      el.innerHTML = `<div class="empty-box"><p>Wykonaj kopię zapasową pojazdu przez MCP (vehicle_snapshot_backup), aby wyświetlić drzewo modułów SVT.</p></div>`;
      return;
    }
    $("#svt-source").textContent = svt.source || "SVT XML";
    el.innerHTML = `
      <div class="table-scroll">
        <table class="grid-table">
          <thead><tr><th>Adres</th><th>Sterownik</th><th>Opis</th><th>Pliki SWE / CAFD</th></tr></thead>
          <tbody>
            ${svt.ecus.map((e) => {
              const allSwes = e.swes || e.standard_svk || [];
              const hiddenCount = Math.max(0, allSwes.length - 8);
              const sweHtml = allSwes.slice(0, 8).map((s) => `<span class="tag tag-neutral" style="margin:1px;">${esc(typeof s === "string" ? s : `${s.process_class || ""}_${s.id || ""}`)}</span>`).join(" ")
                + (hiddenCount > 0 ? ` <span class="tag tag-warn" style="margin:1px;">+${hiddenCount} więcej</span>` : "");
              return `
              <tr>
                <td class="mono" style="color:var(--accent-hi);font-weight:600;">${esc(e.diag_hex || e.diag_addr_hex || e.diag_address || "")}</td>
                <td style="font-weight:600;">${esc(e.base_variant || e.name || "")}</td>
                <td>${esc(e.description || "")}</td>
                <td class="mono" style="font-size:11.5px;">${sweHtml}</td>
              </tr>
            `;
            }).join("")}
          </tbody>
        </table>
      </div>
    `;
  }

  function renderCheatSheets(cs) {
    const el = $("#cs-list-container");
    if (cs && cs.ok === false) {
      el.innerHTML = `<div class="empty-box" style="color:var(--danger);"><p>Błąd wyszukiwania Cheat Sheets: ${esc(cs.error || "niepoprawny filtr")}</p></div>`;
      return;
    }
    const entries = cs?.entries || cs?.matches || [];
    if (!entries.length) {
      el.innerHTML = `<div class="empty-box"><p>Brak pasujących wpisów w plikach Cheat Sheets XML.</p></div>`;
      return;
    }
    el.innerHTML = `
      <table class="grid-table">
        <thead><tr><th>${esc(L("ECU i CAFD", "ECU & CAFD"))}</th><th>${esc(L("Opis kodowania", "Coding Description"))}</th><th>${esc(L("Źródło", "Source"))}</th><th>${esc(L("Parametry FDL", "FDL Parameters"))}</th></tr></thead>
        <tbody>
          ${entries.slice(0, 150).map((e) => `
            <tr>
              <td class="mono"><span class="tag tag-accent">${esc(e.ecu_name || e.ecu || "ECU")}</span>${e.incomplete ? ` <span class="tag tag-warn" title="${esc(L(`Pominięto ${e.skipped_functions_count || 1} funkcji`, `Skipped ${e.skipped_functions_count || 1} functions`))}">${esc(L("Niepełny", "Incomplete"))}</span>` : ""}<div style="font-size:11.5px;color:var(--fg-muted);margin-top:3px;">${esc(e.cafd_id || e.caf_id || "")}</div></td>
              <td style="font-weight:500;">${esc(e.description || e.name || "")}</td>
              <td style="font-size:12px;color:var(--fg-secondary);">${esc(e.author || "")}<div class="mono" style="font-size:11px;color:var(--fg-muted);">${esc(e.source_file || e.file || "")}</div></td>
              <td class="mono" style="font-size:11.5px;">${(e.patches || []).slice(0, 4).map((p) => `${esc(p.function_name || p.function || p.did_hex || "")} = ${esc(p.option_name || p.value_hex || p.value || "")}`).join("<br/>")}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;
  }

  $("#cs-search-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const gen = ++state.csSearchGen;
    const q = ($("#cs-query").value || "").trim();
    const caf = ($("#cs-caf").value || "").trim();
    const res = await fetchJson(`/api/esys/cheatsheets?q=${encodeURIComponent(q)}&caf_id=${encodeURIComponent(caf)}&limit=150`);
    if (gen !== state.csSearchGen) return;
    renderCheatSheets(res);
  });

  function renderOcm(ocm) {
    const sum = ocm?.summary || {};
    const custom = ocm?.custom_names?.entries || [];
    $("#ocm-badge").textContent = sum.available ? "Aktywny" : "Brak bazy";
    $("#ocm-summary-grid").innerHTML = [
      ["Tabele CAFD", sum.cafd_files_count ?? sum.cafd_tables ?? ((sum.bmw_untrimmed_cafds || 0) + (sum.transferred_cafds || 0))],
      ["Kody SA (VO)", sum.sa_codes_count ?? sum.sa_titles_count ?? 0],
      ["TypeKeys", sum.typekeys_count ?? 0],
      ["Własne wpisy RE", ocm?.custom_names?.total_custom_entries ?? custom.length],
    ].map(([k, v]) => `<div class="sum-item"><span>${esc(k)}</span><strong class="mono">${esc(v)}</strong></div>`).join("");

    if (!custom.length) {
      $("#ocm-custom-table").innerHTML = `<div class="empty-box"><p>Plik my_names.tsv nie zawiera jeszcze własnych definicji. Wpisy zapisane przez AI (esys_cafd_inspect_search mode="save_name") pojawią się tutaj automatycznie.</p></div>`;
    } else {
      $("#ocm-custom-table").innerHTML = `
        <table class="grid-table">
          <thead><tr><th>CAFD</th><th>DID / Mask</th><th>Nazwa funkcji</th><th>Status</th><th>Komentarz</th></tr></thead>
          <tbody>
            ${custom.map((r) => `
              <tr>
                <td class="mono">${esc(r.cafd_id || r.caf_id || "")}</td>
                <td class="mono">${esc(r.did_hex || r.did || "")} / ${esc(r.mask || "")}</td>
                <td class="mono" style="font-weight:600;">${esc(r.name || "")}</td>
                <td><span class="tag ${r.verified ? "tag-ok" : "tag-warn"}">${r.verified ? "Zweryfikowana" : "Hipoteza RE"}</span></td>
                <td>${esc(r.comment || "")}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      `;
    }
  }

  function renderFilesList(backups, exportsList) {
    const el = $("#esys-files-list");
    const items = [];
    backups.forEach((b) => {
      const badgeCls = b.manifest_corrupt ? "tag-danger" : (b.ok === false ? "tag-warn" : "tag-ok");
      const badgeTxt = b.manifest_corrupt ? "Uszkodzony manifest" : (b.ok === false ? "Niepełny backup" : "Backup");
      items.push(`
        <button class="list-row" type="button" data-fscope="backups" data-frel="${esc(b.svt_rel || b.manifest_rel || `${b.name}/golden_manifest.json`)}">
          <span class="list-row-title"><span class="tag ${badgeCls}">${badgeTxt}</span> ${esc(b.name)}</span>
          <span class="list-row-sub mono">VIN ${esc(b.vin || "brak")} (${b.file_count} plików)</span>
        </button>
      `);
    });
    exportsList.forEach((ex) => {
      items.push(`
        <button class="list-row" type="button" data-fscope="exports" data-frel="${esc(ex.rel)}">
          <span class="list-row-title"><span class="tag tag-accent">${esc(ex.kind)}</span> ${esc(ex.name)}</span>
          <span class="list-row-sub mono">${fmtBytes(ex.size_bytes)} (${fmtTime(ex.mtime)})</span>
        </button>
      `);
    });
    $("#esys-files-count").textContent = String(items.length);
    el.innerHTML = items.length ? items.join("") : `<div class="empty-box"><p>Brak kopii zapasowych i eksportów w katalogu data/.</p></div>`;
    el.querySelectorAll("[data-frel]").forEach((row) => {
      row.addEventListener("click", () => openEsysFile(row.dataset.fscope, row.dataset.frel));
    });
  }

  async function openEsysFile(scope, rel) {
    const myGen = (state.esysFileGen = (state.esysFileGen || 0) + 1);
    $("#esys-file-title").textContent = `${scope}/${rel}`;
    if (scope === "exports" && String(rel || "").toLowerCase().endsWith(".svg")) {
      const mediaUrl = "/api/media/" + String(rel).split("/").map(encodeURIComponent).join("/");
      $("#esys-file-viewer").innerHTML = `
        <div class="media-item" data-media-url="${esc(mediaUrl)}" data-media-cap="${esc(rel)}">
          <img src="${esc(mediaUrl)}" alt="${esc(rel)}" style="max-height:420px;" />
          <span class="media-label">Kliknij, aby powiększyć grafikę SVG</span>
        </div>
      `;
      wireMediaClicks($("#esys-file-viewer"));
      return;
    }
    $("#esys-file-viewer").innerHTML = `<div class="empty-box"><p>Wczytywanie zawartości pliku...</p></div>`;
    const data = await fetchJson(`/api/esys/file?scope=${encodeURIComponent(scope)}&rel=${encodeURIComponent(rel)}`);
    if (myGen !== state.esysFileGen) return;
    if (!data.ok) {
      $("#esys-file-viewer").innerHTML = `<div class="empty-box"><p>${esc(data.error || "Błąd odczytu pliku.")}</p></div>`;
      return;
    }
    const truncBanner = data.truncated
      ? `<div class="empty-box" style="margin-bottom:8px;padding:8px 12px;color:var(--warn);">Podgląd został skrócony do 512 KB (pełny rozmiar: ${fmtBytes(data.size_bytes)}).</div>`
      : "";
    if (data.svt && data.svt.ecus) {
      $("#esys-file-viewer").innerHTML = truncBanner + `
        <table class="grid-table">
          <thead><tr><th>Adres</th><th>Sterownik</th><th>Opis</th></tr></thead>
          <tbody>${data.svt.ecus.map((e) => `<tr><td class="mono">${esc(e.diag_hex || e.diag_addr_hex || "")}</td><td>${esc(e.base_variant || "")}</td><td>${esc(e.description || "")}</td></tr>`).join("")}</tbody>
        </table>
      `;
    } else if (data.json !== null && data.json !== undefined) {
      $("#esys-file-viewer").innerHTML = truncBanner + `<pre class="code-doc mono">${esc(JSON.stringify(data.json, null, 2))}</pre>`;
    } else {
      $("#esys-file-viewer").innerHTML = truncBanner + `<pre class="code-doc mono">${esc(data.text || "")}</pre>`;
    }
  }

  $("#btn-esys-refresh").addEventListener("click", loadEsysOverview);

  function renderDictionaries(dicts, filter) {
    const f = (filter || "").trim().toLowerCase();
    const fHex = f.startsWith("0x") ? f.slice(2) : f;
    const buildTable = (obj) => {
      const rows = Object.entries(obj || {}).filter(([k, v]) => !f || k.toLowerCase().includes(f) || (fHex && k.toLowerCase().includes(fHex)) || JSON.stringify(v).toLowerCase().includes(f));
      return `
        <table class="grid-table">
          <thead><tr><th>Kod</th><th>Nazwa</th><th>ECU / Kategoria</th></tr></thead>
          <tbody>
            ${rows.slice(0, 120).map(([k, v]) => `
              <tr>
                <td class="mono" style="color:var(--accent-hi);font-weight:600;">0x${esc(k)}</td>
                <td>${esc(v.name || v)}</td>
                <td style="font-size:12px;color:var(--fg-secondary);">${esc([v.ecu, v.category].filter(Boolean).join(" / "))}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      `;
    };
    $("#dict-fsc-table").innerHTML = buildTable(dicts.fsc);
    $("#dict-sfa-table").innerHTML = buildTable(dicts.sfa);
  }

  $("#dict-filter").addEventListener("input", (e) => {
    if (state.esysData?.dictionaries) renderDictionaries(state.esysData.dictionaries, e.target.value);
  });

  // ------------------------------------------------------------------------
  // SSE Stream & Boot
  // ------------------------------------------------------------------------
  function connectSse() {
    const el = $("#sse-status");
    const es = new EventSource("/api/events/stream");
    es.addEventListener("state", (ev) => {
      try {
        const parsed = JSON.parse(ev.data);
        el.classList.add("connected");
        el.innerHTML = `<span class="status-dot" aria-hidden="true"></span><span>${esc(L("Strumień SSE aktywny", "SSE stream active"))}</span>`;
        applyStateSnapshot(parsed);
      } catch (_) {}
    });
    es.onerror = () => {
      el.classList.remove("connected");
      el.innerHTML = `<span class="status-dot" aria-hidden="true"></span><span>${esc(L("Ponawianie strumienia", "Reconnecting stream"))}</span>`;
      const sp = $("#shield-pill");
      if (sp) {
        sp.classList.remove("state-ok", "state-danger");
        sp.classList.add("state-warn");
        $("#shield-text").textContent = L("Status magistrali nieznany (brak SSE)", "Bus status unknown (no SSE)");
      }
    };
  }

  // ------------------------------------------------------------------------
  // Bilingual UI (PL / EN)
  // ------------------------------------------------------------------------
  const UI_I18N = {
    pl: {
      readonly_tag: "Tylko odczyt",
      no_session: "Brak sesji",
      lbl_connection: "Połączenie",
      lbl_rpm: "Obroty",
      lbl_speed: "Prędkość",
      bus_free: "Magistrala wolna",
      mode_observer: "Obserwator",
      mode_live: "Odczyt live",
      nav_overview: "Przegląd",
      nav_ista: "ISTA+ Baza",
      nav_telemetry: "Telemetria",
      nav_esys: "E-Sys Offline",
      nav_safety: "Bezpieczeństwo",
      sse_connecting: "Łączenie strumienia",
      rail_caption: "Lokalny interfejs 127.0.0.1 bez możliwości zapisu do ECU. Wszystkie zmiany wykonuje MCP z weryfikacją SafetyGate.",
      h1_overview: "Stanowisko diagnostyczne AI",
      lead_overview: "Nasłuch strumienia MCP w trybie pasywnym. Wywołania narzędzi pojawiają się na żywo.",
      dme_protected: "DME 0x12 / 0x13 chronione",
      follow_ai: "Śledź kontekst AI",
      h2_ecu_topology: "Topologia sterowników ECU",
      key_ok: "Odpowiada",
      key_dtc: "Błąd DTC",
      key_dme: "Chroniony DME",
      key_idle: "Brak odczytu",
      h2_spotlight: "Podgląd kontekstu AI",
      waiting: "Oczekiwanie",
      empty_spotlight: "Gdy AI sprawdzi błąd DTC, dokument naprawczy ISTA+, schemat elektryczny SVG, raport zdrowia lub różnice NCD, podgląd pojawi się tutaj automatycznie.",
      h2_mcp_stream: "Strumień MCP",
      h1_ista: "Baza serwisowa ISTA+ 4.62",
      lead_ista: "Przeszukiwanie lokalnej bazy SQLite offline: kody błędów, instrukcje krok po kroku ze zdjęciami, schematy SVG i momenty dokręcania.",
      ista_opt_fault: "Kod błędu DTC",
      ista_opt_docs: "Instrukcje i procedury",
      ista_opt_wiring: "Schematy elektryczne SVG",
      ista_opt_torques: "Momenty dokręcania i płyny",
      ista_opt_vin: "Dekoder VIN",
      ista_query_ph: "Wpisz kod hex (np. 8041B6), hasło (np. spark plug, BDC) lub 17-znakowy VIN...",
      ista_model_ph: "Model (np. F48)",
      btn_search: "Szukaj",
      h1_telemetry: "Telemetria i wykresy parametrów",
      lead_telemetry: "Odczyt wyłącznie bez zapisu (EDIABAS Read-Only). Gdy AI przejmie magistralę, próbkowanie zatrzymuje się automatycznie.",
      btn_reset_peaks: "Zeruj maksima",
      btn_export_csv: "Eksportuj CSV",
      btn_start_live: "Rozpocznij odczyt",
      btn_stop_live: "Zatrzymaj odczyt",
      btn_demo: "Symulacja biurkowa",
      h1_esys: "E-Sys Offline i baza kodowania",
      lead_esys: "Podgląd drzewa sterowników SVT, 23 plików Cheat Sheets XML, definicji OpenCAFDMap, kopii zapasowych oraz słowników FSC i SFA.",
      btn_refresh: "Odśwież dane",
      sub_svt: "Drzewo SVT",
      sub_ocm: "OpenCAFDMap i RE",
      sub_files: "Kopie i pliki Diff",
      sub_dicts: "Słownik FSC i SFA",
      h1_safety: "Bezpieczeństwo magistrali i dziennik audytu",
      lead_safety: "Stan blokady VehicleBusArbiter, aktywne progi ochronne SafetyGate oraz historia zapisów bezpieczeństwa.",
      state_free: "Wolna",
      h2_safety_limits: "Limity SafetyGate",
      state_active: "Aktywne",
      h2_audit_log: "Dziennik audytu bezpieczeństwa",
      pk_rpm: "Maks. obroty",
      pk_speed: "Maks. prędkość",
      pk_boost: "Maks. doładowanie",
      pk_oil: "Maks. olej",
      pk_volt: "Min. KL30",
      pk_0100: "Czas 0–100 km/h",
      ch_speed_rpm: "Prędkość i obroty silnika",
      leg_rpm: "Obroty (rpm)",
      leg_speed: "Prędkość (km/h)",
      ch_boost_temp: "Doładowanie i temperatury",
      leg_boost: "Doładowanie (bar)",
      leg_oil: "Olej (°C)",
      leg_coolant: "Ciecz (°C)",
      h2_last_sample: "Ostatnia próbka EDIABAS",
      h2_cs_catalog: "Katalog kodowań FDL (XML)",
      cs_query_ph: "Szukaj (np. start stop, carplay, mirror)...",
      cs_caf_ph: "CAFD (opcjonalnie)",
      btn_filter: "Filtruj",
    },
    en: {
      readonly_tag: "Read-Only",
      no_session: "No session",
      lbl_connection: "Connection",
      lbl_rpm: "RPM",
      lbl_speed: "Speed",
      bus_free: "Bus free",
      mode_observer: "Observer",
      mode_live: "Live Read",
      nav_overview: "Overview",
      nav_ista: "ISTA+ KB",
      nav_telemetry: "Telemetry",
      nav_esys: "E-Sys Offline",
      nav_safety: "Safety",
      sse_connecting: "Connecting stream",
      rail_caption: "Local 127.0.0.1 read-only cockpit with zero ECU write endpoints. All writes go through MCP with SafetyGate.",
      h1_overview: "AI Diagnostic Workbench",
      lead_overview: "Passive MCP event stream monitor. Tool calls appear live as the assistant works.",
      dme_protected: "DME 0x12 / 0x13 protected",
      follow_ai: "Auto-follow AI context",
      h2_ecu_topology: "ECU Topology Matrix",
      key_ok: "Responding",
      key_dtc: "DTC Fault",
      key_dme: "Protected DME",
      key_idle: "Not read",
      h2_spotlight: "AI Context Spotlight",
      waiting: "Waiting",
      empty_spotlight: "When AI inspects a DTC fault, ISTA+ repair manual, SVG wiring diagram, health report, or NCD diff, the preview appears here automatically.",
      h2_mcp_stream: "MCP Stream",
      h1_ista: "ISTA+ 4.62 Service Knowledge Base",
      lead_ista: "Offline local SQLite search: DTC fault codes, step-by-step repair manuals with images, SVG wiring diagrams, and tightening torques.",
      ista_opt_fault: "DTC Fault Code",
      ista_opt_docs: "Manuals & Procedures",
      ista_opt_wiring: "SVG Wiring Diagrams",
      ista_opt_torques: "Torques & Fluids",
      ista_opt_vin: "VIN Decoder",
      ista_query_ph: "Enter hex code (e.g. 8041B6), keyword (e.g. spark plug, BDC), or 17-char VIN...",
      ista_model_ph: "Model (e.g. F48)",
      btn_search: "Search",
      h1_telemetry: "Live Telemetry & Parameter Charts",
      lead_telemetry: "Strictly read-only (EDIABAS Read-Only). Sampling pauses automatically whenever AI acquires the vehicle bus.",
      btn_reset_peaks: "Reset Peaks",
      btn_export_csv: "Export CSV",
      btn_start_live: "Start Polling",
      btn_stop_live: "Stop Polling",
      btn_demo: "Desk Simulation",
      h1_esys: "E-Sys Offline & Coding Database",
      lead_esys: "Browse SVT ECU tree, 23 XML Cheat Sheets, OpenCAFDMap definitions, Golden Backups, and FSC / SFA dictionaries.",
      btn_refresh: "Refresh",
      sub_svt: "SVT Tree",
      sub_ocm: "OpenCAFDMap & RE",
      sub_files: "Backups & Diffs",
      sub_dicts: "FSC & SFA Dictionary",
      h1_safety: "Bus Safety & Security Audit Log",
      lead_safety: "VehicleBusArbiter lock state, active SafetyGate thresholds, and security audit history.",
      state_free: "Free",
      h2_safety_limits: "SafetyGate Limits",
      state_active: "Active",
      h2_audit_log: "Security Audit Log",
      pk_rpm: "Peak RPM",
      pk_speed: "Peak Speed",
      pk_boost: "Peak Boost",
      pk_oil: "Peak Oil",
      pk_volt: "Min KL30",
      pk_0100: "0–100 km/h",
      ch_speed_rpm: "Vehicle Speed & Engine RPM",
      leg_rpm: "RPM",
      leg_speed: "Speed (km/h)",
      ch_boost_temp: "Boost Pressure & Temperatures",
      leg_boost: "Boost (bar)",
      leg_oil: "Oil (°C)",
      leg_coolant: "Coolant (°C)",
      h2_last_sample: "Latest EDIABAS Sample",
      h2_cs_catalog: "FDL Coding Catalog (XML)",
      cs_query_ph: "Search (e.g. start stop, carplay, mirror)...",
      cs_caf_ph: "CAFD (optional)",
      btn_filter: "Filter",
    },
  };

  function applyUiLang(lang) {
    const eff = lang === "en" ? "en" : "pl";
    state.lang = eff;
    try { localStorage.setItem("bmw_bridge_lang", eff); } catch (_) {}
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
    const bPl = $("#btn-lang-pl");
    const bEn = $("#btn-lang-en");
    if (bPl && bEn) {
      bPl.classList.toggle("active", eff === "pl");
      bPl.setAttribute("aria-pressed", String(eff === "pl"));
      bEn.classList.toggle("active", eff === "en");
      bEn.setAttribute("aria-pressed", String(eff === "en"));
    }
    initInstruments();
    renderPeaks();
    const sseEl = $("#sse-status");
    if (sseEl && sseEl.classList.contains("connected")) {
      sseEl.innerHTML = `<span class="status-dot" aria-hidden="true"></span><span>${esc(L("Strumień SSE aktywny", "SSE stream active"))}</span>`;
    }
    if (state.latest) applyStateSnapshot(state.latest);
    if (state.esysData?.cheatsheets) renderCheatSheets(state.esysData.cheatsheets);
  }

  $("#btn-lang-pl")?.addEventListener("click", () => applyUiLang("pl"));
  $("#btn-lang-en")?.addEventListener("click", () => applyUiLang("en"));

  async function boot() {
    let savedLang = "pl";
    try { savedLang = localStorage.getItem("bmw_bridge_lang") || "pl"; } catch (_) {}
    applyUiLang(savedLang);
    // Load presets asynchronously without blocking initial /api/state or SSE connection (#343)
    loadTelemetryPresets().catch(() => {});
    const initial = await fetchJson("/api/state");
    if (initial && initial.ok) {
      applyStateSnapshot(initial);
    } else {
      const sp = $("#shield-pill");
      if (sp) {
        sp.classList.remove("state-ok", "state-danger");
        sp.classList.add("state-warn");
        $("#shield-text").textContent = "Status magistrali nieznany";
      }
    }
    drawAllCharts();
    setTimeout(connectSse, 1200);
  }

  boot();
})();
