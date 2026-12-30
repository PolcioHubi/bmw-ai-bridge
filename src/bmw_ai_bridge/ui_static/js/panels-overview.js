/* ==========================================================================
   BMW AI Bridge Cockpit — View 1: Overview, ECU Matrix, Spotlight & MCP Stream
   ========================================================================== */
(() => {
  "use strict";

  const C = (window.BmwCockpit = window.BmwCockpit || {});
  const { state, $, esc, L, pickNarration, fmtTime, fetchJson, renderIstaDocRow, switchTab } = C;

  function isPdfUrl(url) {
    const clean = String(url || "").split(/[?#]/, 1)[0].trim().toLowerCase();
    return clean.endsWith(".pdf");
  }

  function applyStateSnapshot(st, { repaint = false } = {}) {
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
      if (C.resetTelemetryBuffer) C.resetTelemetryBuffer("live", true);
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
    sp.title = L(shield.reason_pl || "", shield.reason_en || shield.reason_pl || "");

    // AI-Priority Yield banner (skip mutating yield state on language-only repaints so an active
    // HTTP 409 yield reason is preserved and re-translated by rerenderLocalizedPanels)
    if (!repaint) {
      if (state.pollingActive && !shield.live_polling_allowed) {
        state.pollingYielded = true;
        state.lastYieldReason = {
          error: shield.reason_pl || "",
          error_en: shield.reason_en || "",
        };
        $("#yield-banner-text").textContent = pickNarration(
          shield.reason_pl || "Odczyt live wstrzymany. AI przejęło magistralę.",
          shield.reason_en || "Live read paused. AI acquired the vehicle bus.",
        );
        $("#yield-banner").classList.remove("hidden");
      } else if (state.pollingActive && shield.live_polling_allowed && state.pollingYielded) {
        state.pollingYielded = false;
        state.lastYieldReason = null;
        $("#yield-banner").classList.add("hidden");
      } else if (!state.pollingActive) {
        state.lastYieldReason = null;
        $("#yield-banner").classList.add("hidden");
      }
    }

    // AI status strip
    const strip = $("#ai-strip");
    strip.classList.toggle("is-active", Boolean(ai.ai_active));
    strip.classList.toggle("is-danger", ai.severity === "danger" || shState === "UNRESOLVED_LATCH");
    $("#ai-phase").textContent = ai.current_phase || "IDLE";
    $("#ai-narration").textContent = pickNarration(
      ai.narration_pl || "Gotowy. Oczekiwanie na polecenie MCP.",
      ai.narration_en || "Ready. Waiting for MCP command.",
    );
    $("#ai-detail").textContent = pickNarration(
      ai.detail_pl || "Nasłuch strumienia MCP w trybie pasywnym.",
      ai.detail_en || "Passive MCP event stream monitor.",
    );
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
        // #6: remember the payload so a language switch can repaint the pane.
        state.lastAutoFollowPayload = ai.last_auto_follow;
        renderAutoFollow(ai.last_auto_follow);
      }
    }

    // Piggyback readings into instruments when idle (also clear stale readings when absent, #56)
    if (!state.demoTimer && !state.pollingActive && C.updateInstrument) {
      C.updateInstrument("inst-volt", vctx.voltage_v ?? null, 10, 15.5, 2);
      C.updateInstrument("inst-rpm", vctx.rpm ?? null, 0, 7500, 0);
      C.updateInstrument("inst-speed", vctx.vehicle_speed_kmh ?? null, 0, 280, 0);
      if (!state.samples || state.samples.length === 0) {
        C.updateInstrument("inst-boost", null, -0.8, 2.2, 2);
        C.updateInstrument("inst-temp", null, 40, 140, 0);
      }
    }

    // Safety & Arbiter view
    if (C.renderSafetyView) C.renderSafetyView(arb, scfg, shield, st.audit_tail || []);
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
        <button class="${cls}" type="button" data-ecu-query="${esc(shortQuery)}" title="${esc(ec.role)} (${esc(ec.grp)}). ${esc(L("Kliknij, aby wyszukać schematy w ISTA+.", "Click to search ISTA+ for diagrams."))}">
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
        if (C.runIstaSearch) C.runIstaSearch();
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
          <div class="stream-title">${esc(pickNarration(ev.title_pl, ev.title_en) || ev.tool || "")}</div>
          ${(ev.detail_pl || ev.detail_en) ? `<div class="stream-detail">${esc(pickNarration(ev.detail_pl, ev.detail_en))}</div>` : ""}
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
    const afTitle = (state.lang === "en" ? (af.title_en || af.title) : af.title) || af.type || L("Kontekst", "Context");
    $("#spotlight-type").textContent = afTitle;
    const afSourceQs = af.source_db ? `?source_db=${encodeURIComponent(af.source_db)}` : "";

    if (af.type === "fault" && af.fault_hex) {
      body.innerHTML = `<div class="empty-box"><p>${esc(L(`Wczytywanie opisu błędu ${af.fault_hex}...`, `Loading fault description ${af.fault_hex}...`))}</p></div>`;
      const data = await fetchJson(`/api/ista/fault/${encodeURIComponent(af.fault_hex)}`);
      if (myGen !== state.autoFollowGen) return;
      body.innerHTML = C.buildFaultHtml(data, true);
      C.wireDocOpenClicks(body);
    } else if (af.type === "document" && af.doc_id) {
      body.innerHTML = `<div class="empty-box"><p>${esc(L(`Wczytywanie dokumentu ${af.doc_id}...`, `Loading document ${af.doc_id}...`))}</p></div>`;
      const data = await fetchJson(`/api/ista/document/${encodeURIComponent(af.doc_id)}${afSourceQs}`);
      if (myGen !== state.autoFollowGen) return;
      body.innerHTML = C.buildDocumentHtml(data);
      C.wireMediaClicks(body);
    } else if (af.type === "wiring" && af.doc_id) {
      body.innerHTML = `<div class="empty-box"><p>${esc(L(`Wczytywanie schematu ${af.doc_id}...`, `Loading diagram ${af.doc_id}...`))}</p></div>`;
      const data = await fetchJson(`/api/ista/wiring/${encodeURIComponent(af.doc_id)}${afSourceQs}`);
      if (myGen !== state.autoFollowGen) return;
      if (data.svg_url) {
        body.innerHTML = `
          <div style="margin-bottom:10px;">
            <button class="btn btn-sm btn-primary" id="btn-af-wiring" type="button">${esc(L("Otwórz schemat z powiększeniem w ISTA+", "Open the diagram zoomed in ISTA+"))}</button>
          </div>
          <button class="media-item" type="button" style="width:100%;" data-media-url="${esc(data.svg_url)}" data-media-cap="${esc(afTitle)}">
            <img src="${esc(data.svg_url)}" alt="${esc(afTitle)}" style="height:260px;" />
          </button>
        `;
        C.wireMediaClicks(body);
        body.querySelector("#btn-af-wiring").addEventListener("click", () => {
          switchTab("ista");
          C.openIstaWiring(af.doc_id, af.source_db || "");
        });
      } else {
        body.innerHTML = `<div class="empty-box"><p>${esc(L(`Schemat ${af.doc_id} nie zawiera grafiki SVG.`, `Diagram ${af.doc_id} has no SVG graphic.`))}</p></div>`;
      }
    } else if (af.type === "wiring") {
      if (af.media_filename || af.stream_id) {
        const fname = af.media_filename || `ista_stream_${af.stream_id}.svg`;
        const sUrl = `/api/media/${encodeURIComponent(fname)}`;
        const capTxt = afTitle || `Stream ${af.stream_id || fname}`;
        if (isPdfUrl(sUrl)) {
          body.innerHTML = `
            <a class="media-item" href="${esc(sUrl)}" target="_blank" rel="noopener noreferrer" style="width:100%;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:6px;padding:18px;text-decoration:none;">
              <span class="tag tag-accent">PDF</span>
              <span class="media-label">${esc(L(`Otwórz PDF: ${capTxt}`, `Open PDF: ${capTxt}`))}</span>
            </a>
          `;
        } else {
          body.innerHTML = `
            <button class="media-item" type="button" style="width:100%;" data-media-url="${esc(sUrl)}" data-media-cap="${esc(capTxt)}">
              <img src="${esc(sUrl)}" alt="${esc(capTxt)}" style="height:260px;" />
            </button>
          `;
          C.wireMediaClicks(body);
        }
      } else if (af.query) {
        body.innerHTML = `<div class="empty-box"><p>${esc(L(`Wyszukiwanie schematów SSP dla „${af.query}”...`, `Searching SSP diagrams for “${af.query}”...`))}</p></div>`;
        const data = await fetchJson(`/api/ista/search?info_type=SSP&q=${encodeURIComponent(af.query)}&limit=8`);
        if (myGen !== state.autoFollowGen) return;
        const hits = data.results || [];
        if (hits.length) {
          body.innerHTML = `<div class="list-rows">${hits.map((h) => renderIstaDocRow(h, true, 140)).join("")}</div>`;
          C.wireDocOpenClicks(body);
        } else {
          body.innerHTML = `<div class="empty-box"><p>${esc(L(`Brak schematów SSP pasujących do „${af.query}”.`, `No SSP diagrams match “${af.query}”.`))}</p></div>`;
        }
      } else {
        body.innerHTML = `<div class="empty-box"><p>${esc(L("Oczekiwanie na szczegóły schematu elektrycznego SSP...", "Waiting for SSP wiring diagram details..."))}</p></div>`;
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
          <div class="sum-item"><span>${esc(L("Błędy DTC", "DTC faults"))}</span><strong class="mono">${esc(s.dtc_count ?? 0)}</strong></div>
          <div class="sum-item"><span>${esc(L("Sterowniki", "Control units"))}</span><strong class="mono">${esc(s.ecus_scanned ?? 0)}</strong></div>
          <div class="sum-item"><span>${esc(L("Napięcie KL30", "KL30 voltage"))}</span><strong class="mono">${s.voltage_v != null ? `${Number(s.voltage_v).toFixed(2)} V` : esc(L("brak", "N/A"))}</strong></div>
        </div>
        ${dtcRows
          ? `<table class="grid-table"><thead><tr><th>${esc(L("Kod", "Code"))}</th><th>ECU</th><th>${esc(L("Opis", "Description"))}</th><th>${esc(L("Akcja", "Action"))}</th></tr></thead><tbody>${dtcRows}</tbody></table>`
          : (Number(s.dtc_count || 0) > 0
            ? `<div class="empty-box"><p>${esc(L(`Wykryto ${s.dtc_count} błędów DTC (szczegóły w pełnym raporcie).`, `${s.dtc_count} DTC faults detected (details in the full report).`))}</p></div>`
            : `<div class="empty-box"><p>${esc(L("Nie wykryto błędów DTC.", "No DTC faults detected."))}</p></div>`)}
      `;
      body.querySelectorAll("[data-open-fault]").forEach((btn) => {
        btn.addEventListener("click", () => {
          switchTab("ista");
          $("#ista-mode").value = "fault";
          $("#ista-query").value = btn.dataset.openFault;
          if (C.runIstaSearch) C.runIstaSearch();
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
        ? `<table class="grid-table"><thead><tr><th>${esc(L("Grupa", "Group"))}</th><th>${esc(L("Parametr", "Parameter"))}</th><th>${esc(L("Przed", "Before"))}</th><th>${esc(L("Po", "After"))}</th></tr></thead><tbody>${rows}</tbody></table>`
        : `<div class="empty-box"><p>${esc(L(`Liczba wykrytych różnic: ${af.diff_count ?? 0}.`, `Differences detected: ${af.diff_count ?? 0}.`))}</p></div>`;
    }
  }

  function renderSseStatus() {
    const el = $("#sse-status");
    if (!el) return;
    if (state.sseState === "connected") {
      el.classList.add("connected");
      el.innerHTML = `<span class="status-dot" aria-hidden="true"></span><span>${esc(L("Strumień SSE aktywny", "SSE stream active"))}</span>`;
    } else if (state.sseState === "error") {
      el.classList.remove("connected");
      el.innerHTML = `<span class="status-dot" aria-hidden="true"></span><span>${esc(L("Ponawianie strumienia", "Reconnecting stream"))}</span>`;
    } else {
      el.classList.remove("connected");
      el.innerHTML = `<span class="status-dot" aria-hidden="true"></span><span>${esc(L("Łączenie strumienia", "Connecting stream"))}</span>`;
    }
  }

  function renderUnknownBusShield(noSse = false) {
    const sp = $("#shield-pill");
    if (!sp) return;
    sp.classList.remove("state-ok", "state-danger");
    sp.classList.add("state-warn");
    $("#shield-text").textContent = noSse
      ? L("Status magistrali nieznany (brak SSE)", "Bus status unknown (no SSE)")
      : L("Status magistrali nieznany", "Bus status unknown");
    sp.title = noSse
      ? L("Utracono połączenie ze strumieniem SSE — nie można potwierdzić stanu magistrali.", "Lost connection to the SSE stream — vehicle bus state cannot be confirmed.")
      : L("Nie udało się odczytać stanu magistrali z serwera UI.", "Failed to read vehicle bus state from the UI server.");
  }

  Object.assign(C, {
    applyStateSnapshot,
    renderEcuMatrix,
    renderStream,
    renderAutoFollow,
    renderSseStatus,
    renderUnknownBusShield,
  });
})();
