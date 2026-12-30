/* ==========================================================================
   BMW AI Bridge Cockpit — View 3: Live Polling, Desk Simulation, Presets & CSV Export
   ========================================================================== */
(() => {
  "use strict";

  const C = (window.BmwCockpit = window.BmwCockpit || {});
  const {
    state,
    $,
    esc,
    L,
    pickNarration,
    UI_I18N,
    fetchJson,
    renderKvTable,
    renderSampleMeta,
    resetPeaks,
    setMode,
    updateInstrument,
    pushTelemetryPoint,
    drawAllCharts,
  } = C;

  /* #6: the preset <select> is rebuilt from the cached response rather than refetched, so switching
     language relabels the optgroups and options without another round-trip, and the operator's current
     selection survives. */
  function renderTelemetryPresets() {
    const data = state.presets;
    if (!data || !data.ok) return;
    const sel = $("#gauge-preset");
    const prevValue = sel.value;
    sel.innerHTML = "";
    const addGroup = (label, mapObj) => {
      if (!mapObj || !Object.keys(mapObj).length) return;
      const og = document.createElement("optgroup");
      og.label = label;
      Object.entries(mapObj).forEach(([k, v]) => {
        const opt = document.createElement("option");
        opt.value = k;
        const name = (state.lang === "en" ? (v.name_en || v.name) : v.name) || "";
        const desc = (state.lang === "en" ? (v.description_en || v.description) : v.description) || "";
        opt.textContent = name || `${k} (${desc.slice(0, 52)})`;
        if (desc) opt.title = desc;
        og.appendChild(opt);
      });
      sel.appendChild(og);
    };
    addGroup(L("Zestawy szybkich wskaźników (Read-Only)", "Fast gauge sets (Read-Only)"), data.gauge_presets);
    addGroup(L("Presety EDIABAS mostka", "Bridge EDIABAS presets"), data.bridge_presets);
    if (prevValue && Array.from(sel.options).some((o) => o.value === prevValue)) sel.value = prevValue;
  }

  async function loadTelemetryPresets() {
    const data = await fetchJson("/api/telemetry/presets");
    if (!data.ok) return;
    state.presets = data;
    renderTelemetryPresets();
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
      state.lastLiveError = null;
      state.lastEdiabasScalars = null;
      state.lastRawReadingRows = null;
      updateInstrument("inst-rpm", null, 0, 7500, 0);
      updateInstrument("inst-speed", null, 0, 280, 0);
      updateInstrument("inst-boost", null, -0.8, 2.2, 2);
      updateInstrument("inst-volt", null, 10.0, 15.5, 2);
      updateInstrument("inst-temp", null, 40, 140, 0);
      const emptyCopy = (UI_I18N[state.lang] || UI_I18N.pl).empty_raw_readings || "";
      $("#raw-readings-grid").innerHTML = `<div class="empty-box"><p data-i18n="empty_raw_readings">${esc(emptyCopy)}</p></div>`;
      resetPeaks();
      renderSampleMeta();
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

      state.lastEdiabasScalars = null;
      state.lastRawReadingRows = () => [
        [L("Źródło", "Source"), L("Symulacja biurkowa (0 pakietów na magistrali)", "Desk Simulation (0 bus packets)")],
        [L("Bieg (ZF 8HP)", "Gear (ZF 8HP)"), gear],
        [L("Obroty silnika", "Engine RPM"), `${Math.round(rpm)} rpm`],
        [L("Prędkość", "Speed"), `${Math.round(speed)} km/h`],
        [L("Doładowanie", "Boost Pressure"), `${boost.toFixed(2)} bar`],
        [L("Temperatura oleju / cieczy", "Oil / Coolant Temp"), `${oil.toFixed(1)} °C / ${coolant.toFixed(1)} °C`],
        [L("Napięcie KL30", "KL30 Voltage"), `${volt.toFixed(2)} V`],
      ];
      $("#raw-readings-grid").innerHTML = renderKvTable(state.lastRawReadingRows());
    }, 220);
  }

  /* #6: extracted so applyUiLang() can repaint the last EDIABAS sample table without refetching. */
  function renderEdiabasSampleTable() {
    const sc = state.lastEdiabasScalars;
    if (!sc) return;
    $("#raw-readings-grid").innerHTML = `
      <table class="grid-table">
        <thead><tr><th>${esc(L("Parametr", "Parameter"))}</th><th>${esc(L("Klucz EDIABAS", "EDIABAS key"))}</th><th>${esc(L("Wartość", "Value"))}</th></tr></thead>
        <tbody>
          ${Object.entries(sc).map(([label, obj]) => {
            const hasVal = obj?.ok && obj.value != null;
            const dispVal = hasVal
              ? (typeof obj.value === "number" ? `${obj.value.toFixed(2)} ${esc(obj.unit || "")}` : `${esc(String(obj.value))} ${esc(obj.unit || "")}`)
              : esc(obj?.error || L("brak", "N/A"));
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
        state.lastYieldReason = {
          error: state.latest.shield.reason_pl || "",
          error_en: state.latest.shield.reason_en || "",
        };
        $("#yield-banner-text").textContent = pickNarration(
          state.latest.shield.reason_pl || "Odczyt live wstrzymany. AI przejęło magistralę.",
          state.latest.shield.reason_en || "Live read paused. AI acquired the vehicle bus.",
        );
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
        state.lastYieldReason = { error: data.error, error_en: data.error_en };
        $("#yield-banner-text").textContent =
          pickNarration(data.error, data.error_en) ||
          L("AI przejęło magistralę. Odczyt live wstrzymany.", "AI acquired the vehicle bus. Live read paused.");
        $("#yield-banner").classList.remove("hidden");
        return;
      }
      if (!data.ok) {
        // Clear current live gauge displays & cached scalars so stale values never masquerade as live readings after error (#288)
        state.lastEdiabasScalars = null;
        state.lastRawReadingRows = null;
        state.lastLiveError = { error: data.error, error_en: data.error_en };
        updateInstrument("inst-rpm", null, 0, 7500, 0);
        updateInstrument("inst-speed", null, 0, 280, 0);
        updateInstrument("inst-boost", null, -0.8, 2.2, 2);
        updateInstrument("inst-volt", null, 10.0, 15.5, 2);
        updateInstrument("inst-temp", null, 40, 140, 0);
        const errTxt = pickNarration(data.error, data.error_en) || L("Błąd odczytu EDIABAS.", "EDIABAS read error.");
        $("#raw-readings-grid").innerHTML = `<div class="empty-box" style="color:var(--danger);"><p>${esc(errTxt)}</p></div>`;
        if (data.bus_latched_unresolved) stopLivePolling();
        return;
      }
      state.pollingYielded = false;
      state.lastYieldReason = null;
      state.lastLiveError = null;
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
      // Actual boost only (exclude boost_target / soll / deviation, #281) + unit normalization kPa/hPa/mbar -> bar (#285)
      const boostObj = findObjFiltered(
        ["boost_actual", "boost", "lade"],
        ["target", "soll", "setpoint", "desired", "wunsch", "req", "deviation", "abweich", "diff"],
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

      state.lastRawReadingRows = null;
      state.lastEdiabasScalars = sc;
      renderEdiabasSampleTable();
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
    state.lastYieldReason = null;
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

  function exportTelemetryCsv() {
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
      return (s.includes(",") || s.includes('"') || s.includes("\n") || s.includes("\r")) ? `"${s.replace(/"/g, '""')}"` : s;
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
  }

  function bindTelemetryEvents() {
    $("#btn-gauge-start").addEventListener("click", startLivePolling);
    $("#btn-gauge-stop").addEventListener("click", stopLivePolling);
    $("#btn-gauge-demo").addEventListener("click", toggleDemoMode);
    $("#btn-gauge-reset").addEventListener("click", () => {
      // Reset ONLY peak statistics; keep sample history intact for chart & CSV export (#293)
      resetPeaks();
    });
    $("#btn-gauge-csv").addEventListener("click", exportTelemetryCsv);
  }

  Object.assign(C, {
    renderTelemetryPresets,
    loadTelemetryPresets,
    stopDemoMode,
    resetTelemetryBuffer,
    toggleDemoMode,
    renderEdiabasSampleTable,
    pollLiveOnce,
    startLivePolling,
    stopLivePolling,
    exportTelemetryCsv,
    bindTelemetryEvents,
  });
})();
