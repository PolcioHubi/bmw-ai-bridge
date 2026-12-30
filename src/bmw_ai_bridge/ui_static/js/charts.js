/* ==========================================================================
   BMW AI Bridge Cockpit — Precision Instruments & Multi-Series Canvas Charts
   ========================================================================== */
(() => {
  "use strict";

  const C = (window.BmwCockpit = window.BmwCockpit || {});
  const { state, esc, L, renderPeaks, renderSampleMeta } = C;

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
          <span class="mono" id="status-${id}" style="font-size:11.5px;color:var(--fg-muted);">${esc(L("brak", "N/A"))}</span>
        </div>
        <div class="inst-reading">
          <span class="inst-num mono" id="val-${id}">${esc(L("brak", "N/A"))}</span>
          <span class="inst-unit">${esc(cfg.unit)}</span>
        </div>
        <div class="inst-bar-track">
          <div class="inst-bar-fill ${cfg.cls}" id="bar-${id}" style="width:0%"></div>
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
    if (val == null || typeof val === "boolean" || String(val).trim() === "" || !Number.isFinite(Number(val))) {
      numEl.textContent = L("brak", "N/A");
      barEl.style.width = "0%";
      barEl.className = `inst-bar-fill ${cfg.cls}`;
      if (stEl) stEl.textContent = L("brak", "N/A");
      return;
    }
    const n = Number(val);
    const pct = Math.max(0, Math.min(100, ((n - min) / (max - min)) * 100));
    numEl.textContent = decimals > 0 ? n.toFixed(decimals) : String(Math.round(n));
    barEl.style.width = `${pct.toFixed(1)}%`;

    let zone = cfg.cls;
    let stText = "OK";
    if (cfg.danger != null && n >= cfg.danger) { zone = "zone-danger"; stText = L("WYSOKIE", "HIGH"); }
    else if (cfg.warn != null && n >= cfg.warn) { zone = "zone-warn"; stText = L("UWAGA", "CAUTION"); }
    else if (cfg.dangerLow != null && n <= cfg.dangerLow) { zone = "zone-danger"; stText = L("NISKIE", "LOW"); }
    else if (cfg.warnLow != null && n <= cfg.warnLow) { zone = "zone-warn"; stText = L("UWAGA", "CAUTION"); }

    barEl.className = `inst-bar-fill ${zone}`;
    if (stEl) stEl.textContent = stText;
  }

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
    renderSampleMeta();
    drawAllCharts();
  }

  function drawChart(canvasId, seriesList) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return;
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(300, Math.floor(rect.width || 560));
    const h = 230;
    const bw = Math.round(w * dpr);
    const bh = Math.round(h * dpr);
    if (canvas.width !== bw || canvas.height !== bh) {
      canvas.width = bw;
      canvas.height = bh;
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(bw / w, 0, 0, bh / h, 0, 0);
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
      ctx.fillText(L("Oczekiwanie na próbki telemetrii (uruchom odczyt lub symulację biurkową).", "Waiting for telemetry samples (start polling or desk simulation)."), 16, h / 2);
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
        ctx.fillText(L("brak", "N/A"), padX + plotW + 8, padY + 14 + sIdx * 20);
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

  initInstruments();

  Object.assign(C, {
    INSTRUMENTS,
    initInstruments,
    updateInstrument,
    pushTelemetryPoint,
    drawChart,
    drawAllCharts,
  });
})();
