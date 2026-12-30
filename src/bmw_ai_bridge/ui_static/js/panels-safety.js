/* ==========================================================================
   BMW AI Bridge Cockpit — View 5: SafetyGate Limits, Arbiter Status & Audit Log
   ========================================================================== */
(() => {
  "use strict";

  const C = (window.BmwCockpit = window.BmwCockpit || {});
  const { $, esc, L, renderKvTable } = C;

  function renderSafetyView(arb, scfg, shield, auditTail) {
    const unres = arb.unresolved_operation || {};
    const rawOwner = String(arb.owner || "");
    const holder = (arb.locked && rawOwner && rawOwner.toLowerCase() !== "none") ? rawOwner : "";
    const esysOpen = Boolean(arb.esys_server_connection_open);

    const badge = $("#arb-state-badge");
    const shState = shield.shield_state || "CLEAR";
    if (unres.active || shState === "UNRESOLVED_LATCH") {
      badge.textContent = L("Blokada UNKNOWN", "UNKNOWN latch");
      badge.className = "tag tag-danger";
    } else if (shState === "EXTERNAL_BMW_TOOL") {
      badge.textContent = L("Zewnętrzne narzędzie BMW", "External BMW tool");
      badge.className = "tag tag-warn";
    } else if (arb.locked || holder || esysOpen || shState !== "CLEAR") {
      const shLabel = holder || (esysOpen ? "esys_server" : shState);
      badge.textContent = L(`Zajęta (${shLabel})`, `Busy (${shLabel})`);
      badge.className = "tag tag-warn";
    } else {
      badge.textContent = L("Wolna", "Free");
      badge.className = "tag tag-ok";
    }

    const extProcs = Array.isArray(arb.external_bmw_processes) ? arb.external_bmw_processes : [];
    const extState = arb.external_bus_state?.state || "clear";
    const arbRows = [
      [L("Tarcza priorytetu AI", "AI priority shield"), shield.shield_state || "CLEAR"],
      [L("Posiadacz magistrali", "Bus holder"), holder || L("brak (wolna)", "none (free)")],
      [L("Sesja E-Sys Server", "E-Sys Server session"), esysOpen ? L("Aktywna", "Open") : L("Zamknięta", "Closed")],
      [L("Zewnętrzne procesy BMW", "External BMW processes"), extProcs.length ? extProcs.join(", ") : extState],
      [
        L("Blokada unresolved", "Unresolved latch"),
        unres.active
          ? L(`Aktywna (${unres.operation || "nieznana"})`, `Active (${unres.operation || "unknown"})`)
          : L("Brak", "None"),
      ],
      [L("Tryb serwera UI", "UI server mode"), L("Tylko odczyt (brak endpointów zapisu)", "Read-only (no write endpoints)")],
    ];
    $("#arbiter-details").innerHTML = renderKvTable(arbRows);

    const safRows = [
      [
        L("Ochrona DME / DDE", "DME / DDE protection"),
        scfg.dme_protection_enabled
          ? L(`Aktywna (${(scfg.protected_dme_addresses || []).join(", ")})`, `Active (${(scfg.protected_dme_addresses || []).join(", ")})`)
          : L("Wyłączona — pełny dostęp", "Disabled — full access"),
      ],
      [L("Minimalne napięcie (kodowanie)", "Minimum voltage (coding)"), `${scfg.min_voltage_coding_v ?? 12.2} V`],
      [L("Minimalne napięcie (flash)", "Minimum voltage (flash)"), `${scfg.min_voltage_flash_v ?? 13.2} V`],
      [L("Wymagany Golden Backup", "Golden Backup required"), scfg.require_golden_backup ? L("Tak", "Yes") : L("Nie", "No")],
      [
        L("Wymagana świeża telemetria", "Fresh telemetry required"),
        scfg.require_measured_telemetry_for_live_writes ? L("Tak (RPM=0, 0 km/h)", "Yes (RPM=0, 0 km/h)") : L("Nie", "No"),
      ],
      [
        L("Mutujący TestAutomation", "Mutating TestAutomation"),
        scfg.allow_mutating_test_automation ? L("Dozwolony", "Allowed") : L("Zablokowany", "Blocked"),
      ],
    ];
    $("#safety-details").innerHTML = renderKvTable(safRows);

    $("#audit-count").textContent = L(`${auditTail.length} wpisów`, `${auditTail.length} entries`);
    if (!auditTail.length) {
      $("#audit-log-table").innerHTML = `<div class="empty-box"><p>${esc(L("Brak wpisów w dzienniku audytu.", "No entries in the audit log."))}</p></div>`;
    } else {
      $("#audit-log-table").innerHTML = `
        <table class="grid-table">
          <thead><tr><th>${esc(L("Czas", "Time"))}</th><th>${esc(L("Zdarzenie", "Event"))}</th><th>${esc(L("Faza", "Phase"))}</th><th>VIN</th><th>${esc(L("Szczegóły", "Details"))}</th></tr></thead>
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

  Object.assign(C, { renderSafetyView });
})();
