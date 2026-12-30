/* ==========================================================================
   BMW AI Bridge Cockpit — View 4: E-Sys Offline Explorer (SVT, Cheat Sheets, OCM, Files, FSC/SFA)
   ========================================================================== */
(() => {
  "use strict";

  const C = (window.BmwCockpit = window.BmwCockpit || {});
  const { state, $, esc, L, fmtBytes, fmtTime, fetchJson } = C;

  async function loadEsysOverview() {
    const gen = (state.esysOverviewGen = (state.esysOverviewGen || 0) + 1);
    const data = await fetchJson("/api/esys/overview");
    if (gen !== state.esysOverviewGen) return;
    if (!data.ok) {
      const errMsg = data.error || L("Nie udało się wczytać danych E-Sys.", "Failed to load E-Sys overview.");
      $("#svt-source").textContent = L("Błąd odczytu", "Read error");
      $("#svt-tree-container").innerHTML = `<div class="empty-box" style="color:var(--danger);"><p>${esc(L(`Błąd ładowania przeglądu E-Sys: ${errMsg}`, `Failed to load E-Sys overview: ${errMsg}`))}</p></div>`;
      $("#ocm-badge").textContent = L("Błąd", "Error");
      return;
    }
    state.esysLoaded = true;
    state.esysData = data;
    state.csLast = null;
    renderSvtTree(data.latest_svt);
    renderCheatSheets(data.cheatsheets);
    renderOcm(data.opencafdmap);
    renderFilesList(data.backups || [], data.exports || []);
    renderDictionaries(data.dictionaries || {}, state.dictFilter);
  }

  function renderSvtTree(svt) {
    const el = $("#svt-tree-container");
    if (!svt || !svt.ecus || !svt.ecus.length) {
      $("#svt-source").textContent = L("Brak pliku SVT", "No SVT file");
      el.innerHTML = `<div class="empty-box"><p>${esc(L("Wykonaj kopię zapasową pojazdu przez MCP (vehicle_snapshot_backup), aby wyświetlić drzewo modułów SVT.", "Take a vehicle backup via MCP (vehicle_snapshot_backup) to display the SVT module tree."))}</p></div>`;
      return;
    }
    $("#svt-source").textContent = svt.source || "SVT XML";
    el.innerHTML = `
      <div class="table-scroll">
        <table class="grid-table">
          <thead><tr><th>${esc(L("Adres", "Address"))}</th><th>${esc(L("Sterownik", "Control unit"))}</th><th>${esc(L("Opis", "Description"))}</th><th>${esc(L("Pliki SWE / CAFD", "SWE / CAFD files"))}</th></tr></thead>
          <tbody>
            ${svt.ecus.map((e) => {
              const allSwes = e.swes || e.standard_svk || [];
              const hiddenCount = Math.max(0, allSwes.length - 8);
              const sweHtml = allSwes.slice(0, 8).map((s) => `<span class="tag tag-neutral" style="margin:1px;">${esc(typeof s === "string" ? s : `${s.process_class || ""}_${s.id || ""}`)}</span>`).join(" ")
                + (hiddenCount > 0 ? ` <span class="tag tag-warn" style="margin:1px;">${esc(L(`+${hiddenCount} więcej`, `+${hiddenCount} more`))}</span>` : "");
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
      el.innerHTML = `<div class="empty-box" style="color:var(--danger);"><p>${esc(L(`Błąd wyszukiwania Cheat Sheets: ${cs.error || "niepoprawny filtr"}`, `Cheat Sheet search failed: ${cs.error || "invalid filter"}`))}</p></div>`;
      return;
    }
    const entries = cs?.entries || cs?.matches || [];
    if (!entries.length) {
      el.innerHTML = `<div class="empty-box"><p>${esc(L("Brak pasujących wpisów w plikach Cheat Sheets XML.", "No matching entries in the Cheat Sheet XML files."))}</p></div>`;
      return;
    }
    el.innerHTML = `
      <table class="grid-table">
        <thead><tr><th>${esc(L("ECU i CAFD", "ECU & CAFD"))}</th><th>${esc(L("Opis kodowania", "Coding Description"))}</th><th>${esc(L("Źródło", "Source"))}</th><th>${esc(L("Parametry FDL", "FDL Parameters"))}</th></tr></thead>
        <tbody>
          ${entries.slice(0, 150).map((e) => {
            const skippedCnt = e.skipped_functions ?? e.skipped_functions_count ?? 1;
            return `
            <tr>
              <td class="mono"><span class="tag tag-accent">${esc(e.ecu_name || e.ecu || "ECU")}</span>${e.incomplete ? ` <span class="tag tag-warn" title="${esc(L(`Pominięto ${skippedCnt} funkcji`, `Skipped ${skippedCnt} functions`))}">${esc(L("Niepełny", "Incomplete"))}</span>` : ""}<div style="font-size:11.5px;color:var(--fg-muted);margin-top:3px;">${esc(e.cafd_id || e.caf_id || "")}</div></td>
              <td style="font-weight:500;">${esc(e.description || e.name || "")}</td>
              <td style="font-size:12px;color:var(--fg-secondary);">${esc(e.author || "")}<div class="mono" style="font-size:11px;color:var(--fg-muted);">${esc(e.source_file || e.file || "")}</div></td>
              <td class="mono" style="font-size:11.5px;">${(e.patches || []).slice(0, 4).map((p) => `${esc(p.function_name || p.function || p.did_hex || "")} = ${esc(p.option_name || p.value_hex || p.value || "")}`).join("<br/>")}</td>
            </tr>
          `;
          }).join("")}
        </tbody>
      </table>
    `;
  }

  function renderOcm(ocm) {
    const sum = ocm?.summary || {};
    const custom = ocm?.custom_names?.entries || [];
    $("#ocm-badge").textContent = sum.available ? L("Aktywny", "Active") : L("Brak bazy", "No database");
    $("#ocm-summary-grid").innerHTML = [
      [L("Tabele CAFD", "CAFD tables"), sum.cafd_files_count ?? sum.cafd_tables ?? ((sum.bmw_untrimmed_cafds || 0) + (sum.transferred_cafds || 0))],
      [L("Kody SA (VO)", "SA codes (VO)"), sum.sa_codes_count ?? sum.sa_titles_count ?? 0],
      ["TypeKeys", sum.typekeys_count ?? 0],
      [L("Własne wpisy RE", "Custom RE entries"), ocm?.custom_names?.total_custom_entries ?? custom.length],
    ].map(([k, v]) => `<div class="sum-item"><span>${esc(k)}</span><strong class="mono">${esc(v)}</strong></div>`).join("");

    if (!custom.length) {
      $("#ocm-custom-table").innerHTML = `<div class="empty-box"><p>${esc(L('Plik my_names.tsv nie zawiera jeszcze własnych definicji. Wpisy zapisane przez AI (esys_cafd_inspect_search mode="save_name") pojawią się tutaj automatycznie.', 'my_names.tsv has no custom definitions yet. Entries saved by the AI (esys_cafd_inspect_search mode="save_name") will appear here automatically.'))}</p></div>`;
    } else {
      $("#ocm-custom-table").innerHTML = `
        <table class="grid-table">
          <thead><tr><th>CAFD</th><th>DID / Mask</th><th>${esc(L("Nazwa funkcji", "Function name"))}</th><th>Status</th><th>${esc(L("Komentarz", "Comment"))}</th></tr></thead>
          <tbody>
            ${custom.map((r) => `
              <tr>
                <td class="mono">${esc(r.cafd_id || r.caf_id || "")}</td>
                <td class="mono">${esc(r.did_hex || r.did || "")} / ${esc(r.mask || "")}</td>
                <td class="mono" style="font-weight:600;">${esc(r.name || "")}</td>
                <td><span class="tag ${r.verified ? "tag-ok" : "tag-warn"}">${esc(r.verified ? L("Zweryfikowana", "Verified") : L("Hipoteza RE", "RE hypothesis"))}</span></td>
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
      const badgeTxt = b.manifest_corrupt
        ? L("Uszkodzony manifest", "Corrupt manifest")
        : (b.ok === false ? L("Niepełny backup", "Incomplete backup") : "Backup");
      items.push(`
        <button class="list-row" type="button" data-fscope="backups" data-frel="${esc(b.svt_rel || b.manifest_rel || `${b.name}/golden_manifest.json`)}">
          <span class="list-row-title"><span class="tag ${badgeCls}">${badgeTxt}</span> ${esc(b.name)}</span>
          <span class="list-row-sub mono">VIN ${esc(b.vin || L("brak", "none"))} (${esc(L(`${b.file_count} plików`, `${b.file_count} files`))})</span>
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
    el.innerHTML = items.length ? items.join("") : `<div class="empty-box"><p>${esc(L("Brak kopii zapasowych i eksportów w katalogu data/.", "No backups or exports in the data/ directory."))}</p></div>`;
    el.querySelectorAll("[data-frel]").forEach((row) => {
      row.addEventListener("click", () => openEsysFile(row.dataset.fscope, row.dataset.frel));
    });
  }

  async function openEsysFile(scope, rel) {
    const myGen = (state.esysFileGen = (state.esysFileGen || 0) + 1);
    // #6: remember the open file so applyUiLang() can repaint its chrome (truncation banner, headers)
    state.esysFileLast = { scope, rel };
    $("#esys-file-title").textContent = `${scope}/${rel}`;
    if (scope === "exports" && String(rel || "").toLowerCase().endsWith(".svg")) {
      const mediaUrl = "/api/media/" + String(rel).split("/").map(encodeURIComponent).join("/");
      $("#esys-file-viewer").innerHTML = `
        <button class="media-item" type="button" style="width:100%;" data-media-url="${esc(mediaUrl)}" data-media-cap="${esc(rel)}">
          <img src="${esc(mediaUrl)}" alt="${esc(rel)}" style="max-height:420px;" />
          <span class="media-label">${esc(L("Kliknij, aby powiększyć grafikę SVG", "Click to enlarge the SVG graphic"))}</span>
        </button>
      `;
      if (C.wireMediaClicks) C.wireMediaClicks($("#esys-file-viewer"));
      return;
    }
    $("#esys-file-viewer").innerHTML = `<div class="empty-box"><p>${esc(L("Wczytywanie zawartości pliku...", "Loading file contents..."))}</p></div>`;
    const data = await fetchJson(`/api/esys/file?scope=${encodeURIComponent(scope)}&rel=${encodeURIComponent(rel)}`);
    if (myGen !== state.esysFileGen) return;
    if (!data.ok) {
      $("#esys-file-viewer").innerHTML = `<div class="empty-box"><p>${esc(data.error || L("Błąd odczytu pliku.", "File read error."))}</p></div>`;
      return;
    }
    const truncBanner = data.truncated
      ? `<div class="empty-box" style="margin-bottom:8px;padding:8px 12px;color:var(--warn);">${esc(L(`Podgląd został skrócony do 512 KB (pełny rozmiar: ${fmtBytes(data.size_bytes)}).`, `Preview truncated to 512 KB (full size: ${fmtBytes(data.size_bytes)}).`))}</div>`
      : "";
    if (data.svt && data.svt.ecus) {
      $("#esys-file-viewer").innerHTML = truncBanner + `
        <table class="grid-table">
          <thead><tr><th>${esc(L("Adres", "Address"))}</th><th>${esc(L("Sterownik", "Control unit"))}</th><th>${esc(L("Opis", "Description"))}</th></tr></thead>
          <tbody>${data.svt.ecus.map((e) => `<tr><td class="mono">${esc(e.diag_hex || e.diag_addr_hex || "")}</td><td>${esc(e.base_variant || "")}</td><td>${esc(e.description || "")}</td></tr>`).join("")}</tbody>
        </table>
      `;
    } else if (data.json !== null && data.json !== undefined) {
      $("#esys-file-viewer").innerHTML = truncBanner + `<pre class="code-doc mono">${esc(JSON.stringify(data.json, null, 2))}</pre>`;
    } else {
      $("#esys-file-viewer").innerHTML = truncBanner + `<pre class="code-doc mono">${esc(data.text || "")}</pre>`;
    }
  }

  function renderDictionaries(dicts, filter) {
    const f = (filter || "").trim().toLowerCase();
    const fHex = f.startsWith("0x") ? f.slice(2) : f;
    const buildTable = (obj) => {
      const rows = Object.entries(obj || {}).filter(([k, v]) => !f || k.toLowerCase().includes(f) || (fHex && k.toLowerCase().includes(fHex)) || JSON.stringify(v).toLowerCase().includes(f));
      return `
        <table class="grid-table">
          <thead><tr><th>${esc(L("Kod", "Code"))}</th><th>${esc(L("Nazwa", "Name"))}</th><th>${esc(L("ECU / Kategoria", "ECU / Category"))}</th></tr></thead>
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

  function bindEsysEvents() {
    $("#cs-search-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const gen = ++state.csSearchGen;
      const q = ($("#cs-query").value || "").trim();
      const caf = ($("#cs-caf").value || "").trim();
      const res = await fetchJson(`/api/esys/cheatsheets?q=${encodeURIComponent(q)}&caf_id=${encodeURIComponent(caf)}&limit=150`);
      if (gen !== state.csSearchGen) return;
      state.csLast = res;
      renderCheatSheets(res);
    });

    $("#btn-esys-refresh").addEventListener("click", loadEsysOverview);

    $("#dict-filter").addEventListener("input", (e) => {
      state.dictFilter = e.target.value || "";
      if (state.esysData?.dictionaries) renderDictionaries(state.esysData.dictionaries, state.dictFilter);
    });
  }

  Object.assign(C, {
    loadEsysOverview,
    renderSvtTree,
    renderCheatSheets,
    renderOcm,
    renderFilesList,
    openEsysFile,
    renderDictionaries,
    bindEsysEvents,
  });
})();
