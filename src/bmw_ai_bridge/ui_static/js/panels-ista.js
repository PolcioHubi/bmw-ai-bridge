/* ==========================================================================
   BMW AI Bridge Cockpit — View 2: ISTA+ Search, Repair Images, SVG Pan/Zoom & Modal
   ========================================================================== */
(() => {
  "use strict";

  const C = (window.BmwCockpit = window.BmwCockpit || {});
  const { state, $, $$, esc, L, fetchJson, renderKvTable, renderIstaDocRow, switchTab } = C;

  // Native <dialog> Media Viewer (zero broken <img> in initial DOM)
  const mediaDialog = $("#media-dialog");

  function isPdfUrl(url) {
    const clean = String(url || "").split(/[?#]/, 1)[0].trim().toLowerCase();
    return clean.endsWith(".pdf");
  }

  function openMediaDialog(url, caption) {
    const stage = $("#media-dialog-stage");
    stage.innerHTML = "";
    if (isPdfUrl(url)) {
      const link = document.createElement("a");
      link.href = url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.className = "btn btn-primary";
      link.textContent = L("Otwórz dokument PDF w nowej karcie", "Open PDF document in a new tab");
      stage.appendChild(link);
    } else {
      const img = document.createElement("img");
      img.src = url;
      img.alt = caption || L("Ilustracja ISTA+", "ISTA+ illustration");
      stage.appendChild(img);
    }
    $("#media-dialog-cap").textContent = caption || L("Podgląd grafiki ISTA+", "ISTA+ image preview");
    mediaDialog.showModal();
  }

  function closeMediaDialog() {
    mediaDialog.close();
    $("#media-dialog-stage").innerHTML = "";
  }

  function wireMediaClicks(root) {
    root.querySelectorAll("[data-media-url]").forEach((el) => {
      el.addEventListener("click", () => openMediaDialog(el.dataset.mediaUrl, el.dataset.mediaCap || ""));
    });
  }

  function wireDocOpenClicks(root) {
    root.querySelectorAll("[data-open-doc]").forEach((el) => {
      el.addEventListener("click", () => {
        const docId = (el.dataset.openDoc || "").trim();
        if (!docId) return;
        const kind = el.dataset.openKind || "doc";
        const sourceDb = el.dataset.sourceDb || "";
        switchTab("ista");
        if (kind === "wiring") openIstaWiring(docId, sourceDb);
        else openIstaDocument(docId, sourceDb);
      });
    });
  }

  function buildFaultHtml(data, compact = false) {
    if (!data || !data.ok) {
      return `<div class="empty-box"><p>${esc(L(`Brak wyników w lokalnej bazie ISTA+: ${data?.error || "nie znaleziono"}.`, `No results in the local ISTA+ database: ${data?.error || "not found"}.`))}</p></div>`;
    }
    const faults = data.fault_matches || data.faults || [];
    const ocmHits = Array.isArray(data.opencafdmap_dtc_hits) ? data.opencafdmap_dtc_hits : [];
    const docs = data.related_documents || data.documents || data.results || [];
    let html = "";
    if (faults.length) {
      html += `<h3>${esc(L(`Opisy błędu (${faults.length})`, `Fault descriptions (${faults.length})`))}</h3>`;
      html += faults.slice(0, compact ? 5 : 20).map((f) => `
        <div class="list-row" style="cursor:default;">
          <div class="list-row-title mono">${esc(f.fault_code_hex || f.code || data.fault_hex || "")} ${esc(f.title || f.description || "")}</div>
          <div class="list-row-sub">${esc(f.ecu_group || f.ecu || "")}</div>
          ${f.explanation || f.repair_note ? `<div class="list-row-snippet">${esc(f.explanation || f.repair_note)}</div>` : ""}
        </div>
      `).join("");
    }
    if (ocmHits.length) {
      html += `<h3>${esc(L(`Katalog OpenCAFDMap DTC (${ocmHits.length})`, `OpenCAFDMap DTC catalog (${ocmHits.length})`))}</h3>`;
      html += ocmHits.slice(0, compact ? 5 : 20).map((h) => {
        const modLabel = [h.module_en, h.module_de && h.module_de !== h.module_en ? h.module_de : ""].filter(Boolean).join(" / ");
        const descEn = h.primary_en || "";
        const descDe = h.primary_de && h.primary_de !== descEn ? h.primary_de : "";
        const descText = [descEn, descDe].filter(Boolean).join(" — ");
        return `
        <div class="list-row" style="cursor:default;">
          <div class="list-row-title mono">${esc(h.code || data.fault_hex || "")}${h.ecu_addr ? ` <span class="tag tag-accent">${esc(h.ecu_addr)}</span>` : ""} ${esc(modLabel)}</div>
          ${descText ? `<div class="list-row-snippet">${esc(descText)}</div>` : ""}
        </div>
      `;
      }).join("");
    }
    if (docs.length) {
      html += `<h3>${esc(L(`Powiązane dokumenty i procedury (${docs.length})`, `Related documents and procedures (${docs.length})`))}</h3>`;
      html += docs.slice(0, compact ? 8 : 30).map((d) => renderIstaDocRow(d, false, 170)).join("");
    }
    if (!html) {
      html = `<div class="empty-box"><p>${esc(L(`Brak bezpośrednich dokumentów dla kodu ${data.fault_hex || ""} (dec ${data.fault_decimal ?? ""}). Wyszukaj opis usterki w trybie Instrukcje i procedury.`, `No direct documents for code ${data.fault_hex || ""} (dec ${data.fault_decimal ?? ""}). Search for the fault description in Manuals & Procedures mode.`))}</p></div>`;
    }
    return html;
  }

  function buildDocumentHtml(data) {
    if (!data || !data.ok) {
      return `<div class="empty-box"><p>${esc(L(`Nie udało się otworzyć dokumentu: ${data?.error || "błąd odczytu"}.`, `Could not open the document: ${data?.error || "read error"}.`))}</p></div>`;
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
        <h3>${esc(L(`Ilustracje i załączniki (${media.length}). Kliknij, aby otworzyć.`, `Illustrations & attachments (${media.length}). Click to open.`))}</h3>
        <div class="media-grid">
          ${media.map((m, idx) => {
            if (isPdfUrl(m.url)) {
              const pdfLabel = L(`Załącznik PDF ${idx + 1}`, `PDF Attachment ${idx + 1}`);
              return `
                <a class="media-item" href="${esc(m.url)}" target="_blank" rel="noopener noreferrer" style="display:flex;flex-direction:column;align-items:center;justify-content:center;gap:6px;padding:14px;text-decoration:none;">
                  <span class="tag tag-accent">PDF</span>
                  <span class="media-label">${esc(pdfLabel)}</span>
                </a>
              `;
            }
            return `
              <button class="media-item" type="button" data-media-url="${esc(m.url)}" data-media-cap="${esc(data.title || data.doc_id)} (${esc(L(`Ilustracja ${idx + 1}`, `Illustration ${idx + 1}`))})">
                <img src="${esc(m.url)}" alt="${esc(L(`Ilustracja ${idx + 1}`, `Illustration ${idx + 1}`))}" />
                <span class="media-label">${esc(L(`Ilustracja ${idx + 1}`, `Illustration ${idx + 1}`))}</span>
              </button>
            `;
          }).join("")}
        </div>
      `
      : "";

    const bodyText = data.text || data.text_content || data.content || "";
    return `
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px;">${meta}</div>
      ${mediaHtml}
      <h3>${esc(L("Treść procedury", "Procedure text"))}</h3>
      <div class="prose-doc">${esc(bodyText || L("Dokument nie zawiera warstwy tekstowej. Zobacz ilustracje powyżej.", "This document has no text layer. See the illustrations above."))}</div>
    `;
  }

  function updateSvgTransform() {
    const st = $("#svg-stage");
    if (st) st.style.transform = `translate(${state.svgX}px, ${state.svgY}px) scale(${state.svgScale})`;
  }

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

  function renderOpenIstaItem() {
    const item = state.istaOpenItem;
    if (!item) return;
    const { kind, docId, data } = item;
    if (kind === "doc") {
      $("#svg-controls").classList.add("hidden");
      $("#ista-doc-title").textContent = data.title || L(`Dokument ${docId}`, `Document ${docId}`);
      $("#ista-viewer-body").innerHTML = buildDocumentHtml(data);
      wireMediaClicks($("#ista-viewer-body"));
      return;
    }
    $("#ista-doc-title").textContent = data.title || L(`Schemat ${docId}`, `Diagram ${docId}`);
    if (data.ok && data.svg_url) {
      $("#svg-controls").classList.remove("hidden");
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
            <img src="${esc(data.svg_url)}" alt="${esc(L(`Schemat SSP ${docId}`, `SSP diagram ${docId}`))}" draggable="false" />
          </div>
        </div>
        ${comps.length ? `<h3>${esc(L("Komponenty na schemacie", "Components in the diagram"))}</h3><div style="display:flex;gap:5px;flex-wrap:wrap;">${comps.map((c) => `<span class="tag tag-neutral mono">${esc(c)}</span>`).join("")}${hiddenComps > 0 ? `<span class="tag tag-warn mono">${esc(L(`+${hiddenComps} więcej (łącznie ${allComps.length})`, `+${hiddenComps} more (${allComps.length} total)`))}</span>` : ""}</div>` : ""}
      `;
      updateSvgTransform();
      initSvgPanZoom();
    } else {
      $("#svg-controls").classList.add("hidden");
      $("#ista-viewer-body").innerHTML = `<div class="empty-box"><p>${esc(L("Ten wpis nie zawiera warstwy graficznej SVG.", "This entry has no SVG graphics layer."))} ${esc(data.error || "")}</p></div>`;
    }
  }

  async function openIstaDocument(docId, sourceDb = "") {
    const gen = (state.istaViewGen = (state.istaViewGen || 0) + 1);
    $("#svg-controls").classList.add("hidden");
    $("#ista-doc-title").textContent = L(`Wczytywanie ${docId}...`, `Loading ${docId}...`);
    $("#ista-viewer-body").innerHTML = `<div class="empty-box"><p>${esc(L("Pobieranie dokumentu i eksportowanie ilustracji z ISTA+ SQLite...", "Fetching the document and exporting illustrations from ISTA+ SQLite..."))}</p></div>`;
    const qs = sourceDb ? `?source_db=${encodeURIComponent(sourceDb)}` : "";
    const data = await fetchJson(`/api/ista/document/${encodeURIComponent(docId)}${qs}`);
    if (gen !== state.istaViewGen) return;
    state.istaOpenItem = { kind: "doc", docId, sourceDb, data };
    renderOpenIstaItem();
  }

  async function openIstaWiring(docId, sourceDb = "") {
    const gen = (state.istaViewGen = (state.istaViewGen || 0) + 1);
    $("#ista-doc-title").textContent = L(`Wczytywanie schematu ${docId}...`, `Loading diagram ${docId}...`);
    $("#ista-viewer-body").innerHTML = `<div class="empty-box"><p>${esc(L("Eksportowanie schematu elektrycznego SSP...", "Exporting the SSP wiring diagram..."))}</p></div>`;
    const qs = sourceDb ? `?source_db=${encodeURIComponent(sourceDb)}` : "";
    const data = await fetchJson(`/api/ista/wiring/${encodeURIComponent(docId)}${qs}`);
    if (gen !== state.istaViewGen) return;
    state.svgDragging = false;
    state.svgScale = 1;
    state.svgX = 0;
    state.svgY = 0;
    state.istaOpenItem = { kind: "wiring", docId, sourceDb, data };
    renderOpenIstaItem();
  }

  /* #6: split fetch from render so a language switch can repaint the ISTA+ panel from the cached
     response (state.istaLast) instead of leaving the previous language on screen until the operator
     re-submits the search. runIstaSearch() fetches and caches; renderIstaSearch() is pure. */
  async function runIstaSearch() {
    const mode = $("#ista-mode").value;
    const q = ($("#ista-query").value || "").trim();
    const model = ($("#ista-model").value || "").trim();
    if (!q) return;

    const gen = (state.istaViewGen = (state.istaViewGen || 0) + 1);
    $("#svg-controls").classList.add("hidden");
    $("#ista-results-list").innerHTML = `<div class="empty-box"><p>${esc(L("Przeszukiwanie lokalnej bazy ISTA+...", "Searching the local ISTA+ database..."))}</p></div>`;

    const url = mode === "vin"
      ? `/api/ista/vin/${encodeURIComponent(q)}`
      : mode === "fault"
        ? `/api/ista/fault/${encodeURIComponent(q)}?model=${encodeURIComponent(model)}`
        : mode === "torques"
          ? `/api/ista/torques?q=${encodeURIComponent(q)}&model=${encodeURIComponent(model)}`
          : `/api/ista/search?q=${encodeURIComponent(q)}&info_type=${encodeURIComponent(mode === "wiring" ? "SSP" : "")}&model=${encodeURIComponent(model)}&limit=30`;
    const data = await fetchJson(url);
    if (gen !== state.istaViewGen) return;
    state.istaLast = { mode, q, model, data };
    state.istaOpenItem = null;
    renderIstaSearch();
  }

  function renderIstaSearch() {
    const cached = state.istaLast;
    if (!cached) return;
    const { mode, q, data } = cached;
    const listEl = $("#ista-results-list");
    const viewerEl = $("#ista-viewer-body");

    if (mode === "vin") {
      const tci = data.type_code_info || {};
      $("#ista-results-count").textContent = data.ok ? "1" : "0";
      listEl.innerHTML = `<button class="list-row selected" type="button"><span class="list-row-title mono">${esc(q.toUpperCase())}</span><span class="list-row-sub">${esc(`${tci.chassis || ""} ${tci.model || data.manufacturer || ""}`.trim())}</span></button>`;
      $("#ista-doc-title").textContent = L(`Dekoder VIN ${q.toUpperCase()}`, `VIN decoder ${q.toUpperCase()}`);
      const flat = { ...data, ...tci };
      const rows = Object.entries(flat).filter(([k, v]) => k !== "ok" && k !== "_http_status" && v !== null && v !== "" && typeof v !== "object");
      viewerEl.innerHTML = renderKvTable(rows);
      return;
    }

    if (mode === "fault") {
      if (data.ok === false) {
        $("#ista-results-count").textContent = "0";
        listEl.innerHTML = `<div class="empty-box" style="color:var(--danger);"><p>${esc(L(`Błąd wyszukiwania błędu DTC: ${data.error || "nieznany błąd"}`, `DTC fault search failed: ${data.error || "unknown error"}`))}</p></div>`;
        return;
      }
      const docs = data.related_documents || data.documents || data.results || [];
      const faultMatches = data.fault_matches || data.faults || [];
      const ocmHits = Array.isArray(data.opencafdmap_dtc_hits) ? data.opencafdmap_dtc_hits : [];
      $("#ista-results-count").textContent = String(docs.length + faultMatches.length + ocmHits.length);
      listEl.innerHTML = buildFaultHtml(data, false);
      wireDocOpenClicks(listEl);
      $("#ista-doc-title").textContent = L(`Błąd DTC ${q.toUpperCase()}`, `DTC fault ${q.toUpperCase()}`);
      viewerEl.innerHTML = docs.length
        ? `<div class="empty-box"><p>${esc(L(`Znaleziono ${docs.length} dokumentów. Wybierz wpis po lewej, aby otworzyć instrukcję naprawy i ilustracje.`, `Found ${docs.length} documents. Pick an entry on the left to open the repair manual and illustrations.`))}</p></div>`
        : buildFaultHtml(data, false);
      return;
    }

    if (mode === "torques") {
      const isPartial = Boolean(data.partial_ok || data.partial);
      if (data.ok === false && !isPartial) {
        $("#ista-results-count").textContent = "0";
        listEl.innerHTML = `<div class="empty-box" style="color:var(--danger);"><p>${esc(L(`Błąd wyszukiwania specyfikacji: ${data.error || "nieznany błąd"}`, `Specification search failed: ${data.error || "unknown error"}`))}</p></div>`;
        return;
      }
      const warnText = (Array.isArray(data.warnings) && data.warnings.length ? data.warnings.join(" | ") : "") || data.error || L("jedna z baz (momenty/płyny) zwróciła błąd", "one of the databases (torques/fluids) returned an error");
      const partialBanner = isPartial
        ? `<div class="empty-box" style="color:var(--warn,#e0a030);margin-bottom:8px;padding:8px;"><p>${esc(L("Wyniki częściowe:", "Partial results:"))} ${esc(warnText)}</p></div>`
        : "";
      const tItems = (Array.isArray(data.torques?.torques) && data.torques.torques.length ? data.torques.torques : null)
        || (Array.isArray(data.torques?.documents) && data.torques.documents.length ? data.torques.documents : null)
        || data.torques?.results || [];
      const fItems = (Array.isArray(data.fluids_and_specs?.specs) && data.fluids_and_specs.specs.length ? data.fluids_and_specs.specs : null)
        || (Array.isArray(data.fluids_and_specs?.results) && data.fluids_and_specs.results.length ? data.fluids_and_specs.results : null)
        || data.fluids_and_specs?.documents || [];
      const all = [...tItems.map((x) => ({ ...x, _cat: L("Moment", "Torque") })), ...fItems.map((x) => ({ ...x, _cat: L("Specyfikacja", "Spec") }))];
      $("#ista-results-count").textContent = String(all.length);
      if (!all.length) {
        listEl.innerHTML = `${partialBanner}<div class="empty-box"><p>${esc(L(`Brak momentów dokręcania lub płynów dla zapytania "${q}".`, `No tightening torques or fluids for query "${q}".`))}</p></div>`;
        return;
      }
      listEl.innerHTML = partialBanner + all.map((it) => `
        <button class="list-row" type="button" data-open-doc="${esc(it.doc_id || it.id || "")}" data-open-kind="doc" data-source-db="${esc(it.source_db || "")}">
          <span class="list-row-title"><span class="tag tag-accent">${esc(it._cat)}</span> ${esc(it.title || it.component || it.parameter || it.doc_title || it.doc_id || "")}</span>
          <span class="list-row-sub">${esc((Array.isArray(it.torque_values) ? it.torque_values.join(", ") : it.torque) || it.value || it.snippet || it.validity || "")}</span>
        </button>
      `).join("");
      wireDocOpenClicks(listEl);
      $("#ista-doc-title").textContent = L(`Momenty dokręcania (${q})`, `Tightening torques (${q})`);
      viewerEl.innerHTML = `<div class="empty-box"><p>${esc(L("Wybierz wpis po lewej, aby wyświetlić pełny dokument z momentami i ilustracjami.", "Pick an entry on the left to display the full document with torques and illustrations."))}</p></div>`;
      return;
    }

    $("#svg-controls").classList.add("hidden");
    $("#ista-doc-title").textContent = L("Podgląd dokumentu", "Document preview");
    viewerEl.innerHTML = `<div class="empty-box"><p>${esc(L("Wybierz dokument z listy po lewej. Ilustracje naprawcze otwierają się w powiększeniu, a schematy SSP obsługują zoom rolką i przeciąganie.", "Pick a document from the list on the left. Repair illustrations open zoomed, and SSP diagrams support scroll-wheel zoom and drag."))}</p></div>`;

    if (data.ok === false || (data._http_status && data._http_status >= 400)) {
      $("#ista-results-count").textContent = "0";
      listEl.innerHTML = `<div class="empty-box" style="color:var(--danger);"><p>${esc(L(`Błąd wyszukiwania w bazie ISTA+: ${data.error || `HTTP ${data._http_status}`}`, `ISTA+ database search failed: ${data.error || `HTTP ${data._http_status}`}`))}</p></div>`;
      return;
    }
    const rows = data.results || data.documents || data.matches || [];
    $("#ista-results-count").textContent = String(rows.length);
    if (!rows.length) {
      listEl.innerHTML = `<div class="empty-box"><p>${esc(L(`Brak dokumentów dla zapytania "${q}".`, `No documents for query "${q}".`))}</p></div>`;
      return;
    }
    listEl.innerHTML = rows.map((d) => renderIstaDocRow(d, mode === "wiring", 140)).join("");
    wireDocOpenClicks(listEl);
  }

  function bindIstaEvents() {
    $("#media-dialog-close").addEventListener("click", closeMediaDialog);
    mediaDialog.addEventListener("close", () => {
      $("#media-dialog-stage").innerHTML = "";
    });
    mediaDialog.addEventListener("click", (e) => {
      if (e.target === mediaDialog) closeMediaDialog();
    });

    window.addEventListener("mousemove", (e) => {
      if (!state.svgDragging) return;
      if ((e.buttons & 1) === 0) { state.svgDragging = false; return; }
      state.svgX = e.clientX - state.svgDragStart.x;
      state.svgY = e.clientY - state.svgDragStart.y;
      updateSvgTransform();
    });
    window.addEventListener("mouseup", () => { state.svgDragging = false; });

    $("#btn-svg-zoom-in").addEventListener("click", () => { state.svgScale = Math.min(8, state.svgScale * 1.25); updateSvgTransform(); });
    $("#btn-svg-zoom-out").addEventListener("click", () => { state.svgScale = Math.max(0.4, state.svgScale * 0.8); updateSvgTransform(); });
    $("#btn-svg-reset").addEventListener("click", () => { state.svgScale = 1; state.svgX = 0; state.svgY = 0; updateSvgTransform(); });

    $("#ista-search-form").addEventListener("submit", (e) => { e.preventDefault(); runIstaSearch(); });
    $$("[data-ista-q]").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("#ista-mode").value = btn.dataset.istaM;
        $("#ista-query").value = btn.dataset.istaQ;
        runIstaSearch();
      });
    });
  }

  Object.assign(C, {
    mediaDialog,
    openMediaDialog,
    closeMediaDialog,
    wireMediaClicks,
    wireDocOpenClicks,
    buildFaultHtml,
    buildDocumentHtml,
    renderOpenIstaItem,
    openIstaDocument,
    updateSvgTransform,
    initSvgPanZoom,
    openIstaWiring,
    runIstaSearch,
    renderIstaSearch,
    bindIstaEvents,
  });
})();
