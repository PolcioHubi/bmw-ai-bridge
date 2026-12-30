"""Local DTC descriptions (ISTA KB, OpenCAFDMap) attached to faults after the ECU reads, with their match quality."""

from __future__ import annotations

import inspect
import time
from dataclasses import dataclass
from typing import Any, Callable

from ..cafd_norm import normalize_ecu_addr

# Local database work only: it must not hold the vehicle bus or the caller for long.
ENRICHMENT_BUDGET_S: float = 45.0
_MAX_NOTES = 3
_MAX_NOTE_CHARS = 240


@dataclass
class PendingDescription:
    """One decoded fault whose local description still has to be looked up."""

    entry: dict[str, Any]
    ecu_label: str
    ecu_addr: str
    want_kb: bool
    want_prg: bool


def _bounded_notes(status: dict[str, Any], key: str, raw: Any) -> None:
    """Stores the first few notes and always their full number, so shortening stays visible."""
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        if raw:
            status[f"{key}_count"] = int(raw)
        return
    notes = [str(n) for n in (raw.values() if isinstance(raw, dict) else raw or []) if n]
    if notes:
        status[key] = [n[:_MAX_NOTE_CHARS] for n in notes[:_MAX_NOTES]]
        status[f"{key}_count"] = len(notes)


def summarize_prg_lookup(res: dict[str, Any]) -> dict[str, Any]:
    """Completeness of an `ediabas_lookup_dtc` search, kept next to the shortened `prg_hits`."""
    status: dict[str, Any] = {
        "partial": bool(res.get("partial") or res.get("truncated") or res.get("failed_files") or res.get("read_errors")),
        "count": int(res.get("count") or len(res.get("hits") or [])),
    }
    for key in ("truncated", "failed_files", "searched_all"):
        if res.get(key) is not None:
            status[key] = res[key]
    _bounded_notes(status, "read_errors", res.get("read_errors"))
    return status


def summarize_kb_lookup(res: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Shortened KB hits that keep how they matched the model, and the completeness of the whole search."""
    top: list[dict[str, Any]] = []
    for hit in (res.get("results") or [])[:2]:
        item = {"doc_id": hit.get("doc_id"), "doc_type": hit.get("doc_type", ""), "title": hit.get("title", "")}
        item.update({k: hit[k] for k in ("model_match", "model_filter_relaxed", "partial") if hit.get(k)})
        top.append(item)
    status: dict[str, Any] = {
        "partial": bool(res.get("partial") or res.get("partial_errors")),
        "model_filter_relaxed": bool(res.get("model_filter_relaxed")),
        "count": int(res.get("count") or len(res.get("results") or [])),
    }
    _bounded_notes(status, "warnings", res.get("warnings"))
    _bounded_notes(status, "partial_errors", res.get("partial_errors"))
    return top, status


def _lookup_kb(ista_kb: Any, code: str, *, model_filter: str, deadline: float | None) -> dict[str, Any]:
    kwargs: dict[str, Any] = {"model_filter": model_filter, "limit": 2}
    try:
        if "deadline_mono" in inspect.signature(ista_kb.lookup_fault_in_kb).parameters:
            kwargs["deadline_mono"] = deadline
    except (TypeError, ValueError):
        pass
    res = ista_kb.lookup_fault_in_kb(code, **kwargs)
    return res if isinstance(res, dict) else {"ok": False, "error": "lookup_fault_in_kb returned no result"}


def _suggestions(hits: list[Any], *, ecu_match: bool | None) -> list[dict[str, Any]]:
    # P1-43: matches from other ECUs are suggestions only; they are never promoted to the description.
    return [
        {
            "ecu_addr": h.get("ecu_addr"),
            "module_en": h.get("module_en", ""),
            "module_de": h.get("module_de", ""),
            "primary_en": h.get("primary_en", ""),
            "primary_de": h.get("primary_de", ""),
            "source": "opencafdmap_dtc",
            "ecu_match": ecu_match,
        }
        for h in hits[:5]
        if isinstance(h, dict)
    ]


def _apply_ocm_fallback(ocm_store: Any, entry: dict[str, Any], ecu_addr: str) -> None:
    code_hex = entry["fault_hex"]

    def _hits(**kwargs: Any) -> list[Any]:
        res = ocm_store.lookup_dtc(code_hex, **kwargs)
        return list(res.get("hits") or []) if isinstance(res, dict) and res.get("ok") else []

    norm_ecu_addr = normalize_ecu_addr(ecu_addr) if ecu_addr else ""
    has_direct_desc = bool(str(entry.get("ecu_text") or "").strip() or str(entry.get("description") or "").strip())
    if not norm_ecu_addr:
        global_hits = _hits(limit=5)
        if global_hits:
            entry["description_suggestions"] = _suggestions(global_hits, ecu_match=None)
        if not has_direct_desc:
            entry["description_uncertain"] = True
            entry["description_uncertainty_reason"] = "unknown_ecu_address"
        return
    exact_hits = [
        h
        for h in _hits(ecu_addr=f"0x{norm_ecu_addr}", limit=2)
        if isinstance(h, dict) and normalize_ecu_addr(str(h.get("ecu_addr") or "")) == norm_ecu_addr
    ]
    if not exact_hits:
        global_hits = _hits(limit=5)
        if global_hits:
            entry["description_suggestions"] = _suggestions(global_hits, ecu_match=False)
        return
    entry["opencafdmap_dtc_hits"] = exact_hits[:2]
    primary_desc = str(exact_hits[0].get("primary_en") or exact_hits[0].get("primary_de") or "").strip()
    if primary_desc and not has_direct_desc:
        entry["description"] = primary_desc
        entry["description_source"] = "opencafdmap_dtc"


def enrich_faults(
    pending: list[PendingDescription],
    *,
    ista_kb: Any | None,
    get_ocm_store: Callable[[], Any | None],
    model_filter: str,
    deadline: float | None,
) -> tuple[dict[str, Any], list[str]]:
    """Fills local descriptions in place and returns `(status, warnings)`.

    The status describes the descriptions only. A slow or broken local database never changes which faults were read.
    """
    warnings: list[str] = []
    kb_cache: dict[str, dict[str, Any]] = {}
    status = {"faults": len(pending), "skipped_time_budget": 0, "failed": 0, "partial": 0, "model_filter_relaxed": 0}

    def _expired() -> bool:
        return deadline is not None and time.monotonic() >= deadline

    for item in pending:
        entry = item.entry
        code = str(entry["fault_hex"])
        skipped = False
        if item.want_kb and ista_kb is not None:
            entry["ista_kb_top"] = []
            if code not in kb_cache and _expired():
                skipped = True
                entry["ista_kb_status"] = {"partial": True, "skipped": "time_budget"}
            else:
                if code not in kb_cache:
                    try:
                        kb_cache[code] = _lookup_kb(ista_kb, code, model_filter=model_filter, deadline=deadline)
                    except Exception as kb_err:  # noqa: BLE001
                        kb_cache[code] = {"ok": False, "error": f"{type(kb_err).__name__}: {kb_err}"}
                kb_hit = kb_cache[code]
                if kb_hit.get("ok") is False:
                    status["failed"] += 1
                    entry["ista_kb_error"] = str(kb_hit.get("error") or "lookup_fault_in_kb returned ok=False")
                    warnings.append(f"ISTA KB enrichment failed for DTC {code} on {item.ecu_label}: {entry['ista_kb_error']}")
                else:
                    entry["ista_kb_top"], entry["ista_kb_status"] = summarize_kb_lookup(kb_hit)
                    status["partial"] += int(entry["ista_kb_status"]["partial"])
                    status["model_filter_relaxed"] += int(entry["ista_kb_status"]["model_filter_relaxed"])
        need_ocm = (item.want_kb and not entry.get("ista_kb_top")) or (
            item.want_prg and not entry.get("prg_hits") and not str(entry.get("ecu_text") or "").strip()
        )
        if need_ocm and _expired():
            skipped = True
        elif need_ocm:
            ocm_store = get_ocm_store()
            if ocm_store is not None and getattr(ocm_store, "available", False):
                try:
                    _apply_ocm_fallback(ocm_store, entry, item.ecu_addr)
                except Exception:  # noqa: BLE001
                    pass
        status["skipped_time_budget"] += int(skipped)
    if status["skipped_time_budget"]:
        warnings.append(
            f"Local DTC descriptions skipped for {status['skipped_time_budget']}/{len(pending)} fault(s): time budget exhausted. "
            "The fault codes themselves were read."
        )
    if status["partial"]:
        warnings.append(f"ISTA KB descriptions are incomplete for {status['partial']} fault(s); see ista_kb_status.")
    return {**status, "complete": not (status["skipped_time_budget"] or status["failed"] or status["partial"])}, warnings
