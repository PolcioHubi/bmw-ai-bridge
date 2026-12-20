from __future__ import annotations

import time
from typing import Any

from ..arbiter import VehicleBusArbiter
from ..config import BridgeConfig
from .events import McpUiEventBus, _strict_finite_float


def check_ai_priority_shield(
    cfg: BridgeConfig,
    arbiter: VehicleBusArbiter,
    event_bus: McpUiEventBus,
    *,
    arbiter_status: dict[str, Any] | None = None,
    live_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Determines whether UI Read-Only Live Telemetry may poll EDIABAS without interfering with AI or vehicle safety."""
    now = time.time()
    arb_st = arbiter_status if isinstance(arbiter_status, dict) else arbiter.status(check_external=True)
    ai_st = live_state if isinstance(live_state, dict) else event_bus.read_live_state()
    if not isinstance(arb_st.get("external_bus_state"), dict):
        try:
            ext_fresh = arbiter.external_bus_state()
            arb_st = {**arb_st, "external_bus_state": ext_fresh}
        except Exception:
            arb_st = {**arb_st, "external_bus_state": {"state": "unknown", "processes": [], "error": "external_bus_state failed"}}

    unres = arb_st.get("unresolved_operation") or arbiter.get_unresolved_operation()
    corrupt_err = str(arb_st.get("state_corrupt_error") or "").strip()
    ai_read_err = str(ai_st.get("state_read_error") or "").strip()
    pending_plan_until = 0.0
    ai_active_until = 0.0
    if not ai_read_err:
        try:
            pending_plan_until = _strict_finite_float(ai_st.get("pending_plan_until"))
            ai_active_until = _strict_finite_float(ai_st.get("ai_active_until"))
        except (TypeError, ValueError) as exc:
            ai_read_err = f"Invalid numeric field in live_state: {exc}"
    if (isinstance(unres, dict) and unres.get("active")) or corrupt_err or ai_read_err:
        return {
            "live_polling_allowed": False,
            "shield_state": "UNRESOLVED_LATCH",
            "reason_pl": "Magistrala zablokowana (stan UNKNOWN lub uszkodzony plik stanu szyny/AI) — odczyt live zablokowany do czasu weryfikacji.",
            "reason_en": "Bus latched (UNKNOWN state or corrupt bus/AI state file) — live read blocked until verified.",
            "cooldown_remaining_s": 0.0,
        }

    ext = arb_st.get("external_bus_state")
    if not isinstance(ext, dict) or str(ext.get("state") or "").strip().lower() != "clear":
        raw_procs_obj = ext.get("processes") if isinstance(ext, dict) else None
        raw_procs: list[Any] = raw_procs_obj if isinstance(raw_procs_obj, list) else []
        procs = ", ".join(str(p) for p in raw_procs if p) or "zewnętrzne narzędzie BMW"
        procs_en = ", ".join(str(p) for p in raw_procs if p) or "external BMW tool"
        return {
            "live_polling_allowed": False,
            "shield_state": "EXTERNAL_BMW_TOOL",
            "reason_pl": f"Wykryto aktywny proces zewnętrzny ({procs}) — UI wstrzymało polling.",
            "reason_en": f"Active external process detected ({procs_en}) — the UI paused polling.",
            "cooldown_remaining_s": 0.0,
        }

    owner_str = str(arb_st.get("owner") or "").strip()
    is_locked = bool(arb_st.get("locked")) or (bool(owner_str) and owner_str.lower() != "none")
    if is_locked or arb_st.get("esys_server_connection_open"):
        holder = (owner_str if owner_str.lower() != "none" else "") or "esys_server"
        return {
            "live_polling_allowed": False,
            "shield_state": "BUS_LOCKED",
            "reason_pl": f"Magistrala zajęta przez {holder} — UI automatycznie ustępuje pierwszeństwa.",
            "reason_en": f"Bus held by {holder} — the UI automatically yields priority.",
            "cooldown_remaining_s": 0.0,
        }

    if ai_st.get("pending_plan_hash_prefix") and pending_plan_until > now:
        rem = round(pending_plan_until - now, 1)
        return {
            "live_polling_allowed": False,
            "shield_state": "PLAN_PENDING",
            "reason_pl": f"Tarcza Kodowania/Flash: AI zarejestrowało plan ({ai_st.get('pending_plan_tool') or 'mutacja'}, hash {ai_st['pending_plan_hash_prefix']}…) — polling wstrzymany.",
            "reason_en": f"Coding/Flash shield: AI registered a plan ({ai_st.get('pending_plan_tool') or 'mutation'}, hash {ai_st['pending_plan_hash_prefix']}…) — polling paused.",
            "cooldown_remaining_s": rem,
        }

    if ai_st.get("ai_live_bus_active") or ai_st.get("ai_active"):
        return {
            "live_polling_allowed": False,
            "shield_state": "AI_ACTIVE",
            "reason_pl": f"AI aktywnie wykonuje operację ({ai_st.get('current_tool') or 'MCP'}) — polling live wstrzymany.",
            "reason_en": f"AI is actively running an operation ({ai_st.get('current_tool') or 'MCP'}) — live polling paused.",
            "cooldown_remaining_s": 0.0,
        }

    if ai_active_until > now:
        rem = round(ai_active_until - now, 1)
        return {
            "live_polling_allowed": False,
            "shield_state": "AI_COOLDOWN",
            "reason_pl": f"Okno ochronne po operacji AI ({rem:.1f} s) — automatyczny powrót po wyciszeniu.",
            "reason_en": f"Guard window after the AI operation ({rem:.1f} s) — polling resumes automatically once quiet.",
            "cooldown_remaining_s": rem,
        }

    return {
        "live_polling_allowed": True,
        "shield_state": "CLEAR",
        "reason_pl": "Magistrala wolna — odczyt Live Gauges (Read-Only) dozwolony.",
        "reason_en": "Bus free — Live Gauges read (Read-Only) permitted.",
        "cooldown_remaining_s": 0.0,
    }
