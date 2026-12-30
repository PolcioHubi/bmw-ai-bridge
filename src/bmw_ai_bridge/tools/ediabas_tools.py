"""EDIABAS SGBD catalog, deep inspection, job execution, live telemetry, and fault clearing tools."""

from __future__ import annotations

import inspect
import time
from typing import Annotated, Any, Callable

from pydantic import Field

from ..arbiter import BusConflictError
from ..diagnostics import extract_unparsed_fault_fields
from ..diagnostics.dtc import is_zero_fault_placeholder
from ..file_io import atomic_write_text, atomic_write_text_durable
from ..mcp_helpers.responses import SNAPSHOT_WRITE_LOCAL_ANN
from ..mcp_helpers import (
    MUTATING_VEHICLE_ANN,
    RO_OFFLINE_ANN,
    classify_ediabas_mutating_risk,
    err_response,
    is_ediabas_job_mutating,
    json_bounded,
    json_dumps as _json,
    parse_dtc_hex,
    safe_filename_slug,
    unique_tag,
)
from ..orchestrator import (
    GuardedPlanSpec,
    LiveExecutionGrant,
    ResolvedExecutionContext,
    _detect_unresolved_execution,
)
from ..presets import ALL_TELEMETRY_PRESETS
from ..safety import (
    _extract_sgbd_stem,
    is_dme_sgbd,
    is_valid_sgbd_name,
)
from ..server_helpers import (
    _ENGINE_GROUP_KEYS,
    _fresh_vehicle_ctx,
    _is_hard_ediabas_init_error,
    _resolve_live_ctx,
)
from ..telemetry_completeness import assess_ediabas_telemetry_completeness
from .context import audit_completed
from .context import ServerContext
from .param_types import (
    AllowDmeFlashParam,
    AllowEngineRunningParam,
    ComPortParam,
    ConfirmPlanHashParam,
    ConfirmStationaryParam,
    DryRunOptParam,
    DryRunParam,
    EnetIpParam,
    InterfaceParam,
    LimitParam,
    QueryParam,
    RpmParam,
    SgbdParam,
    TimeoutMsParam,
    VinParam,
    VoltageParam,
)


def _has_partial_read_loss(res: Any) -> bool:
    """True when an EDIABAS job result reports truncated binary or unread sets/fields."""
    return isinstance(res, dict) and bool(
        res.get("partial_ecu_errors")
        or res.get("binary_truncated")
        or int(res.get("unread_sets_count") or 0) > 0
        or int(res.get("unread_fields_count") or 0) > 0
    )


def _is_job_unsupported_response(res: Any) -> bool:
    """True when an EDIABAS error explicitly indicates the job/service is not supported by the ECU/SGBD."""
    if not isinstance(res, dict) or res.get("ok"):
        return False
    combined = " ".join(
        str(res.get(k) or "")
        for k in ("job_status", "error_code", "error_text", "error")
    ).upper()
    return any(
        tok in combined
        for tok in (
            "SYS-0010",
            "BIP-0009",
            "JOB NOT FOUND",
            "JOB_NOT_FOUND",
            "UNKNOWN JOB",
            "UNKNOWN_JOB",
            "NO SUCH JOB",
            "ERROR_ECU_SERVICE_NOT_SUPPORTED",
            "ERROR_ECU_SUBFUNCTION_NOT_SUPPORTED",
            "SERVICE_NOT_SUPPORTED",
            "SUBFUNCTION_NOT_SUPPORTED",
            "NOT_SUPPORTED",
            "NOT SUPPORTED",
            "NOT AVAILABLE",
            "UNSUPPORTED",
        )
    )


_IS_META_KEYS: frozenset[str] = frozenset({
    "JOB_STATUS", "VARIANTE", "ECU_SGBD", "SAETZE", "SET", "F_VERSION", "I_VERSION", "IS_VERSION",
    "_REQUEST", "_RESPONSE",
})


def _count_remaining_memory_entries(
    read_res: dict[str, Any],
    *,
    is_info_memory: bool = False,
) -> tuple[list[str], int]:
    """Counts remaining parsed DTCs and unparsed non-zero fault/info entries from FS_LESEN or IS_LESEN."""
    remaining_codes: list[str] = []
    remaining_unparsed_rows = 0
    for r in (read_res.get("sets") or [])[1:]:
        if not isinstance(r, dict):
            continue
        code = parse_dtc_hex(r)
        if not code and is_info_memory:
            row_u = {str(k).upper(): v for k, v in r.items()}
            for i_key, f_alias in (
                ("I_HEX_CODE", "F_HEX_CODE"),
                ("I_ORT_HEX", "F_ORT_HEX"),
                ("I_ORT_NR", "F_ORT_NR"),
                ("I_ORT", "F_ORT"),
                ("IS_HEX_CODE", "F_HEX_CODE"),
                ("IS_ORT_NR", "F_ORT_NR"),
            ):
                if i_key in row_u and row_u[i_key] not in (None, ""):
                    code = parse_dtc_hex({f_alias: row_u[i_key]})
                    if code:
                        break
        if code:
            remaining_codes.append(code)
            continue
        if extract_unparsed_fault_fields(r):
            remaining_unparsed_rows += 1
            continue
        if is_info_memory:
            row_u = {str(k).upper(): v for k, v in r.items()}
            has_is_payload = any(
                k not in _IS_META_KEYS
                and v not in (None, "")
                and (k.startswith(("I_", "IS_")) or "INFO" in k)
                and not is_zero_fault_placeholder(v)
                for k, v in row_u.items()
            )
            if has_is_payload:
                remaining_unparsed_rows += 1
    return remaining_codes, remaining_unparsed_rows


def register_ediabas_tools(mcp: Any, ctx: ServerContext) -> None:
    cfg = ctx.cfg
    orch = ctx.orch
    arbiter = ctx.arbiter
    safety = ctx.safety
    ista_net = ctx.ista_net
    _ediabas_bus_lease = ctx._ediabas_bus_lease
    wrap_tool_errors = ctx.wrap_tool_errors
    _bounded = ctx._bounded
    _bounded_ro = ctx._bounded_ro
    _latch_if_unresolved = ctx._latch_if_unresolved
    _resolve_transport_target = ctx._resolve_transport_target

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def ediabas_sgbd_catalog(
        query: QueryParam = "",
        inspect_sgbd: Annotated[str, Field(description="SGBD .prg/.grp name to inspect and list BEST/2 jobs.")] = "",
        job_query: Annotated[str, Field(description="Optional substring filter for listed BEST/2 job names.")] = "",
        job_limit: Annotated[int, Field(description="Maximum number of jobs to return when inspecting an SGBD.")] = 100,
        limit: LimitParam = 50,
    ) -> str:
        """Search all 1,433 `.prg` + 433 `.grp` BMW SGBDs in ISTA\\Ecu (cached sub-ms) and list BEST/2 job names with optional `job_query` filter."""
        res = ista_net.call("sgbd_catalog", {"query": query, "inspect_sgbd": inspect_sgbd, "job_query": job_query, "job_limit": job_limit, "limit": limit})
        if isinstance(res, dict) and inspect_sgbd.strip() and not query.strip():
            for unasked in ("matches", "matched_count", "truncated"):
                res.pop(unasked, None)
        return _bounded_ro(res, prefix="sgbd_catalog")

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def ediabas_sgbd_inspect_deep(
        sgbd: SgbdParam,
        mode: Annotated[str, Field(description="Inspection mode: 'jobs' (BEST/2 job metadata) or 'table' (decode tables).")] = "jobs",
        job_filter: Annotated[str, Field(description="Optional substring filter on job names in mode='jobs'.")] = "",
        table_name: Annotated[str, Field(description="BEST/2 table name to decode in mode='table' (empty = list tables).")] = "",
        query: QueryParam = "",
        limit: LimitParam = 50,
    ) -> str:
        """Offline Tool32-grade BEST/2 `.prg` inspector: `mode='jobs'` parses header `0x90` Job Info (`JOBCOMMENT`, `ARG`/`ARGTYPE`/`ARGCOMMENT`, `RESULT`/`RESULTTYPE`/`RESULTCOMMENT`); `mode='table'` parses header `0x84` Table Directory & decodes any table (`SG_FUNKTIONEN`, `CBSKENNUNG`, `TAB_EMF_VERFAHREN`, `FARTTEXTE`)!"""
        m = mode.strip().lower()
        if m == "jobs":
            return _bounded_ro(
                ista_net.call("sgbd_inspect_job", {"sgbd": sgbd, "job_filter": job_filter, "limit": max(1, min(int(limit), 200))}),
                prefix=f"sgbd_jobs_{sgbd}",
            )
        if m in ("table", "tables"):
            return _bounded_ro(
                ista_net.call("sgbd_inspect_table", {"sgbd": sgbd, "table_name": table_name, "query": query, "limit": max(1, min(int(limit), 500))}),
                prefix=f"sgbd_table_{sgbd}",
            )
        return err_response("ERR_INVALID_INPUT", f"Unknown mode '{mode}'. Use 'jobs' or 'table'.")

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def ediabas_run_job(
        sgbd: SgbdParam,
        job: Annotated[str, Field(description="EDIABAS job name to execute (e.g. 'IDENT', 'FS_LESEN', 'STATUS_LESEN').")],
        args: Annotated[str, Field(description="Optional semicolon-separated EDIABAS job arguments (e.g. 'ARG;INMOT').")] = "",
        result_filter: Annotated[str, Field(description="Optional semicolon-separated EDIABAS result fields to return.")] = "",
        interface: InterfaceParam = "ENET",
        enet_ip: EnetIpParam = "",
        com_port: ComPortParam = "",
        vin: VinParam = "",
        voltage_v: VoltageParam = None,
        rpm: RpmParam = None,
        allow_dme_flash: AllowDmeFlashParam = False,
        allow_engine_running: AllowEngineRunningParam = False,
        confirm_vehicle_stationary_pn_brake: ConfirmStationaryParam = False,
        confirm_plan_hash: ConfirmPlanHashParam = "",
        timeout_ms: TimeoutMsParam = 30000,
        dry_run: DryRunOptParam = None,
    ) -> str:
        """Execute any genuine EDIABAS SGBD job via `api64.dll` (checking UDS `JOB_STATUS`). Fail-closed mutating classifier: non-read jobs default to `dry_run=True` and enforce SafetyGate (trusted live voltage/RPM, DME guard, and mandatory `confirm_plan_hash`)."""
        try:
            eff_target, _, _ = _resolve_transport_target(interface, enet_ip=enet_ip, com_port=com_port)
        except ValueError as ve:
            return err_response("ERR_INVALID_INPUT", str(ve))
        job_u = job.strip().upper()
        is_mutating = is_ediabas_job_mutating(job_u)
        effective_dry = is_mutating if dry_run is None else dry_run
        t_ms = max(1000, min(int(timeout_ms), 300000))

        if is_mutating:
            # Fail-closed risk tier classification: unknown mutating jobs default to 'coding' (enforcing Golden Backup)
            eff_ed_risk: Any = classify_ediabas_mutating_risk(job_u)

            if allow_engine_running:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    "allow_engine_running is not accepted for arbitrary EDIABAS jobs. Engine-running routines are only "
                    "available as approved procedures with an enforced RPM window via ista_abl_session(action='run_service_procedure').",
                    extra={"blocked_by_safety": True, "risk": eff_ed_risk},
                )

            def _ed_dry(_ctx: ResolvedExecutionContext, _pf: Any) -> dict[str, Any]:
                return {
                    "ok": True,
                    "mutating": True,
                    "sgbd": sgbd,
                    "job": job_u,
                    "args": args,
                    "timeout_ms": t_ms,
                    "note": "Dry-run preview. Pass dry_run=False with confirm_plan_hash (and fresh live voltage/RPM via vehicle_connect) to execute.",
                }

            def _ed_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
                ed_fresh = orch.make_freshness_checker(spec, ctx)
                stale_pre_ed = ed_fresh()
                if stale_pre_ed is not None:
                    return {**stale_pre_ed, "execution_outcome": "NOT_SENT", "completed_steps": []}
                ed_call_kw: dict[str, Any] = {
                    "timeout_s": max(45.0, t_ms / 1000.0 + 15.0),
                    "authorize_write": True,
                    "allow_dme_write": grant.allow_dme_write,
                    "plan_hash": grant.plan_hash,
                }
                try:
                    sig_ed = inspect.signature(ista_net.call)
                    if "assert_fresh" in sig_ed.parameters or any(
                        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_ed.parameters.values()
                    ):
                        ed_call_kw["assert_fresh"] = ed_fresh
                except (TypeError, ValueError):
                    pass
                return ista_net.call(
                    "ediabas_job",
                    {
                        "sgbd": sgbd,
                        "job": job_u,
                        "args": args,
                        "result_filter": result_filter,
                        "interface": ctx.interface,
                        "remote_host": ctx.enet_ip,
                        "timeout_ms": t_ms,
                    },
                    **ed_call_kw,
                )

            spec = GuardedPlanSpec(
                audit_event="ediabas_run_job",
                op="ediabas_job",
                risk=eff_ed_risk,
                bus_owner="ediabas",
                bus_operation=f"ediabas_{sgbd}_{job_u}",
                vin=vin,
                interface=interface,
                enet_ip=eff_target,
                target_sgbd=sgbd,
                target_job=job_u,
                allow_dme_flash=allow_dme_flash,
                allow_engine_running=False,
                confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                require_rpm=True,
                extra_plan_fields={"args": args, "result_filter": result_filter, "timeout_ms": t_ms},
                blocked_message=f"SafetyGate blocked mutating EDIABAS job '{sgbd}.{job_u}' (risk={eff_ed_risk}).",
            )
            return _bounded(
                orch.execute_guarded(
                    spec,
                    dry_run=effective_dry,
                    confirm_plan_hash=confirm_plan_hash,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    dry_run_fn=_ed_dry,
                    live_fn=_ed_live,
                ),
                prefix=f"ediabas_{sgbd}",
            )

        if effective_dry:
            return _json({
                "ok": True,
                "dry_run": True,
                "mutating": False,
                "sgbd": sgbd,
                "job": job_u,
                "args": args,
                "timeout_ms": t_ms,
                "note": "Read-only EDIABAS job dry-run preview.",
            })

        eff_vin, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin, enet_ip=eff_target, interface=interface)
        res = orch.execute_readonly(
            owner="ediabas",
            operation=f"ediabas_{sgbd}_{job_u}",
            interface=interface,
            target_ip=eff_ip,
            vin=eff_vin,
            fn=lambda: ista_net.call(
                "ediabas_job",
                {
                    "sgbd": sgbd,
                    "job": job_u,
                    "args": args,
                    "result_filter": result_filter,
                    "interface": interface,
                    "remote_host": eff_ip,
                    "timeout_ms": t_ms,
                },
                timeout_s=max(45.0, t_ms / 1000.0 + 15.0),
            ),
        )
        audit_completed(safety, res, "ediabas_run_job", {"sgbd": sgbd, "job": job_u, "mutating": False, "ok": res.get("ok"), "job_status": res.get("job_status")})
        return _bounded(res, prefix=f"ediabas_{sgbd}")

    @mcp.tool(annotations=SNAPSHOT_WRITE_LOCAL_ANN)
    @wrap_tool_errors
    def ediabas_live_telemetry(
        sgbd: SgbdParam = "",
        jobs: Annotated[list[str] | None, Field(description="List of read-only EDIABAS job names to sample on sgbd.")] = None,
        items: Annotated[list[dict[str, str]] | None, Field(description="List of {sgbd, job, args?, label?} read-only telemetry probes.")] = None,
        preset: Annotated[str, Field(description="Built-in multi-ECU telemetry preset name (e.g. 'b48_health').")] = "",
        list_presets: Annotated[bool, Field(description="Return available telemetry presets without querying the vehicle.")] = False,
        samples: Annotated[int, Field(description="Number of telemetry samples to collect (1–120).")] = 1,
        interval_ms: Annotated[int, Field(description="Delay between consecutive samples in milliseconds (0–10000).")] = 500,
        inline_limit: Annotated[int, Field(description="Max samples returned inline in response (1–50; rest exported).")] = 20,
        interface: InterfaceParam = "ENET",
        enet_ip: EnetIpParam = "",
        com_port: ComPortParam = "",
        save_export: Annotated[bool, Field(description="Save full telemetry sample log as JSON under data/exports.")] = True,
    ) -> str:
        """Sample strictly read-only live telemetry via EDIABAS. Supports modern `STATUS_LESEN` with `args` via `items: [{sgbd, job, args, label?}]`, legacy `sgbd`+`jobs`, OR verified multi-ECU `preset` (`b48_health`, `b48_boost_fuel`, `aisin_trans`, `battery_charging`, `chassis_dsc_haldex`)! Blocks any mutating job pre-bus."""
        if list_presets:
            return _json({"ok": True, "count": len(ALL_TELEMETRY_PRESETS), "presets": ALL_TELEMETRY_PRESETS})

        plan_items: list[dict[str, str]] = []
        if preset:
            pr = ALL_TELEMETRY_PRESETS.get(preset.strip().lower())
            if not pr:
                return err_response("ERR_INVALID_INPUT", f"Unknown telemetry preset '{preset}'. Available: {sorted(ALL_TELEMETRY_PRESETS)}")
            plan_items.extend(pr["items"])
        if items:
            for idx, it in enumerate(items):
                if not isinstance(it, dict) or not it.get("job"):
                    return err_response("ERR_INVALID_INPUT", f"Invalid telemetry item at index {idx}: must contain 'job'")
                eff_sgbd = str(it.get("sgbd") or sgbd).strip()
                if not eff_sgbd:
                    return err_response("ERR_INVALID_INPUT", f"Invalid telemetry item at index {idx}: missing 'sgbd' (and top-level sgbd is empty)")
                plan_items.append({
                    "label": str(it.get("label") or f"{eff_sgbd}_{it['job']}_{idx}"),
                    "sgbd": eff_sgbd,
                    "job": str(it["job"]),
                    "args": str(it.get("args") or ""),
                })
        elif jobs:
            if not sgbd:
                return err_response("ERR_INVALID_INPUT", "sgbd is required when passing `jobs` list")
            for j in jobs:
                plan_items.append({"label": j, "sgbd": sgbd, "job": j, "args": ""})

        if not plan_items:
            return err_response("ERR_INVALID_INPUT", "Provide `preset`, `items`, or `sgbd`+`jobs` (or pass list_presets=True).")
        if len(plan_items) > 32:
            return err_response(
                "ERR_INVALID_INPUT",
                f"Too many telemetry items ({len(plan_items)}); maximum is 32 items per call to prevent bus lock starvation.",
            )

        # Disambiguate duplicate labels tracking ALL allocated labels so e.g. ['foo', 'foo', 'foo_2'] never collide (#51)
        allocated_labels: set[str] = set()
        dedup_plan_items: list[dict[str, str]] = []
        for it in plan_items:
            base_lbl = str(it.get("label") or f"{it['sgbd']}_{it['job']}")
            eff_lbl = base_lbl
            suffix = 2
            while eff_lbl in allocated_labels:
                eff_lbl = f"{base_lbl}_{suffix}"
                suffix += 1
            allocated_labels.add(eff_lbl)
            dedup_plan_items.append({**it, "label": eff_lbl})
        plan_items = dedup_plan_items

        blocked = [f"{it['sgbd']}.{it['job']}" for it in plan_items if is_ediabas_job_mutating(it["job"])]
        if blocked:
            return err_response(
                "ERR_SAFETY_BLOCKED",
                f"ediabas_live_telemetry only allows read-only jobs; rejected mutating job(s): {blocked}. Use ediabas_run_job instead.",
                extra={"blocked_by_safety": True},
            )

        try:
            eff_target, _, _ = _resolve_transport_target(interface, enet_ip=enet_ip, com_port=com_port)
        except ValueError as ve:
            return err_response("ERR_INVALID_INPUT", str(ve))
        _, _, _, eff_ip = _resolve_live_ctx(arbiter, enet_ip=eff_target, interface=interface)
        n_samples = max(1, min(int(samples), 120))
        eff_interval = max(0, min(int(interval_ms), 10000))
        total_planned_reads = n_samples * len(plan_items)
        if total_planned_reads > 256:
            return err_response(
                "ERR_INVALID_INPUT",
                f"Requested telemetry call count ({total_planned_reads} = {n_samples} samples x {len(plan_items)} items) exceeds maximum 256 EDIABAS reads per bus lease.",
            )
        total_wait_s = ((n_samples - 1) * eff_interval) / 1000.0
        if total_wait_s > 60.0:
            return err_response(
                "ERR_INVALID_INPUT",
                f"Requested telemetry sampling window ({total_wait_s:.1f}s for samples={n_samples}, interval_ms={eff_interval}) exceeds the 60.0s maximum vehicle bus lease budget.",
            )
        rows = []
        aborted_unresolved = False
        tel_latch: dict[str, Any] | None = None
        budget_exceeded = False
        hard_init_error = ""
        lease_start = time.monotonic()
        lease_budget_s = 60.0
        lease_deadline = lease_start + lease_budget_s
        with _ediabas_bus_lease("ediabas", f"telemetry_{preset or sgbd or 'multi'}", interface=interface, target_ip=eff_ip):
            for idx in range(n_samples):
                if idx > 0 and time.monotonic() >= lease_deadline:
                    budget_exceeded = True
                    break
                snap: dict[str, Any] = {"sample": idx + 1, "ts": time.time(), "readings": {}}
                for it in plan_items:
                    rem_call_s = lease_deadline - time.monotonic()
                    if rem_call_s <= 0.5:
                        budget_exceeded = True
                        break
                    per_call_s = min(30.0, rem_call_s)
                    try:
                        rd = ista_net.call(
                            "ediabas_job",
                            {
                                "sgbd": it["sgbd"],
                                "job": it["job"],
                                "args": it.get("args", ""),
                                "interface": interface,
                                "remote_host": eff_ip,
                                "timeout_ms": max(1000, int(per_call_s * 1000)),
                            },
                            timeout_s=max(2.0, per_call_s + 2.0),
                        )
                    except BusConflictError:
                        raise
                    except (TimeoutError, RuntimeError) as tel_exc:
                        rd = {"ok": False, "error": f"{type(tel_exc).__name__}: {tel_exc}"}
                        snap["readings"][it["label"]] = rd
                        if isinstance(tel_exc, TimeoutError):
                            budget_exceeded = True
                            break
                        continue
                    snap["readings"][it["label"]] = rd
                    lt_tel = _latch_if_unresolved(
                        rd,
                        owner="ediabas",
                        operation=f"telemetry_{it['sgbd']}_{it['job']}",
                        default_proc="BmwIstaBridge.exe",
                    )
                    if lt_tel is not None:
                        tel_latch = lt_tel
                        aborted_unresolved = True
                        break
                    if _is_hard_ediabas_init_error(rd):
                        # Fail fast on hard transport/interface init failure instead of repeating samples * items calls
                        hard_init_error = str(rd.get("error_text") or rd.get("error") or "EDIABAS interface/transport init error")
                        budget_exceeded = False
                        aborted_unresolved = False
                        rows.append(snap)
                        snap = {"sample": idx + 1, "ts": time.time(), "readings": {}}
                        n_samples = 0
                        break
                    if time.monotonic() > lease_deadline:
                        budget_exceeded = True
                        break
                if snap["readings"]:
                    rows.append(snap)
                if aborted_unresolved or budget_exceeded or n_samples == 0:
                    break
                if idx + 1 < n_samples and eff_interval > 0:
                    rem_s = lease_deadline - time.monotonic()
                    if rem_s <= 0:
                        budget_exceeded = True
                        break
                    time.sleep(min(eff_interval / 1000.0, rem_s))
        elapsed_lease_s = time.monotonic() - lease_start
        if elapsed_lease_s > lease_budget_s:
            budget_exceeded = True

        export_path = ""
        export_error = ""
        if save_export:
            try:
                cfg.paths.exports_dir.mkdir(parents=True, exist_ok=True)
                slug = safe_filename_slug(preset or sgbd or "multi")
                p = cfg.paths.exports_dir / f"telemetry_{slug}_{unique_tag()}.json"
                atomic_write_text(p, _json(rows))
                export_path = str(p)
            except OSError as exc:
                export_error = f"{type(exc).__name__}: {exc}"

        cap = max(1, min(int(inline_limit), 50))
        ok_reads = 0
        call_ok_reads = 0
        data_loss_reads = 0
        incomplete_read_details: list[dict[str, Any]] = []
        total_reads = 0
        for snap in rows:
            for r_key, r in (snap.get("readings") or {}).items():
                total_reads += 1
                if not isinstance(r, dict):
                    continue
                if r.get("ok") is True:
                    call_ok_reads += 1
                r_assess = assess_ediabas_telemetry_completeness(r)
                if r_assess.trusted:
                    ok_reads += 1
                elif r_assess.has_data_loss:
                    data_loss_reads += 1
                    if len(incomplete_read_details) < 20:
                        incomplete_read_details.append({
                            "sample": snap.get("sample"),
                            "reading": r_key,
                            "status": r_assess.status,
                            "reason": r_assess.reason,
                            "call_ok": bool(r.get("ok")),
                        })
        failed_reads = total_reads - ok_reads
        inline_rows = list(rows[:cap])
        tel_payload: dict[str, Any] = {
            "ok": (not aborted_unresolved) and (not budget_exceeded) and total_reads > 0 and ok_reads == total_reads and data_loss_reads == 0,
            "partial_ok": (not aborted_unresolved) and (
                (0 < ok_reads < total_reads)
                or (data_loss_reads > 0 and call_ok_reads > 0)
                or (budget_exceeded and ok_reads > 0)
            ),
            "budget_exceeded": budget_exceeded,
            "elapsed_s": round(elapsed_lease_s, 2),
            "lease_budget_s": lease_budget_s,
            "failed_reads": failed_reads,
            "ok_reads": ok_reads,
            "call_ok_reads": call_ok_reads,
            "data_loss_reads": data_loss_reads,
            "total_reads": total_reads,
            **({"incomplete_read_details": incomplete_read_details} if incomplete_read_details else {}),
            "preset": preset or None,
            "sgbd": sgbd or None,
            "samples": len(rows),
            "returned_samples": len(inline_rows),
            "omitted_samples": max(0, len(rows) - len(inline_rows)),
            "truncated": len(rows) > len(inline_rows),
            "export_path": export_path,
            "samples_export_path": export_path,
            "local_files_written": [export_path] if export_path else [],
            "export_scope": "telemetry_samples_json" if export_path else "none",
            **({"export_error": export_error} if export_error else {}),
            "latest_sample": rows[-1] if rows else None,
            "data": inline_rows,
        }
        if hard_init_error:
            tel_payload["error_code"] = "ERR_EDIABAS_INIT"
            tel_payload["error"] = f"Telemetry aborted on hard EDIABAS interface/transport init error: {hard_init_error}"
        if budget_exceeded:
            tel_payload["error_code"] = "ERR_LEASE_BUDGET_EXCEEDED"
            tel_payload["error"] = f"Telemetry sampling exceeded the {lease_budget_s:.0f}s vehicle bus lease budget ({elapsed_lease_s:.1f}s)."
        if aborted_unresolved:
            tel_payload["bus_latched_unresolved"] = bool((tel_latch or {}).get("persisted"))
            if tel_latch is not None:
                tel_payload["unresolved_operation"] = tel_latch
            tel_payload["execution_state"] = "UNKNOWN"
            tel_payload["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN"
        # Trim inline_rows to fit UTF-8 MCP budget BEFORE json_bounded so returned_samples/omitted_samples stay accurate (#582)
        tel_budget = 60_000
        trimmed_for_bytes = False
        while inline_rows and len(_json(tel_payload).encode("utf-8")) > tel_budget:
            trimmed_for_bytes = True
            inline_rows.pop()
            tel_payload["data"] = inline_rows
            tel_payload["returned_samples"] = len(inline_rows)
            tel_payload["omitted_samples"] = max(0, len(rows) - len(inline_rows))
            tel_payload["truncated"] = len(rows) > len(inline_rows)
        if not inline_rows and len(_json(tel_payload).encode("utf-8")) > tel_budget:
            trimmed_for_bytes = True
            tel_payload["latest_sample"] = None
            tel_payload["returned_samples"] = 0
            tel_payload["omitted_samples"] = len(rows)
            tel_payload["truncated"] = len(rows) > 0
        if tel_payload["omitted_samples"] > 0 and not save_export:
            if trimmed_for_bytes or cap >= 50:
                tel_payload["truncation_note"] = (
                    f"{tel_payload['omitted_samples']} additional sample(s) omitted due to the {tel_budget}-byte MCP response size limit with save_export=False; "
                    "set save_export=True to persist all samples to disk."
                )
            else:
                tel_payload["truncation_note"] = (
                    f"{tel_payload['omitted_samples']} additional sample(s) omitted due to inline_limit={cap} with save_export=False; "
                    "set save_export=True or raise inline_limit (up to 50) to retain more samples."
                )
        # Separate raw telemetry samples export from full MCP response copies (#47, #583)
        return json_bounded(
            tel_payload,
            exports_dir=None,
            spill_prefix="telemetry",
            write_overflow_file=False,
            data_export_path=export_path,
            data_export_field="samples_export_path",
            export_scope="telemetry_samples_json" if export_path else "none",
        )

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def ediabas_clear_faults(
        sgbd_list: Annotated[list[str], Field(description="List of SGBD/group names whose fault memories to clear.")],
        include_info_memory: Annotated[bool, Field(description="Also clear info memory (IS_LOESCHEN) after fault memory.")] = False,
        interface: InterfaceParam = "ENET",
        enet_ip: EnetIpParam = "",
        com_port: ComPortParam = "",
        vin: VinParam = "",
        voltage_v: VoltageParam = None,
        rpm: RpmParam = None,
        confirm_vehicle_stationary_pn_brake: ConfirmStationaryParam = False,
        confirm_plan_hash: ConfirmPlanHashParam = "",
        dry_run: DryRunParam = True,
    ) -> str:
        """2-pass DTC clear across specified SGBDs (read before -> `FS_LOESCHEN` -> optional `IS_LOESCHEN` -> read after) via unified ExecutionOrchestrator with mandatory two-phase `confirm_plan_hash`. Engine/DME SGBDs enforce engine OFF (RPM==0) & safe battery voltage."""
        try:
            eff_target, _, _ = _resolve_transport_target(interface, enet_ip=enet_ip, com_port=com_port)
        except ValueError as ve:
            return err_response("ERR_INVALID_INPUT", str(ve))
        raw_targets = [str(s).strip() for s in (sgbd_list or []) if str(s).strip()]
        if not raw_targets:
            return err_response("ERR_INVALID_INPUT", "sgbd_list must contain at least one non-empty SGBD/group name.")
        invalid_sgbds = [t for t in raw_targets if not is_valid_sgbd_name(t)]
        if invalid_sgbds:
            return err_response("ERR_INVALID_INPUT", f"Invalid SGBD name(s) in sgbd_list: {invalid_sgbds}")
        # Normalize & deduplicate target SGBDs case-insensitively BEFORE plan registration (C02).
        # Never blindly merge a group name (e.g. g_cas) with a concrete PRG (e.g. bdc).
        targets: list[str] = []
        seen_target_keys: set[str] = set()
        removed_duplicates: list[str] = []
        for raw_t in raw_targets:
            norm_t = raw_t.lower()
            dedup_key = _extract_sgbd_stem(norm_t) or norm_t
            if dedup_key in seen_target_keys:
                removed_duplicates.append(raw_t)
                continue
            seen_target_keys.add(dedup_key)
            targets.append(norm_t)
        ctx_clr = _fresh_vehicle_ctx(arbiter, vin)
        raw_disc_ecus = ctx_clr.get("discovered_ecus")
        disc_ecus: dict[str, Any] = raw_disc_ecus if isinstance(raw_disc_ecus, dict) else {}
        dyn_engine_prgs = {
            _extract_sgbd_stem(str(disc_ecus.get(k) or ""))
            for k in _ENGINE_GROUP_KEYS
            if str(disc_ecus.get(k) or "").strip()
        }
        dme_targets: list[str] = []
        for t in targets:
            t_low = t.strip().lower()
            t_stem = _extract_sgbd_stem(t)
            mapped_prg = str(disc_ecus.get(t_low) or "").strip().lower()
            if is_dme_sgbd(t) or (mapped_prg and is_dme_sgbd(mapped_prg)) or (t_stem and t_stem in dyn_engine_prgs):
                dme_targets.append(t)

        def _clr_dry(_ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
            return {
                "ok": True,
                "sgbd_list": list(targets),
                **({"deduplicated_targets_removed": list(removed_duplicates)} if removed_duplicates else {}),
                "include_info_memory": include_info_memory,
                "note": f"Pass dry_run=False with confirm_plan_hash='{pf.plan_hash}' (and valid VIN) to clear fault memories.",
            }

        def _clr_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
            report: list[dict[str, Any]] = []
            pre_clear_snaps: dict[str, Any] = {}
            pre_clear_is_snaps: dict[str, Any] = {}
            pre_clear_snap_path = cfg.paths.exports_dir / f"pre_clear_dtc_{safe_filename_slug(ctx.vin or 'vehicle')}_{unique_tag()}.json"
            last_persisted_snap_path = ""
            # Every FS_LOESCHEN / IS_LOESCHEN that left for the vehicle, whatever the ECU answered.
            executed_steps: list[dict[str, Any]] = []

            def _dispatch_evidence() -> dict[str, Any]:
                """What was already sent, for replies that end the series early."""
                verified = {
                    (str(item.get("sgbd") or ""), job): item.get(flag) is True
                    for item in report
                    for job, flag in (("FS_LOESCHEN", "fs_verified"), ("IS_LOESCHEN", "is_verified"))
                }
                return {
                    "executed_steps": [{**s, "verified": verified.get((s["sgbd"], s["step"]), False)} for s in executed_steps],
                    "attempted_targets": list(dict.fromkeys(s["sgbd"] for s in executed_steps)),
                    "do_not_retry_vehicle_operation": bool(executed_steps),
                }

            def _persist_pre_clear_snapshot(
                new_sgbd: str,
                before_fs_rec: dict[str, Any],
                before_is_rec: dict[str, Any] | None = None,
            ) -> tuple[str, str, bool]:
                nonlocal last_persisted_snap_path
                cand_fs = dict(pre_clear_snaps)
                cand_is = dict(pre_clear_is_snaps)
                changed = False
                # Never overwrite an already-recorded first pre-clear snapshot entry (C02)
                if new_sgbd not in cand_fs:
                    cand_fs[new_sgbd] = before_fs_rec
                    changed = True
                if before_is_rec is not None and new_sgbd not in cand_is:
                    cand_is[new_sgbd] = before_is_rec
                    changed = True
                if not cand_fs:
                    return "", "Pre-clear snapshot payload is empty.", False
                if not changed and last_persisted_snap_path:
                    return last_persisted_snap_path, "", bool(before_is_rec is not None and new_sgbd in cand_is)
                payload: dict[str, Any] = {
                    "vin": ctx.vin,
                    "ts": time.time(),
                    "include_info_memory": include_info_memory,
                    "ecus": cand_fs,
                }
                if cand_is:
                    payload["info_memory"] = cand_is
                try:
                    atomic_write_text_durable(pre_clear_snap_path, _json(payload))
                except OSError as snap_exc:
                    return "", f"{type(snap_exc).__name__}: {snap_exc}", False
                pre_clear_snaps.clear()
                pre_clear_snaps.update(cand_fs)
                pre_clear_is_snaps.clear()
                pre_clear_is_snaps.update(cand_is)
                last_persisted_snap_path = str(pre_clear_snap_path)
                is_persisted_ok = bool(before_is_rec is not None and new_sgbd in pre_clear_is_snaps)
                return last_persisted_snap_path, "", is_persisted_ok

            def _unknown_abort(
                resp: Any,
                unres: dict[str, Any] | None,
                err_msg: str,
            ) -> dict[str, Any]:
                out: dict[str, Any] = {
                    "ok": False,
                    "execution_state": "UNKNOWN",
                    "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                    "error": err_msg,
                    "results": report,
                    **_dispatch_evidence(),
                    "do_not_retry_vehicle_operation": True,
                }
                if isinstance(resp, dict) or unres is not None:
                    out["process_left_running"] = bool(
                        (resp.get("process_left_running") if isinstance(resp, dict) else False)
                        or (unres and unres.get("process_left_running"))
                    )
                    out["pid"] = (resp.get("pid") if isinstance(resp, dict) else None) or (
                        unres.get("pid") if unres else None
                    )
                    out["process_name"] = (
                        (resp.get("process_name") if isinstance(resp, dict) else None)
                        or "BmwIstaBridge.exe"
                    )
                if last_persisted_snap_path:
                    out["pre_clear_snapshot_path"] = last_persisted_snap_path
                return out

            def _stale_abort(stale_err: dict[str, Any], *, aborted_sgbd: str, aborted_step: str) -> dict[str, Any]:
                cleared_ok_so_far = sum(1 for item in report if item.get("verified") is True)
                completed_ecus = [str(item.get("sgbd") or "") for item in report if item.get("verified") is True]
                any_mutated = cleared_ok_so_far > 0 or any(
                    (isinstance(item.get("clear_fs"), dict) and item["clear_fs"].get("ok") is True)
                    or (isinstance(item.get("clear_is"), dict) and item["clear_is"].get("ok") is True)
                    for item in report
                )
                try:
                    ab_idx = targets.index(aborted_sgbd)
                    unexec_targets = list(targets[ab_idx:]) if aborted_step == "FS_LOESCHEN" else list(targets[ab_idx + 1 :])
                except ValueError:
                    unexec_targets = [t for t in targets if t not in completed_ecus]
                return {
                    **stale_err,
                    "ok": False,
                    "partial_ok": any_mutated,
                    # A refused job was sent as well, so NOT_SENT needs an empty list of steps and not just missing successes.
                    "execution_outcome": "PARTIAL_STALE_ABORT" if executed_steps else "NOT_SENT",
                    **_dispatch_evidence(),
                    "cleared_ok": cleared_ok_so_far,
                    "total": len(targets),
                    "completed_steps": completed_ecus,
                    "unexecuted_targets": unexec_targets,
                    "aborted_before_sgbd": aborted_sgbd,
                    "aborted_before_step": aborted_step,
                    "results": report,
                    **({"pre_clear_snapshot_path": last_persisted_snap_path} if last_persisted_snap_path else {}),
                }

            def _call_mutating_ediabas(params: dict[str, Any], check_fresh: Callable[[], dict[str, Any] | None]) -> dict[str, Any]:
                kw: dict[str, Any] = {
                    "authorize_write": True,
                    "allow_dme_write": True,
                    "plan_hash": grant.plan_hash,
                }
                try:
                    sig = inspect.signature(ista_net.call)
                    if "assert_fresh" in sig.parameters or any(
                        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                    ):
                        kw["assert_fresh"] = check_fresh
                except (TypeError, ValueError):
                    pass
                step = {"sgbd": str(params["sgbd"]), "step": str(params["job"]), "outcome": "UNKNOWN"}
                executed_steps.append(step)  # recorded before the call: after an exception the job may still have left
                resp = ista_net.call("ediabas_job", params, **kw)
                if isinstance(resp, dict):
                    if resp.get("execution_outcome") == "NOT_SENT" or resp.get("error_code") == "ERR_TELEMETRY_STALE":
                        executed_steps.remove(step)
                    elif not _is_unresolved_mutating_ediabas(resp):
                        step["outcome"] = "CONFIRMED_OK" if resp.get("ok") is True else "CONFIRMED_REJECTED"
                return resp

            def _is_unresolved_mutating_ediabas(resp: Any) -> bool:
                if not isinstance(resp, dict):
                    return False
                from ..orchestrator.post_exec import detect_unresolved_mutating_result

                if detect_unresolved_mutating_result(resp, bus_owner="ediabas") is not None or resp.get("timed_out"):
                    return True
                return False

            fresh_checker = orch.make_freshness_checker(spec, ctx)

            for sgbd in targets:
                try:
                    before = ista_net.call("ediabas_job", {"sgbd": sgbd, "job": "FS_LESEN", "interface": ctx.interface, "remote_host": ctx.enet_ip})
                except (TimeoutError, RuntimeError) as before_exc:
                    before = {"ok": False, "execution_state": "UNKNOWN", "error": f"{type(before_exc).__name__}: {before_exc}"}
                    report.append({
                        "sgbd": sgbd,
                        "before": before,
                        "before_is": None,
                        "clear_fs": None,
                        "clear_is": None,
                        "after": None,
                        "after_is": None,
                        "fs_verified": False,
                        "is_verified": False if include_info_memory else None,
                        "verified": False,
                    })
                    return _unknown_abort(
                        None,
                        None,
                        f"Pre-clear FS_LESEN on '{sgbd}' failed ({before_exc}) — aborted remaining targets before any FS_LOESCHEN.",
                    )
                unres_before = _detect_unresolved_execution(before)
                if unres_before is not None or (isinstance(before, dict) and before.get("timed_out")):
                    report.append({
                        "sgbd": sgbd,
                        "before": before,
                        "before_is": None,
                        "clear_fs": None,
                        "clear_is": None,
                        "after": None,
                        "after_is": None,
                        "fs_verified": False,
                        "is_verified": False if include_info_memory else None,
                        "verified": False,
                    })
                    return _unknown_abort(
                        before,
                        unres_before,
                        f"Pre-clear FS_LESEN on '{sgbd}' ended in UNKNOWN state — aborted remaining targets before any FS_LOESCHEN.",
                    )
                before_partial_loss = _has_partial_read_loss(before)
                if not isinstance(before, dict) or not before.get("ok") or before_partial_loss:
                    report.append({
                        "sgbd": sgbd,
                        "before": before,
                        "before_is": None,
                        "clear_fs": None,
                        "clear_is": None,
                        "after": None,
                        "after_is": None,
                        "fs_verified": False,
                        "is_verified": False if include_info_memory else None,
                        "verified": False,
                        "skipped_reason": (
                            "Pre-clear FS_LESEN suffered partial worker read loss; refusing to run FS_LOESCHEN without complete prior fault state."
                            if before_partial_loss
                            else "Pre-clear FS_LESEN failed; refusing to run FS_LOESCHEN without recording prior fault state."
                        ),
                    })
                    continue

                # Independent pre-clear IS_LESEN capture when include_info_memory=True (C03 / P1-20)
                before_is: dict[str, Any] | None = None
                before_is_unsupported = False
                before_is_complete_ok = False
                is_skipped_reason = ""
                if include_info_memory:
                    try:
                        before_is = ista_net.call(
                            "ediabas_job",
                            {"sgbd": sgbd, "job": "IS_LESEN", "interface": ctx.interface, "remote_host": ctx.enet_ip},
                        )
                    except (TimeoutError, RuntimeError) as before_is_exc:
                        before_is = {"ok": False, "execution_state": "UNKNOWN", "error": f"{type(before_is_exc).__name__}: {before_is_exc}"}
                        report.append({
                            "sgbd": sgbd,
                            "before": before,
                            "before_is": before_is,
                            "clear_fs": None,
                            "clear_is": None,
                            "after": None,
                            "after_is": None,
                            "fs_verified": False,
                            "is_verified": False,
                            "verified": False,
                        })
                        return _unknown_abort(
                            None,
                            None,
                            f"Pre-clear IS_LESEN on '{sgbd}' failed ({before_is_exc}) — aborted remaining targets before any clear.",
                        )
                    unres_before_is = _detect_unresolved_execution(before_is)
                    if unres_before_is is not None or (isinstance(before_is, dict) and before_is.get("timed_out")):
                        report.append({
                            "sgbd": sgbd,
                            "before": before,
                            "before_is": before_is,
                            "clear_fs": None,
                            "clear_is": None,
                            "after": None,
                            "after_is": None,
                            "fs_verified": False,
                            "is_verified": False,
                            "verified": False,
                        })
                        return _unknown_abort(
                            before_is,
                            unres_before_is,
                            f"Pre-clear IS_LESEN on '{sgbd}' ended in UNKNOWN state — aborted remaining targets before any clear.",
                        )
                    before_is_unsupported = _is_job_unsupported_response(before_is)
                    before_is_partial_loss = _has_partial_read_loss(before_is)
                    before_is_complete_ok = (
                        isinstance(before_is, dict)
                        and bool(before_is.get("ok"))
                        and not before_is_partial_loss
                        and not before_is_unsupported
                    )
                    if before_is_unsupported:
                        is_skipped_reason = (
                            f"ECU '{sgbd}' does not support IS_LESEN; skipped IS_LOESCHEN to avoid erasing info memory without a persisted backup."
                        )
                    elif before_is_partial_loss:
                        is_skipped_reason = (
                            f"Pre-clear IS_LESEN on '{sgbd}' suffered partial worker read loss; skipped IS_LOESCHEN without complete prior info memory state."
                        )
                    elif not before_is_complete_ok:
                        is_skipped_reason = (
                            f"Pre-clear IS_LESEN on '{sgbd}' failed; skipped IS_LOESCHEN without recording prior info memory state."
                        )

                # Persist pre-clear DTC (and verified complete IS) snapshot durably BEFORE erasing fault memory (C01 / P1-20)
                persisted_snap, snap_err, is_snapshot_persisted = _persist_pre_clear_snapshot(
                    sgbd, before, before_is if before_is_complete_ok else None
                )
                if not persisted_snap:
                    report.append({
                        "sgbd": sgbd,
                        "before": before,
                        **({"before_is": before_is} if include_info_memory else {}),
                        "clear_fs": None,
                        "clear_is": None,
                        "after": None,
                        **({"after_is": None} if include_info_memory else {}),
                        "fs_verified": False,
                        "is_verified": False if include_info_memory else None,
                        "verified": False,
                        "skipped_reason": f"Pre-clear DTC snapshot write failed ({snap_err or 'empty path'}); aborted before FS_LOESCHEN.",
                        **({"is_skipped_reason": f"Pre-clear IS_LESEN snapshot failed to persist ({snap_err or 'empty path'}); skipped IS_LOESCHEN."} if include_info_memory else {}),
                    })
                    cleared_ok_so_far = sum(1 for item in report if item.get("verified") is True)
                    return {
                        "ok": False,
                        "partial_ok": cleared_ok_so_far > 0,
                        **({} if executed_steps else {"execution_outcome": "NOT_SENT"}),
                        **_dispatch_evidence(),
                        "completed_steps": [str(item.get("sgbd") or "") for item in report if item.get("verified") is True],
                        "unexecuted_targets": list(targets[targets.index(sgbd) :]),
                        "cleared_ok": cleared_ok_so_far,
                        "total": len(targets),
                        "error_code": "ERR_BACKUP_WRITE_FAILED",
                        "error": (
                            f"Failed to durably persist pre-clear DTC snapshot before clearing '{sgbd}': "
                            f"{snap_err or 'empty snapshot path'}. Aborted before FS_LOESCHEN and stopped remaining target(s)."
                        ),
                        "backup_write_error": snap_err or "empty snapshot path",
                        "results": report,
                        **({"pre_clear_snapshot_path": last_persisted_snap_path} if last_persisted_snap_path else {}),
                    }
                if include_info_memory and before_is_complete_ok and not is_snapshot_persisted and not is_skipped_reason:
                    is_skipped_reason = (
                        f"Pre-clear IS_LESEN snapshot for '{sgbd}' was not durably persisted; skipped IS_LOESCHEN."
                    )

                # P0-03: Re-check original telemetry freshness right AFTER reads/snapshot and BEFORE FS_LOESCHEN!
                stale_before_fs = fresh_checker()
                if stale_before_fs is not None:
                    report.append({
                        "sgbd": sgbd,
                        "before": before,
                        **({"before_is": before_is} if include_info_memory else {}),
                        "clear_fs": None,
                        "clear_is": None,
                        "after": None,
                        **({"after_is": None} if include_info_memory else {}),
                        "fs_verified": False,
                        "is_verified": False if include_info_memory else None,
                        "verified": False,
                        "skipped_reason": f"Telemetry expired before FS_LOESCHEN ({stale_before_fs.get('telemetry_failure_reason', 'stale')}).",
                    })
                    return _stale_abort(stale_before_fs, aborted_sgbd=sgbd, aborted_step="FS_LOESCHEN")

                try:
                    clr_fs = _call_mutating_ediabas(
                        {"sgbd": sgbd, "job": "FS_LOESCHEN", "interface": ctx.interface, "remote_host": ctx.enet_ip},
                        fresh_checker,
                    )
                except (TimeoutError, RuntimeError) as fs_exc:
                    clr_fs = {"ok": False, "execution_state": "UNKNOWN", "error": f"{type(fs_exc).__name__}: {fs_exc}"}
                    report.append({
                        "sgbd": sgbd,
                        "before": before,
                        **({"before_is": before_is} if include_info_memory else {}),
                        "clear_fs": clr_fs,
                        "clear_is": None,
                        "after": None,
                        **({"after_is": None} if include_info_memory else {}),
                        "fs_verified": False,
                        "is_verified": False if include_info_memory else None,
                        "verified": False,
                    })
                    return _unknown_abort(
                        None,
                        None,
                        f"FS_LOESCHEN on '{sgbd}' failed ({fs_exc}) — aborted remaining targets.",
                    )
                if isinstance(clr_fs, dict) and clr_fs.get("error_code") == "ERR_TELEMETRY_STALE":
                    report.append({
                        "sgbd": sgbd,
                        "before": before,
                        **({"before_is": before_is} if include_info_memory else {}),
                        "clear_fs": None,
                        "clear_is": None,
                        "after": None,
                        **({"after_is": None} if include_info_memory else {}),
                        "fs_verified": False,
                        "is_verified": False if include_info_memory else None,
                        "verified": False,
                        "skipped_reason": f"Telemetry expired during worker startup before FS_LOESCHEN ({clr_fs.get('telemetry_failure_reason', 'stale')}).",
                    })
                    return _stale_abort(clr_fs, aborted_sgbd=sgbd, aborted_step="FS_LOESCHEN")
                unres_fs = _detect_unresolved_execution(clr_fs)
                if _is_unresolved_mutating_ediabas(clr_fs):
                    report.append({
                        "sgbd": sgbd,
                        "before": before,
                        **({"before_is": before_is} if include_info_memory else {}),
                        "clear_fs": clr_fs,
                        "clear_is": None,
                        "after": None,
                        **({"after_is": None} if include_info_memory else {}),
                        "fs_verified": False,
                        "is_verified": False if include_info_memory else None,
                        "verified": False,
                    })
                    return _unknown_abort(
                        clr_fs,
                        unres_fs,
                        f"FS_LOESCHEN on '{sgbd}' ended in UNKNOWN state — aborted remaining targets.",
                    )

                # If FS_LOESCHEN failed (normal denial/error), do NOT proceed to IS_LOESCHEN for this ECU (C03, #42)
                if not isinstance(clr_fs, dict) or not clr_fs.get("ok"):
                    entry_fs_fail: dict[str, Any] = {
                        "sgbd": sgbd,
                        "before": before,
                        "clear_fs": clr_fs,
                        "clear_fs_ok": False,
                        "clear_is": None,
                        "clear_is_ok": False if include_info_memory else None,
                        "after": None,
                        "remaining_dtcs": None,
                        "remaining_unparsed_fault_count": None,
                        "remaining_dtc_count": None,
                        "remaining_dtc_count_reason": "post_clear_fs_lesen_not_performed_clear_failed",
                        "fs": {
                            "clear_ok": False,
                            "verified": False,
                            "remaining_dtc_count": None,
                            "remaining_dtc_count_reason": "post_clear_fs_lesen_not_performed_clear_failed",
                            "remaining_dtcs": None,
                        },
                        "fs_verified": False,
                        "is_verified": False if include_info_memory else None,
                        "verified": False,
                    }
                    if include_info_memory:
                        entry_fs_fail["before_is"] = before_is
                        entry_fs_fail["after_is"] = None
                        entry_fs_fail["remaining_is_dtcs"] = None
                        entry_fs_fail["remaining_is_unparsed_count"] = None
                        entry_fs_fail["remaining_is_count"] = None
                        entry_fs_fail["remaining_is_count_reason"] = "is_loeschen_skipped_fs_clear_failed"
                        entry_fs_fail["is_verification_note"] = "Skipped IS_LOESCHEN because FS_LOESCHEN failed."
                    report.append(entry_fs_fail)
                    continue

                clr_is: dict[str, Any] | None = None
                # P1-20: NEVER invoke IS_LOESCHEN unless IS_LESEN succeeded completely AND was durably persisted!
                if include_info_memory and before_is_complete_ok and is_snapshot_persisted and not is_skipped_reason:
                    # P0-03: Re-check original telemetry freshness right before IS_LOESCHEN!
                    stale_before_is = fresh_checker()
                    if stale_before_is is not None:
                        report.append({
                            "sgbd": sgbd,
                            "before": before,
                            "before_is": before_is,
                            "clear_fs": clr_fs,
                            "clear_is": None,
                            "after": None,
                            "after_is": None,
                            "fs_verified": False,
                            "is_verified": False,
                            "verified": False,
                            "skipped_reason": f"Telemetry expired before IS_LOESCHEN ({stale_before_is.get('telemetry_failure_reason', 'stale')}).",
                        })
                        return _stale_abort(stale_before_is, aborted_sgbd=sgbd, aborted_step="IS_LOESCHEN")
                    try:
                        clr_is = _call_mutating_ediabas(
                            {"sgbd": sgbd, "job": "IS_LOESCHEN", "interface": ctx.interface, "remote_host": ctx.enet_ip},
                            fresh_checker,
                        )
                    except (TimeoutError, RuntimeError) as is_exc:
                        clr_is = {"ok": False, "execution_state": "UNKNOWN", "error": f"{type(is_exc).__name__}: {is_exc}"}
                        report.append({
                            "sgbd": sgbd,
                            "before": before,
                            "before_is": before_is,
                            "clear_fs": clr_fs,
                            "clear_is": clr_is,
                            "after": None,
                            "after_is": None,
                            "fs_verified": False,
                            "is_verified": False,
                            "verified": False,
                        })
                        return _unknown_abort(
                            None,
                            None,
                            f"IS_LOESCHEN on '{sgbd}' failed ({is_exc}) — aborted remaining targets.",
                        )
                    if isinstance(clr_is, dict) and clr_is.get("error_code") == "ERR_TELEMETRY_STALE":
                        report.append({
                            "sgbd": sgbd,
                            "before": before,
                            "before_is": before_is,
                            "clear_fs": clr_fs,
                            "clear_is": None,
                            "after": None,
                            "after_is": None,
                            "fs_verified": False,
                            "is_verified": False,
                            "verified": False,
                            "skipped_reason": f"Telemetry expired during worker startup before IS_LOESCHEN ({clr_is.get('telemetry_failure_reason', 'stale')}).",
                        })
                        return _stale_abort(clr_is, aborted_sgbd=sgbd, aborted_step="IS_LOESCHEN")
                    unres_is = _detect_unresolved_execution(clr_is) if isinstance(clr_is, dict) else None
                    if _is_unresolved_mutating_ediabas(clr_is):
                        report.append({
                            "sgbd": sgbd,
                            "before": before,
                            "before_is": before_is,
                            "clear_fs": clr_fs,
                            "clear_is": clr_is,
                            "after": None,
                            "after_is": None,
                            "fs_verified": False,
                            "is_verified": False,
                            "verified": False,
                        })
                        return _unknown_abort(
                            clr_is,
                            unres_is,
                            f"IS_LOESCHEN on '{sgbd}' ended in UNKNOWN state — aborted remaining targets.",
                        )

                try:
                    after = ista_net.call("ediabas_job", {"sgbd": sgbd, "job": "FS_LESEN", "interface": ctx.interface, "remote_host": ctx.enet_ip})
                except (TimeoutError, RuntimeError) as after_exc:
                    after = {"ok": False, "execution_state": "UNKNOWN", "error": f"{type(after_exc).__name__}: {after_exc}"}
                    report.append({
                        "sgbd": sgbd,
                        "before": before,
                        **({"before_is": before_is} if include_info_memory else {}),
                        "clear_fs": clr_fs,
                        "clear_is": clr_is,
                        "after": after,
                        **({"after_is": None} if include_info_memory else {}),
                        "fs_verified": False,
                        "is_verified": False if include_info_memory else None,
                        "verified": False,
                    })
                    snap_note = "pre-clear snapshot preserved." if last_persisted_snap_path else "no pre-clear snapshot on disk."
                    return _unknown_abort(
                        None,
                        None,
                        f"Post-clear FS_LESEN on '{sgbd}' failed ({after_exc}) — {snap_note}",
                    )
                unres_after = _detect_unresolved_execution(after)
                if unres_after is not None or (isinstance(after, dict) and after.get("timed_out")):
                    report.append({
                        "sgbd": sgbd,
                        "before": before,
                        **({"before_is": before_is} if include_info_memory else {}),
                        "clear_fs": clr_fs,
                        "clear_is": clr_is,
                        "after": after,
                        **({"after_is": None} if include_info_memory else {}),
                        "fs_verified": False,
                        "is_verified": False if include_info_memory else None,
                        "verified": False,
                    })
                    return _unknown_abort(
                        after,
                        unres_after,
                        f"Post-clear FS_LESEN on '{sgbd}' ended in UNKNOWN state — aborted remaining targets.",
                    )
                after_partial_loss = _has_partial_read_loss(after)
                after_ok = isinstance(after, dict) and bool(after.get("ok")) and not after_partial_loss
                clear_fs_ok = bool(isinstance(clr_fs, dict) and clr_fs.get("ok"))
                obs_dtcs: list[str] = []
                obs_unparsed = 0
                if isinstance(after, dict) and after.get("sets"):
                    obs_dtcs, obs_unparsed = _count_remaining_memory_entries(after, is_info_memory=False)
                obs_total = len(obs_dtcs) + obs_unparsed
                remaining_dtcs: list[str] | None
                remaining_unparsed_rows: int | None
                total_remaining_faults: int | None
                remaining_dtc_reason = ""
                if after_ok:
                    remaining_dtcs = obs_dtcs
                    remaining_unparsed_rows = obs_unparsed
                    total_remaining_faults = obs_total
                elif after_partial_loss:
                    remaining_dtcs = None
                    remaining_unparsed_rows = None
                    total_remaining_faults = None
                    remaining_dtc_reason = "post_clear_fs_lesen_partial_read_loss"
                else:
                    remaining_dtcs = None
                    remaining_unparsed_rows = None
                    total_remaining_faults = None
                    remaining_dtc_reason = "post_clear_fs_lesen_failed"
                fs_verified = (
                    isinstance(before, dict) and bool(before.get("ok"))
                    and clear_fs_ok
                    and after_ok
                    and total_remaining_faults == 0
                )

                # Independent post-clear IS_LESEN verification when include_info_memory=True (C03, #42)
                after_is: dict[str, Any] | None = None
                clear_is_ok: bool | None = (bool(isinstance(clr_is, dict) and clr_is.get("ok")) if include_info_memory else None)
                remaining_is_dtcs: list[str] | None = None
                remaining_is_unparsed: int | None = None
                total_remaining_is: int | None = None
                remaining_is_reason = ""
                obs_is_dtcs: list[str] = []
                obs_is_unparsed = 0
                after_is_partial_loss = False
                is_verified: bool | None = None
                is_verification_note = ""
                if include_info_memory:
                    if is_skipped_reason:
                        is_verified = False
                        is_verification_note = is_skipped_reason
                        remaining_is_reason = "is_clear_skipped"
                    elif not clear_is_ok:
                        is_verified = False
                        is_verification_note = (
                            f"ECU '{sgbd}' does not support IS_LOESCHEN; info memory could not be cleared or verified."
                            if _is_job_unsupported_response(clr_is)
                            else "IS_LOESCHEN failed; info memory clear not confirmed."
                        )
                        remaining_is_reason = "is_loeschen_unsupported" if _is_job_unsupported_response(clr_is) else "is_loeschen_failed"
                    else:
                        try:
                            after_is = ista_net.call(
                                "ediabas_job",
                                {"sgbd": sgbd, "job": "IS_LESEN", "interface": ctx.interface, "remote_host": ctx.enet_ip},
                            )
                        except (TimeoutError, RuntimeError) as after_is_exc:
                            after_is = {"ok": False, "execution_state": "UNKNOWN", "error": f"{type(after_is_exc).__name__}: {after_is_exc}"}
                            report.append({
                                "sgbd": sgbd,
                                "before": before,
                                "before_is": before_is,
                                "clear_fs": clr_fs,
                                "clear_fs_ok": clear_fs_ok,
                                "clear_is": clr_is,
                                "clear_is_ok": clear_is_ok,
                                "after": after,
                                "after_is": after_is,
                                "remaining_dtcs": remaining_dtcs,
                                "remaining_unparsed_fault_count": remaining_unparsed_rows,
                                "remaining_dtc_count": total_remaining_faults,
                                **({"remaining_dtc_count_reason": remaining_dtc_reason} if remaining_dtc_reason else {}),
                                "remaining_is_dtcs": None,
                                "remaining_is_unparsed_count": None,
                                "remaining_is_count": None,
                                "remaining_is_count_reason": "post_clear_is_lesen_unknown",
                                "fs_verified": fs_verified,
                                "is_verified": False,
                                "verified": False,
                            })
                            snap_note = "pre-clear snapshot preserved." if last_persisted_snap_path else "no pre-clear snapshot on disk."
                            return _unknown_abort(
                                None,
                                None,
                                f"Post-clear IS_LESEN on '{sgbd}' failed ({after_is_exc}) — {snap_note}",
                            )
                        unres_after_is = _detect_unresolved_execution(after_is)
                        if unres_after_is is not None or (isinstance(after_is, dict) and after_is.get("timed_out")):
                            report.append({
                                "sgbd": sgbd,
                                "before": before,
                                "before_is": before_is,
                                "clear_fs": clr_fs,
                                "clear_fs_ok": clear_fs_ok,
                                "clear_is": clr_is,
                                "clear_is_ok": clear_is_ok,
                                "after": after,
                                "after_is": after_is,
                                "remaining_dtcs": remaining_dtcs,
                                "remaining_unparsed_fault_count": remaining_unparsed_rows,
                                "remaining_dtc_count": total_remaining_faults,
                                **({"remaining_dtc_count_reason": remaining_dtc_reason} if remaining_dtc_reason else {}),
                                "remaining_is_dtcs": None,
                                "remaining_is_unparsed_count": None,
                                "remaining_is_count": None,
                                "remaining_is_count_reason": "post_clear_is_lesen_unknown",
                                "fs_verified": fs_verified,
                                "is_verified": False,
                                "verified": False,
                            })
                            return _unknown_abort(
                                after_is,
                                unres_after_is,
                                f"Post-clear IS_LESEN on '{sgbd}' ended in UNKNOWN state — aborted remaining targets.",
                            )
                        if _is_job_unsupported_response(after_is):
                            is_verified = False
                            remaining_is_reason = "post_clear_is_lesen_unsupported"
                            is_verification_note = (
                                f"ECU '{sgbd}' does not support IS_LESEN; info memory clear could not be independently verified."
                            )
                        else:
                            after_is_partial_loss = _has_partial_read_loss(after_is)
                            after_is_ok = isinstance(after_is, dict) and bool(after_is.get("ok")) and not after_is_partial_loss
                            if isinstance(after_is, dict) and after_is.get("sets"):
                                obs_is_dtcs, obs_is_unparsed = _count_remaining_memory_entries(after_is, is_info_memory=True)
                            if after_is_ok:
                                remaining_is_dtcs = obs_is_dtcs
                                remaining_is_unparsed = obs_is_unparsed
                                total_remaining_is = len(obs_is_dtcs) + obs_is_unparsed
                                if before_is_unsupported:
                                    is_verified = False
                                    is_verification_note = (
                                        f"Pre-clear IS_LESEN was unsupported on '{sgbd}'; info memory clear could not be fully verified."
                                    )
                                elif total_remaining_is == 0:
                                    is_verified = True
                                else:
                                    is_verified = False
                                    is_verification_note = (
                                        f"Post-clear IS_LESEN still reports {total_remaining_is} remaining info memory entry/entries."
                                    )
                            else:
                                is_verified = False
                                remaining_is_reason = (
                                    "post_clear_is_lesen_partial_read_loss"
                                    if after_is_partial_loss
                                    else "post_clear_is_lesen_failed"
                                )
                                is_verification_note = (
                                    "Post-clear IS_LESEN suffered partial worker read loss; info memory clear not verified."
                                    if after_is_partial_loss
                                    else "Post-clear IS_LESEN failed; info memory clear not verified."
                                )

                item_verified = bool(fs_verified and ((not include_info_memory) or (is_verified is True)))
                item_entry: dict[str, Any] = {
                    "sgbd": sgbd,
                    "before": before,
                    "clear_fs": clr_fs,
                    "clear_fs_ok": clear_fs_ok,
                    "clear_is": clr_is,
                    **({"clear_is_ok": clear_is_ok} if include_info_memory else {}),
                    "after": after,
                    "remaining_dtcs": remaining_dtcs,
                    "remaining_unparsed_fault_count": remaining_unparsed_rows,
                    "remaining_dtc_count": total_remaining_faults,
                    **({"remaining_dtc_count_reason": remaining_dtc_reason} if remaining_dtc_reason else {}),
                    **(
                        {
                            "observed_remaining_dtcs": obs_dtcs,
                            "observed_remaining_unparsed_fault_count": obs_unparsed,
                            "observed_remaining_dtc_count": obs_total,
                        }
                        if after_partial_loss
                        else {}
                    ),
                    "fs": {
                        "clear_ok": clear_fs_ok,
                        "verified": fs_verified,
                        "remaining_dtc_count": total_remaining_faults,
                        **({"remaining_dtc_count_reason": remaining_dtc_reason} if remaining_dtc_reason else {}),
                        **({"observed_remaining_dtc_count": obs_total} if after_partial_loss else {}),
                        "remaining_dtcs": remaining_dtcs,
                    },
                    "fs_verified": fs_verified,
                    "is_verified": is_verified,
                    "verified": item_verified,
                }
                if include_info_memory:
                    item_entry["before_is"] = before_is
                    item_entry["after_is"] = after_is
                    item_entry["remaining_is_dtcs"] = remaining_is_dtcs
                    item_entry["remaining_is_unparsed_count"] = remaining_is_unparsed
                    item_entry["remaining_is_count"] = total_remaining_is
                    if remaining_is_reason:
                        item_entry["remaining_is_count_reason"] = remaining_is_reason
                    if after_is_partial_loss:
                        item_entry["observed_remaining_is_dtcs"] = obs_is_dtcs
                        item_entry["observed_remaining_is_unparsed_count"] = obs_is_unparsed
                        item_entry["observed_remaining_is_count"] = len(obs_is_dtcs) + obs_is_unparsed
                    if is_skipped_reason:
                        item_entry["is_skipped_reason"] = is_skipped_reason
                    if is_verification_note:
                        item_entry["is_verification_note"] = is_verification_note
                report.append(item_entry)
            cleared_ok = sum(1 for item in report if item.get("verified") is True)
            all_ok = cleared_ok == len(targets)
            return {
                "ok": all_ok,
                "partial_ok": 0 < cleared_ok < len(targets),
                "executed_steps": _dispatch_evidence()["executed_steps"],
                "cleared_ok": cleared_ok,
                "total": len(targets),
                "results": report,
                **({"pre_clear_snapshot_path": last_persisted_snap_path} if last_persisted_snap_path else {}),
            }

        spec = GuardedPlanSpec(
            audit_event="ediabas_clear_faults",
            op="clear_faults",
            risk="clear_faults",
            bus_owner="ediabas",
            bus_operation="ediabas_clear_faults",
            vin=vin,
            interface=interface,
            enet_ip=eff_target,
            target_sgbd=dme_targets[0] if dme_targets else "",
            target_sgbds=list(targets),
            allow_dme_write_override=True,
            confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
            require_rpm=True,
            require_measured_telemetry=True,
            extra_plan_fields={"sgbd_list": list(targets), "include_info_memory": include_info_memory},
            blocked_message="SafetyGate blocked fault memory clear.",
        )
        return _bounded(
            orch.execute_guarded(
                spec,
                dry_run=dry_run,
                confirm_plan_hash=confirm_plan_hash,
                voltage_v=voltage_v,
                rpm=rpm,
                dry_run_fn=_clr_dry,
                live_fn=_clr_live,
            ),
            prefix="clear_faults",
        )
