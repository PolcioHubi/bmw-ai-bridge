"""Shared ServerContext passed to all MCP tool registration modules."""

from __future__ import annotations

import contextlib
import os
import re
import tempfile
import threading
from pathlib import Path
from typing import Any

from ..arbiter import BusOwner, UnresolvedExecutionError, VehicleBusArbiter
from ..config import BridgeConfig
from ..mcp_helpers import json_bounded, set_tool_observer
from ..mcp_helpers import wrap_tool_errors as _base_wrap_tool_errors
from ..opencafdmap import OpenCafdMapStore
from ..orchestrator import (
    ExecutionOrchestrator,
    LiveExecutionGrant,
    ResolvedExecutionContext,
)
from ..presets import resolve_bmw_platform
from ..safety import SafetyGate, is_valid_vin
from ..server_helpers import (
    _default_psdz_port,
    _interface_family_3way,
    _is_confirmed_non_hybrid_single_dme_ice,
    _is_hard_ediabas_init_error,
    _is_usable_svt_xml,
    _resolve_existing_path_candidates,
    _resolve_transport_target,
    _rewrite_snapshotted_properties_files,
    _validate_properties_target_binding,
)
from ..ui_events import McpUiEventBus

_VER_CAFD_RE = re.compile(
    r"^(?:cafd[_-]?)?([0-9a-fA-F]{8})(?:\.caf\.|[_.-])(\d{1,3})[_.](\d{1,3})[_.](\d{1,3})$",
    re.IGNORECASE,
)


def _normalize_versioned_caf_id(raw_caf: str) -> str:
    """Canonicalizes explicit versioned CAFD IDs (e.g. '000017be-062_010_112', 'cafd_000017be-062_010_112',
    'CAFD-000017BE-062.010.112') to 'cafd_000017be.caf.062_010_112' without guessing versions for bare 8-hex IDs."""
    eff = (raw_caf or "").strip()
    vm = _VER_CAFD_RE.fullmatch(eff)
    if vm:
        return f"cafd_{vm.group(1).lower()}.caf.{int(vm.group(2)):03d}_{int(vm.group(3)):03d}_{int(vm.group(4)):03d}"
    return eff


class _UnresolvedExecutionAbort(Exception):
    def __init__(self, res: dict[str, Any], latch: dict[str, Any], operation: str) -> None:
        super().__init__(str(res.get("error") or res.get("error_text") or f"Operation '{operation}' ended in UNKNOWN state"))
        self.res = res
        self.latch = latch
        self.operation = operation


class ServerContext:
    """Holds live services, caches, bus lease wrappers, and shared guarded execution callbacks for MCP tools."""

    def __init__(self, cfg: BridgeConfig, orch: ExecutionOrchestrator) -> None:
        self.cfg: BridgeConfig = cfg
        self.orch: ExecutionOrchestrator = orch
        self.arbiter: VehicleBusArbiter = orch.arbiter
        self.safety: SafetyGate = orch.safety
        self.ista_kb = orch.ista_kb
        self.ista_net = orch.ista_net
        self.esys_cli = orch.esys_cli
        self.esys_java = orch.esys_java
        self.ocm_store: OpenCafdMapStore = OpenCafdMapStore(
            cfg.paths.opencafdmap_dir, cheatsheets_dir=cfg.paths.cheatsheets_dir
        )
        self._ocm_caf_struct_cache: dict[str, dict[str, Any]] = {}
        self._ocm_caf_struct_lock = threading.Lock()
        self.ui_bus: McpUiEventBus = McpUiEventBus(cfg.paths.audit_dir)
        set_tool_observer(self.ui_bus)

    @staticmethod
    def _normalize_versioned_caf_id(raw_caf: str) -> str:
        return _normalize_versioned_caf_id(raw_caf)

    @staticmethod
    def _is_confirmed_non_hybrid_single_dme_ice(vin_str: str, tci: dict[str, Any]) -> bool:
        return _is_confirmed_non_hybrid_single_dme_ice(vin_str, tci)

    @staticmethod
    def _is_usable_svt_xml(xml_raw: Any, ecus_list: Any = None) -> bool:
        return _is_usable_svt_xml(xml_raw, ecus_list)

    @staticmethod
    def _resolve_transport_target(
        interface: str,
        *,
        enet_ip: str = "",
        com_port: str = "",
    ) -> tuple[str, str, list[str]]:
        return _resolve_transport_target(interface, enet_ip=enet_ip, com_port=com_port)

    def _resolve_short_caf_id(self, raw_caf: str) -> tuple[str, dict[str, Any]]:
        """Resolves a short 8-hex CAFD ID (e.g. '000017BE' or 'cafd_000017be') to latest installed PSdZData CAFD,
        and canonicalizes versioned CAFD IDs to 'cafd_<8hex>.caf.<MMM>_<SSS>_<PPP>'."""
        eff = (raw_caf or "").strip()
        meta: dict[str, Any] = {}
        canon_ver = _normalize_versioned_caf_id(eff)
        if canon_ver != eff:
            return canon_ver, {"normalized_from": eff, "resolved_caf_id": canon_ver}
        short_m = re.fullmatch(r"(?:cafd[_-])?([0-9a-fA-F]{8})", eff, re.IGNORECASE)
        if short_m:
            cid_low = short_m.group(1).lower()
            swe_cafd_dir = self.cfg.paths.psdzdata_dir / "swe" / "cafd"
            if swe_cafd_dir.is_dir():
                caf_ver_re = re.compile(rf"^cafd_{re.escape(cid_low)}\.caf\.(\d+)_(\d+)_(\d+)$", re.IGNORECASE)
                matched_cands: list[tuple[tuple[int, int, int], str]] = []
                for p in swe_cafd_dir.glob(f"cafd_{cid_low}.caf.*"):
                    if not p.is_file():
                        continue
                    vm = caf_ver_re.fullmatch(p.name)
                    if vm:
                        matched_cands.append(((int(vm.group(1)), int(vm.group(2)), int(vm.group(3))), p.name))
                matched_cands.sort(key=lambda item: (item[0], item[1]))
                cands = [name for _, name in matched_cands]
                if cands:
                    eff = cands[-1]
                    meta = {
                        "resolved_from_short_id": raw_caf.strip(),
                        "resolved_caf_id": eff,
                        "available_versions_count": len(cands),
                        "available_versions_latest": cands[-5:],
                    }
        return eff, meta

    def _get_ocm_caf_struct(self, caf_target: str) -> dict[str, Any] | None:
        key = (caf_target or "").strip().lower()
        if not key or not self.ocm_store.available:
            return None
        with self._ocm_caf_struct_lock:
            cached = self._ocm_caf_struct_cache.get(key)
        if cached is not None:
            return cached
        try:
            insp = self.esys_java.call("inspect_caf", {"target": caf_target}, timeout_s=60.0)
            if isinstance(insp, dict) and insp.get("ok"):
                with self._ocm_caf_struct_lock:
                    if len(self._ocm_caf_struct_cache) >= 32 and key not in self._ocm_caf_struct_cache:
                        self._ocm_caf_struct_cache.pop(next(iter(self._ocm_caf_struct_cache)))
                    self._ocm_caf_struct_cache[key] = insp
                return insp
        except Exception:
            return None
        return None

    @contextlib.contextmanager
    def _ediabas_bus_lease(self, owner: BusOwner, operation: str, **kwargs: Any) -> Any:
        """Acquires arbiter bus lease and warm-releases EDIABAS session (__apiEnd) BEFORE dropping the bus mutex."""
        with self.arbiter.acquire(owner, operation, **kwargs):
            try:
                yield
            finally:
                try:
                    if not self.arbiter.get_unresolved_operation() and hasattr(self.ista_net, "release_ediabas_session"):
                        self.ista_net.release_ediabas_session()
                except Exception:
                    pass

    def wrap_tool_errors(self, fn: Any) -> Any:
        return _base_wrap_tool_errors(fn, observer=self.ui_bus)

    def _bounded(self, data: Any, prefix: str = "mcp_output", max_bytes: int = 80_000) -> str:
        return json_bounded(data, exports_dir=self.cfg.paths.exports_dir, max_bytes=max_bytes, spill_prefix=prefix)

    def _latch_if_unresolved(
        self,
        res: Any,
        *,
        owner: str,
        operation: str,
        default_proc: str = "BmwIstaBridge.exe",
        vin_hint: str = "",
    ) -> dict[str, Any] | None:
        """Delegates to ExecutionOrchestrator.latch_unresolved_result (SSOT for UNKNOWN bus latching)."""
        latch = self.orch.latch_unresolved_result(
            res,
            owner=owner,
            operation=operation,
            default_proc=default_proc,
            vin_hint=vin_hint,
        )
        if latch is not None and isinstance(res, dict):
            res["ok"] = False
        return latch

    def _allowed_ta_result_roots(self, *, include_extended_parse_roots: bool = False) -> tuple[Path, ...]:
        """Single Source of Truth for allowed ISTA TestAutomation result directories (synced with C# GetAllowedWriteRoots)."""
        ispi_proto_root = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "BMW" / "ISPI" / "data" / "protocols" / "ISTA"
        if include_extended_parse_roots:
            # parse_result must NOT allow arbitrary directories under system %TEMP%
            return (
                self.cfg.paths.exports_dir,
                self.cfg.paths.data_dir / "ista_results",
                self.cfg.paths.ista_home / "Temp",
                self.cfg.paths.ista_home / "Logs",
                self.cfg.paths.ista_release_bin / "TestAutomationResult",
                ispi_proto_root,
            )
        return (
            self.cfg.paths.exports_dir,
            self.cfg.paths.data_dir / "ista_results",
            Path(tempfile.gettempdir()),
            self.cfg.paths.ista_home / "Temp",
            self.cfg.paths.ista_home / "Logs",
            self.cfg.paths.ista_release_bin / "TestAutomationResult",
            ispi_proto_root,
        )

    def _build_guarded_esys_batch_callbacks(
        self,
        *,
        cmd: str,
        extras: list[str],
        no_conn_lower: set[str],
        should_attach_conn: bool,
        use_server: bool,
        log_prefix: str,
        secure_diagnostics: bool = False,
    ) -> tuple[Any, Any]:
        """Single Source of Truth for TOCTOU snapshot-rewriting, .properties target binding, and dry/live E-Sys batch runners."""
        esys_cwd = self.cfg.paths.esys_home / "lib" / "environment"
        cmd_l = cmd.lower()
        prop_target_cmds = {"-anflash", "-executefv", "-certexecution"}
        esys_cli = self.esys_cli
        esys_home = self.cfg.paths.esys_home

        def _map_arg(a: str, pm: dict[str, str]) -> str:
            s = str(a or "").strip()
            if s in pm:
                return pm[s]
            cand = _resolve_existing_path_candidates(s, esys_cwd, esys_home)
            if cand is not None and str(cand) in pm:
                return pm[str(cand)]
            return a

        def _build_args(
            ctx: ResolvedExecutionContext,
            *,
            explicit_target: bool = False,
            path_map: dict[str, str] | None = None,
        ) -> tuple[list[str], str]:
            pm = path_map or {}
            b_args = [cmd] + [_map_arg(a, pm) for a in extras]
            c_str = ""
            if should_attach_conn and not use_server:
                c_cfg = esys_cli.write_connection_config(
                    project=ctx.project,
                    vehicle_info=ctx.vehicle_info,
                    interface=ctx.interface,
                    enet_ip=ctx.enet_ip,
                    vin=ctx.vin,
                    secure_diagnostics=secure_diagnostics,
                    require_explicit_target=explicit_target,
                )
                c_str = str(c_cfg)
                b_args += ["-connection", c_str]
            return b_args, c_str

        def _dry_cb(ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
            if cmd_l in no_conn_lower:
                prop_err = _validate_properties_target_binding(
                    extras,
                    expected_vin=ctx.vin,
                    expected_ip=ctx.enet_ip,
                    expected_port=_default_psdz_port(ctx.interface),
                    base_dir=esys_cwd,
                    extra_base_dirs=(esys_home,),
                    require_bound_target=(not use_server and cmd_l in prop_target_cmds),
                )
                if prop_err:
                    return {"ok": False, "error_code": "ERR_SAFETY_BLOCKED", "blocked_by_safety": True, "error": prop_err}
            try:
                b_args, c_str = _build_args(ctx, explicit_target=bool(getattr(pf, "passed", False)))
            except ValueError as ve:
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_INVALID_INPUT",
                    "error": str(ve),
                }
            r = esys_cli.run_batch(b_args, use_server=use_server, dry_run=True, log_prefix=log_prefix)
            if c_str:
                r["connection_config"] = c_str
            return r

        def _live_cb(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
            snap_extras = [_map_arg(a, grant.verified_path_map) for a in extras]
            _rewrite_snapshotted_properties_files(
                snap_extras,
                grant.verified_path_map,
                inspect_all_text=(cmd_l in no_conn_lower),
                base_dirs=(esys_cwd, esys_home),
            )
            if cmd_l in no_conn_lower:
                prop_err = _validate_properties_target_binding(
                    snap_extras,
                    expected_vin=ctx.vin,
                    expected_ip=ctx.enet_ip,
                    expected_port=_default_psdz_port(ctx.interface),
                    base_dir=esys_cwd,
                    extra_base_dirs=(esys_home,),
                    require_bound_target=(not use_server and cmd_l in prop_target_cmds),
                )
                if prop_err:
                    return {"ok": False, "error_code": "ERR_SAFETY_BLOCKED", "blocked_by_safety": True, "error": prop_err}
            try:
                b_args, c_str = _build_args(ctx, explicit_target=True, path_map=grant.verified_path_map)
            except ValueError as ve:
                return {"ok": False, "error_code": "ERR_INVALID_INPUT", "error": str(ve)}
            r = esys_cli.run_batch(b_args, use_server=use_server, dry_run=False, log_prefix=log_prefix)
            if c_str:
                r["connection_config"] = c_str
            return r

        return _dry_cb, _live_cb

    def _infer_vehicle_architecture(
        self,
        *,
        series_hint: str = "",
        vin_hint: str = "",
        ctx_prev: dict[str, Any] | None = None,
        interface: str = "",
        target: str = "",
    ) -> str:
        """Infers BMW vehicle architecture from series/VIN/cached context — NEVER from the adapter type (ENET vs K+DCAN)!"""
        if series_hint.strip():
            arch = str(resolve_bmw_platform(series_hint).get("architecture") or "")
            if arch and arch != "UNKNOWN":
                return arch
        if is_valid_vin(vin_hint):
            vd = self.ista_kb.decode_vin_offline(vin_hint.strip().upper())
            ch = str((vd.get("type_code_info") or {}).get("chassis") or "").split()
            if ch:
                arch = str(resolve_bmw_platform(ch[0]).get("architecture") or "")
                if arch and arch != "UNKNOWN":
                    return arch
        if ctx_prev and ctx_prev.get("architecture"):
            # Only reuse cached architecture when 3-way interface family (dcan/icom/enet) & target match (#161)
            prev_fam = _interface_family_3way(str(ctx_prev.get("interface") or ""))
            cur_fam = _interface_family_3way(interface)
            if cur_fam and prev_fam and prev_fam != cur_fam:
                return ""
            prev_tgt = str(ctx_prev.get("target_ip") or "").strip().upper()
            cur_tgt = (target or "").strip().upper()
            if cur_tgt and prev_tgt and cur_tgt != prev_tgt:
                return ""
            return str(ctx_prev["architecture"])
        return ""

    def _probe_live_architecture_with_prg(
        self,
        *,
        interface: str,
        target: str,
        hint_arch: str = "",
        fallback_arch: str = "BN2020_F_G_I",
        owner: str = "ediabas",
    ) -> tuple[str, str]:
        """Probes functional SGBDs (BN2020 f01 vs BN2000 E-series vs Motorrad) and returns `(arch, matched_func_prg)`."""
        if hint_arch:
            return hint_arch, ""
        for fprg, arch_name in (
            ("f01", "BN2020_F_G_I"),
            ("e89x", "BN2000_E_SERIES"),
            ("e60", "BN2000_E_SERIES"),
            ("e65", "BN2000_E_SERIES"),
            ("e70", "BN2000_E_SERIES"),
            ("r56", "BN2000_E_SERIES"),
            ("rr1", "BN2000_E_SERIES"),
            ("x_k001", "MOTORRAD"),
            ("x_ks01", "MOTORRAD"),
            ("x_x001", "MOTORRAD"),
            ("mrk24", "MOTORRAD"),
        ):
            pr = self.ista_net.call("ediabas_job", {"sgbd": fprg, "job": "IDENT_FUNKTIONAL", "interface": interface, "remote_host": target})
            lt_pr = self._latch_if_unresolved(pr, owner=owner, operation=f"probe_arch_{fprg}", default_proc="BmwIstaBridge.exe")
            if lt_pr is not None:
                raise UnresolvedExecutionError(
                    f"Live architecture probe '{fprg}.IDENT_FUNKTIONAL' ended in UNKNOWN/timeout state; bus latched safely.",
                    latch=lt_pr,
                    result=pr,
                    operation=f"probe_arch_{fprg}",
                )
            if pr.get("ok"):
                return arch_name, fprg
            if _is_hard_ediabas_init_error(pr):
                break
        return fallback_arch or "BN2020_F_G_I", ""

    def _probe_live_architecture(
        self,
        *,
        interface: str,
        target: str,
        hint_arch: str = "",
        fallback_arch: str = "BN2020_F_G_I",
        owner: str = "ediabas",
    ) -> str:
        """Probes functional SGBDs (BN2020 f01 vs BN2000 E-series vs Motorrad) inside an active EDIABAS session."""
        arch_out, _ = self._probe_live_architecture_with_prg(
            interface=interface, target=target, hint_arch=hint_arch, fallback_arch=fallback_arch, owner=owner
        )
        return arch_out
