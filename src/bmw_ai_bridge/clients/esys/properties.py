from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ...config import BridgeConfig
from ...vin_policy import is_valid_full_vin
from .constants import (
    _HEX_RE,
    _unique_tag,
    normalize_gateway_url,
    resolve_installed_esys_project,
)


def escape_java_prop_str(s: str, *, is_key: bool = False) -> str:
    """Shared Java .properties encoder (ISO-8859-1): escapes backslashes, controls, non-ASCII, and non-BMP via UTF-16 surrogate pairs (P2-07)."""
    out: list[str] = []
    for idx, ch in enumerate(s):
        if ch == "\\":
            out.append("\\\\")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\f":
            out.append("\\f")
        elif is_key and ch in ("=", ":", " ", "#", "!"):
            out.append("\\" + ch)
        elif not is_key and idx == 0 and ch == " ":
            out.append("\\ ")
        elif ord(ch) > 0xFFFF:
            u16 = ch.encode("utf-16-be")
            hi = (u16[0] << 8) | u16[1]
            lo = (u16[2] << 8) | u16[3]
            out.append(f"\\u{hi:04x}\\u{lo:04x}")
        elif ord(ch) < 0x20 or ord(ch) > 0x7E:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out)


def _prop_val(val: str, *, field_name: str = "property") -> str:
    """Rejects newline/CR/NUL injection and escapes backslashes, controls & non-ASCII/non-BMP via shared UTF-16 surrogate encoder (P2-07)."""
    s = str(val or "").strip()
    if any(ch in s for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Illegal newline/NUL character in E-Sys {field_name}: {s!r}")
    return escape_java_prop_str(s, is_key=False)


def _resolve_safe_local_path(p: str | Path, *, reject_semicolon: bool = False) -> str:
    """Validates and resolves a local path once (rejecting UNC/device/NUL/CR/LF, NTFS ADS ':', and unresolvable paths)."""
    raw = str(p or "").strip()
    if not raw:
        return ""
    norm_raw = raw.replace("/", "\\")
    if norm_raw.startswith("\\\\") or "\x00" in raw:
        raise ValueError(f"UNC/device/NUL path is not allowed in E-Sys .properties: {raw!r}")
    if any(ch in raw for ch in ("\r", "\n")):
        raise ValueError(f"Illegal newline/NUL character in E-Sys path: {raw!r}")
    colon_start = 2 if (len(norm_raw) >= 2 and norm_raw[1] == ":" and norm_raw[0].isalpha()) else 0
    if ":" in norm_raw[colon_start:]:
        raise ValueError(f"NTFS Alternate Data Stream (':') is not allowed in E-Sys .properties: {raw!r}")
    try:
        resolved = str(Path(raw).resolve())
    except OSError as exc:
        raise ValueError(f"Cannot safely resolve path for E-Sys .properties: {raw!r}") from exc
    norm_res = resolved.replace("/", "\\")
    if norm_res.startswith("\\\\") or "\x00" in resolved:
        raise ValueError(f"Resolved UNC/device path is not allowed in E-Sys .properties: {resolved!r}")
    res_colon_start = 2 if (len(norm_res) >= 2 and norm_res[1] == ":" and norm_res[0].isalpha()) else 0
    if ":" in norm_res[res_colon_start:]:
        raise ValueError(f"Resolved NTFS Alternate Data Stream (':') is not allowed in E-Sys .properties: {resolved!r}")
    if reject_semicolon and ";" in resolved:
        raise ValueError(f"Semicolon ';' is not allowed in E-Sys list path: {resolved!r}")
    return resolved


def _prop_path(p: str | Path, *, reject_semicolon: bool = False) -> str:
    resolved = _resolve_safe_local_path(p, reject_semicolon=reject_semicolon)
    if not resolved:
        return ""
    return _prop_val(resolved.replace("\\", "/"), field_name="path")


class EsysPropertiesMixin:
    """E-Sys 23.10–26.10+ `.properties` and `istufen.txt` configuration file writers."""

    cfg: BridgeConfig

    def supports_batch_property(self, prop_name: str) -> bool:
        """Overridden by EsysClient to inspect `BatchProperties` inside `esysCore.jar` (fail-open True)."""
        return True

    def installed_esys_version(self) -> str:
        """Overridden by EsysClient to report `Implementation-Version` from `esysCore.jar`."""
        return ""

    def _require_supported_property(self, prop_name: str, *, min_version_hint: str) -> None:
        if not self.supports_batch_property(prop_name):
            ver = self.installed_esys_version()
            ver_label = f"E-Sys {ver}" if ver else f"installed E-Sys at {self.cfg.paths.esys_home}"
            raise ValueError(
                f"Batch property '{prop_name}' is not supported by {ver_label} "
                f"(absent from esysCore.jar BatchProperties; requires {min_version_hint})."
            )

    def connection_properties_lines(
        self,
        *,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        vin: str = "",
        read_vehicle_params: bool = True,
        series: str = "",
        istep_shipment: str = "",
        secure_diagnostics: bool = False,
        smart_vehicle_finder: bool | None = None,
        require_explicit_target: bool = False,
    ) -> list[str]:
        """Generates official E-Sys 23.10–26.10+ connection `.properties` lines (universal across all BMW series)."""
        lines: list[str] = []
        eff_proj, eff_vinfo = resolve_installed_esys_project(
            self.cfg.paths.psdzdata_dir,
            project=project,
            vehicle_info=vehicle_info,
        )
        if eff_proj:
            lines.append(f"PROJECT = {_prop_val(eff_proj, field_name='PROJECT')}")
        if eff_vinfo:
            lines.append(f"VEHICLEINFO = {_prop_val(eff_vinfo, field_name='VEHICLEINFO')}")
        iface = (interface or "ENET").strip().upper()
        if iface in ("DCAN", "STD:OBD", "OBD", "KDCAN", "K+DCAN"):
            raise ValueError(
                "Passive USB K+DCAN / STD:OBD is not supported by E-Sys PSdZ. "
                "Use interface='ICOM_DCAN' for ICOM D-CAN or EDIABAS/ISTA tools for E-series vehicles."
            )
        if require_explicit_target and (vin or "").strip().upper().startswith("AUTODETECT"):
            raise ValueError(
                "AUTODETECT target is forbidden when require_explicit_target=True; "
                "provide an explicit 17-character VIN or gateway IP."
            )
        if iface in ("ENET", "ETHERNET", "DOIP"):
            default_enet_port = 13400 if iface == "DOIP" else 6801
            if enet_ip and enet_ip.strip():
                lines.append("CONNECTION = gateway_url")
                lines.append(f"URL = {normalize_gateway_url(enet_ip, default_enet_port)}")
            else:
                lines.append("CONNECTION = vin")
                v = _prop_val(vin, field_name="GATEWAY_VIN").upper() if (vin or "").strip() else ""
                if not v:
                    if require_explicit_target:
                        raise ValueError(
                            "Explicit target vehicle (17-character VIN or ENET gateway IP) is required; "
                            "implicit AUTODETECT is blocked for mutating or persistent E-Sys sessions."
                        )
                    gw_vin = "AUTODETECT"
                else:
                    is_17_vin = is_valid_full_vin(v)
                    diagadr = re.fullmatch(r"([A-Z0-9]+)_DIAGADR[0-9A-F]{1,4}", v)
                    is_diagadr_vin = diagadr is not None and (diagadr[1] == "AUTODETECT" or is_valid_full_vin(diagadr[1]))
                    if require_explicit_target and (v == "AUTODETECT" or v.startswith("AUTODETECT_")):
                        raise ValueError(
                            "Explicit target vehicle (17-character VIN or ENET gateway IP) is required; "
                            "AUTODETECT is blocked for mutating or persistent E-Sys sessions."
                        )
                    if is_17_vin or v == "AUTODETECT" or is_diagadr_vin:
                        gw_vin = v
                    else:
                        raise ValueError(
                            f"Invalid GATEWAY_VIN '{vin}'. Pass a valid 17-character VIN (or leave vin empty for AUTODETECT)."
                        )
                lines.append(f"GATEWAY_VIN = {gw_vin}")
        elif iface in ("ICOM", "ICOM_ENET", "ICOM_DIRECT", "ICOM_P"):
            if require_explicit_target and not enet_ip.strip():
                raise ValueError(
                    f"Explicit ICOM IP/gateway address is required for interface='{interface}' when require_explicit_target=True."
                )
            lines.append("CONNECTION = icom_ethernet")
            url = normalize_gateway_url(enet_ip, 50160) if enet_ip.strip() else "tcp://169.254.92.38:50160"
            lines.append(f"URL = {url}")
        elif iface in ("ICOM_DCAN", "ICOM_D"):
            if require_explicit_target and not enet_ip.strip():
                raise ValueError(
                    "Explicit ICOM_DCAN gateway IP is required when require_explicit_target=True."
                )
            lines.append("CONNECTION = icom_d_can")
            url = normalize_gateway_url(enet_ip, 52410) if enet_ip.strip() else "tcp://127.0.0.1:52410"
            lines.append(f"URL = {url}")
        elif iface == "ICOM_VCPI":
            if require_explicit_target and not enet_ip.strip():
                raise ValueError(
                    "Explicit ICOM_VCPI gateway IP is required when require_explicit_target=True."
                )
            lines.append("CONNECTION = icom_vcpi")
            url = normalize_gateway_url(enet_ip, 6801) if enet_ip.strip() else "tcp://127.0.0.1:6801"
            lines.append(f"URL = {url}")
        elif iface == "ICOM_DOIP":
            if require_explicit_target and not enet_ip.strip():
                raise ValueError(
                    "Explicit ICOM_DOIP gateway IP is required when require_explicit_target=True."
                )
            lines.append("CONNECTION = icom_ethernet")
            url = normalize_gateway_url(enet_ip, 50162) if enet_ip.strip() else "tcp://169.254.92.38:50162"
            lines.append(f"URL = {url}")
        else:
            raise ValueError(f"Unsupported E-Sys interface '{interface}'. Use ENET, ICOM, ICOM_DOIP, ICOM_DCAN, or ICOM_VCPI.")

        if read_vehicle_params:
            lines.append("READ_VEHICLE_CONNECTION_PARAMETER = on")
        else:
            lines.append("READ_VEHICLE_CONNECTION_PARAMETER = off")
            if series:
                lines.append(f"VEHICLE_CONNECTION_PARAMETER_SERIES = {_prop_val(series, field_name='SERIES')}")
            if istep_shipment:
                lines.append(f"VEHICLE_CONNECTION_PARAMETER_ISTEP_SHIPMENT = {_prop_val(istep_shipment, field_name='ISTEP_SHIPMENT')}")

        if secure_diagnostics:
            lines.append("CONNECTION_WITH_AUTHENTICATION = on")
        if smart_vehicle_finder is not None:
            self._require_supported_property("SMART_VEHICLE_FINDER", min_version_hint="E-Sys 26.10+")
            lines.append(f"SMART_VEHICLE_FINDER = {'on' if smart_vehicle_finder else 'off'}")
        return lines

    def _connection_or_project_lines(
        self,
        *,
        include_connection: bool,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        vin: str = "",
        smart_vehicle_finder: bool | None = None,
        require_explicit_target: bool = False,
    ) -> list[str]:
        """Single Source of Truth for E-Sys .properties connection / PROJECT+VEHICLEINFO header lines."""
        if include_connection:
            return self.connection_properties_lines(
                project=project,
                vehicle_info=vehicle_info,
                interface=interface,
                enet_ip=enet_ip,
                vin=vin,
                smart_vehicle_finder=smart_vehicle_finder,
                require_explicit_target=require_explicit_target,
            )
        # E-Sys 23.10–26.10+ still requires PROJECT & VEHICLEINFO even in server/offline mode (C367 if omitted).
        lines: list[str] = []
        eff_proj, eff_vinfo = resolve_installed_esys_project(
            self.cfg.paths.psdzdata_dir, project=project, vehicle_info=vehicle_info
        )
        if eff_proj:
            lines.append(f"PROJECT = {_prop_val(eff_proj, field_name='PROJECT')}")
        if eff_vinfo:
            lines.append(f"VEHICLEINFO = {_prop_val(eff_vinfo, field_name='VEHICLEINFO')}")
        return lines

    def _write_properties_file(self, lines: list[str], *, prefix: str, out_path: Path | None = None) -> Path:
        target = out_path or (self.cfg.paths.exports_dir / f"{prefix}_{_unique_tag()}.properties")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("\n".join(lines) + "\n", encoding="ascii")
        return target

    def write_connection_config(self, *, out_path: Path | None = None, **kwargs: Any) -> Path:
        return self._write_properties_file(self.connection_properties_lines(**kwargs), prefix="esys_conn", out_path=out_path)

    def write_tal_calculation_config(
        self,
        *,
        svt_ist_path: str | Path,
        svt_soll_path: str | Path,
        generated_tal_path: str | Path,
        tal_filter_path: str | Path | None = None,
        tal_type: str = "normal",
        idr_backup_path: str | Path | None = None,
        enforce_uds_flash: bool = False,
        separate_reset_from_coding: bool = False,
        apply_approved_bip_ref: bool = False,
        include_connection: bool = True,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        vin: str = "",
        smart_vehicle_finder: bool | None = None,
        out_path: Path | None = None,
        require_explicit_target: bool = False,
    ) -> Path:
        lines = self._connection_or_project_lines(
            include_connection=include_connection,
            project=project,
            vehicle_info=vehicle_info,
            interface=interface,
            enet_ip=enet_ip,
            vin=vin,
            smart_vehicle_finder=smart_vehicle_finder,
            require_explicit_target=require_explicit_target,
        )
        canonical_tal_types = {"normal": "normal", "idrbackup": "idrBackup", "idrrestore": "idrRestore"}
        tt_raw = _prop_val(tal_type, field_name="TAL_TYPE")
        tt_clean = canonical_tal_types.get(tt_raw.lower())
        if not tt_clean:
            raise ValueError(f"Invalid TAL_TYPE '{tal_type}'. Allowed: normal, idrBackup, idrRestore")
        if tt_clean == "idrRestore" and not str(idr_backup_path or "").strip():
            raise ValueError("TAL_TYPE='idrRestore' requires non-empty idr_backup_path")
        if not str(svt_ist_path or "").strip() or not str(svt_soll_path or "").strip() or not str(generated_tal_path or "").strip():
            raise ValueError("write_tal_calculation_config requires non-empty svt_ist_path, svt_soll_path, and generated_tal_path")
        if enforce_uds_flash:
            self._require_supported_property("ENFORCE_UDS_FLASH", min_version_hint="E-Sys 25.10+")
        if separate_reset_from_coding:
            self._require_supported_property("SEPARATE_RESET_FROM_CODING", min_version_hint="E-Sys 25.10+")
        lines += [
            f"SVT_IST = {_prop_path(svt_ist_path)}",
            f"SVT_SOLL = {_prop_path(svt_soll_path)}",
            f"GENERATED_TAL = {_prop_path(generated_tal_path)}",
            f"TAL_TYPE = {tt_clean}",
        ]
        if enforce_uds_flash or self.supports_batch_property("ENFORCE_UDS_FLASH"):
            lines.append(f"ENFORCE_UDS_FLASH = {'on' if enforce_uds_flash else 'off'}")
        if separate_reset_from_coding or self.supports_batch_property("SEPARATE_RESET_FROM_CODING"):
            lines.append(f"SEPARATE_RESET_FROM_CODING = {'on' if separate_reset_from_coding else 'off'}")
        if tal_filter_path:
            lines.append(f"TAL_FILTER = {_prop_path(tal_filter_path)}")
        if idr_backup_path:
            lines.append(f"IDR_BACKUP_PATH = {_prop_path(idr_backup_path)}")
        if apply_approved_bip_ref:
            self._require_supported_property("APPLY_APPROVED_BIP_REF", min_version_hint="E-Sys 26.10+")
            lines.append("APPLY_APPROVED_BIP_REF = on")
        return self._write_properties_file(lines, prefix="esys_talcalc", out_path=out_path)

    def write_swt_action_config(
        self,
        *,
        swt_action: str,
        vin: str = "",
        diag_address: str = "",
        base_variant: str = "",
        application_number: str = "",
        upgrade_index: str = "0001",
        fsc_path: str | Path = "",
        fa_path: str | Path = "",
        include_connection: bool = True,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        out_path: Path | None = None,
        require_explicit_target: bool = False,
    ) -> Path:
        valid = {"write_vin", "store", "update", "upgrade", "deactivate"}
        act = swt_action.strip().lower()
        if act not in valid:
            raise ValueError(f"Invalid SWT_ACTION '{swt_action}'. Expected one of {sorted(valid)}")

        if act == "write_vin":
            missing = [
                n for n, v in (("vin", vin), ("diag_address", diag_address), ("base_variant", base_variant))
                if not str(v).strip()
            ]
            if missing:
                raise ValueError(f"SWT_ACTION=write_vin requires: {', '.join(missing)}")
        else:
            missing = [
                n for n, v in (
                    ("base_variant", base_variant),
                    ("diag_address", diag_address),
                    ("application_number", application_number),
                    ("upgrade_index", upgrade_index),
                )
                if not str(v).strip()
            ]
            if missing:
                raise ValueError(f"SWT_ACTION={act} requires: {', '.join(missing)}")
            if act in ("store", "upgrade") and not str(fsc_path).strip():
                raise ValueError(f"SWT_ACTION={act} requires fsc_path")

        def _hex0x(val: str, fname: str) -> str:
            v = _prop_val(val, field_name=fname)
            if not _HEX_RE.fullmatch(v):
                raise ValueError(f"Invalid hex value for {fname}: {val!r}")
            return "0x" + v.lower().removeprefix("0x").upper()

        lines = self._connection_or_project_lines(
            include_connection=include_connection,
            project=project,
            vehicle_info=vehicle_info,
            interface=interface,
            enet_ip=enet_ip,
            vin=vin,
            require_explicit_target=require_explicit_target,
        )

        def _strict_vin17(raw_v: str) -> str:
            vc = _prop_val(raw_v, field_name="VIN").upper()
            if not is_valid_full_vin(vc):
                raise ValueError(f"Invalid 17-character ISO 3779 VIN '{raw_v}' for SWT action '{act}'.")
            return vc

        if act == "write_vin":
            lines.append(f"VIN = {_strict_vin17(vin)}")
        elif str(fa_path).strip():
            lines.append(f"FA = {_prop_path(fa_path)}")
        elif vin.strip():
            lines.append(f"VIN = {_strict_vin17(vin)}")
        else:
            raise ValueError(
                f"SWT_ACTION={act} requires either fa_path or vin (E-Sys 23.10–26.10+ FaVinReader throws C183 when both FA and VIN are omitted)."
            )

        lines.append(f"SWT_ACTION = {act}")
        if diag_address.strip():
            lines.append(f"DIAG_ADDRESS = {_hex0x(diag_address, 'DIAG_ADDRESS')}")
        if base_variant.strip():
            bv = _prop_val(base_variant, field_name="BASE_VARIANT")
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", bv):
                raise ValueError(f"Invalid BASE_VARIANT '{base_variant}'")
            lines.append(f"BASE_VARIANT = {bv}")
        if act != "write_vin":
            lines.append(f"APPLICATION_NUMBER = {_hex0x(application_number, 'APPLICATION_NUMBER')}")
            lines.append(f"UPGRADE_INDEX = {_hex0x(upgrade_index, 'UPGRADE_INDEX')}")
        if str(fsc_path).strip():
            lines.append(f"FSC = {_prop_path(fsc_path)}")

        return self._write_properties_file(lines, prefix=f"esys_swt_{act}", out_path=out_path)

    def write_fwl2ncd_config(
        self,
        *,
        fa_path: str | Path,
        ncd_dir: str | Path,
        fwl_files: Sequence[str | Path],
        out_path: Path | None = None,
    ) -> Path:
        if not str(fa_path or "").strip():
            raise ValueError("write_fwl2ncd_config requires non-empty fa_path")
        if not str(ncd_dir or "").strip():
            raise ValueError("write_fwl2ncd_config requires non-empty ncd_dir")
        valid_fwls = [f for f in (fwl_files or []) if str(f or "").strip()]
        if not valid_fwls:
            raise ValueError("write_fwl2ncd_config requires at least one non-empty FWL file path")
        lines = [
            f"FA = {_prop_path(fa_path)}",
            f"NCD_DIR = {_prop_path(ncd_dir)}",
            "FWL_LIST = " + ";".join(_prop_path(f, reject_semicolon=True) for f in valid_fwls) + ";",
        ]
        return self._write_properties_file(lines, prefix="esys_fwl2ncd", out_path=out_path)

    def write_istufen_file(
        self,
        *,
        istep_shipment: str,
        istep_last: str,
        istep_current: str,
        out_path: Path | None = None,
    ) -> Path:
        istep_re = re.compile(r"^[A-Z0-9]{4}-\d{2}-\d{2}-\d{3}$")
        vals: list[str] = []
        for fname, raw_v in (
            ("istep_shipment", istep_shipment),
            ("istep_last", istep_last),
            ("istep_current", istep_current),
        ):
            v_clean = _prop_val(raw_v, field_name=fname).strip().upper()
            if not istep_re.fullmatch(v_clean):
                raise ValueError(f"Invalid {fname} '{raw_v}' (expected BMW I-Step format e.g. 'F056-24-07-530').")
            vals.append(v_clean)
        target = out_path or (self.cfg.paths.exports_dir / f"istufen_{_unique_tag()}.txt")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("\n".join(vals) + "\n", encoding="utf-8")
        return target

    def write_tal_execution_config(
        self,
        *,
        tal_path: str | Path,
        fa_path: str | Path = "",
        svt_path: str | Path = "",
        vin: str = "",
        tal_filter_path: str | Path | None = None,
        idr_backup_path: str | Path | None = None,
        coding_type: str = "fa",
        ncd_list: list[str] | None = None,
        path_ncd: str | Path | None = None,
        use_local_ncd: bool = True,
        parallel_programming: bool = False,
        check_programming_counter: bool = True,
        separate_reset_from_coding: bool = False,
        filter_preprocessing_only: bool = False,
        enable_expected_sgbmid_check_smac: bool | None = None,
        include_connection: bool = True,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        smart_vehicle_finder: bool | None = None,
        out_path: Path | None = None,
        require_explicit_target: bool = False,
    ) -> Path:
        ct_clean = _prop_val(coding_type, field_name="CODING_TYPE").lower()
        if ct_clean not in {"fa", "shipment", "ncd"}:
            raise ValueError(f"Invalid CODING_TYPE '{coding_type}'. Allowed: 'fa', 'shipment', 'ncd'")
        if ct_clean == "ncd" and not [str(n).strip() for n in (ncd_list or []) if str(n).strip()]:
            raise ValueError(
                "CODING_TYPE='ncd' requires a non-empty ncd_list (E-Sys 23.10–26.10+ throws EsysAppException C547 without NCD_LIST)."
            )

        lines = self._connection_or_project_lines(
            include_connection=include_connection,
            project=project,
            vehicle_info=vehicle_info,
            interface=interface,
            enet_ip=enet_ip,
            vin=vin,
            smart_vehicle_finder=smart_vehicle_finder,
            require_explicit_target=require_explicit_target,
        )
        if not str(tal_path or "").strip():
            raise ValueError("tal_path is required for -talexecution.")
        lines.append(f"TAL = {_prop_path(tal_path)}")
        if not str(fa_path).strip():
            raise ValueError(
                "fa_path is required for -talexecution (E-Sys 23.10–26.10+ TalExecutionBatchLogic unconditionally reads FA via FaReader and throws C367 if FA is omitted)."
            )
        lines.append(f"FA = {_prop_path(fa_path)}")

        if str(svt_path).strip():
            lines.append(f"SVT = {_prop_path(svt_path)}")
        if tal_filter_path:
            lines.append(f"TAL_FILTER = {_prop_path(tal_filter_path)}")
        if idr_backup_path:
            lines.append(f"IDR_BACKUP_PATH = {_prop_path(idr_backup_path)}")

        if separate_reset_from_coding:
            self._require_supported_property("SEPARATE_RESET_FROM_CODING", min_version_hint="E-Sys 25.10+")
        lines += [
            f"CODING_TYPE = {ct_clean}",
            f"USE_LOCAL_NCD = {'on' if use_local_ncd else 'off'}",
            f"PARALLEL_PROGRAMMING = {'on' if parallel_programming else 'off'}",
            f"CHECK_PROGRAMMING_COUNTER = {'on' if check_programming_counter else 'off'}",
        ]
        if separate_reset_from_coding or self.supports_batch_property("SEPARATE_RESET_FROM_CODING"):
            lines.append(f"SEPARATE_RESET_FROM_CODING = {'on' if separate_reset_from_coding else 'off'}")
        lines.append("EVENT = all")
        if filter_preprocessing_only:
            self._require_supported_property("FILTER_PREPROCESSING_ONLY", min_version_hint="E-Sys 26.10+")
            lines.append("FILTER_PREPROCESSING_ONLY = on")
        if enable_expected_sgbmid_check_smac is not None:
            self._require_supported_property("ENABLE_EXPECTED_SGBMID_CHECK_SMAC", min_version_hint="E-Sys 26.10+")
            lines.append(
                f"ENABLE_EXPECTED_SGBMID_CHECK_SMAC = {'on' if enable_expected_sgbmid_check_smac else 'off'}"
            )
        if ncd_list:
            clean_ncds = [str(n).strip() for n in ncd_list if str(n or "").strip()]
            if clean_ncds:
                base_ncd_dir = (
                    Path(_resolve_safe_local_path(path_ncd, reject_semicolon=True))
                    if path_ncd
                    else None
                )

                def _ncd_item_prop(item: str) -> str:
                    if ";" in item:
                        raise ValueError(f"Semicolon not allowed in NCD_LIST entry: {item!r}")
                    p_it = Path(item)
                    if not p_it.is_absolute():
                        if base_ncd_dir is not None:
                            joined = base_ncd_dir / p_it
                            resolved_joined = Path(_resolve_safe_local_path(joined, reject_semicolon=True))
                            try:
                                resolved_joined.relative_to(base_ncd_dir)
                            except ValueError as exc:
                                raise ValueError(
                                    f"Relative NCD_LIST entry {item!r} escapes PATH_NCD '{base_ncd_dir}'."
                                ) from exc
                            cwd_p = Path.cwd() / p_it
                            if cwd_p.is_file() and resolved_joined.is_file():
                                resolved_cwd = cwd_p.resolve()
                                if resolved_cwd != resolved_joined:
                                    try:
                                        if resolved_cwd.read_bytes() != resolved_joined.read_bytes():
                                            raise ValueError(
                                                f"Ambiguous relative NCD_LIST entry {item!r} exists in both CWD "
                                                f"('{resolved_cwd}') and PATH_NCD ('{resolved_joined}') with different contents; "
                                                "pass an explicit absolute path."
                                            )
                                    except OSError as exc:
                                        raise ValueError(
                                            f"Cannot compare colliding relative NCD_LIST entry {item!r}: {exc}"
                                        ) from exc
                            if resolved_joined.is_file() or p_it.parent == Path("."):
                                return _prop_path(str(resolved_joined), reject_semicolon=True)
                        if p_it.parent == Path("."):
                            if ":" in item:
                                raise ValueError(f"NTFS Alternate Data Stream (':') is not allowed in NCD_LIST entry: {item!r}")
                            return _prop_val(item, field_name="NCD_LIST")
                    return _prop_path(item, reject_semicolon=True)

                from .constants import ESYS_NCD_FILENAME_RE as _NCD_CANON_RE

                dedup_props: list[str] = []
                seen_prop_paths: set[str] = set()
                seen_btld_cafd: dict[tuple[str, str], tuple[str, bytes | None]] = {}
                for raw_n in clean_ncds:
                    prop_s = _ncd_item_prop(raw_n)
                    key_p = prop_s.lower()
                    if key_p in seen_prop_paths:
                        continue
                    p_raw = Path(raw_n)
                    m_bc = _NCD_CANON_RE.match(p_raw.name)
                    if m_bc and m_bc.group(1) != "00000000":
                        bc_key = (m_bc.group(1).lower(), m_bc.group(2).lower())
                        cur_b: bytes | None = None
                        if p_raw.is_file():
                            try:
                                cur_b = p_raw.read_bytes()
                            except OSError:
                                cur_b = None
                        if bc_key in seen_btld_cafd:
                            prev_n, prev_b = seen_btld_cafd[bc_key]
                            if prev_b is None or cur_b is None or prev_b != cur_b:
                                raise ValueError(
                                    f"ERR_NCD_TARGET_COLLISION: NCD_LIST contains conflicting files for "
                                    f"BTLD {bc_key[0].upper()} / CAFD {bc_key[1].upper()}: '{prev_n}' vs '{p_raw.name}'."
                                )
                            continue
                        seen_btld_cafd[bc_key] = (p_raw.name, cur_b)
                    seen_prop_paths.add(key_p)
                    dedup_props.append(prop_s)
                lines.append("NCD_LIST = " + ";".join(dedup_props))
        if path_ncd:
            lines.append(f"PATH_NCD = {_prop_path(path_ncd)}")

        return self._write_properties_file(lines, prefix="esys_talexec", out_path=out_path)
