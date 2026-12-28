"""Pure stateless helpers for E-Sys security, advanced batch, and secure diagnostics MCP tools."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..clients.esys_client import ALLOWED_BATCH_COMMANDS, SERVER_BATCH_COMMANDS
from ..mcp_helpers import unique_tag
from ..orchestrator import _assert_no_symlink_or_junction
from ..safety import normalize_ecu_hex
from .esys_properties import (
    _resolve_existing_path_candidates,
    _validate_batch_output_args,
)

_DISALLOWED_SECONDARY_CMDS = (
    (ALLOWED_BATCH_COMMANDS - {"-help", "-?"})
    | SERVER_BATCH_COMMANDS
    | {"-server", "-talexecution", "-swtaction", "-writevcmmaster", "-writevcmbackup"}
)

_LIVE_STATUS_SECTIONS: list[str] = [
    "secoc", "ipsec", "macsec", "acl", "features", "token_import",
    "ecu_uid", "cert_ca", "cert_crl", "ecu_mode", "sfa", "ncd_qual",
]
_VALID_LIVE_STATUS_SECTIONS: set[str] = set(_LIVE_STATUS_SECTIONS) | {"all"}

_SEC_BATCH_RO_MAP: dict[str, str] = {
    "read_secoc_state": "-readSecOCState",
    "read_secoc_details": "-readSecOCDetails",
    "get_secoc_counter": "-getSecOCCounter",
    "get_secoc_master_counter": "-getSecOCMasterCounter",
    "read_ipsec_status": "-readIPsecStatus",
    "read_ipsec_bitmask": "-readIpsecBitmask",
    "check_cert": "-checkCERT",
    "check_persistent_cert": "-checkPersistentCert",
    "read_cert": "-readCERT",
    "read_lcs": "-readLcs",
    "read_acl": "-readAcl",
    "read_basic_security_features": "-readBasicSecurityFeatures",
    "discover_all_feature_status": "-discoverAllFeatureStatus",
    "verify_secure_tokens": "-verifySecureTokens",
    "verify_secure_tokens_vehicle": "-verifySecureTokensVehicle",
    "read_token_import_status": "-readSecureTokenImportStatus",
    "print_public_key": "-printPublicKey",
    "print_client_cert_expiry": "-printClientCertificateExpirationDate",
    "get_tls_certificates": "-getTLSCertificates",
    "is_token_for_secure_flash_required": "-isTokenForSecureFlashRequired",
    "read_ecus_crl": "-readEcusCertificateCRL",
    "read_ecus_ca": "-readEcusCA",
    "read_ecu_uids": "-readEcuUIDs",
    "read_macsec_status": "-readMACsecStatus",
    "read_ecu_mode": "-readEcuMode",
}

_SEC_LIFECYCLE_MAP: dict[str, str] = {
    "set_secoc_counter": "-setSecOCCounter",
    "set_secoc_master_counter": "-setSecOCMasterCounter",
    "activate_secoc": "-activateSecOC",
    "deactivate_secoc": "-deactivateSecOC",
    "write_ipsec_bitmask": "-writeIpsecBitmask",
    "generate_write_ipsec_bitmask": "-generateWriteIpsecBitmask",
    "activate_ipsec": "-activateIPsec",
    "deactivate_ipsec": "-deactivateIPsec",
    "lock_ipsec": "-lockIPsec",
    "activate_macsec": "-activateMACsec",
    "deactivate_macsec": "-deactivateMACsec",
    "lock_macsec": "-lockMACsec",
    "cert_execution": "-certexecution",
    "write_bindings": "-writeBindings",
    "generate_csr": "-generateCSR",
    "write_csr_to_file": "-writeCsrToFile",
    "delete_cert": "-deleteCert",
    "delete_cert_keys": "-deleteCertKeys",
    "delete_cert_timestamps": "-deleteCertTimestamps",
    "write_ecu_crl": "-writeEcuCertificateCRL",
    "delete_ecus_crl": "-deleteEcusCertificateCRL",
    "import_client_cert": "-importClientCertificate",
    "import_service29_cert": "-importService29Cert",
    "import_swl_sec_cert": "-importSwlSecCertificate",
    "write_secure_tokens": "-writeSecureTokens",
    "write_obd_firewall_token": "-writeSecureTokenToOBDFirewall",
    "delete_secure_token": "-deleteSecureToken",
    "clear_secure_token": "-clearSecureToken",
    "reset_ecu": "-resetEcu",
    "switch_ecu_mode_field": "-switchEcuModeField",
    "switch_ecu_mode": "-switchEcuMode",
    "set_lcs": "-setLcs",
    "write_lcs_token": "-writeLcsToken",
    "activate_acl": "-activateAcl",
    "deactivate_acl": "-deactivateAcl",
    "auth_sfa": "-authenticationSfa",
    "remove_auth_sfa": "-removeAuthenticationSfa",
    "auth_coding": "-authenticationCoding",
}


def _resolve_safe_input_path(
    raw: str,
    *,
    label: str,
    esys_cwd: Path,
    esys_home: Path,
    allow_dir: bool = False,
) -> tuple[Path | None, tuple[str, str] | None]:
    """Validates raw input path syntax/reparse points BEFORE filesystem probes and resolves relative paths."""
    val = str(raw or "").strip()
    if not val or val.startswith("-"):
        return None, ("ERR_INVALID_INPUT", f"Invalid {label}: {val!r}")
    try:
        _assert_no_symlink_or_junction(Path(val), label)
    except OSError as exc:
        return None, ("ERR_INVALID_INPUT", str(exc))
    cand = _resolve_existing_path_candidates(val, esys_cwd, esys_home)
    if cand is None:
        return None, ("ERR_FILE_NOT_FOUND", f"{label} not found: {val}")
    try:
        _assert_no_symlink_or_junction(cand, label)
        resolved = cand.resolve()
        _assert_no_symlink_or_junction(resolved, label)
    except OSError as exc:
        return None, ("ERR_INVALID_INPUT", str(exc))
    if not (resolved.is_file() or (allow_dir and resolved.is_dir())):
        return None, ("ERR_FILE_NOT_FOUND", f"{label} not found: {val}")
    return resolved, None


def _extract_flag_vals(extras: list[str], flag: str, ctx_label: str) -> tuple[list[str], tuple[str, str] | None]:
    """Extracts values for a repeated CLI flag, rejecting missing or leading-'-' values."""
    vals: list[str] = []
    i = 0
    while i < len(extras):
        if str(extras[i] or "").strip().lower() == flag:
            if i + 1 >= len(extras):
                return [], ("ERR_INVALID_INPUT", f"Missing value after '{flag}' for {ctx_label}.")
            val = str(extras[i + 1] or "").strip()
            if not val or val.startswith("-"):
                return [], ("ERR_INVALID_INPUT", f"Invalid value after '{flag}' for {ctx_label}: {val!r}.")
            vals.append(val)
            i += 2
            continue
        i += 1
    return vals, None


def _validate_2610_security_lifecycle_args(
    cmd_lower: str,
    extras: list[str],
    *,
    esys_cwd: Path,
    esys_home: Path,
) -> tuple[str, str] | None:
    """Validates mandatory flags and existing input files for E-Sys 26.10 security_lifecycle commands."""
    if cmd_lower == "-writeecucertificatecrl":
        diag_vals, err = _extract_flag_vals(extras, "-diagaddress", "-writeEcuCertificateCRL")
        if err:
            return err
        crl_vals, err = _extract_flag_vals(extras, "-crl", "-writeEcuCertificateCRL")
        if err:
            return err
        if len(diag_vals) != 1:
            return ("ERR_INVALID_INPUT", "-writeEcuCertificateCRL requires exactly one '-diagaddress <hex>' argument.")
        sub_toks = [t for t in re.split(r"[,;=:\s]+", diag_vals[0]) if t]
        if len(sub_toks) != 1 or not normalize_ecu_hex(sub_toks[0]):
            return (
                "ERR_INVALID_INPUT",
                f"-writeEcuCertificateCRL '-diagaddress' must be a single valid 1-byte ECU hex address (0x00..0xFF); got {diag_vals[0]!r}.",
            )
        if len(crl_vals) != 1:
            return ("ERR_INVALID_INPUT", "-writeEcuCertificateCRL requires exactly one '-crl <file>' argument.")
        _, crl_err = _resolve_safe_input_path(crl_vals[0], label="CRL file for '-crl'", esys_cwd=esys_cwd, esys_home=esys_home)
        return crl_err

    if cmd_lower == "-writesecuretokentoobdfirewall":
        if any(str(a or "").strip().lower() == "-tokenset" for a in extras):
            return ("ERR_INVALID_INPUT", "-writeSecureTokenToOBDFirewall uses '-token <file>' (not '-tokenset').")
        tok_vals, err = _extract_flag_vals(extras, "-token", "-writeSecureTokenToOBDFirewall")
        if err:
            return err
        if len(tok_vals) != 1:
            return ("ERR_INVALID_INPUT", "-writeSecureTokenToOBDFirewall requires exactly one '-token <file>' argument.")
        _, tok_err = _resolve_safe_input_path(tok_vals[0], label="Token file for '-token'", esys_cwd=esys_cwd, esys_home=esys_home)
        return tok_err

    return None


def _validate_opt_paths(paths: list[tuple[str, str]], *, exports_dir: Path | None = None) -> str | None:
    """Validates non-empty path params with _assert_no_symlink_or_junction BEFORE any filesystem/target probe."""
    for raw, label in paths:
        if not raw:
            continue
        s = str(raw)
        if not s.strip():
            return f"Invalid {label}: must not be whitespace-only"
        try:
            p = Path(s)
            _assert_no_symlink_or_junction(p, label)
            if exports_dir is not None and not p.is_absolute():
                _assert_no_symlink_or_junction(exports_dir / p, label)
        except OSError as exc:
            return str(exc)
    return None


def _validate_extra_arg_tokens(extras: list[str]) -> str | None:
    """Rejects NUL/control chars, UNC / mixed-slash UNC, and NTFS ADS tokens in extra_args before any filesystem probe."""
    for tok in extras:
        s = str(tok or "")
        if "\0" in s or "\r" in s or "\n" in s:
            return f"Invalid control/NUL character in extra_args token: {tok!r}"
        st = s.strip()
        if not st or st.startswith("-"):
            continue
        norm = st.replace("/", "\\")
        if norm.startswith("\\\\"):
            return f"Refusing UNC/device path in extra_args: {tok!r}"
        colon_tail = (
            norm[2:] if (len(norm) >= 3 and norm[0].isalpha() and norm[1] == ":" and norm[2] == "\\") else norm
        )
        if ":" in colon_tail:
            return f"Refusing NTFS ADS/colon path in extra_args: {tok!r}"
    return None


def _check_raw_out_arg(extras: list[str], out_idx: int, exports_dir: Path, label: str) -> str | None:
    """Runs _assert_no_symlink_or_junction on raw '-out' (and exports_dir / raw when relative) BEFORE path resolution."""
    if out_idx + 1 >= len(extras):
        return f"Missing output path after '-out' for {label}"
    raw_out = str(extras[out_idx + 1] or "").strip()
    if not raw_out or raw_out.startswith("-"):
        return f"Missing or invalid output path after '-out' for {label}: {raw_out!r}"
    try:
        raw_p = Path(raw_out)
        _assert_no_symlink_or_junction(raw_p, f"{label} '-out' path")
        if not raw_p.is_absolute():
            _assert_no_symlink_or_junction(exports_dir / raw_p, f"{label} '-out' path")
    except OSError as exc:
        return str(exc)
    return None


def _infer_batch_target_ecus(cmd_lower: str, extras: list[str], protected_dmes: list[str]) -> list[str]:
    """Infers scoped ECU targets from -diagaddress; fails closed to protected_dmes for vehicle-wide/unparseable args."""
    has_svt = any(str(a or "").strip().lower() == "-svt" for a in extras)
    explicit: list[str] = []
    unparseable = False
    i = 0
    while i < len(extras):
        if str(extras[i] or "").strip().lower() == "-diagaddress":
            if i + 1 >= len(extras):
                unparseable = True
                i += 1
                continue
            sub_toks = [t for t in re.split(r"[,;=:\s]+", str(extras[i + 1] or "").strip()) if t]
            if not sub_toks:
                unparseable = True
            for sub_tok in sub_toks:
                nt = normalize_ecu_hex(sub_tok)
                if not nt:
                    unparseable = True
                elif nt not in explicit:
                    explicit.append(nt)
            i += 2
        else:
            i += 1
    single_scoped = (
        (cmd_lower in {"-deletesecuretoken", "-clearsecuretoken"} and not has_svt)
        or (cmd_lower == "-writeecucertificatecrl" and len(explicit) == 1)
    )
    targets = list(explicit) if (explicit and not unparseable and single_scoped) else list(protected_dmes)
    for raw_tok in (str(a) for a in extras):
        for sub_tok in re.split(r"[,;=:\s]+", raw_tok):
            nt = normalize_ecu_hex(sub_tok)
            if nt in protected_dmes and nt not in targets:
                targets.append(nt)
    return targets


def _validate_server_abort_session_binding(
    *,
    srv_open: bool,
    sess_vin: str,
    sess_ip: str,
    req_vin: str,
    req_ip: str,
) -> tuple[str, str, dict[str, Any]] | None:
    """Validates tracked E-Sys Batch Server session binding before emergency TAL abort."""
    if not srv_open or (not sess_vin and not sess_ip):
        return (
            "ERR_SAFETY_BLOCKED",
            "No active E-Sys Batch Server session is tracked by arbiter; refusing to send global -aborttalexecution against an untracked/external session.",
            {"blocked_by_safety": True},
        )
    if sess_vin and req_vin and sess_vin != req_vin:
        return (
            "ERR_VIN_MISMATCH",
            f"Active E-Sys Batch Server session is bound to VIN '{sess_vin}', cannot abort TAL for VIN '{req_vin}'.",
            {"blocked_by_safety": True, "session_vin": sess_vin, "requested_vin": req_vin},
        )
    if sess_ip and req_ip and sess_ip.lower() != req_ip.lower():
        return (
            "ERR_TARGET_MISMATCH",
            f"Active E-Sys Batch Server session is bound to IP '{sess_ip}', cannot abort TAL for IP '{req_ip}'.",
            {"blocked_by_safety": True, "session_ip": sess_ip, "requested_ip": req_ip},
        )
    if not sess_vin and req_vin:
        if not sess_ip or not req_ip or req_ip.lower() != sess_ip.lower():
            return (
                "ERR_TARGET_MISMATCH",
                f"Active E-Sys Batch Server session is IP-only (IP='{sess_ip}', VIN unbound); pass exact matching enet_ip='{sess_ip}' without an unrelated VIN/IP to abort.",
                {"blocked_by_safety": True, "session_ip": sess_ip, "requested_vin": req_vin, "requested_ip": req_ip},
            )
    return None


def _validate_compare_cvn_inputs(
    *,
    svt_mode: str,
    svt_xml_path: str,
    fa_xml_path: str,
    ecu_list: list[str] | None,
) -> tuple[str, list[str], tuple[str, str, dict[str, Any] | None] | None]:
    """Validates compare_cvn mode, XML inputs, and ECU base variant names."""
    sm_clean = svt_mode.strip().lower().lstrip("-")
    if sm_clean not in ("svtecu", "svtvcmist", "svtvcmsoll", "svt"):
        return (
            "",
            [],
            (
                "ERR_SAFETY_BLOCKED",
                f"Invalid svt_mode '{svt_mode}' for compare_cvn. Allowed: 'svtecu', 'svtvcmist', 'svtvcmsoll', 'svt'.",
                {"blocked_by_safety": True},
            ),
        )
    if sm_clean == "svt":
        if not svt_xml_path:
            return "", [], ("ERR_INVALID_INPUT", "svt_xml_path required when svt_mode='svt'", None)
        if str(svt_xml_path).strip().startswith("-"):
            return "", [], ("ERR_INVALID_INPUT", f"Invalid svt_xml_path (leading '-' rejected): {svt_xml_path!r}", None)
        if not Path(svt_xml_path).is_file():
            return "", [], ("ERR_FILE_NOT_FOUND", f"svt_xml_path not found: {svt_xml_path}", None)
    if fa_xml_path:
        if str(fa_xml_path).strip().startswith("-"):
            return "", [], ("ERR_INVALID_INPUT", f"Invalid fa_xml_path (leading '-' rejected): {fa_xml_path!r}", None)
        if not Path(fa_xml_path).is_file():
            return "", [], ("ERR_FILE_NOT_FOUND", f"fa_xml_path not found: {fa_xml_path}", None)
    norm_cvn_ecus: list[str] = []
    if ecu_list:
        for raw_e in ecu_list:
            tok = str(raw_e or "").strip()
            # E-Sys 25.10 ObdCvnLogic.filterEcus() matches -sg entries against ECU BaseVariant names (e.g. ZGW, DME, BDC_BODY), NOT hex addresses!
            if not tok or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,31}", tok):
                return (
                    "",
                    [],
                    (
                        "ERR_INVALID_INPUT",
                        f"Invalid ECU base variant name in ecu_list: {raw_e!r}. E-Sys -comparecvn -sg expects BMW ECU base variant names (e.g. 'ZGW', 'DME', 'DDE', 'BDC_BODY'), not hex diagnostic addresses.",
                        None,
                    ),
                )
            norm_cvn_ecus.append(tok.upper())
    return sm_clean, norm_cvn_ecus, None


def _prepare_list_pdx_swe_args(
    extras: list[str],
    extra_flags_lower: list[str],
    *,
    esys_home: Path,
) -> tuple[list[str] | None, tuple[str, str, dict[str, Any] | None] | None]:
    """Validates and resolves input paths for offline -listPdxSweVersions."""
    if "-connection" in extra_flags_lower:
        return None, ("ERR_SAFETY_BLOCKED", "'-connection' is not allowed in offline list_pdx_swe_versions.", {"blocked_by_safety": True})
    if any(f not in {"-processclass", "-whitelist", "-blacklist"} for f in extra_flags_lower):
        return None, (
            "ERR_SAFETY_BLOCKED",
            "Only '-processClass', '-whitelist', and '-blacklist' flags are allowed for list_pdx_swe_versions.",
            {"blocked_by_safety": True},
        )
    if not extras or not str(extras[0] or "").strip() or str(extras[0]).strip().startswith("-"):
        return None, ("ERR_INVALID_INPUT", "list_pdx_swe_versions requires a PDX file path as the first entry in extra_args.", None)
    esys_cwd_pdx = esys_home / "lib" / "environment"
    out_extras = list(extras)
    pdx_in_swe, pdx_err = _resolve_safe_input_path(str(out_extras[0]), label="PDX file", esys_cwd=esys_cwd_pdx, esys_home=esys_home)
    if pdx_err or pdx_in_swe is None:
        code, msg = pdx_err or ("ERR_FILE_NOT_FOUND", f"PDX file not found: {out_extras[0]}")
        return None, (code, msg, None)
    out_extras[0] = str(pdx_in_swe)
    idx_p = 1
    while idx_p < len(out_extras):
        fl_p = str(out_extras[idx_p] or "").strip().lower()
        if fl_p in ("-processclass", "-whitelist", "-blacklist"):
            if idx_p + 1 >= len(out_extras) or not str(out_extras[idx_p + 1] or "").strip() or str(out_extras[idx_p + 1]).strip().startswith("-"):
                return None, ("ERR_INVALID_INPUT", f"Missing value after '{out_extras[idx_p]}' for list_pdx_swe_versions.", None)
            if fl_p in ("-whitelist", "-blacklist"):
                lst_p, lst_err = _resolve_safe_input_path(
                    str(out_extras[idx_p + 1]), label=f"File for '{out_extras[idx_p]}'", esys_cwd=esys_cwd_pdx, esys_home=esys_home
                )
                if lst_err or lst_p is None:
                    code, msg = lst_err or ("ERR_FILE_NOT_FOUND", f"File not found for '{out_extras[idx_p]}': {out_extras[idx_p + 1]}")
                    return None, (code, msg, None)
                out_extras[idx_p + 1] = str(lst_p)
            idx_p += 2
            continue
        idx_p += 1
    return ["-listPdxSweVersions"] + out_extras, None


def _prepare_ncd_to_fwl_args(
    extras: list[str],
    extra_flags_lower: list[str],
    *,
    esys_home: Path,
    exports_dir: Path,
    dry_run: bool,
) -> tuple[list[str] | None, str, tuple[str, str, dict[str, Any] | None] | None]:
    """Validates and resolves input/output paths for offline -ncd2Fwl."""
    if "-connection" in extra_flags_lower:
        return None, "", ("ERR_SAFETY_BLOCKED", "'-connection' is not allowed in offline ncd_to_fwl_batch.", {"blocked_by_safety": True})
    if any(f not in {"-out"} for f in extra_flags_lower):
        return None, "", ("ERR_SAFETY_BLOCKED", "Only '-out' is allowed in extra_args for ncd_to_fwl_batch.", {"blocked_by_safety": True})
    if not extras or not str(extras[0] or "").strip() or str(extras[0]).strip().startswith("-"):
        return None, "", ("ERR_INVALID_INPUT", "ncd_to_fwl_batch requires an NCD file path as the first entry in extra_args.", None)
    esys_cwd_ncd = esys_home / "lib" / "environment"
    out_extras = list(extras)
    ncd_in_p, ncd_err = _resolve_safe_input_path(str(out_extras[0]), label="NCD file", esys_cwd=esys_cwd_ncd, esys_home=esys_home)
    if ncd_err or ncd_in_p is None:
        code, msg = ncd_err or ("ERR_FILE_NOT_FOUND", f"NCD file not found: {out_extras[0]}")
        return None, "", (code, msg, None)
    out_extras[0] = str(ncd_in_p)
    if "-out" in extra_flags_lower:
        out_indices_n = [i for i, a in enumerate(out_extras) if str(a or "").strip().lower() == "-out"]
        if len(out_indices_n) != 1:
            return None, "", ("ERR_INVALID_INPUT", "ncd_to_fwl_batch accepts at most one '-out <dir>' argument.", None)
        raw_out_err = _check_raw_out_arg(out_extras, out_indices_n[0], exports_dir, "ncd_to_fwl_batch")
        if raw_out_err:
            return None, "", ("ERR_INVALID_INPUT", raw_out_err, None)
        out_ncd_err = _validate_batch_output_args(out_extras, exports_dir)
        if out_ncd_err:
            return None, "", ("ERR_INVALID_INPUT", out_ncd_err, None)
        out_dir_ncd = str(out_extras[out_indices_n[0] + 1])
        out_ncd_p = Path(out_dir_ncd)
        try:
            _assert_no_symlink_or_junction(out_ncd_p, "ncd_to_fwl_batch '-out' path")
        except OSError as exc:
            return None, "", ("ERR_INVALID_INPUT", str(exc), None)
        if out_ncd_p.exists():
            return None, "", (
                "ERR_INVALID_INPUT",
                f"ncd_to_fwl_batch '-out' path already exists (specify a fresh directory inside exports_dir): {out_dir_ncd}",
                None,
            )
        if not dry_run:
            out_ncd_p.mkdir(parents=True, exist_ok=True)
    else:
        out_dir_p = exports_dir / f"ncd2fwl_{unique_tag()}"
        if not dry_run:
            out_dir_p.mkdir(parents=True, exist_ok=True)
        out_dir_ncd = str(out_dir_p)
        out_extras = [*out_extras, "-out", out_dir_ncd]
    return ["-ncd2Fwl"] + out_extras, out_dir_ncd, None


def _prepare_pdx_edit_args(
    extras: list[str],
    extra_flags_lower: list[str],
    *,
    esys_home: Path,
    exports_dir: Path,
    dry_run: bool,
) -> tuple[list[str] | None, str, tuple[str, str, dict[str, Any] | None] | None]:
    """Validates and resolves input/output paths for offline -pdxEdit."""
    if "-connection" in extra_flags_lower:
        return None, "", ("ERR_SAFETY_BLOCKED", "'-connection' is not allowed in offline pdx_edit.", {"blocked_by_safety": True})
    pdx_edit_allowed = {"-config", "-out", "-uncompressedpdx", "-saveextractedpdxfolder", "-loadextractedpdx"}
    if any(f not in pdx_edit_allowed for f in extra_flags_lower):
        return None, "", (
            "ERR_SAFETY_BLOCKED",
            f"Unsupported flag(s) in pdx_edit extra_args; allowed: {sorted(pdx_edit_allowed)}.",
            {"blocked_by_safety": True},
        )
    if not extras or not str(extras[0] or "").strip() or str(extras[0]).strip().startswith("-"):
        return None, "", ("ERR_INVALID_INPUT", "pdx_edit requires a source PDX file path as the first entry in extra_args.", None)
    esys_cwd_pe = esys_home / "lib" / "environment"
    out_extras = list(extras)
    pdx_in_pe, pe_src_err = _resolve_safe_input_path(
        str(out_extras[0]),
        label="Source PDX",
        esys_cwd=esys_cwd_pe,
        esys_home=esys_home,
        allow_dir=("-loadextractedpdx" in extra_flags_lower),
    )
    if pe_src_err or pdx_in_pe is None:
        code, msg = pe_src_err or ("ERR_FILE_NOT_FOUND", f"Source PDX not found: {out_extras[0]}")
        return None, "", (code, msg, None)
    out_extras[0] = str(pdx_in_pe)
    cfg_indices = [i for i, a in enumerate(out_extras) if str(a or "").strip().lower() == "-config"]
    if len(cfg_indices) != 1 or cfg_indices[0] + 1 >= len(out_extras):
        return None, "", ("ERR_INVALID_INPUT", "pdx_edit requires exactly one '-config <xml>' argument.", None)
    cfg_p, cfg_err = _resolve_safe_input_path(
        str(out_extras[cfg_indices[0] + 1]), label="pdx_edit config XML", esys_cwd=esys_cwd_pe, esys_home=esys_home
    )
    if cfg_err or cfg_p is None:
        code, msg = cfg_err or ("ERR_FILE_NOT_FOUND", f"pdx_edit config XML not found: {out_extras[cfg_indices[0] + 1]}")
        return None, "", (code, msg, None)
    out_extras[cfg_indices[0] + 1] = str(cfg_p)
    out_indices = [i for i, a in enumerate(out_extras) if str(a or "").strip().lower() == "-out"]
    if len(out_indices) != 1:
        return None, "", (
            "ERR_SAFETY_BLOCKED",
            "pdx_edit (-pdxEdit) requires an explicit '-out <path>' inside exports_dir so the source PDX is NEVER mutated in-place.",
            {"blocked_by_safety": True},
        )
    raw_pe_out_err = _check_raw_out_arg(out_extras, out_indices[0], exports_dir, "pdx_edit")
    if raw_pe_out_err:
        return None, "", ("ERR_INVALID_INPUT", raw_pe_out_err, None)
    out_pe_err = _validate_batch_output_args(out_extras, exports_dir)
    if out_pe_err:
        return None, "", ("ERR_INVALID_INPUT", out_pe_err, None)
    out_pdx_str = str(out_extras[out_indices[0] + 1])
    try:
        _assert_no_symlink_or_junction(Path(out_pdx_str), "pdx_edit '-out' path")
        out_p = Path(out_pdx_str).resolve()
        src_p = pdx_in_pe.resolve()
        exports_root = exports_dir.resolve()
        out_p.relative_to(exports_root)
    except (OSError, ValueError) as exc:
        return None, "", ("ERR_INVALID_INPUT", f"Unsafe pdx_edit '-out' path: {exc}", None)
    if out_p == src_p or out_p == src_p.parent or src_p in out_p.parents or out_p in src_p.parents:
        return None, "", (
            "ERR_SAFETY_BLOCKED",
            "pdx_edit '-out' path must not equal, contain, or nest inside the source PDX path or its parent.",
            {"blocked_by_safety": True},
        )
    if out_p == exports_root or out_p.is_dir():
        return None, "", ("ERR_INVALID_INPUT", f"pdx_edit '-out' must be a non-directory output path inside exports_dir: {out_pdx_str}", None)
    if not dry_run:
        out_p.parent.mkdir(parents=True, exist_ok=True)
    return ["-pdxEdit"] + out_extras, out_pdx_str, None


__all__ = [
    "_DISALLOWED_SECONDARY_CMDS",
    "_LIVE_STATUS_SECTIONS",
    "_SEC_BATCH_RO_MAP",
    "_SEC_LIFECYCLE_MAP",
    "_VALID_LIVE_STATUS_SECTIONS",
    "_check_raw_out_arg",
    "_extract_flag_vals",
    "_infer_batch_target_ecus",
    "_prepare_list_pdx_swe_args",
    "_prepare_ncd_to_fwl_args",
    "_prepare_pdx_edit_args",
    "_resolve_safe_input_path",
    "_validate_2610_security_lifecycle_args",
    "_validate_compare_cvn_inputs",
    "_validate_extra_arg_tokens",
    "_validate_opt_paths",
    "_validate_server_abort_session_binding",
]
