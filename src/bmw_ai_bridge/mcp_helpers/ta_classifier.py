from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

from ..safety import OperationRisk
from ..vin_policy import SHORT_VIN_LENGTH, document_vin_matches, document_vins_conflict, is_valid_full_vin, is_valid_short_vin

# Strict allowlist of read-only BMW TestAutomation.exe actions (100% synced with C# WorkerSafetyGuard!)
# Note: SearchAction executes ABL testmodules and MUST be classified as service_actuation, NOT read!
_TA_READ_ONLY_ACTIONS = {
    "servicehostglobalaction",
    "psdzglobalaction",
    "vehicleidentificationaction",
    "vehicleidentificationandtestaction",
    "vehicleidentificationbyvinaction",
    "calculatetestplanaction",
    "calculatemeasureplanaction",
    "finalizetestaction",
    "generatereportaction",
    "generatevehiclereportaction",
    "compareaction",
    "zipresultaction",
    "waitaction",
    "configurationchangeaction",
}

_TA_SERVICE_ACTIONS = {
    "testaction",
    "interactiondataaction",
    "servicefunctionaction",
    "searchaction",
}

_TA_CODING_ACTIONS = {
    "codingaction",
    "vehiclecodingaction",
    "facodingaction",
    "writefaaction",
}

# Exact keys, never prefixes: neighbours such as VehicleCommunication.ECUKom.EcuPath or Ediabas.IFHServerPath make
# ISTA load other ECU files or start another server, so a job named like a read could write.
# Keep identical to AllowedRoConfigKeys in workers/ista-dotnet/Safety/TestAutomationClassifier.cs.
_TA_ALLOWED_RO_CONFIG_KEYS = frozenset({
    "opapi.usenetworkvehicleconnections",
    "testergui.xvm_vci_defaultinterfacetype",
    "testergui.xvm_vci_enetip",
    "testergui.xvm_vci_icomip",
    "bmw.rheingold.apimode",
    "bmw.rheingold.apimode.defaultdirectoryforsavingfiles",
    "bmw.rheingold.apimode.vehiclesavepath",
})
# Texts of the InteractionData rules: compared with, or shown in, a dialog of ISTA and never used as a path.
_TA_DIALOG_TEXT_KEYS = frozenset({"containstext", "question", "answer"})
_TA_FORBIDDEN_CONFIG_TOKENS = (
    "restart",
    "programming",
    "flash",
    "coding",
    "security",
    "fsc",
    "sfa",
    "exec",
    "command",
    "script",
    "remotehost",
    "ipaddress",
)
_TA_ENET_HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_TA_ACTION_IDENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_TA_DOTNET_TYPE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_.]*)?$")

_TA_BENIGN_META_KEYS = frozenset({
    "description",
    "name",
    "comment",
    "notes",
    "timestamp",
    "created",
    "createdutc",
    "date",
    "time",
    "interface",
    "vciinterface",
    "vcitype",
})

_TA_CONFIG_ACTION_META_KEYS = frozenset({
    "actiontype",
    "type",
    "$type",
    "name",
    "actionname",
    "parameters",
    "actionparameters",
    "id",
    "description",
    "comment",
    "enabled",
    "timeout",
    "timeoutms",
    "timeoutsec",
    "continueonerror",
    "order",
    "globalactions",
    "actions",
    "subactions",
    "preactions",
    "postactions",
    "steps",
    "tasks",
    "children",
})


def _is_ipv6_literal(val: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(val), ipaddress.IPv6Address)
    except ValueError:
        return False


def _is_ip_literal(val: str) -> bool:
    try:
        ipaddress.ip_address(val)
        return True
    except ValueError:
        return False


def _is_drive_rooted_path(path: str) -> bool:
    p = (path or "").strip()
    return len(p) >= 3 and p[0].isalpha() and p[1] == ":" and p[2] in ("\\", "/")


def _is_reserved_windows_device_stem(seg: str) -> bool:
    if not seg:
        return False
    clean_seg = seg.rstrip(" .").upper()
    if not clean_seg:
        return False
    stem = clean_seg.split(".", 1)[0]
    if stem in ("CON", "PRN", "AUX", "NUL"):
        return True
    return len(stem) == 4 and stem[:3] in ("COM", "LPT") and "1" <= stem[3] <= "9"


def _has_unsafe_dir_path_syntax(path: str) -> bool:
    """Port of C# IstaOperationBridge.HasUnsafePathSyntax for directory-path validation."""
    if not isinstance(path, str) or not path.strip():
        return True
    if any(ord(ch) < 32 or ch in '"<>|?*' for ch in path):
        return True
    norm = path.strip().replace("/", "\\")
    if norm.startswith("\\\\"):
        return True
    if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":":
        if len(norm) < 3 or norm[2] != "\\":
            return True
        search_start = 2
    else:
        search_start = 0
    if ":" in norm[search_start:]:
        return True
    tail = norm[search_start:]
    for seg in (s for s in tail.split("\\") if s):
        if seg == ".." or _is_reserved_windows_device_stem(seg):
            return True
    return False


def _has_unsafe_ro_parameter_value(val: Any, current_key: str = "", depth: int = 0) -> bool:
    """Port of C# TestAutomationClassifier.HasUnsafeRoParameterValue: rejects UNC/NUL/traversal/ADS/drive-relative/unsafe colon values."""
    if depth > 16:
        return True
    if val is None:
        return False
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return False
        if "\x00" in s:
            return True
        norm = s.replace("/", "\\")
        if norm.startswith("\\\\"):
            return True
        if "..\\" in norm or "\\.." in norm or norm == "..":
            return True
        is_benign_meta = bool(current_key) and current_key.strip().lower() in _TA_BENIGN_META_KEYS
        if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":":
            if len(norm) < 3 or norm[2] != "\\":
                return True
            if ":" in norm[2:]:
                return True
        elif (
            not is_benign_meta
            and ":" in norm
            and not s.lower().startswith(("http://", "https://", "tcp://", "std:"))
            and not _is_ipv6_literal(s)
        ):
            return True
        return False
    if isinstance(val, dict):
        for k, v in val.items():
            if _has_unsafe_ro_parameter_value(v, str(k).strip(), depth + 1):
                return True
        return False
    if isinstance(val, list):
        for item in val:
            if _has_unsafe_ro_parameter_value(item, current_key, depth + 1):
                return True
    return False


def _has_unsafe_dialog_text(text: str) -> bool:
    """Dialog text is what a person reads on the screen, so ':' and '..' are normal there. A UNC path or NUL is still refused."""
    return "\x00" in text or text.strip().replace("/", "\\").startswith("\\\\")


def _is_safe_ro_config_change_action(obj: dict[str, Any]) -> bool:
    """Allows ConfigurationChangeAction as read-only ONLY for benign VCI/OPAPI/ApiMode keys without restart/programming overrides."""
    if _has_unsafe_ro_parameter_value(obj):
        return False
    for raw_k in obj:
        rk = str(raw_k)
        if rk != rk.strip():
            return False
    lower_map = {str(k).lower(): v for k, v in obj.items()}
    # Inspect Parameters, ActionParameters, AND any non-meta sibling keys directly on the action object
    # so omitting Parameters (or using ActionParameters) cannot bypass restart/programming/forbidden key checks!
    sources: list[dict[str, Any]] = []
    for pkey in ("parameters", "actionparameters"):
        if pkey in lower_map and lower_map[pkey] is not None:
            pv = lower_map[pkey]
            if not isinstance(pv, dict):
                return False
            if pv:
                for raw_pk in pv:
                    rpk = str(raw_pk)
                    if rpk != rpk.strip():
                        return False
                sources.append({str(k).lower(): v for k, v in pv.items()})
    sibling_map = {k: v for k, v in lower_map.items() if k not in _TA_CONFIG_ACTION_META_KEYS}
    if sibling_map:
        sources.append(sibling_map)
    if not sources:
        return True

    items: list[tuple[str, Any]] = []
    for p_low in sources:
        if _has_unsafe_ro_parameter_value(p_low):
            return False
        if "restartfzgsimulation" in p_low:
            rv = p_low["restartfzgsimulation"]
            if rv is not None and rv is not False:
                if not (isinstance(rv, str) and rv.strip().lower() in ("", "false", "0")):
                    return False
        if "key" in p_low:
            items.append((str(p_low.get("key") or ""), p_low.get("value")))
        if "configuration" in p_low:
            cfg_v = p_low["configuration"]
            if isinstance(cfg_v, dict):
                for ck_raw, cv_raw in cfg_v.items():
                    cks = str(ck_raw)
                    if cks != cks.strip():
                        return False
                    items.append((cks, cv_raw))
            elif isinstance(cfg_v, list):
                for entry in cfg_v:
                    if not isinstance(entry, dict):
                        return False
                    for ek_raw in entry:
                        eks = str(ek_raw)
                        if eks != eks.strip():
                            return False
                    e_low = {str(k).lower(): v for k, v in entry.items()}
                    if set(e_low.keys()) - {"key", "value"}:
                        return False
                    items.append((str(e_low.get("key") or ""), e_low.get("value")))
            else:
                return False
        has_key_field = "key" in p_low
        for k, v in p_low.items():
            if k in ("restartfzgsimulation", "configuration", "key"):
                continue
            if k == "value" and has_key_field:
                continue
            items.append((str(k), v))
    for ck, cv in items:
        if isinstance(cv, (dict, list)):
            return False
        kl = ck.strip().lower()
        if not kl:
            return False
        if any(tok in kl for tok in _TA_FORBIDDEN_CONFIG_TOKENS):
            return False
        if kl not in _TA_ALLOWED_RO_CONFIG_KEYS:
            return False
        # ISTA expands %VAR% after this check, so the value seen here would not be the value used.
        if isinstance(cv, str) and "%" in cv:
            return False
        if (
            kl in ("defaultdirectoryforsavingfiles", "vehiclesavepath", "destinationdirectory")
            or kl.endswith((".defaultdirectoryforsavingfiles", ".vehiclesavepath", ".destinationdirectory"))
        ):
            if not isinstance(cv, str) or not cv.strip():
                return False
            if _has_unsafe_dir_path_syntax(cv) or not _is_drive_rooted_path(cv):
                return False
        elif kl.endswith(("enetip", "icomip")):
            if not isinstance(cv, str) or not cv.strip():
                return False
            clean_ip = cv.strip()
            if not (_is_ip_literal(clean_ip) or _TA_ENET_HOST_RE.fullmatch(clean_ip)):
                return False
    return True


_TA_TARGET_IP_KEY_TOKENS = (
    "enetip",
    "icomip",
    "vci_ip",
    "vciip",
    "remotehost",
    "remote_host",
    "gatewayip",
    "gateway_ip",
    "ipaddress",
    "ip_address",
)
_TA_TARGET_IFACE_KEY_TOKENS = (
    "defaultinterfacetype",
    "interfacetype",
    "vci_interface",
    "vciinterface",
    "vcitype",
    "vci_type",
)
_TA_TARGET_VIN_KEYS = {"vin", "vinlong", "vin_long", "fgnr", "fg_nr", "vehiclevin", "vehicle_vin"}


def _extract_result_dir_from_dict(data: dict[str, Any]) -> str:
    """Extracts the configured root-level TestAutomationResult directory from a parsed SimulationConfig dict."""
    for raw_k, raw_v in data.items():
        if str(raw_k).strip().lower() == "testautomationresult":
            if isinstance(raw_v, str):
                cleaned = raw_v.strip()
                if cleaned:
                    return cleaned
            return ""
    return ""


def extract_test_automation_result_dir(raw_bytes: bytes) -> str:
    """Shared strict parser extracting the configured root TestAutomationResult directory from raw config bytes.

    Matches BMW TestAutomation.exe and C# IstaOperationBridge.TryExtractResultDirFromBytes:
    only the root 'TestAutomationResult' string key is accepted (case-insensitively).
    Returns '' when missing, empty, non-string, or unparseable.
    """
    if not isinstance(raw_bytes, (bytes, bytearray)) or not raw_bytes:
        return ""
    try:
        raw_txt = bytes(raw_bytes).decode("utf-8-sig", errors="strict")
        data = json.loads(
            raw_txt,
            object_pairs_hook=_strict_no_case_dup_pairs,
            parse_constant=_reject_json_constant,
        )
    except Exception:
        return ""
    if not isinstance(data, dict):
        return ""
    return _extract_result_dir_from_dict(data)


def _normalize_ta_interface_family(raw: str) -> str:
    s = (raw or "").strip().lower()
    if not s:
        return ""
    if s in ("enet", "ethernet", "doip", "enet_local", "enet_direct"):
        return "enet"
    if s in ("icom", "icom_dcan", "icom_enet", "icom_next", "icom_direct", "icom_p", "icom_d", "icom_vcpi", "icom_doip"):
        return "icom"
    if s in ("ediabas", "dcan", "kdcan", "k+dcan", "kcan", "obd", "std:obd", "omitec", "serial"):
        return "ediabas"
    if s == "ivm":
        return "ivm"
    return s


def _extract_host_only(raw_val: str) -> str:
    """Extracts normalized hostname/IP (supporting IPv4, IPv6, [IPv6]:port, scheme://host:port/path)."""
    s = (raw_val or "").strip()
    if not s:
        return ""
    s_no_scheme = re.sub(r"^(?:tcp|http|https)://", "", s, flags=re.IGNORECASE)
    # Strip path/query/fragment first
    authority = re.split(r"[/?#]", s_no_scheme, maxsplit=1)[0].strip()
    if not authority:
        return ""
    # Reject userinfo (@), whitespace, or control chars to prevent URL authority host confusion
    if "@" in authority or any(ch.isspace() or ord(ch) < 32 for ch in authority):
        return ""
    # Bracketed IPv6: [fe80::1]:6801 or [::1]
    if authority.startswith("["):
        end_br = authority.find("]")
        if end_br <= 1:
            return ""
        suffix = authority[end_br + 1 :]
        if suffix:
            if not re.fullmatch(r":\d{1,5}", suffix):
                return ""
            port_n = int(suffix[1:])
            if not (1 <= port_n <= 65535):
                return ""
        return authority[1:end_br].strip().lower()
    # Bare IPv6 (contains >= 2 colons, e.g. fe80::1)
    if authority.count(":") >= 2:
        return authority.lower()
    # Leading colon (e.g. ":6801") -> empty host!
    if authority.startswith(":"):
        return ""
    if ":" in authority:
        host_part, port_part = authority.split(":", 1)
        if not re.fullmatch(r"\d{1,5}", port_part) or not (1 <= int(port_part) <= 65535):
            return ""
        return host_part.strip().lower()
    return authority.strip().lower()


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-RFC-8259 JSON constant rejected: {token!r}")


def _strict_no_case_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    seen_low: set[str] = set()
    for k, v in pairs:
        kl = str(k).strip().lower()
        if kl in seen_low:
            raise ValueError(f"Case-insensitive or whitespace-colliding duplicate JSON key rejected: {k!r}")
        seen_low.add(kl)
        out[k] = v
    return out


def validate_test_automation_target_binding(
    cfg_path: Path,
    *,
    expected_ip: str = "",
    expected_vin: str = "",
    expected_interface: str = "",
    config_bytes: bytes | None = None,
    allowed_result_roots: tuple[Path, ...] | list[Path] | None = None,
    is_mutating: bool = False,
    require_full_vin: bool = False,
    require_result_dir: bool = False,
) -> str | None:
    """Verifies that a TestAutomation SimulationConfig JSON does not redirect IP, VIN, VCI interface, or TestAutomationResult output dir outside allowed roots.

    When is_mutating=True or require_full_vin=True, enforces an explicit, unambiguous full 17-character VIN
    matching expected_vin with no missing, 7-char suffix, or conflicting VIN fields across the configuration.
    When require_result_dir=True, also requires a non-empty root TestAutomationResult directory.
    """
    try:
        raw_txt = (
            config_bytes.decode("utf-8-sig", errors="strict")
            if config_bytes is not None
            else cfg_path.read_text(encoding="utf-8-sig", errors="strict")
        )
        data = json.loads(
            raw_txt,
            object_pairs_hook=_strict_no_case_dup_pairs,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(data, dict):
            return f"TestAutomation config '{cfg_path.name}' must be a JSON object."
    except Exception as exc:
        return f"TestAutomation config '{cfg_path.name}' is unreadable or invalid JSON: {exc}"

    exp_ip = _extract_host_only(expected_ip)
    exp_vin = (expected_vin or "").strip().upper()
    exp_iface_fam = _normalize_ta_interface_family(expected_interface)
    enforce_full_vin = bool(require_full_vin or is_mutating)
    violations: list[str] = []
    observed_vins: list[tuple[str, str]] = []
    empty_vin_keys: list[str] = []

    def _check_kv(key_raw: Any, val_raw: Any, in_dialog: bool = False) -> None:
        ks = str(key_raw or "").strip()
        kl = ks.lower()
        if not kl:
            return
        if in_dialog and kl in _TA_DIALOG_TEXT_KEYS and isinstance(val_raw, str):
            if _has_unsafe_dialog_text(val_raw):
                violations.append(f"Config key '{ks}' contains a UNC path or NUL in dialog text '{val_raw}'.")
            return
        is_vin_key = kl.split(".")[-1] in _TA_TARGET_VIN_KEYS
        if is_vin_key:
            if val_raw is None:
                return
            if not isinstance(val_raw, str):
                violations.append(
                    f"Config key '{ks}' specifies non-string VIN value {val_raw!r}."
                )
                return
            vs_vin = val_raw.strip()
            if not vs_vin:
                if enforce_full_vin:
                    empty_vin_keys.append(ks)
                return
            vu = vs_vin.upper()
            if vu in ("AUTODETECT", "AUTO"):
                violations.append(
                    f"Config key '{ks}' uses wildcard VIN '{vs_vin}', which bypasses arbiter-locked VIN binding."
                )
                return
            observed_vins.append((ks, vu))
            if enforce_full_vin:
                if not is_valid_full_vin(exp_vin):
                    violations.append(
                        f"Config key '{ks}' targets VIN '{vu}', but mutating TestAutomation requires a verified 17-character planned VIN (got '{exp_vin or 'NONE'}')."
                    )
                elif is_valid_short_vin(vu):
                    violations.append(
                        f"Config key '{ks}' specifies 7-character short VIN suffix '{vu}'; mutating TestAutomation requires an explicit full 17-character VIN matching '{exp_vin}'."
                    )
                elif not is_valid_full_vin(vu):
                    violations.append(
                        f"Config key '{ks}' specifies invalid/non-17-char VIN '{vu}'; mutating TestAutomation requires an explicit full 17-character VIN matching '{exp_vin}'."
                    )
                elif vu != exp_vin:
                    violations.append(
                        f"Config key '{ks}' targets VIN '{vu}', which does NOT match planned 17-character VIN '{exp_vin}'."
                    )
                return
            if not exp_vin:
                violations.append(
                    f"Config key '{ks}' specifies target VIN '{vu}', but no verified vehicle VIN is bound to the arbiter lease."
                )
            elif len(vu) >= SHORT_VIN_LENGTH:
                if not document_vin_matches(vu, exp_vin):
                    violations.append(
                        f"Config key '{ks}' targets VIN '{vu}', which does NOT match arbiter-locked VIN '{exp_vin}'."
                    )
            else:
                violations.append(
                    f"Config key '{ks}' specifies invalid/ambiguous VIN '{vu}' (expected exact 17-char or 7-char suffix of '{exp_vin}')."
                )
            return

        if val_raw is None:
            return
        vs = str(val_raw).strip()
        if not vs:
            return
        if any(tok in kl for tok in _TA_TARGET_IP_KEY_TOKENS):
            if vs.upper() in ("AUTODETECT", "AUTO"):
                violations.append(
                    f"Config key '{ks}' uses wildcard '{vs}', which bypasses arbiter-locked target IP binding."
                )
                return
            host = _extract_host_only(vs)
            if not exp_ip:
                violations.append(
                    f"Config key '{ks}' specifies target IP '{vs}', but no expected vehicle IP is bound to the arbiter lease."
                )
            elif not host or host != exp_ip:
                violations.append(
                    f"Config key '{ks}' targets IP '{host or vs}', which does NOT match arbiter-locked target IP '{exp_ip}'."
                )
        elif any(tok in kl for tok in _TA_TARGET_IFACE_KEY_TOKENS):
            if vs.upper() in ("AUTODETECT", "AUTO"):
                violations.append(
                    f"Config key '{ks}' uses wildcard VCI interface '{vs}', which bypasses arbiter-locked interface binding."
                )
                return
            cfg_fam = _normalize_ta_interface_family(vs)
            if not exp_iface_fam:
                violations.append(
                    f"Config key '{ks}' selects VCI interface '{vs}', but no expected interface is bound to the arbiter lease."
                )
            elif not (
                cfg_fam == exp_iface_fam
                or (cfg_fam == "ivm" and exp_iface_fam in ("enet", "icom"))
            ):
                violations.append(
                    f"Config key '{ks}' selects VCI interface '{vs}' (family '{cfg_fam}'), which does NOT match arbiter-locked interface '{expected_interface}' (family '{exp_iface_fam}')."
                )
        elif (
            kl in ("testautomationresult", "destinationdirectory", "defaultdirectoryforsavingfiles", "vehiclesavepath")
            or kl.endswith((".testautomationresult", ".destinationdirectory", ".defaultdirectoryforsavingfiles", ".vehiclesavepath"))
        ):
            if not isinstance(val_raw, str):
                violations.append(f"Config key '{ks}' must be a string path.")
                return
            norm_res = vs.replace("/", "\\")
            has_drive_root = len(norm_res) >= 3 and norm_res[0].isalpha() and norm_res[1] == ":" and norm_res[2] == "\\"
            colon_start = 2 if has_drive_root else 0
            if (
                _has_unsafe_dir_path_syntax(vs)
                or norm_res.startswith("\\\\")
                or "\x00" in vs
                or ":" in norm_res[colon_start:]
                or ".." in Path(norm_res).parts
                or not Path(vs).is_absolute()
            ):
                violations.append(f"Config key '{ks}' contains unsafe or relative output path syntax: '{vs}'.")
                return
            if allowed_result_roots:
                try:
                    cand_p = Path(vs).resolve()
                    ok_root = False
                    for r_root in allowed_result_roots:
                        try:
                            if cand_p.is_relative_to(Path(r_root).resolve()):
                                ok_root = True
                                break
                        except OSError:
                            continue
                    if not ok_root:
                        allowed_str = ", ".join(str(Path(r).resolve()) for r in allowed_result_roots)
                        violations.append(
                            f"Config key '{ks}' directs output path to '{cand_p}', which is outside allowed output roots ({allowed_str})."
                        )
                except OSError as exc:
                    violations.append(f"Config key '{ks}' has unresolvable output path '{vs}': {exc}")
        elif kl in ("refvehicle", "reftherapyplan", "rules") or kl.endswith((".refvehicle", ".reftherapyplan", ".rules")):
            norm_ref = vs.replace("/", "\\")
            has_drive_root = len(norm_ref) >= 3 and norm_ref[0].isalpha() and norm_ref[1] == ":" and norm_ref[2] == "\\"
            colon_start = 2 if has_drive_root else 0
            if norm_ref.startswith("\\\\") or "\x00" in vs or ":" in norm_ref[colon_start:] or ".." in Path(norm_ref).parts:
                violations.append(f"Config key '{ks}' contains unsafe path syntax: '{vs}'.")
                return
        elif _has_unsafe_ro_parameter_value(vs, ks):
            violations.append(f"Config key '{ks}' contains unsafe path/parameter value '{vs}'.")

    def _walk(node: Any, depth: int = 0, in_dialog: bool = False) -> None:
        if len(violations) >= 12:
            return
        if depth > 16:
            violations.append(
                "TestAutomation config exceeds maximum JSON nesting depth (16); refusing uninspected target bindings (fail-closed)."
            )
            return
        if isinstance(node, dict):
            low = {str(k).strip().lower(): v for k, v in node.items()}
            has_kv_pair = (
                "key" in low
                and "value" in low
                and isinstance(low.get("key"), str)
                and bool(str(low.get("key")).strip())
                and not isinstance(low.get("value"), (dict, list))
            )
            if "key" in low and "value" in low:
                _check_kv(low.get("key"), low.get("value"))
            for k, v in node.items():
                if isinstance(v, (dict, list)):
                    _walk(v, depth + 1, isinstance(v, list) and str(k).strip().lower() == "interactiondata")
                elif has_kv_pair and str(k).strip().lower() == "value":
                    continue
                else:
                    _check_kv(k, v, in_dialog)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    _walk(item, depth + 1, in_dialog and isinstance(item, dict))
                elif isinstance(item, str):
                    vs = item.strip()
                    if _has_unsafe_ro_parameter_value(vs):
                        violations.append(f"Config array contains disallowed UNC/unsafe path '{vs}'.")
                        return

    _walk(data)

    if len(observed_vins) > 1:
        unique_vins = {v for _, v in observed_vins}
        if enforce_full_vin and len(unique_vins) > 1:
            pairs_desc = ", ".join(f"{k}={v}" for k, v in observed_vins[:4])
            violations.insert(0, f"Conflicting VIN fields across TestAutomation config: {pairs_desc}.")
        elif not enforce_full_vin and document_vins_conflict(unique_vins):
            pairs_desc = ", ".join(f"{k}={v}" for k, v in observed_vins[:4])
            violations.insert(0, f"Conflicting VIN fields across TestAutomation config: {pairs_desc}.")

    if enforce_full_vin:
        if not is_valid_full_vin(exp_vin):
            if not any("verified 17-character planned VIN" in v for v in violations):
                violations.append(
                    f"Mutating TestAutomation requires a verified 17-character planned VIN (got '{exp_vin or 'NONE'}')."
                )
        if not observed_vins:
            violations.append(
                f"Mutating TestAutomation config is missing an explicit full 17-character VIN binding (expected '{exp_vin or '<17-char VIN>'}')."
            )
        elif empty_vin_keys:
            violations.append(
                f"Mutating TestAutomation config contains ambiguous empty VIN field(s): {empty_vin_keys[:3]}."
            )

    if require_result_dir:
        extracted_res = _extract_result_dir_from_dict(data)
        if not extracted_res:
            violations.append(
                "Mutating TestAutomation config must declare a valid non-empty root 'TestAutomationResult' directory."
            )

    if violations:
        return f"TestAutomation target binding violation in '{cfg_path.name}': " + "; ".join(violations[:3])
    return None


def classify_test_automation_config(
    cfg_path: Path,
    *,
    config_bytes: bytes | None = None,
) -> tuple[OperationRisk, bool, list[str]]:
    """Strict fail-closed, case-insensitive JSON parser for BMW TestAutomation.exe SimulationConfig.

    Returns (risk, contains_measure_exec, action_names).
    Any unparseable JSON, case-colliding duplicate key, missing action list, non-string/numeric enum ActionType,
    comma-OR enum trick, or unknown action fails CLOSED to ('flash', True, ...).
    """
    try:
        raw_txt = (
            config_bytes.decode("utf-8-sig", errors="strict")
            if config_bytes is not None
            else cfg_path.read_text(encoding="utf-8-sig", errors="strict")
        )
        data = json.loads(
            raw_txt,
            object_pairs_hook=_strict_no_case_dup_pairs,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(data, dict):
            return "flash", True, ["<non-object-json>"]
    except Exception:
        return "flash", True, ["<unparseable-or-duplicate-key-json>"]

    # Reject external Configuration file reference in root (cannot verify its contents here)
    root_low = {str(k).strip().lower(): v for k, v in data.items()}
    root_cfg = root_low.get("configuration")
    if root_cfg not in (None, "", {}):
        return "flash", True, ["<external-configuration-reference>"]

    action_names: list[str] = []
    saw_unsafe_config_change = False

    def _scan_dollar_types(obj: Any, depth: int) -> bool:
        """Recursively inspect ALL nested nodes (including Parameters) for $type annotations."""
        nonlocal saw_unsafe_config_change
        if depth > 16:
            return False
        if isinstance(obj, dict):
            for k, v in obj.items():
                if str(k).strip().lower() == "$type":
                    if not isinstance(v, str) or not v.strip() or not _TA_DOTNET_TYPE_RE.fullmatch(v.strip()):
                        return False
                    vs = v.strip()
                    action_names.append(f"$type:{vs}")
                    leaf = vs.split(",", 1)[0].split(".")[-1].strip().lower()
                    if leaf == "configurationchangeaction" and not _is_safe_ro_config_change_action(obj):
                        saw_unsafe_config_change = True
                elif isinstance(v, (dict, list)):
                    if not _scan_dollar_types(v, depth + 1):
                        return False
        elif isinstance(obj, list):
            for item in obj:
                if isinstance(item, (dict, list)):
                    if not _scan_dollar_types(item, depth + 1):
                        return False
        return True

    def _collect(obj: Any, *, in_action_list: bool = False, depth: int = 0) -> bool:
        nonlocal saw_unsafe_config_change
        if depth > 16:
            return False  # fail closed on excessive nesting
        if isinstance(obj, dict):
            lower_map = {str(k).strip().lower(): v for k, v in obj.items()}
            found_action_here = False
            # Collect ALL action type/name keys (fail-closed on non-string values such as numeric enum ActionType=108!)
            for k in ("actiontype", "type", "$type"):
                if k not in lower_map:
                    continue
                if k == "type" and not in_action_list:
                    continue
                v = lower_map[k]
                if v is None:
                    return False
                if not isinstance(v, str) or not v.strip():
                    return False
                vs = v.strip()
                if k == "$type":
                    if not _TA_DOTNET_TYPE_RE.fullmatch(vs):
                        return False
                    action_names.append(f"$type:{vs}")
                else:
                    if not _TA_ACTION_IDENT_RE.fullmatch(vs):
                        return False
                    action_names.append(vs)
                found_action_here = True
            if "actionname" in lower_map:
                v_an = lower_map["actionname"]
                if not isinstance(v_an, str) or not v_an.strip():
                    return False
                ans = v_an.strip()
                if not _TA_ACTION_IDENT_RE.fullmatch(ans):
                    return False
                action_names.append(ans)
                found_action_here = True
            if in_action_list:
                if "name" in lower_map:
                    v_name = lower_map["name"]
                    if not isinstance(v_name, str) or not v_name.strip():
                        return False
                    ns = v_name.strip()
                    if not _TA_ACTION_IDENT_RE.fullmatch(ns):
                        return False
                    action_names.append(ns)
                    found_action_here = True
                if not found_action_here:
                    return False
            # Inspect ConfigurationChangeAction parameters at ANY nesting level (root, vehicle, or action list)
            declared_low = {
                (lower_map.get(k) or "").strip().lower()
                for k in ("name", "actionname", "actiontype", "type")
                if isinstance(lower_map.get(k), str)
            }
            if isinstance(lower_map.get("$type"), str):
                dt_leaf = lower_map["$type"].split(",", 1)[0].split(".")[-1].strip().lower()
                if dt_leaf:
                    declared_low.add(dt_leaf)
            if "configurationchangeaction" in declared_low:
                if not _is_safe_ro_config_change_action(obj):
                    saw_unsafe_config_change = True
            elif _has_unsafe_ro_parameter_value(obj):
                saw_unsafe_config_change = True
            action_list_keys = ("globalactions", "actions", "subactions", "preactions", "postactions", "steps", "tasks", "children")
            for sub_k, sub_v in lower_map.items():
                if sub_k in action_list_keys:
                    if not _collect(sub_v, in_action_list=True, depth=depth + 1):
                        return False
                elif isinstance(sub_v, (dict, list)):
                    if not _collect(sub_v, in_action_list=False, depth=depth + 1):
                        return False
        elif isinstance(obj, list):
            for item in obj:
                if in_action_list and not isinstance(item, dict):
                    return False
                if not _collect(item, in_action_list=in_action_list, depth=depth + 1):
                    return False
        elif in_action_list:
            return False
        return True

    if not _scan_dollar_types(data, 0):
        return "flash", True, ["<invalid-or-deep-type-annotation>"]
    if not _collect(data, in_action_list=False):
        return "flash", True, ["<invalid-action-declaration-or-nesting>"]
    if not action_names:
        return "flash", True, ["<no-actions-found>"]

    highest: OperationRisk = "service_actuation" if saw_unsafe_config_change else "read"
    contains_measure_exec = False
    for raw_name in action_names:
        if raw_name.startswith("$type:"):
            type_spec = raw_name[6:]
            base = type_spec.split(",", 1)[0].split(".")[-1].strip().lower()
        else:
            # Strict exact identifier (NO comma-splitting: defeats .NET Enum.Parse bitwise-OR bypass!)
            if not _TA_ACTION_IDENT_RE.fullmatch(raw_name):
                return "flash", True, action_names
            base = raw_name.lower()
        if "executemeasureplan" in base or "programming" in base or "flash" in base:
            return "flash", True, action_names
        if base in _TA_READ_ONLY_ACTIONS:
            continue
        if base in _TA_SERVICE_ACTIONS:
            if highest == "read":
                highest = "service_actuation"
            continue
        if base in _TA_CODING_ACTIONS:
            highest = "coding"
            continue
        # Fail CLOSED on every unknown action (including SfaDeployAction, DeleteFaultMemoryAction, etc.)
        return "flash", True, action_names

    return highest, contains_measure_exec, action_names
