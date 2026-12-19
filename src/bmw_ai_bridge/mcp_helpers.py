from __future__ import annotations

import functools
import json
import math
import re
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable

try:
    from mcp.types import ToolAnnotations
except ImportError:  # pragma: no cover
    ToolAnnotations = None  # type: ignore[misc, assignment]

from .arbiter import BusConflictError, UnresolvedExecutionError
from .safety import OperationRisk


def _ann(*, read_only: bool, destructive: bool = False, idempotent: bool = True, open_world: bool = False) -> Any:
    if ToolAnnotations is None:
        return None
    return ToolAnnotations(
        read_only_hint=read_only,
        destructive_hint=destructive,
        idempotent_hint=idempotent,
        open_world_hint=open_world,
    )


RO_OFFLINE_ANN = _ann(read_only=True, destructive=False, idempotent=True, open_world=False)
RO_LIVE_ANN = _ann(read_only=True, destructive=False, idempotent=True, open_world=True)
WRITE_LOCAL_ANN = _ann(read_only=False, destructive=False, idempotent=False, open_world=False)
MUTATING_VEHICLE_ANN = _ann(read_only=False, destructive=True, idempotent=False, open_world=True)
FLASH_VEHICLE_ANN = _ann(read_only=False, destructive=True, idempotent=False, open_world=True)

_META_SUFFIXES = ("_EINH", "_INFO", "_TEXT", "_UNIT", "_NAME", "_BEZ")

# Strict exact allowlist of verified read-only BMW EDIABAS jobs (100% synced with C# WorkerSafetyGuard!).
# NO prefix/suffix heuristics: ANY job not explicitly listed here is classified as MUTATING (fail-closed).
_READ_ONLY_EXACT_JOBS = frozenset({
    # Core identification, info & keep-alive
    "IDENT",
    "INFO",
    "IDENT_FUNKTIONAL",
    "IDENT_IBS",
    "DIAGNOSE_AUFRECHT",
    "DIAGNOSE_AUFRECHT_FUNKTIONAL",
    # Fault & info memory read-only
    "FS_LESEN",
    "FS_LESEN_DETAIL",
    "FS_LESEN_FUNKTIONAL",
    "IS_LESEN",
    "IS_LESEN_DETAIL",
    "IS_LESEN_FUNKTIONAL",
    # SVK / AIF / VIN / calibration & hardware identity
    "SVK_LESEN",
    "SVK_LESEN_FUNKTIONAL",
    "SVK_AKTUELL",
    "AIF_LESEN",
    "C_FG_LESEN",
    "CPS_LESEN",
    "CALID_CVN_LESEN",
    "SERIENNUMMER_LESEN",
    "PRUEFSTEMPEL_LESEN",
    # CBS (Condition Based Service) read-only
    "CBS_INFO",
    "CBS_DATEN_LESEN",
    # Verified PRG read-only measurement / adaptation / IBS / diesel / ACSM / BDC jobs
    "ABGLEICHWERTE_LESEN",
    "ABGLEICH_KRAFTSTOFFQUALITAET_LESEN",
    "FASTA_SCR_STATISTIK_LESEN",
    "LESEN_ABGLEICHDATEN",
    "STATUS_LESEN",
    "STATUS_BLOCK_LESEN",
    "STATUS_CODIERDATEN_TMS_BLOCK_LESEN",
    "STATUS_UBATT",
    "STATUS_MOTORDREHZAHL",
    "STATUS_FAHRGESTELLNUMMER",
    "STATUS_MESSWERTE_IBS",
    "STATUS_AEP_I12_ZYKLISCHES_NACHLADEN_INFO",
    "STATUS_AEP_I12_ZYKLISCHES_NACHLADEN_HISTOGRAMM",
    "STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE",
    "STATUS_ENERGIESPARMODE",
    "STATUS_REGENERATION_CSF",
    "STATUS_DIFFERENZDRUCK_CSF",
    "STATUS_ABGASTEMPERATUR_CSF",
    "STATUS_BETRIEBSSTUNDENZAEHLER",
    "STATUS_INJEKTORTAUSCH",
    "STATUS_GLUEHSTEUERGERAET",
    "STATUS_EDR_READ_PUBLIC_DATA_1",
    "STATUS_EDR_READ_PUBLIC_DATA_2",
    # Verified E-series (BN2000) & universal KOMBI/CAS PRG read-only measurement jobs
    "STATUS_KLEMMENSPANNUNG",
    "STATUS_BATTERIESPANNUNG",
    "STATUS_RADGESCHWINDIGKEIT",
    "STATUS_WH_POSITION",
    "STATUS_GETRIEBEPOSITION",
    "STATUS_DREHZAHL",
    "STATUS_KUEHLMITTELTEMPERATUR",
    "STATUS_OELTEMPERATUR",
    "STATUS_GWSZ_ANZEIGE",
    "STATUS_ABSOLUTER_GWSZ",
    "STATUS_KILOMETERSTAND",
})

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


def unique_tag() -> str:
    return f"{int(time.time())}_{uuid.uuid4().hex[:6]}"


def safe_filename_slug(raw: str, max_len: int = 80) -> str:
    """Sanitizes arbitrary strings or file paths into safe Windows filename slugs."""
    name = Path(raw).name if raw else "item"
    slug = re.sub(r"[^A-Za-z0-9_-]+", "_", name).strip("_")
    return (slug or "item")[:max_len]


def is_ediabas_job_mutating(job_name: str) -> bool:
    """Strict fail-closed EDIABAS job classifier: read-only ONLY if exact-allowlisted (zero prefix/suffix heuristics)."""
    j = (job_name or "").strip().upper()
    if not j or not re.fullmatch(r"[A-Z0-9_]+", j):
        return True

    return j not in _READ_ONLY_EXACT_JOBS


_TA_ALLOWED_RO_CONFIG_PREFIXES = (
    "opapi.",
    "testergui.",
    "bmw.rheingold.apimode",
    "bmw.rheingold.coreframework.istaoperation.",
    "bmw.rheingold.vehiclecommunication.",
    "bmw.rheingold.xvm.",
)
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
_TA_ACTION_IDENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_TA_DOTNET_TYPE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_.]*)?$")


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
})


def _is_safe_ro_config_change_action(obj: dict[str, Any]) -> bool:
    """Allows ConfigurationChangeAction as read-only ONLY for benign VCI/OPAPI/ApiMode keys without restart/programming overrides."""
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
                sources.append({str(k).lower(): v for k, v in pv.items()})
    sibling_map = {k: v for k, v in lower_map.items() if k not in _TA_CONFIG_ACTION_META_KEYS}
    if sibling_map:
        sources.append(sibling_map)
    if not sources:
        return True

    items: list[tuple[str, Any]] = []
    for p_low in sources:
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
                items.extend((str(k), v) for k, v in cfg_v.items())
            elif isinstance(cfg_v, list):
                for entry in cfg_v:
                    if not isinstance(entry, dict):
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
        if not any(kl.startswith(pref) for pref in _TA_ALLOWED_RO_CONFIG_PREFIXES):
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


def validate_test_automation_target_binding(
    cfg_path: Path,
    *,
    expected_ip: str = "",
    expected_vin: str = "",
    expected_interface: str = "",
    config_bytes: bytes | None = None,
    allowed_result_roots: tuple[Path, ...] | list[Path] | None = None,
) -> str | None:
    """Verifies that a TestAutomation SimulationConfig JSON does not redirect IP, VIN, VCI interface, or TestAutomationResult output dir outside allowed roots."""
    try:
        raw_txt = (
            config_bytes.decode("utf-8-sig", errors="strict")
            if config_bytes is not None
            else cfg_path.read_text(encoding="utf-8-sig", errors="strict")
        )
        data = json.loads(
            raw_txt,
            object_pairs_hook=_strict_no_case_dup_pairs,
        )
        if not isinstance(data, dict):
            return f"TestAutomation config '{cfg_path.name}' must be a JSON object."
    except Exception as exc:
        return f"TestAutomation config '{cfg_path.name}' is unreadable or invalid JSON: {exc}"

    exp_ip = _extract_host_only(expected_ip)
    exp_vin = (expected_vin or "").strip().upper()
    exp_iface_fam = _normalize_ta_interface_family(expected_interface)
    violations: list[str] = []

    def _check_kv(key_raw: Any, val_raw: Any) -> None:
        ks = str(key_raw or "").strip()
        kl = ks.lower()
        if not kl or val_raw is None:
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
        elif kl.split(".")[-1] in _TA_TARGET_VIN_KEYS:
            vu = vs.upper()
            if vu in ("AUTODETECT", "AUTO"):
                violations.append(
                    f"Config key '{ks}' uses wildcard VIN '{vs}', which bypasses arbiter-locked VIN binding."
                )
                return
            if not exp_vin:
                violations.append(
                    f"Config key '{ks}' specifies target VIN '{vu}', but no verified vehicle VIN is bound to the arbiter lease."
                )
            elif len(vu) >= 7:
                if (len(vu) == 17 and vu != exp_vin) or (len(vu) == 7 and not exp_vin.endswith(vu)) or (len(vu) not in (7, 17) and vu != exp_vin):
                    violations.append(
                        f"Config key '{ks}' targets VIN '{vu}', which does NOT match arbiter-locked VIN '{exp_vin}'."
                    )
            else:
                violations.append(
                    f"Config key '{ks}' specifies invalid/ambiguous VIN '{vu}' (expected exact 17-char or 7-char suffix of '{exp_vin}')."
                )
        elif (
            kl in ("testautomationresult", "destinationdirectory", "defaultdirectoryforsavingfiles")
            or kl.endswith((".testautomationresult", ".destinationdirectory", ".defaultdirectoryforsavingfiles"))
        ):
            norm_res = vs.replace("/", "\\")
            colon_start = 2 if (len(norm_res) >= 2 and norm_res[1] == ":" and norm_res[0].isalpha()) else 0
            if (
                norm_res.startswith("\\\\")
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
            colon_start = 2 if (len(norm_ref) >= 2 and norm_ref[1] == ":" and norm_ref[0].isalpha()) else 0
            if norm_ref.startswith("\\\\") or "\x00" in vs or ":" in norm_ref[colon_start:] or ".." in Path(norm_ref).parts:
                violations.append(f"Config key '{ks}' contains unsafe path syntax: '{vs}'.")
                return
        elif vs.replace("/", "\\").startswith("\\\\"):
            violations.append(f"Config key '{ks}' uses disallowed UNC/SMB network path '{vs}'.")

    def _walk(node: Any, depth: int = 0) -> None:
        if violations:
            return
        if depth > 16:
            violations.append(
                "TestAutomation config exceeds maximum JSON nesting depth (16); refusing uninspected target bindings (fail-closed)."
            )
            return
        if isinstance(node, dict):
            low = {str(k).lower(): v for k, v in node.items()}
            if "key" in low and "value" in low:
                _check_kv(low.get("key"), low.get("value"))
            for k, v in node.items():
                if isinstance(v, (dict, list)):
                    _walk(v, depth + 1)
                else:
                    _check_kv(k, v)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    _walk(item, depth + 1)
                elif isinstance(item, str):
                    vs = item.strip()
                    if "\x00" in vs or vs.replace("/", "\\").startswith("\\\\"):
                        violations.append(f"Config array contains disallowed UNC/unsafe path '{vs}'.")
                        return

    _walk(data)
    if violations:
        return f"TestAutomation target binding violation in '{cfg_path.name}': " + "; ".join(violations[:3])
    return None


def _strict_no_case_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    seen_low: set[str] = set()
    for k, v in pairs:
        kl = str(k).lower()
        if kl in seen_low:
            raise ValueError(f"Case-insensitive duplicate JSON key rejected: {k!r}")
        seen_low.add(kl)
        out[k] = v
    return out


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
        )
        if not isinstance(data, dict):
            return "flash", True, ["<non-object-json>"]
    except Exception:
        return "flash", True, ["<unparseable-or-duplicate-key-json>"]

    # Reject external Configuration file reference in root (cannot verify its contents here)
    root_low = {str(k).lower(): v for k, v in data.items()}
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
                if str(k).lower() == "$type":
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
            lower_map = {str(k).lower(): v for k, v in obj.items()}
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
            if "configurationchangeaction" in declared_low and not _is_safe_ro_config_change_action(obj):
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


def parse_dtc_hex(row: dict[str, Any]) -> str | None:
    """Safely extracts an uppercase hex BMW DTC from an EDIABAS `FS_LESEN` result set row.

    Preserves 4-char width for 16-bit E-series/KWP2000/Motorrad DTCs (e.g. `2AAF`, `4530`)
    and 6-char width for 24-bit BN2020/UDS DTCs (e.g. `8041B6`, `140010`), without ever
    corrupting all-digit hex codes via base-10 conversion or emitting zero/negative phantom DTCs.
    """
    def _fmt_hex(hx: str) -> str | None:
        # Allow up to 8 hex chars (32-bit EDIABAS DWORD e.g. '008041B6'), reject oversized strings like '0000002AAF' (#475)
        if not hx or len(hx) > 8 or all(c == "0" for c in hx):
            return None
        try:
            num_val = int(hx, 16)
        except ValueError:
            return None
        if num_val <= 0 or num_val > 0xFFFFFF:
            return None
        if len(hx) == 6:
            # Preserve explicit 6-hex-char 24-bit UDS width (e.g. '004530' stays '004530')
            return hx
        trimmed = hx.lstrip("0")
        if not trimmed:
            return None
        return trimmed.zfill(4) if len(trimmed) <= 4 else trimmed.zfill(6)

    def _fmt_int(val: int) -> str | None:
        if val <= 0 or val > 0xFFFFFF:
            return None
        return f"{val:04X}" if val <= 0xFFFF else f"{val:06X}"

    # Normalize row keys case-insensitively (#474)
    row_u = {str(k).upper(): v for k, v in row.items()}

    # 1. Explicit hex binary/string fields (`F_HEX_CODE`, `F_ORT_HEX`) (#733)
    for hkey in ("F_HEX_CODE", "F_ORT_HEX"):
        if hkey in row_u and row_u[hkey] not in (None, ""):
            raw = str(row_u[hkey]).strip().upper().removeprefix("0X").replace(" ", "")
            if raw and re.fullmatch(r"[0-9A-F]+", raw):
                res = _fmt_hex(raw)
                if res:
                    return res

    # 2. Numeric / decimal `F_ORT_NR` or hex `F_ORT`
    for key in ("F_ORT_NR", "F_ORT"):
        if key not in row_u or row_u[key] in (None, ""):
            continue
        val = row_u[key]
        if isinstance(val, int) and not isinstance(val, bool):
            res = _fmt_int(val)
            if res:
                return res
            continue
        s = str(val).strip().upper()
        if s.startswith("0X"):
            hx = s[2:].replace(" ", "")
            if hx and re.fullmatch(r"[0-9A-F]+", hx):
                res = _fmt_hex(hx)
                if res:
                    return res
        elif key == "F_ORT_NR" and re.fullmatch(r"\d+", s):
            # EDIABAS `F_ORT_NR` is returned as decimal integer string; guard length before int() (#736)
            s_strip = s.lstrip("0")
            if not s_strip or len(s_strip) > 10:
                continue
            res = _fmt_int(int(s_strip, 10))
            if res:
                return res
        else:
            hx = s.replace(" ", "")
            if hx and re.fullmatch(r"[0-9A-F]+", hx):
                res = _fmt_hex(hx)
                if res:
                    return res
    return None


def parse_all_dtc_hex_candidates(row: dict[str, Any]) -> list[tuple[str, str]]:
    """Extracts all syntactically valid `(field_name, normalized_hex)` DTC codes from a single row for conflict detection (#735)."""
    row_u = {str(k).upper(): v for k, v in row.items()}
    found: list[tuple[str, str]] = []
    for k in ("F_HEX_CODE", "F_ORT_HEX", "F_ORT_NR", "F_ORT"):
        if k in row_u and row_u[k] not in (None, ""):
            c = parse_dtc_hex({k: row_u[k]})
            if c:
                found.append((k, c))
    return found


def extract_first_value(
    job_res: dict[str, Any],
    key_hints: tuple[str, ...],
    *,
    include_metadata: bool = False,
) -> Any:
    """Safely extracts first non-metadata string/scalar value (exact key matches before substring matches, prefers _WERT; #479)."""
    if not job_res.get("ok"):
        return None
    hints_u = tuple(h.upper() for h in key_hints)
    exact_wert: Any = None
    exact_plain: Any = None
    sub_wert: Any = None
    sub_plain: Any = None
    for row in job_res.get("sets") or []:
        if not isinstance(row, dict):
            continue
        for k, v in row.items():
            ku = str(k).upper()
            if v in (None, ""):
                continue
            if not include_metadata and ku.endswith(("_EINH", "_INFO", "_UNIT", "_BEZ")):
                continue
            is_wert = ku.endswith("_WERT")
            base_k = ku[:-5] if is_wert else ku
            if ku in hints_u or base_k in hints_u:
                if is_wert and exact_wert is None:
                    exact_wert = v
                elif not is_wert and exact_plain is None:
                    exact_plain = v
            elif any(h in ku for h in hints_u):
                if is_wert and sub_wert is None:
                    sub_wert = v
                elif not is_wert and sub_plain is None:
                    sub_plain = v
    for cand in (exact_wert, exact_plain, sub_wert, sub_plain):
        if cand is not None:
            return cand
    return None


def parse_finite_float(val: Any) -> float | None:
    """Strictly parses a finite float from int/float/str (rejects bool, NaN, Inf, and non-numeric strings)."""
    if val in (None, "") or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        num = float(val)
    else:
        s = str(val).strip().replace(",", ".")
        if not re.fullmatch(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", s):
            return None
        num = float(s)
    return num if math.isfinite(num) else None


def extract_numeric_value(job_res: dict[str, Any], key_hints: tuple[str, ...]) -> float | None:
    """Safely extracts a numeric measurement honoring `key_hints` priority order (ignoring bools and metadata fields)."""
    if not job_res.get("ok"):
        return None
    best_rank: tuple[int, int] | None = None  # (hint_index, 0 if _WERT else 1) — lower is better
    best_val: float | None = None
    hints_u = tuple(h.upper() for h in key_hints)
    for row in job_res.get("sets") or []:
        if not isinstance(row, dict):
            continue
        for k, v in row.items():
            ku = str(k).upper()
            if ku.endswith(_META_SUFFIXES) or v in (None, "") or isinstance(v, bool):
                continue
            hint_idx: int | None = None
            for idx, h in enumerate(hints_u):
                if h in ku:
                    hint_idx = idx
                    break
            if hint_idx is None:
                continue
            num = parse_finite_float(v)
            if num is None:
                continue
            rank = (hint_idx, 0 if ku.endswith("_WERT") else 1)
            if best_rank is None or rank < best_rank:
                best_rank = rank
                best_val = num
                if rank == (0, 0):
                    return best_val
    return best_val


def _unit_scale_to_kmh(row: dict[str, Any], key: str) -> float:
    """Returns a scale factor to km/h if a matching speed unit field is present in `row`, else 1.0."""
    ku = str(key).upper()
    base = re.sub(r"_(?:WERT|VAL|VALUE)$", "", ku)
    cand_keys = (f"{base}_EINH", f"{base}_UNIT", f"{ku}_EINH", f"{ku}_UNIT", "EINH", "UNIT")
    raw_unit = ""
    for ck in cand_keys:
        for rk, rv in row.items():
            if str(rk).upper() == ck and rv not in (None, ""):
                raw_unit = str(rv).strip().lower().replace(" ", "")
                break
        if raw_unit:
            break
    if not raw_unit:
        return 1.0
    if raw_unit in ("m/s", "mps", "meter/s", "m/sec", "m/sek"):
        return 3.6
    if raw_unit in ("cm/s", "cm/sec", "cm/sek"):
        return 0.036
    if raw_unit in ("mm/s", "mm/sec", "mm/sek"):
        return 0.0036
    if raw_unit in ("mph", "mi/h", "miles/h"):
        return 1.609344
    return 1.0


def extract_max_numeric_value(job_res: dict[str, Any], key_hints: tuple[str, ...]) -> float | None:
    """Safely extracts the MAXIMUM absolute numeric reading across ALL matching fields/sets.

    Critical for multi-wheel speed telemetry (e.g. DSC GESCHWINDIGKEIT_RAD returning VL/VR/HL/HR):
    a single faulty or zero wheel sensor reading (in either *_WERT or non-*_WERT format) MUST NEVER
    mask motion reported by any other wheel or field.
    """
    if not job_res.get("ok"):
        return None
    hints_u = tuple(h.upper() for h in key_hints)
    is_speed_hint = any(
        tok in h for h in hints_u for tok in ("GESCHWINDIGKEIT", "SPEED", "V_RAD", "RAD_GESCHW")
    )
    all_vals: list[float] = []
    for row in job_res.get("sets") or []:
        if not isinstance(row, dict):
            continue
        for k, v in row.items():
            ku = str(k).upper()
            if ku.endswith(_META_SUFFIXES) or v in (None, "") or isinstance(v, bool):
                continue
            if not any(h in ku for h in hints_u):
                continue
            num = parse_finite_float(v)
            if num is None:
                continue
            scale = _unit_scale_to_kmh(row, str(k)) if is_speed_hint else 1.0
            all_vals.append(abs(num) * scale)
    if all_vals:
        return max(all_vals)
    return None


def _sanitize_json_strict(val: Any) -> Any:
    """Replaces non-finite floats (NaN/Inf) with None so MCP JSON output is always RFC 8259 compliant (#367)."""
    if isinstance(val, float):
        return val if math.isfinite(val) else None
    if isinstance(val, dict):
        return {k: _sanitize_json_strict(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_sanitize_json_strict(v) for v in val]
    if isinstance(val, tuple):
        return [_sanitize_json_strict(v) for v in val]
    return val


def json_dumps(data: Any) -> str:
    return json.dumps(_sanitize_json_strict(data), indent=2, ensure_ascii=False, allow_nan=False, default=str)


def json_bounded(
    data: Any,
    *,
    exports_dir: Path | None = None,
    max_bytes: int = 80_000,
    spill_prefix: str = "mcp_output",
    write_overflow_file: bool = True,
    existing_export_path: str = "",
) -> str:
    """Serializes to JSON and spills oversized payloads (> max_bytes) cleanly to exports_dir."""
    if int(max_bytes) < 64:
        raise ValueError(f"max_bytes must be >= 64 to fit minimal JSON envelope, got {max_bytes}")
    txt = json_dumps(data)
    if len(txt.encode("utf-8")) <= max_bytes or (exports_dir is None and write_overflow_file and not existing_export_path):
        return txt
    spill_path_str = existing_export_path or ""
    export_err = ""
    if not spill_path_str and write_overflow_file and exports_dir is not None:
        from .file_io import atomic_write_text

        try:
            exports_dir.mkdir(parents=True, exist_ok=True)
            tag = unique_tag()
            spill_path = exports_dir / f"{safe_filename_slug(spill_prefix)}_{tag}.json"
            # Atomic write with Windows PermissionError retry so transient locks/interruptions never leave corrupt JSON (#584, #715)
            atomic_write_text(spill_path, txt)
            spill_path_str = str(spill_path)
        except OSError as exc:
            export_err = f"{type(exc).__name__}: {exc}"
    summary: dict[str, Any] = {
        "ok": data.get("ok", True) if isinstance(data, dict) else True,
        "truncated": True,
        "full_output_bytes": len(txt.encode("utf-8")),
        "full_output_path": spill_path_str,
        "note": (
            f"Response exceeded {max_bytes} bytes; full JSON saved to disk."
            if spill_path_str
            else (
                f"Response exceeded {max_bytes} bytes; full export failed ({export_err}), returning bounded summary."
                if export_err
                else f"Response exceeded {max_bytes} bytes; save_export disabled, returning bounded summary."
            )
        ),
    }
    if export_err:
        summary["export_error"] = export_err
    # Always preserve critical error & unresolved-bus metadata BEFORE data preview keys even under tight max_bytes (#585)
    priority_err_keys = (
        "error_code",
        "error",
        "remediation",
        "blocked_by_safety",
        "execution_state",
        "bus_latched_unresolved",
        "unresolved_operation",
    )
    if isinstance(data, dict):
        for ek in priority_err_keys:
            if ek in data and ek not in summary:
                ev = data[ek]
                if isinstance(ev, str) and len(ev) > 220:
                    ev = ev[:220] + "..."
                summary[ek] = ev
                if len(json_dumps(summary).encode("utf-8")) > max_bytes:
                    if isinstance(ev, str) and len(ev) > 64:
                        summary[ek] = ev[:64] + "..."
                        if len(json_dumps(summary).encode("utf-8")) > max_bytes:
                            del summary[ek]
                    else:
                        del summary[ek]
        omitted_keys: list[str] = []
        base_overhead = len(json_dumps(summary).encode("utf-8"))
        # Reserve room for omitted_keys metadata so final UTF-8 size strictly respects max_bytes
        budget_limit = max(0, max_bytes - min(256, max_bytes // 4))
        for k, v in data.items():
            if k in summary:
                continue
            cur_size = len(json_dumps(summary).encode("utf-8"))
            remaining_budget = budget_limit - cur_size
            if remaining_budget <= 128:
                omitted_keys.append(k)
                continue
            if isinstance(v, (str, int, float, bool)) or v is None:
                val = v if not isinstance(v, str) or len(v) <= 500 else v[:500] + "... [truncated]"
                summary[k] = val
                if len(json_dumps(summary).encode("utf-8")) > budget_limit:
                    del summary[k]
                    omitted_keys.append(k)
            elif isinstance(v, list):
                cnt_key = f"{k}_count"
                if cnt_key in data or cnt_key in summary:
                    cnt_key = f"_{k}_truncated_count"
                prev_key = f"{k}_preview"
                if prev_key in data or prev_key in summary:
                    prev_key = f"_{k}_truncated_preview"
                summary[cnt_key] = len(v)
                preview = []
                item_budget = min(4096, max(0, budget_limit - len(json_dumps(summary).encode("utf-8"))))
                for item in v[:5]:
                    s_item = json_dumps(item)
                    if len(s_item.encode("utf-8")) <= item_budget:
                        preview.append(item)
                        item_budget -= len(s_item.encode("utf-8"))
                    else:
                        if item_budget >= 360:
                            preview.append({"_truncated_item": True, "preview": s_item[:260] + "..."})
                        break
                summary[prev_key] = preview
                if len(json_dumps(summary).encode("utf-8")) > budget_limit:
                    del summary[prev_key]
                    if len(json_dumps(summary).encode("utf-8")) > budget_limit:
                        del summary[cnt_key]
                        omitted_keys.append(k)
            elif isinstance(v, dict):
                s_dict = json_dumps(v)
                d_bytes = len(s_dict.encode("utf-8"))
                if d_bytes <= min(2000, remaining_budget):
                    summary[k] = v
                    if len(json_dumps(summary).encode("utf-8")) > budget_limit:
                        del summary[k]
                        omitted_keys.append(k)
                else:
                    sum_key = f"{k}_summary"
                    if sum_key in data or sum_key in summary:
                        sum_key = f"_{k}_truncated_summary"
                    sum_obj = {
                        "ok": v.get("ok") if "ok" in v else None,
                        "keys": list(v.keys())[:20],
                        "bytes": d_bytes,
                    }
                    summary[sum_key] = sum_obj
                    if len(json_dumps(summary).encode("utf-8")) > budget_limit:
                        del summary[sum_key]
                        omitted_keys.append(k)
        if omitted_keys:
            summary["omitted_keys"] = omitted_keys[:40]
            if len(json_dumps(summary).encode("utf-8")) > max_bytes:
                summary["omitted_keys"] = omitted_keys[:10]
                if len(json_dumps(summary).encode("utf-8")) > max_bytes:
                    del summary["omitted_keys"]
        _ = base_overhead
    out = json_dumps(summary)
    if len(out.encode("utf-8")) <= max_bytes:
        return out
    # Pull error metadata from original `data` (not trimmed `summary`) so compact fallbacks never lose error_code/error/latch
    src_err: dict[str, Any] = {}
    if isinstance(data, dict):
        for ek in ("error_code", "error", "export_error", "execution_state", "bus_latched_unresolved"):
            if ek in data and data[ek] is not None:
                src_err[ek] = data[ek]
    if export_err and "export_error" not in src_err:
        src_err["export_error"] = export_err
    minimal: dict[str, Any] = {
        "ok": summary.get("ok", True),
        "truncated": True,
        "full_output_bytes": summary["full_output_bytes"],
        "full_output_path": summary["full_output_path"],
    }
    for ek in ("error_code", "error", "export_error", "execution_state", "bus_latched_unresolved"):
        if ek in src_err:
            ev = src_err[ek]
            if isinstance(ev, str) and len(ev) > 120:
                ev = ev[:120] + "..."
            minimal[ek] = ev
    compact = json.dumps(_sanitize_json_strict(minimal), separators=(",", ":"), ensure_ascii=False, allow_nan=False, default=str)
    if len(compact.encode("utf-8")) <= max_bytes:
        return compact
    tiny_obj: dict[str, Any] = {"ok": summary.get("ok", True), "truncated": True}
    for ek in ("error_code", "execution_state", "bus_latched_unresolved"):
        if ek in src_err:
            tiny_obj[ek] = src_err[ek]
    if "error" in src_err:
        ev_s = str(src_err["error"])
        tiny_obj["error"] = ev_s[:64] + ("..." if len(ev_s) > 64 else "")
    if summary.get("full_output_path"):
        tiny_obj["full_output_name"] = Path(str(summary["full_output_path"])).name
    tiny = json.dumps(_sanitize_json_strict(tiny_obj), separators=(",", ":"), ensure_ascii=False, allow_nan=False, default=str)
    if len(tiny.encode("utf-8")) <= max_bytes:
        return tiny
    if "error_code" in src_err:
        min_err = json.dumps(_sanitize_json_strict({"ok": summary.get("ok", True), "truncated": True, "error_code": src_err["error_code"]}), separators=(",", ":"), ensure_ascii=False, allow_nan=False, default=str)
        if len(min_err.encode("utf-8")) <= max_bytes:
            return min_err
    return json.dumps(_sanitize_json_strict({"ok": summary.get("ok", True), "truncated": True}), separators=(",", ":"), allow_nan=False, default=str)


def err_response(code: str, message: str, *, remediation: str = "", extra: dict[str, Any] | None = None) -> str:
    """Always guarantees top-level `ok=False`, `error_code`, and `error` (extra can NEVER overwrite them!)."""
    payload: dict[str, Any] = {}
    if extra:
        payload.update(extra)
    payload["ok"] = False
    payload["error_code"] = code
    payload["error"] = message
    if remediation:
        payload["remediation"] = remediation
    return json_dumps(payload)


_ACTIVE_TOOL_OBSERVER: Any = None


def set_tool_observer(observer: Any) -> None:
    """Registers an optional fail-silent observer (`on_tool_start` / `on_tool_end`) for live UI cockpit telemetry."""
    global _ACTIVE_TOOL_OBSERVER
    _ACTIVE_TOOL_OBSERVER = observer


def _unresolved_latch_err_response(
    exc: Exception,
    unres_latch: dict[str, Any],
    *,
    timed_out: bool = False,
) -> str:
    """Single source of truth for ERR_EXECUTION_STATE_UNKNOWN MCP error envelopes in wrap_tool_errors."""
    if timed_out:
        msg = f"Live operation timed out after execution started ({exc}); execution state is UNKNOWN and vehicle bus is latched safely."
    else:
        detail = str(exc) if isinstance(exc, RuntimeError) else f"{type(exc).__name__}: {exc}"
        msg = f"Live operation failed after execution started ({detail}); execution state is UNKNOWN and vehicle bus is latched safely."
    return err_response(
        "ERR_EXECUTION_STATE_UNKNOWN",
        msg,
        remediation="Do NOT auto-retry. Verify ECU and fault state before clearing the unresolved bus latch via vehicle_safety_preflight(action='clear_unresolved_bus_state', operator_verified_ecu_state=True).",
        extra={
            "execution_state": "UNKNOWN",
            "bus_latched_unresolved": bool(unres_latch.get("persisted", True)),
            "unresolved_operation": unres_latch,
        },
    )


def wrap_tool_errors(fn: Callable[..., str] | None = None, *, observer: Any = None) -> Any:
    """Converts unhandled runtime/bus/worker/OS/XML exceptions into clean structured MCP error JSON."""
    if fn is None:
        return lambda f: wrap_tool_errors(f, observer=observer)

    tool_name = getattr(fn, "__name__", "mcp_tool")

    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> str:
        obs = observer if observer is not None else _ACTIVE_TOOL_OBSERVER
        call_id = ""
        if obs is not None:
            try:
                call_id = obs.on_tool_start(tool_name, kwargs)
            except Exception:
                call_id = ""
        try:
            out = fn(*args, **kwargs)
        except UnresolvedExecutionError as e:
            out = err_response(
                "ERR_EXECUTION_STATE_UNKNOWN",
                str(e),
                remediation="Verify ECU and fault state before clearing the unresolved bus latch via vehicle_safety_preflight(action='clear_unresolved_bus_state', operator_verified_ecu_state=True).",
                extra={
                    "execution_state": "UNKNOWN",
                    "bus_latched_unresolved": True,
                    "unresolved_operation": e.latch,
                    **({"failed_call": e.result} if e.result else {}),
                },
            )
        except BusConflictError as e:
            unres_latch = getattr(e, "_bmw_unresolved_latch", None)
            if isinstance(unres_latch, dict):
                out = _unresolved_latch_err_response(e, unres_latch)
            else:
                out = err_response(
                    "ERR_BUS_CONFLICT",
                    str(e),
                    remediation="Wait for the active bus operation to finish or close persistent E-Sys server connection via esys_ecu_advanced(batch_command='server_close').",
                )
        except TimeoutError as e:
            unres_latch = getattr(e, "_bmw_unresolved_latch", None)
            if isinstance(unres_latch, dict):
                out = _unresolved_latch_err_response(e, unres_latch, timed_out=True)
            else:
                out = err_response(
                    "ERR_WORKER_TIMEOUT",
                    str(e),
                    remediation="Verify vehicle ignition (KL15) and ENET/ICOM link; check worker status before retrying.",
                )
        except (FileNotFoundError, PermissionError, ET.ParseError, ValueError, OSError) as e:
            unres_latch = getattr(e, "_bmw_unresolved_latch", None)
            if isinstance(unres_latch, dict):
                out = _unresolved_latch_err_response(e, unres_latch)
            elif isinstance(e, FileNotFoundError):
                out = err_response("ERR_FILE_NOT_FOUND", str(e))
            elif isinstance(e, PermissionError):
                out = err_response("ERR_PERMISSION_DENIED", str(e))
            elif isinstance(e, ET.ParseError):
                out = err_response("ERR_INVALID_XML", f"XML parse error: {e}")
            elif isinstance(e, ValueError):
                out = err_response("ERR_INVALID_INPUT", str(e))
            else:
                out = err_response("ERR_OS_ERROR", str(e))
        except RuntimeError as e:
            unres_latch = getattr(e, "_bmw_unresolved_latch", None)
            if isinstance(unres_latch, dict):
                out = _unresolved_latch_err_response(e, unres_latch)
            else:
                out = err_response("ERR_WORKER_CRASHED", str(e))
        except Exception as e:
            unres_latch = getattr(e, "_bmw_unresolved_latch", None)
            if isinstance(unres_latch, dict):
                out = _unresolved_latch_err_response(e, unres_latch)
            else:
                out = err_response("ERR_INTERNAL", f"{type(e).__name__}: {e}")
        except BaseException as be:
            # Ensure CancelledError / KeyboardInterrupt also clears inflight observer state (#333)
            if obs is not None:
                try:
                    obs.on_tool_end(call_id, tool_name, kwargs, {"ok": False, "error_code": "ERR_CANCELLED", "error": f"{type(be).__name__}: {be}"})
                except Exception:
                    pass
            raise
        if obs is not None:
            try:
                obs.on_tool_end(call_id, tool_name, kwargs, out)
            except Exception:
                pass
        return out
    return wrapper
