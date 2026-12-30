from __future__ import annotations

import ipaddress
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

from starlette.requests import Request
from starlette.responses import JSONResponse

from ..clients.ista_client import normalize_com_port

STATIC_DIR = Path(__file__).resolve().parent.parent / "ui_static"
_ALLOWED_MEDIA_EXTS = frozenset({".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".bmp", ".pdf"})
_ALLOWED_STATIC_FILES = frozenset({
    "index.html",
    "styles.css",
    "app.js",
    "boot-lang.js",
    "css/tokens.css",
    "css/layout.css",
    "css/components.css",
    "css/panels.css",
    "js/i18n.js",
    "js/state.js",
    "js/charts.js",
    "js/panels-overview.js",
    "js/panels-ista.js",
    "js/panels-esys.js",
    "js/panels-safety.js",
    "js/telemetry.js",
    "js/boot.js",
})
_ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

# Curated fast-polling Read-Only Live Gauges presets (every job is exact-allowlisted in _READ_ONLY_EXACT_JOBS!)
UI_GAUGE_PRESETS: dict[str, dict[str, Any]] = {
    "cockpit_sport_gauges": {
        "name": "Sport Gauges (RPM / Prędkość / Boost / Temp / IBS)",
        "name_en": "Sport Gauges (RPM / Speed / Boost / Temp / IBS)",
        "description": "Pełny pakiet 5 zegarów głównych: obroty silnika, prędkość pojazdu (DSC), doładowanie (boost), temp. cieczy i oleju, napięcie KL30/IBS.",
        "description_en": "Full 5-gauge main package: engine RPM, vehicle speed (DSC), boost pressure, coolant and oil temperature, KL30/IBS voltage.",
        "items": [
            {"label": "rpm", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;INMOT"},
            {"label": "vehicle_speed", "sgbd": "g_dsc", "job": "STATUS_LESEN", "args": "ARG;GESCHWINDIGKEIT_RAD", "prefer_key": "STAT_GESCHWINDIGKEIT_FZG_WERT"},
            {"label": "boost_actual", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;IPLAD", "prefer_key": "STAT_LADEDRUCK_WERT"},
            {"label": "coolant_c", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;ITKUM"},
            {"label": "oil_c", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;ITOEL"},
            {"label": "ibs", "sgbd": "g_motor", "job": "STATUS_MESSWERTE_IBS", "args": "", "prefer_key": "STAT_U_BATT_WERT"},
        ],
    },
    "cockpit_zf8hp_drivetrain": {
        "name": "ZF 8HP + Napęd (Bieg / ATF / Obroty)",
        "name_en": "ZF 8HP + Drivetrain (Gear / ATF / RPM)",
        "description": "Temperatura oleju skrzyni ATF, aktualny bieg, sprzęgło hydrokinetyczne i obroty wej/wyj.",
        "description_en": "ATF transmission oil temperature, current gear, torque converter and input/output shaft speeds.",
        "items": [
            {"label": "rpm", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;INMOT"},
            {"label": "atf_c", "sgbd": "gsb231", "job": "STATUS_LESEN", "args": "ARG;GETRIEBEOELTMEPERATUR_WERT"},
            {"label": "gear", "sgbd": "gsb231", "job": "STATUS_LESEN", "args": "ARG;ISTGANG"},
            {"label": "io_rpm", "sgbd": "gsb231", "job": "STATUS_LESEN", "args": "ARG;EINAUSGANG_DREHZAHL"},
        ],
    },
    "cockpit_diesel_dpf": {
        "name": "Diesel DDE / DPF Monitor",
        "name_en": "Diesel DDE / DPF Monitor",
        "description": "Ciśnienie różnicowe DPF, temperatura spalin, stan regeneracji.",
        "description_en": "DPF differential pressure, exhaust gas temperature, regeneration state.",
        "items": [
            {"label": "rpm", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;INMOT"},
            {"label": "dpf_diff", "sgbd": "d70bx7a0", "job": "STATUS_DIFFERENZDRUCK_CSF", "args": ""},
            {"label": "dpf_egt", "sgbd": "d70bx7a0", "job": "STATUS_ABGASTEMPERATUR_CSF", "args": ""},
            {"label": "dpf_regen", "sgbd": "d70bx7a0", "job": "STATUS_REGENERATION_CSF", "args": ""},
        ],
    },
}

_ALLOWED_UI_INTERFACES = frozenset({
    "ENET", "ETHERNET", "DOIP", "ENET_LOCAL", "ENET_DIRECT",
    "ICOM", "ICOM_ENET", "ICOM_DIRECT", "ICOM_P", "ICOM_DCAN", "ICOM_D", "ICOM_VCPI", "ICOM_DOIP",
    "DCAN", "KDCAN", "K+DCAN", "KCAN", "STD:OBD", "OBD", "OMITEC", "SERIAL",
})
_SERIAL_UI_INTERFACES = frozenset({"DCAN", "KDCAN", "K+DCAN", "KCAN", "STD:OBD", "OBD", "OMITEC", "SERIAL"})


def _ui_iface_family(iface_s: str) -> str:
    if not iface_s:
        return ""
    if iface_s in _SERIAL_UI_INTERFACES:
        return "dcan"
    if iface_s.startswith("ICOM"):
        return "icom"
    return "enet"


def _parse_host_header(host_val: str, *, default_port: int | None = None) -> tuple[str, int | None] | None:
    """Parses an HTTP Host header (IPv4/hostname or bracketed IPv6) and enforces valid port range 1..65535."""
    h = (host_val or "").strip().lower()
    if not h:
        return None
    if h.startswith("["):
        end_b = h.find("]")
        if end_b <= 1:
            return None
        host_part = h[1:end_b]
        rest = h[end_b + 1:]
        if not rest:
            return host_part, default_port
        if not rest.startswith(":") or not (rest[1:].isascii() and rest[1:].isdigit()):
            return None
        port_num = int(rest[1:])
        return (host_part, port_num) if 1 <= port_num <= 65535 else None
    host_part, sep, port_s = h.partition(":")
    if not host_part:
        return None
    if not sep:
        return host_part, default_port
    if not (port_s.isascii() and port_s.isdigit()):
        return None
    port_num = int(port_s)
    return (host_part, port_num) if 1 <= port_num <= 65535 else None


def _is_loopback_host_header(host_val: str, *, allow_testserver: bool = False) -> bool:
    h = (host_val or "").strip().lower()
    if allow_testserver and h == "testserver":
        return True
    parsed = _parse_host_header(h)
    if parsed is None:
        return False
    host_part, _ = parsed
    if h.startswith("["):
        return host_part == "::1"
    return host_part in ("127.0.0.1", "localhost")


def _is_same_loopback_origin(origin_val: str, host_hdr: str) -> bool:
    """Requires Origin to be http(s) on loopback AND match the exact Host header (hostname + port) to block cross-port local CSRF."""
    try:
        parsed = urlparse(origin_val.strip())
    except Exception:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    orig_host = (parsed.hostname or "").strip().lower()
    if orig_host not in ("127.0.0.1", "localhost", "::1"):
        return False
    default_port = 443 if parsed.scheme == "https" else 80
    try:
        raw_orig_port = parsed.port
    except ValueError:
        return False
    orig_port = raw_orig_port if raw_orig_port is not None else default_port
    if not (1 <= orig_port <= 65535):
        return False
    parsed_host = _parse_host_header(host_hdr, default_port=default_port)
    if parsed_host is None:
        return False
    req_host, req_port = parsed_host
    return orig_host == req_host and orig_port == req_port


def _validate_ui_enet_target(interface: str, target: str) -> str | None:
    t = (target or "").strip()
    if not t:
        return None
    if interface in _SERIAL_UI_INTERFACES:
        if normalize_com_port(t):
            return None
        return f"Invalid COM port target '{target}' for {interface}."
    host_only = t
    if ":" in t and not t.startswith("["):
        h, _, p = t.rpartition(":")
        if p.isascii() and p.isdigit() and 1 <= int(p) <= 65535:
            host_only = h
    try:
        ip = ipaddress.ip_address(host_only.strip("[]"))
    except ValueError:
        return f"Invalid IP address target '{target}' for UI live telemetry."
    if ip.is_unspecified or ip.is_multicast or not (ip.is_private or ip.is_link_local or ip.is_loopback):
        return f"Refusing non-local/public IP target '{target}' from the read-only Cockpit."
    return None


def _safe_resolve_under(base_dir: Path, rel_path: str) -> Path | None:
    """Strictly resolves `rel_path` under `base_dir`, rejecting traversal, absolute paths, and symlink escapes."""
    raw = (rel_path or "").strip().replace("\\", "/").lstrip("/")
    if not raw or ".." in Path(raw).parts or ":" in raw:
        return None
    try:
        base_resolved = base_dir.resolve()
        candidate = (base_resolved / raw).resolve()
        if not candidate.is_relative_to(base_resolved):
            return None
        return candidate
    except Exception:
        return None


def _rel_media_url(exports_dir: Path, file_path: str) -> str:
    try:
        base = exports_dir.resolve()
        p = Path(file_path).resolve()
        if p.is_relative_to(base) and p.suffix.lower() in _ALLOWED_MEDIA_EXTS:
            rel = p.relative_to(base).as_posix()
            return f"/api/media/{quote(rel, safe='/')}"
    except Exception:
        pass
    return ""


def _sanitize_json_strict(obj: Any) -> Any:
    """Recursively replaces non-finite floats (NaN/Inf), tuples, and lone UTF-16 surrogates so strict Starlette JSONResponse never 500s (#185)."""
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, str):
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in obj):
            return obj.encode("utf-8", errors="replace").decode("utf-8")
        return obj
    if isinstance(obj, dict):
        return {
            _sanitize_json_strict(str(k)): _sanitize_json_strict(v)
            for k, v in obj.items()
        }
    if isinstance(obj, (list, tuple)):
        return [_sanitize_json_strict(v) for v in obj]
    return obj


def _parse_int_qp(request: Request, name: str, default: int, lo: int, hi: int) -> tuple[int | None, JSONResponse | None]:
    raw = request.query_params.get(name)
    if raw is None or not raw.strip():
        return default, None
    try:
        val = int(raw.strip())
    except ValueError:
        return None, JSONResponse(
            {"ok": False, "error_code": "ERR_INVALID_INPUT", "error": f"Query parameter '{name}' must be an integer, got {raw!r}."},
            status_code=400,
        )
    return max(lo, min(val, hi)), None


def _read_audit_tail(audit_dir: Path, limit: int = 60) -> list[dict[str, Any]]:
    collected: list[tuple[float, int, dict[str, Any]]] = []
    seq = 0
    try:
        if not audit_dir.is_dir():
            return []
        files = sorted(
            (p for p in audit_dir.glob("*.jsonl") if p.name != "mcp_live_events.jsonl"),
            key=lambda p: p.name,
            reverse=True,
        )
        for fp in files[:5]:
            try:
                lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for ln in lines:
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    obj = json.loads(ln)
                    if isinstance(obj, dict):
                        obj = _sanitize_json_strict(obj)
                        obj.setdefault("_source", fp.name)
                        ts_val = -1.0
                        raw_ts = obj.get("ts") or obj.get("timestamp_utc")
                        if isinstance(raw_ts, (int, float)) and math.isfinite(float(raw_ts)):
                            ts_val = float(raw_ts)
                        elif isinstance(raw_ts, str) and raw_ts.strip():
                            try:
                                dt = datetime.fromisoformat(raw_ts.strip().replace("Z", "+00:00"))
                                if dt.tzinfo is None:
                                    dt = dt.replace(tzinfo=timezone.utc)
                                ts_val = dt.timestamp()
                            except ValueError:
                                ts_val = -1.0
                        collected.append((ts_val, seq, obj))
                        seq += 1
                except Exception:
                    continue
        collected.sort(key=lambda item: (item[0], item[1]), reverse=True)
        return [item[2] for item in collected[:limit]]
    except Exception:
        pass
    return []


def _safe_path_mtime(p: Path) -> float | None:
    try:
        return p.stat().st_mtime
    except OSError:
        return None


def _scan_backups(backups_dir: Path, limit: int = 30) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        if not backups_dir.is_dir():
            return []
        backups_res = backups_dir.resolve()
        candidates: list[tuple[tuple[int, float, float, str], float, str, Path]] = []

        def _is_confined_dir(d_path: Path) -> bool:
            try:
                return not d_path.is_symlink() and d_path.is_dir() and d_path.resolve().is_relative_to(backups_res)
            except OSError:
                return False

        def _is_confined_manifest(m_path: Path, parent_res: Path) -> bool:
            try:
                return not m_path.is_symlink() and m_path.is_file() and m_path.resolve().is_relative_to(parent_res)
            except OSError:
                return False

        def _backup_cand_sort_key(d_path: Path, mt: float) -> tuple[int, float, float, str]:
            created_ts = -1.0
            has_valid = 0
            try:
                d_res = d_path.resolve()
            except OSError:
                return (has_valid, created_ts, mt, d_path.name)
            mp = d_path / "golden_manifest.json"
            if not _is_confined_manifest(mp, d_res):
                mp = d_path / "manifest.json"
            if _is_confined_manifest(mp, d_res):
                try:
                    md = json.loads(mp.read_text(encoding="utf-8"))
                    if isinstance(md, dict):
                        raw_c = str(md.get("created_utc") or "").strip()
                        if raw_c:
                            c_dt = datetime.fromisoformat(raw_c.replace("Z", "+00:00"))
                            if c_dt.tzinfo is None:
                                c_dt = c_dt.replace(tzinfo=timezone.utc)
                            created_ts = c_dt.timestamp()
                            has_valid = 1
                except Exception:
                    pass
            return (has_valid, created_ts, mt, d_path.name)

        for top in backups_dir.iterdir():
            try:
                if not _is_confined_dir(top):
                    continue
                top_res = top.resolve()
                if _is_confined_manifest(top / "golden_manifest.json", top_res) or _is_confined_manifest(top / "manifest.json", top_res):
                    mt = _safe_path_mtime(top)
                    if mt is not None:
                        candidates.append((_backup_cand_sort_key(top, mt), mt, top.name, top))
                # Always also inspect nested subdirectories so nested backups inside a flat dir are discovered (#557)
                for sub in top.iterdir():
                    try:
                        if not _is_confined_dir(sub):
                            continue
                        sub_res = sub.resolve()
                        if _is_confined_manifest(sub / "golden_manifest.json", sub_res) or _is_confined_manifest(sub / "manifest.json", sub_res):
                            mt = _safe_path_mtime(sub)
                            if mt is not None:
                                candidates.append((_backup_cand_sort_key(sub, mt), mt, f"{top.name}/{sub.name}", sub))
                    except OSError:
                        continue
            except OSError:
                continue
        # Sort by manifest created_utc first, matching SafetyGate._backup_sort_key (#558)
        candidates.sort(key=lambda item: item[0], reverse=True)
        for _skey, cand_mtime, rel_dir, d in candidates:
            if len(rows) >= limit:
                break
            try:
                if not _is_confined_dir(d):
                    continue
                d_res = d.resolve()
                manifest_p = d / "golden_manifest.json"
                if not _is_confined_manifest(manifest_p, d_res):
                    manifest_p = d / "manifest.json"
                manifest: dict[str, Any] = {}
                manifest_corrupt = False
                if _is_confined_manifest(manifest_p, d_res):
                    try:
                        parsed_m = json.loads(manifest_p.read_text(encoding="utf-8"))
                        if isinstance(parsed_m, dict):
                            manifest = parsed_m
                        else:
                            manifest_corrupt = True
                    except Exception:
                        manifest_corrupt = True
                files = sorted(p.name for p in d.iterdir() if not p.is_symlink() and p.is_file())
                raw_m_files = manifest.get("files")
                m_files: dict[str, Any] = raw_m_files if isinstance(raw_m_files, dict) else {}

                def _resolve_manifest_rel(raw_mp: str) -> str:
                    if not raw_mp:
                        return ""
                    p_raw = Path(raw_mp)
                    cands: list[Path] = []
                    if not p_raw.is_absolute():
                        cands.append(d / p_raw)
                    else:
                        cands.append(p_raw)
                        raw_pts = [pt for pt in p_raw.parts if pt not in (p_raw.anchor, "", ".", "..")]
                        for depth in range(min(len(raw_pts), 5), 0, -1):
                            cands.append(d.joinpath(*raw_pts[-depth:]))
                    for cp in cands:
                        try:
                            if cp.is_file():
                                rel_sub = cp.resolve().relative_to(d_res).as_posix()
                                return f"{rel_dir}/{rel_sub}"
                        except (ValueError, OSError):
                            continue
                    return ""

                # Resolve manifest-declared FA & SVT (including nested subdirs & custom filenames, #556)
                fa_rel = _resolve_manifest_rel(str(m_files.get("fa_xml") or "").strip())
                svt_rel = ""
                svt_soll_rel = ""
                for m_key in ("svt_ist_xml", "svt_vcm_xml"):
                    svt_rel = _resolve_manifest_rel(str(m_files.get(m_key) or "").strip())
                    if svt_rel:
                        break
                if not svt_rel:
                    for f in files:
                        fl = f.lower()
                        if fl.endswith(".xml") and "svt" in fl and "soll" not in fl:
                            svt_rel = f"{rel_dir}/{f}"
                            break
                if not svt_rel:
                    # Distinguish target/planned SVT_soll from actual read SVT (#559)
                    for f in files:
                        fl = f.lower()
                        if fl.endswith(".xml") and "svt" in fl and "soll" in fl:
                            svt_soll_rel = f"{rel_dir}/{f}"
                            break
                has_fa = bool(fa_rel) or any("fa" in f.lower() and f.lower().endswith(".xml") for f in files)
                has_svt = bool(svt_rel)
                has_ncd_files = any(f.lower().endswith(".ncd") for f in files) or any(
                    k.startswith("ncd_") for k in m_files
                )
                if not has_ncd_files and (d / "ncds").is_dir():
                    try:
                        has_ncd_files = any(
                            np.is_file() and np.suffix.lower() == ".ncd"
                            for np in (d / "ncds").iterdir()
                        )
                    except OSError:
                        has_ncd_files = False
                rows.append({
                    "name": rel_dir,
                    "mtime": cand_mtime,
                    "created_utc": manifest.get("created_utc", ""),
                    "vin": manifest.get("vin") or (rel_dir.split("/")[0] if "/" in rel_dir else ""),
                    "ok": False if (manifest_corrupt or not (has_fa and has_svt)) else None,
                    "declared_ok": manifest.get("ok") if not manifest_corrupt else False,
                    "verified": False,
                    "manifest_corrupt": manifest_corrupt,
                    "file_count": len(files),
                    "files": files[:25],
                    "svt_rel": svt_rel,
                    **({"svt_soll_rel": svt_soll_rel, "has_svt_soll": True, "svt_kind": "soll_only"} if (svt_soll_rel and not svt_rel) else {}),
                    "manifest_rel": f"{rel_dir}/{manifest_p.name}" if manifest_p.is_file() else "",
                    "has_ncds": has_ncd_files,
                    "has_fa": has_fa,
                    "has_svt": has_svt,
                })
            except Exception:
                continue
    except Exception:
        pass
    return rows


def _scan_exports(exports_dir: Path, limit: int = 40) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        if not exports_dir.is_dir():
            return []
        base_resolved = exports_dir.resolve()
        scored: list[tuple[float, int, Path, str]] = []
        for p in exports_dir.rglob("*"):
            try:
                if p.is_symlink() or not p.is_file():
                    continue
                if p.suffix.lower() not in (".json", ".xml", ".txt", ".tsv", ".log", ".csv", ".svg", ".md"):
                    continue
                st = p.stat()
                rel = p.resolve().relative_to(base_resolved).as_posix()
                scored.append((st.st_mtime, st.st_size, p, rel))
            except (OSError, ValueError):
                continue
        scored.sort(key=lambda item: item[0], reverse=True)
        for mtime_v, size_v, p, rel in scored[:limit]:
            kind = "export"
            low = p.name.lower()
            ext = p.suffix.lower()
            if "telemetry" in low:
                kind = "telemetry"
            elif "diff" in low:
                kind = "diff"
            elif ext == ".xml" and "svt" in low:
                kind = "svt"
            elif ext == ".xml" and (low == "fa.xml" or low.startswith(("fa_", "fa-")) or "_fa_" in low or "_fa." in low or "-fa." in low):
                kind = "fa"
            elif "health" in low or "dtc" in low or "audit" in low or ext == ".md":
                kind = "health"
            rows.append({
                "name": p.name,
                "rel": rel,
                "kind": kind,
                "size_bytes": size_v,
                "mtime": mtime_v,
            })
    except Exception:
        pass
    return rows


def _parse_scalar_float(v: Any) -> float | None:
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        f = float(v)
        return f if math.isfinite(f) else None
    s = str(v).strip().replace(",", ".")
    if not re.fullmatch(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", s):
        return None
    f = float(s)
    return f if math.isfinite(f) else None


def _extract_scalar_reading(
    rd: dict[str, Any],
    *,
    prefer_key: str = "",
    label: str = "",
) -> dict[str, Any]:
    """Extracts a clean numeric value + unit + key from an EDIABAS job result for real-time gauges."""
    if not isinstance(rd, dict) or not rd.get("ok"):
        err_msg = (rd.get("error_text") or rd.get("error")) if isinstance(rd, dict) else "read_failed"
        return {"ok": False, "value": None, "unit": "", "key": "", "error": err_msg or "read_failed"}
    sets = rd.get("sets") or []
    pref_u = (prefer_key or "").strip().upper()
    lbl_l = (label or "").strip().lower()
    want_voltage = any(tok in lbl_l for tok in ("ibs", "ubatt", "volt", "kl30", "klemme_30", "klemme30", "spannung"))
    candidates: list[tuple[str, float, str, bool]] = []
    text_candidates: list[tuple[str, Any, str]] = []
    for row in sets:
        if not isinstance(row, dict):
            continue
        for k, v in row.items():
            ku = str(k).upper()
            if ku in ("JOB_STATUS", "OBJECT", "SAETZE", "VARIANTE") or ku.endswith(("_EINH", "_INFO", "_UNIT", "_NAME", "_BEZ")):
                continue
            num = _parse_scalar_float(v)
            if num is None:
                # Preserve meaningful non-numeric status/gear/boolean readings (#289)
                if isinstance(v, bool) or (isinstance(v, str) and v.strip() and not ku.endswith("_INFO")):
                    text_candidates.append((str(k), v.strip() if isinstance(v, str) else v, ""))
                continue
            unit_base = str(k)[:-5] if ku.endswith("_WERT") else str(k)
            unit = str(
                row.get(f"{unit_base}_EINH")
                or row.get(f"{k}_EINH")
                or row.get(f"{unit_base}_UNIT")
                or row.get(f"{k}_UNIT")
                or ""
            )
            candidates.append((str(k), num, unit, ku.endswith("_WERT")))

    def _finish(chosen: tuple[str, float, str, bool], *, scale_mv: bool = False) -> dict[str, Any]:
        ck, cv, cu, _ = chosen
        if scale_mv and cu.strip().lower() in ("mv", "millivolt", "millivolts"):
            cv = round(cv / 1000.0, 3)
            cu = "V"
        return {"ok": True, "value": cv, "unit": cu, "key": ck}

    if pref_u:
        for cand in candidates:
            if cand[0].upper() == pref_u:
                return _finish(cand, scale_mv=want_voltage)
        for tk, tv, tu in text_candidates:
            if tk.upper() == pref_u:
                return {"ok": True, "value": tv, "unit": tu, "key": tk}
        # When caller explicitly requested a specific prefer_key that is missing, do NOT substitute an unrelated field (#290)!
        return {"ok": False, "value": None, "unit": "", "key": "", "error": f"Requested key '{prefer_key}' not present in response"}

    if not candidates:
        if text_candidates and not want_voltage:
            tk, tv, tu = text_candidates[0]
            return {"ok": True, "value": tv, "unit": tu, "key": tk}
        return {"ok": True, "value": None, "unit": "", "key": ""}

    if want_voltage:
        volt_scored: list[tuple[int, tuple[str, float, str, bool]]] = []
        for cand in candidates:
            ku = cand[0].upper()
            uu = cand[2].strip().lower()
            if any(bad in ku for bad in ("_T_", "TEMP", "_I_", "STROM", "SOC", "SOH", "AH")):
                continue
            if ku == "STAT_U_BATT_WERT":
                volt_scored.append((0, cand))
            elif any(tok in ku for tok in ("U_BATT", "UBATT", "KL30", "KLEMME_30", "SPANNUNG", "VOLT")):
                volt_scored.append((1 if cand[3] else 2, cand))
            elif uu in ("v", "volt", "volts", "mv", "millivolt", "millivolts"):
                volt_scored.append((3 if cand[3] else 4, cand))
        if volt_scored:
            volt_scored.sort(key=lambda x: x[0])
            return _finish(volt_scored[0][1], scale_mv=True)
        # Do NOT fall through to non-voltage IBS fields like SOC% when voltage was requested (#18)!
        return {"ok": False, "error": "No voltage measurement found in response"}

    for cand in candidates:
        if cand[3]:
            return _finish(cand)
    return _finish(candidates[0])
