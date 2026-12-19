from __future__ import annotations

import asyncio
import ipaddress
import json
import math
import mimetypes
import threading
import time
import webbrowser
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator
from urllib.parse import quote, urlparse

from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from .arbiter import BusConflictError, VehicleBusArbiter
from .bmw_dictionaries import (
    FSC_DESCRIPTIONS,
    SFA_TOKEN_DESCRIPTIONS,
    SVT_ECU_DESCRIPTIONS,
    SVT_PROCESS_CLASS_DESCRIPTIONS,
    describe_svt_xml,
)
from .cheatsheets import CheatsheetCatalog
from .clients.ista_client import IstaDotNetClient, normalize_com_port
from .clients.ista_kb import IstaKnowledgeBase
from .config import BridgeConfig
from .diagnostics import is_unresolved_response
from .mcp_helpers import is_ediabas_job_mutating
from .opencafdmap import OpenCafdMapStore
from .presets import ALL_TELEMETRY_PRESETS, UNIVERSAL_ECU_ADDR_MAP
from .safety import is_valid_sgbd_name, is_valid_vin
from .ui_events import McpUiEventBus, check_ai_priority_shield

STATIC_DIR = Path(__file__).resolve().parent / "ui_static"
_ALLOWED_MEDIA_EXTS = frozenset({".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".bmp", ".pdf"})
_ALLOWED_STATIC_FILES = frozenset({"index.html", "styles.css", "app.js", "boot-lang.js"})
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
        return f"Refusing non-local/public IP target '{target}' from Zero-Write UI."
    return None


class _SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Any) -> Response:
        client_host = request.client.host if request.client else ""
        allow_test = client_host == "testclient"
        host_hdr = request.headers.get("host", "")
        if not _is_loopback_host_header(host_hdr, allow_testserver=allow_test):
            return JSONResponse(
                {"ok": False, "error_code": "ERR_FORBIDDEN_HOST", "error": f"Disallowed Host header '{host_hdr}'."},
                status_code=403,
            )
        sec_fetch = (request.headers.get("sec-fetch-site") or "").strip().lower()
        origin_hdr = (request.headers.get("origin") or "").strip()
        if request.url.path.startswith("/api/"):
            if sec_fetch and sec_fetch not in ("same-origin", "none"):
                return JSONResponse(
                    {"ok": False, "error_code": "ERR_FORBIDDEN_CROSS_SITE", "error": f"Disallowed Sec-Fetch-Site '{sec_fetch}' on API."},
                    status_code=403,
                )
            if origin_hdr and not _is_same_loopback_origin(origin_hdr, host_hdr):
                return JSONResponse(
                    {"ok": False, "error_code": "ERR_FORBIDDEN_ORIGIN", "error": f"Disallowed Origin '{origin_hdr}' for Host '{host_hdr}'."},
                    status_code=403,
                )
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/media/"):
            resp.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; sandbox"
        else:
            resp.headers["Content-Security-Policy"] = (
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                "object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
            )
        if request.url.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp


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
    import math
    import re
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


def create_ui_app(
    cfg: BridgeConfig,
    *,
    arbiter: VehicleBusArbiter | None = None,
    ista_kb: IstaKnowledgeBase | None = None,
    ista_net: IstaDotNetClient | None = None,
    event_bus: McpUiEventBus | None = None,
) -> Starlette:
    """Creates the strictly ZERO-WRITE Black & Purple BMW AI Cockpit Starlette ASGI app."""
    eff_arbiter = arbiter or VehicleBusArbiter(
        mutex_name=cfg.safety.bus_mutex_name,
        state_file=Path(cfg.safety.bus_state_file) if cfg.safety.bus_state_file else None,
    )
    owns_kb = ista_kb is None
    eff_kb = ista_kb or IstaKnowledgeBase(cfg)
    eff_event_bus = event_bus or McpUiEventBus(cfg.paths.audit_dir)
    cs_catalog = CheatsheetCatalog(cfg.paths.cheatsheets_dir)
    ocm_store = OpenCafdMapStore(cfg.paths.opencafdmap_dir, cheatsheets_dir=cfg.paths.cheatsheets_dir)

    _ista_net_lock = threading.Lock()
    _live_poll_lock = threading.Lock()
    _ista_net_holder: dict[str, IstaDotNetClient | None] = {"client": ista_net}
    _owns_ista_net = ista_net is None
    _ui_enet_cache_lock = threading.Lock()
    _ui_enet_cache: dict[str, Any] = {"ip": "", "vin": "", "ts": 0.0}
    _sse_clients_lock = threading.Lock()
    _sse_clients_count = 0
    _MAX_SSE_CLIENTS = 16
    _shutdown_flag = threading.Event()
    _shutdown_holder: dict[str, Any] = {"ev": None, "loop": None}

    def _get_ista_net() -> IstaDotNetClient:
        with _ista_net_lock:
            if _shutdown_flag.is_set():
                raise RuntimeError("UI server is shutting down")
            client = _ista_net_holder["client"]
            if client is None:
                client = IstaDotNetClient(cfg)
                _ista_net_holder["client"] = client
            return client

    @asynccontextmanager
    async def _lifespan(app_inst: Starlette) -> AsyncIterator[None]:
        _shutdown_flag.clear()
        ev = asyncio.Event()
        loop = asyncio.get_running_loop()
        _shutdown_holder["ev"] = ev
        _shutdown_holder["loop"] = loop
        app_inst.state.shutdown_ev = ev
        app_inst.state.loop = loop
        try:
            yield
        finally:
            _shutdown_flag.set()
            ev.set()
            if _owns_ista_net:
                with _ista_net_lock:
                    c = _ista_net_holder["client"]
                    _ista_net_holder["client"] = None
                if c is not None:
                    try:
                        c.close()
                    except Exception:
                        pass
            if owns_kb:
                try:
                    eff_kb.close()
                except Exception:
                    pass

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

    _ext_bus_cache_lock = threading.Lock()
    _ext_bus_refresh_lock = threading.Lock()
    _ext_bus_cache: dict[str, Any] = {"ts": 0.0, "data": None}

    def _arbiter_status_cached_external(*, force_refresh: bool = False) -> dict[str, Any]:
        """Always reads fresh arbiter bus/file state, but single-flight caches slow tasklist+PowerShell external scans for 1.5s."""
        st = eff_arbiter.status(check_external=False)
        now_m = time.monotonic()
        cached_ext: dict[str, Any] | None = None
        if not force_refresh:
            with _ext_bus_cache_lock:
                if _ext_bus_cache["data"] is not None and (now_m - float(_ext_bus_cache["ts"])) < 1.5:
                    cached_ext = dict(_ext_bus_cache["data"])
        if cached_ext is None:
            with _ext_bus_refresh_lock:
                now_m2 = time.monotonic()
                if not force_refresh:
                    with _ext_bus_cache_lock:
                        if _ext_bus_cache["data"] is not None and (now_m2 - float(_ext_bus_cache["ts"])) < 1.5:
                            cached_ext = dict(_ext_bus_cache["data"])
                if cached_ext is None:
                    full_st = eff_arbiter.status(check_external=True)
                    ext_part = {
                        "external_bmw_processes": full_st.get("external_bmw_processes") or [],
                        "external_bus_state": full_st.get("external_bus_state") or {},
                    }
                    with _ext_bus_cache_lock:
                        _ext_bus_cache["ts"] = time.monotonic()
                        _ext_bus_cache["data"] = dict(ext_part)
                    return full_st
        st["external_bmw_processes"] = cached_ext["external_bmw_processes"]
        st["external_bus_state"] = cached_ext["external_bus_state"]
        return st

    def _build_state_snapshot() -> dict[str, Any]:
        ai_st = eff_event_bus.read_live_state()
        arb_st = _arbiter_status_cached_external()
        shield = check_ai_priority_shield(cfg, eff_arbiter, eff_event_bus, arbiter_status=arb_st, live_state=ai_st)
        vctx = arb_st.get("last_vehicle") or {}
        dme_addrs = (
            [f"0x{str(a).lower().removeprefix('0x')}" for a in (cfg.safety.protect_dme_addresses_hex or [cfg.safety.protect_dme_address_hex]) if str(a or "").strip()]
            if getattr(cfg.safety, "protect_dme", True)
            else []
        )
        return _sanitize_json_strict({
            "ok": True,
            "ts": time.time(),
            "zero_write_enforced": True,
            "ai_state": ai_st,
            "shield": shield,
            "arbiter": arb_st,
            "vehicle_context": vctx,
            "recent_events": eff_event_bus.read_recent_events(limit=60),
            "audit_tail": _read_audit_tail(cfg.paths.audit_dir, limit=40),
            "safety_config": {
                "dme_protection_enabled": bool(dme_addrs),
                "protected_dme_addresses": dme_addrs,
                "min_voltage_coding_v": cfg.safety.min_voltage_coding_v,
                "min_voltage_flash_v": cfg.safety.min_voltage_flash_v,
                "require_engine_off": cfg.safety.require_engine_off,
                "require_golden_backup": cfg.safety.require_golden_backup,
                "require_measured_telemetry_for_live_writes": cfg.safety.require_measured_telemetry_for_live_writes,
                "allow_mutating_test_automation": False,
                "default_interface": cfg.vehicle.default_interface,
                "default_enet_ip": cfg.vehicle.default_enet_ip,
            },
            "ecu_catalog": UNIVERSAL_ECU_ADDR_MAP[:28],
            "ui_language": getattr(getattr(cfg, "ui", None), "language", "pl"),
        })

    # --- Static frontend ---
    async def index_page(_request: Request) -> Response:
        idx = STATIC_DIR / "index.html"
        if not idx.is_file():
            return HTMLResponse("<h1>BMW AI Cockpit UI assets not found</h1>", status_code=500)
        return FileResponse(idx, media_type="text/html; charset=utf-8")

    async def static_asset(request: Request) -> Response:
        fname = str(request.path_params.get("filename") or "")
        if fname not in _ALLOWED_STATIC_FILES:
            return JSONResponse({"ok": False, "error_code": "ERR_NOT_FOUND", "error": "Asset not found"}, status_code=404)
        fp = STATIC_DIR / fname
        if not fp.is_file():
            return JSONResponse({"ok": False, "error_code": "ERR_NOT_FOUND", "error": "Asset missing"}, status_code=404)
        mt = "text/css; charset=utf-8" if fname.endswith(".css") else ("application/javascript; charset=utf-8" if fname.endswith(".js") else "text/html; charset=utf-8")
        return FileResponse(fp, media_type=mt)

    async def static_font(request: Request) -> Response:
        fname = str(request.path_params.get("filename") or "")
        fonts_dir = STATIC_DIR / "fonts"
        target = _safe_resolve_under(fonts_dir, fname)
        if target is None or not target.is_file() or target.suffix.lower() != ".woff2":
            return JSONResponse({"ok": False, "error_code": "ERR_NOT_FOUND", "error": "Font not found"}, status_code=404)
        return FileResponse(target, media_type="font/woff2", headers={"Cache-Control": "public, max-age=86400"})

    # --- State & SSE Live Stream ---
    async def api_state(_request: Request) -> JSONResponse:
        return JSONResponse(await asyncio.to_thread(_build_state_snapshot))

    def _stat_sig() -> str:
        try:
            sig_parts = []
            for p in (eff_event_bus.state_file, eff_event_bus.events_file, eff_arbiter.state_file):
                if p and p.exists():
                    st = p.stat()
                    sig_parts.append(f"{st.st_mtime_ns}:{st.st_size}")
                else:
                    sig_parts.append("0")
            return "|".join(sig_parts)
        except Exception:
            return str(time.monotonic())

    async def api_events_stream(request: Request) -> Response:
        nonlocal _sse_clients_count
        with _sse_clients_lock:
            if _sse_clients_count >= _MAX_SSE_CLIENTS:
                return JSONResponse(
                    {"ok": False, "error_code": "ERR_TOO_MANY_STREAMS", "error": "Maximum concurrent SSE clients reached."},
                    status_code=429,
                )
            _sse_clients_count += 1

        async def _gen():
            nonlocal _sse_clients_count
            try:
                last_sig = ""
                heartbeat_at = -10.0
                while not _shutdown_flag.is_set():
                    ev = _shutdown_holder.get("ev")
                    if ev is not None and ev.is_set():
                        break
                    if await request.is_disconnected():
                        break
                    now_m = time.monotonic()
                    sig = await asyncio.to_thread(_stat_sig)
                    if sig != last_sig or (now_m - heartbeat_at) >= 1.5:
                        last_sig = sig
                        heartbeat_at = now_m
                        snap = await asyncio.to_thread(_build_state_snapshot)
                        payload = json.dumps(snap, ensure_ascii=False, allow_nan=False, default=str)
                        yield f"event: state\ndata: {payload}\n\n"
                    if _shutdown_flag.is_set():
                        break
                    if ev is not None:
                        try:
                            await asyncio.wait_for(ev.wait(), timeout=0.45)
                            break
                        except asyncio.TimeoutError:
                            pass
                    else:
                        await asyncio.sleep(0.45)
            finally:
                with _sse_clients_lock:
                    _sse_clients_count = max(0, _sse_clients_count - 1)

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
        )

    # --- ISTA+ Offline Knowledge Base (DTC, Repair Images, SVG Wiring Diagrams, Torques, VIN) ---
    async def api_ista_search(request: Request) -> JSONResponse:
        q = (request.query_params.get("q") or "").strip()
        info_type = (request.query_params.get("info_type") or "").strip()
        model = (request.query_params.get("model") or "").strip()
        limit, bad_lim = _parse_int_qp(request, "limit", 20, 1, 50)
        if bad_lim is not None or limit is None:
            return bad_lim or JSONResponse({"ok": False, "error": "Invalid limit"}, status_code=400)
        if not q:
            return JSONResponse({"ok": False, "error_code": "ERR_INVALID_INPUT", "error": "Provide ?q=..."}, status_code=400)
        res = await asyncio.to_thread(eff_kb.search_documents, q, info_type=info_type, model_filter=model, limit=limit)
        return JSONResponse(_sanitize_json_strict(res))

    async def api_ista_fault(request: Request) -> JSONResponse:
        fhex = str(request.path_params.get("fault_hex") or "").strip()
        model = (request.query_params.get("model") or "").strip()
        res = await asyncio.to_thread(eff_kb.lookup_fault_in_kb, fhex, model_filter=model, limit=20)
        return JSONResponse(_sanitize_json_strict(res))

    async def api_ista_document(request: Request) -> JSONResponse:
        doc_id = str(request.path_params.get("doc_id") or "").strip()
        src_db = (request.query_params.get("source_db") or "").strip()
        res = await asyncio.to_thread(
            eff_kb.get_document,
            doc_id,
            export_raw=True,
            export_media=True,
            max_media=16,
            max_chars=36000,
            source_db=src_db,
        )
        if isinstance(res, dict) and isinstance(res.get("exported_media"), list):
            for item in res["exported_media"]:
                if isinstance(item, dict) and item.get("path"):
                    item["url"] = _rel_media_url(cfg.paths.exports_dir, str(item["path"]))
        if isinstance(res, dict) and res.get("exported_path"):
            res["exported_url"] = _rel_media_url(cfg.paths.exports_dir, str(res["exported_path"]))
        return JSONResponse(_sanitize_json_strict(res))

    async def api_ista_wiring(request: Request) -> JSONResponse:
        doc_id = str(request.path_params.get("doc_id") or "").strip()
        src_db = (request.query_params.get("source_db") or "").strip()
        hl_raw = (request.query_params.get("highlight") or "").strip()
        hl = [x.strip() for x in hl_raw.split(",") if x.strip()] if hl_raw else None
        res = await asyncio.to_thread(
            eff_kb.inspect_svg_diagram,
            doc_id,
            highlight_ids=hl,
            export_highlighted=True,
            source_db=src_db,
        )
        if isinstance(res, dict):
            svg_path = res.get("highlighted_svg_path") or res.get("exported_svg_path") or res.get("exported_path") or ""
            if svg_path:
                res["svg_url"] = _rel_media_url(cfg.paths.exports_dir, str(svg_path))
        return JSONResponse(_sanitize_json_strict(res))

    async def api_ista_torques(request: Request) -> JSONResponse:
        q = (request.query_params.get("q") or "").strip()
        model = (request.query_params.get("model") or "").strip()
        if not q:
            return JSONResponse({"ok": False, "error_code": "ERR_INVALID_INPUT", "error": "Provide ?q=..."}, status_code=400)
        torques = await asyncio.to_thread(eff_kb.search_torques, q, model_filter=model, limit=20)
        fluids = await asyncio.to_thread(eff_kb.search_fluids_and_specs, q, model_filter=model, limit=15)
        t_ok = bool(isinstance(torques, dict) and torques.get("ok"))
        f_ok = bool(isinstance(fluids, dict) and fluids.get("ok"))
        errs = []
        if not t_ok:
            errs.append(f"torques: {torques.get('error') if isinstance(torques, dict) else 'failed'}")
        if not f_ok:
            errs.append(f"fluids: {fluids.get('error') if isinstance(fluids, dict) else 'failed'}")
        return JSONResponse(_sanitize_json_strict({
            "ok": t_ok and f_ok,
            "partial_ok": (t_ok or f_ok) and not (t_ok and f_ok),
            **({"error": "; ".join(errs)} if errs else {}),
            "query": q,
            "torques": torques,
            "fluids_and_specs": fluids,
        }))

    async def api_ista_vin(request: Request) -> JSONResponse:
        vin = str(request.path_params.get("vin") or "").strip().upper()
        res = await asyncio.to_thread(eff_kb.decode_vin_offline, vin)
        return JSONResponse(_sanitize_json_strict(res))

    # --- Strictly Confined Media Serving (ISTA repair images & SVG diagrams) ---
    async def api_media(request: Request) -> Response:
        rel = str(request.path_params.get("relpath") or "")
        target = _safe_resolve_under(cfg.paths.exports_dir, rel)
        if target is None or not target.is_file() or target.suffix.lower() not in _ALLOWED_MEDIA_EXTS:
            return JSONResponse({"ok": False, "error_code": "ERR_NOT_FOUND", "error": "Media file not found or disallowed"}, status_code=404)
        mt = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        if target.suffix.lower() == ".svg":
            mt = "image/svg+xml"
        return FileResponse(target, media_type=mt)

    # --- E-Sys Ultra Offline Explorer (SVT, Cheat Sheets, OpenCAFDMap, Backups, Exports, FSC/SFA) ---
    async def api_esys_overview(_request: Request) -> JSONResponse:
        def _collect() -> dict[str, Any]:
            backups = _scan_backups(cfg.paths.backups_dir, limit=25)
            exports = _scan_exports(cfg.paths.exports_dir, limit=35)
            cs_search = cs_catalog.search(query="", limit=150, include_files=True, include_patches=True)
            ocm_sum = ocm_store.summary()
            ocm_custom = ocm_store.list_custom_names(limit=100)

            latest_svt: dict[str, Any] | None = None
            svt_candidates: list[tuple[float, str, Path]] = []
            max_svt_bytes = 512_000
            for b in backups:
                if b.get("svt_rel"):
                    sp = _safe_resolve_under(cfg.paths.backups_dir, b["svt_rel"])
                    if sp and sp.is_file():
                        mt_s = _safe_path_mtime(sp)
                        if mt_s is not None:
                            svt_candidates.append((mt_s, f"backups/{b['svt_rel']}", sp))
            # Scan exports_dir directly for XML SVT files so newer JSON exports cannot evict the latest SVT (#591)
            if cfg.paths.exports_dir.is_dir():
                exp_res = cfg.paths.exports_dir.resolve()
                for sp in cfg.paths.exports_dir.rglob("*.xml"):
                    try:
                        if sp.is_symlink() or not sp.is_file():
                            continue
                        mt_s = _safe_path_mtime(sp)
                        if mt_s is not None:
                            rel_s = sp.resolve().relative_to(exp_res).as_posix()
                            svt_candidates.append((mt_s, f"exports/{rel_s}", sp))
                    except (OSError, ValueError):
                        continue
            svt_candidates.sort(key=lambda item: item[0], reverse=True)
            for _mt_s, src_lbl, sp in svt_candidates:
                try:
                    # Enforce same 512 KB read budget as /api/esys/file preview (#590)
                    if sp.stat().st_size > max_svt_bytes:
                        continue
                    cand_svt = describe_svt_xml(sp)
                    if cand_svt.get("ok") and cand_svt.get("ecus"):
                        latest_svt = {"source": src_lbl, **cand_svt}
                        break
                except Exception:
                    pass

            return {
                "ok": True,
                "backups": backups,
                "exports": exports,
                "cheatsheets": cs_search,
                "opencafdmap": {
                    "summary": ocm_sum,
                    "custom_names": ocm_custom,
                },
                "latest_svt": latest_svt,
                "dictionaries": {
                    "fsc_count": len(FSC_DESCRIPTIONS),
                    "sfa_count": len(SFA_TOKEN_DESCRIPTIONS),
                    "svt_ecu_count": len(SVT_ECU_DESCRIPTIONS),
                    "fsc": FSC_DESCRIPTIONS,
                    "sfa": SFA_TOKEN_DESCRIPTIONS,
                    "svt_ecus": SVT_ECU_DESCRIPTIONS,
                    "process_classes": SVT_PROCESS_CLASS_DESCRIPTIONS,
                },
            }

        return JSONResponse(_sanitize_json_strict(await asyncio.to_thread(_collect)))

    async def api_esys_cheatsheets(request: Request) -> JSONResponse:
        q = (request.query_params.get("q") or "").strip()
        caf_id = (request.query_params.get("caf_id") or "").strip()
        ecu = (request.query_params.get("ecu") or "").strip()
        limit, bad_lim = _parse_int_qp(request, "limit", 100, 1, 250)
        if bad_lim is not None or limit is None:
            return bad_lim or JSONResponse({"ok": False, "error": "Invalid limit"}, status_code=400)
        res = await asyncio.to_thread(cs_catalog.search, query=q, caf_id=caf_id, ecu=ecu, limit=limit, include_files=True, include_patches=True)
        return JSONResponse(_sanitize_json_strict(res))

    async def api_esys_file(request: Request) -> JSONResponse:
        scope = (request.query_params.get("scope") or "exports").strip().lower()
        if scope not in ("exports", "backups"):
            return JSONResponse(
                {"ok": False, "error_code": "ERR_INVALID_INPUT", "error": f"Invalid file scope '{scope}'. Allowed: 'exports', 'backups'."},
                status_code=400,
            )
        rel = (request.query_params.get("rel") or "").strip()
        base = cfg.paths.backups_dir if scope == "backups" else cfg.paths.exports_dir
        target = _safe_resolve_under(base, rel)
        if target is None or not target.is_file():
            return JSONResponse({"ok": False, "error_code": "ERR_NOT_FOUND", "error": "File not found or path disallowed"}, status_code=404)
        ext = target.suffix.lower()
        if ext not in (".json", ".xml", ".txt", ".tsv", ".log", ".csv", ".svg", ".md"):
            return JSONResponse({"ok": False, "error_code": "ERR_SAFETY_BLOCKED", "error": f"Preview disallowed for extension '{ext}'"}, status_code=403)
        def _read_preview() -> tuple[int, bool, str, Any, Any]:
            st_size = target.stat().st_size
            with target.open("rb") as fh:
                head = fh.read(512_001)
            trunc = len(head) > 512_000 or st_size > 512_000
            raw_slice = head[:512_000]
            # Detect UTF-16 & UTF-8 BOM before decoding so JSON with BOM parses cleanly (#592)
            if raw_slice.startswith((b"\xff\xfe", b"\xfe\xff")):
                if trunc and len(raw_slice) % 2 == 1:
                    raw_slice = raw_slice[:-1]
                txt = raw_slice.decode("utf-16", errors="replace")
            elif raw_slice.startswith(b"\xef\xbb\xbf"):
                body = raw_slice[3:]
                if trunc and body:
                    for trim_n in range(min(4, len(body))):
                        try:
                            txt = (body[:-trim_n] if trim_n else body).decode("utf-8")
                            break
                        except UnicodeDecodeError:
                            continue
                    else:
                        txt = body.decode("utf-8", errors="replace")
                else:
                    txt = body.decode("utf-8", errors="replace")
            elif trunc and raw_slice:
                # Trim incomplete trailing UTF-8 multibyte sequence so Polish/Unicode chars at 512 KB boundary aren't garbled (#382)
                for trim_n in range(min(4, len(raw_slice))):
                    try:
                        txt = (raw_slice[:-trim_n] if trim_n else raw_slice).decode("utf-8")
                        break
                    except UnicodeDecodeError:
                        continue
                else:
                    txt = raw_slice.decode("utf-8", errors="replace")
            else:
                txt = raw_slice.decode("utf-8", errors="replace")
            # Sanitize any lone Unicode surrogates so UTF-8 HTTP serialization never fails with 500 (#593)
            txt = txt.encode("utf-8", errors="replace").decode("utf-8")
            p_json: Any = None
            svt_d: Any = None
            if ext == ".json" and not trunc:
                try:
                    cand_j = json.loads(txt)
                    # Reject NaN/Infinity AND lone surrogates that cannot be UTF-8 serialized (#593)
                    json.dumps(cand_j, allow_nan=False, ensure_ascii=False).encode("utf-8")
                    p_json = cand_j
                except Exception:
                    p_json = None
            elif ext == ".xml" and not trunc:
                # Detect SVT XML by document root rather than filename (#589)
                try:
                    svt_d = describe_svt_xml(target)
                except Exception:
                    svt_d = None
            return st_size, trunc, txt, p_json, svt_d

        try:
            size_bytes, truncated, text, parsed_json, svt_described = await asyncio.to_thread(_read_preview)
        except OSError as exc:
            status_c = 403 if isinstance(exc, PermissionError) else (404 if isinstance(exc, FileNotFoundError) else 500)
            return JSONResponse(
                {"ok": False, "error_code": "ERR_FILE_READ_FAILED", "error": f"Failed to read file '{rel}': {exc}"},
                status_code=status_c,
            )
        return JSONResponse(_sanitize_json_strict({
            "ok": True,
            "scope": scope,
            "rel": rel,
            "name": target.name,
            "size_bytes": size_bytes,
            "truncated": truncated,
            "json": parsed_json,
            "svt": svt_described,
            "text": text if parsed_json is None else "",
        }))

    # --- Strictly Read-Only Telemetry Presets & AI-Yielding Live Sample ---
    async def api_telemetry_presets(_request: Request) -> JSONResponse:
        return JSONResponse({
            "ok": True,
            "gauge_presets": UI_GAUGE_PRESETS,
            "bridge_presets": ALL_TELEMETRY_PRESETS,
        })

    async def api_live_sample(request: Request) -> JSONResponse:
        """Strictly READ-ONLY live EDIABAS gauge sample with CSRF defense, target validation, automatic AI-Priority Yield & unresolved latching."""
        ctype = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            return JSONResponse(
                {"ok": False, "error_code": "ERR_INVALID_CONTENT_TYPE", "error": "POST /api/live/sample requires Content-Type: application/json."},
                status_code=415,
            )
        try:
            body = await request.json()
        except Exception as exc:
            return JSONResponse(
                {"ok": False, "error_code": "ERR_INVALID_INPUT", "error": f"Invalid JSON body: {exc}"},
                status_code=400,
            )
        if not isinstance(body, dict):
            return JSONResponse({"ok": False, "error_code": "ERR_INVALID_INPUT", "error": "Expected JSON object"}, status_code=400)

        preset_key = str(body.get("preset") or "cockpit_sport_gauges").strip()
        raw_items = body.get("items")
        max_ui_items = 8
        is_custom_items = "items" in body and raw_items is not None
        if is_custom_items:
            if not isinstance(raw_items, list) or len(raw_items) == 0:
                return JSONResponse(
                    {"ok": False, "error_code": "ERR_INVALID_INPUT", "error": "'items' must be a non-empty list of telemetry channel descriptors."},
                    status_code=400,
                )
            full_items = raw_items
        elif preset_key in UI_GAUGE_PRESETS:
            full_items = UI_GAUGE_PRESETS[preset_key]["items"]
        elif preset_key in ALL_TELEMETRY_PRESETS:
            full_items = ALL_TELEMETRY_PRESETS[preset_key]["items"]
        else:
            return JSONResponse({"ok": False, "error_code": "ERR_INVALID_INPUT", "error": f"Unknown telemetry preset '{preset_key}'"}, status_code=400)
        items_truncated = len(full_items) > max_ui_items
        items = full_items[:max_ui_items]

        # 1. Enforce strict Read-Only allowlist FIRST (ZERO mutating jobs ever allowed from UI!)
        validated_items: list[dict[str, str]] = []
        allocated_labels: set[str] = set()
        for it in items:
            if not isinstance(it, dict):
                return JSONResponse({"ok": False, "error_code": "ERR_INVALID_INPUT", "error": "Invalid telemetry item"}, status_code=400)
            sgbd = str(it.get("sgbd") or "").strip()
            job = str(it.get("job") or "").strip().upper()
            args_str = str(it.get("args") or "").strip()
            base_label = str(it.get("label") or f"{sgbd}_{job}").strip()[:44]
            label = base_label
            suf = 2
            while label in allocated_labels:
                label = f"{base_label}_{suf}"
                suf += 1
            allocated_labels.add(label)
            if not is_valid_sgbd_name(sgbd):
                return JSONResponse({"ok": False, "error_code": "ERR_SAFETY_BLOCKED", "error": f"Invalid SGBD '{sgbd}'"}, status_code=403)
            if is_ediabas_job_mutating(job):
                return JSONResponse(
                    {
                        "ok": False,
                        "error_code": "ERR_SAFETY_BLOCKED",
                        "error": f"Zero-Write UI blocked non-read-only EDIABAS job '{sgbd}.{job}'.",
                        "zero_write_enforced": True,
                    },
                    status_code=403,
                )
            prefer_key = str(it.get("prefer_key") or "").strip()[:64]
            validated_items.append({"label": label, "sgbd": sgbd, "job": job, "args": args_str, "prefer_key": prefer_key})

        # 2. Check AI-Priority Shield in a worker thread (never block asyncio loop with tasklist/PowerShell!)
        def _precheck_shield() -> tuple[dict[str, Any], dict[str, Any]]:
            arb_p = _arbiter_status_cached_external()
            sh_p = check_ai_priority_shield(cfg, eff_arbiter, eff_event_bus, arbiter_status=arb_p)
            return arb_p, sh_p

        arb_pre, shield = await asyncio.to_thread(_precheck_shield)
        if not shield["live_polling_allowed"]:
            return JSONResponse(
                _sanitize_json_strict({
                    "ok": False,
                    "error_code": "ERR_AI_PRIORITY_YIELD",
                    # The shield verdict is bilingual at the source (ui_events.check_ai_priority_shield);
                    # both arms must be forwarded or the cockpit banner falls back to Polish (#9).
                    "error": shield["reason_pl"],
                    "error_en": shield["reason_en"],
                    "shield": shield,
                }),
                status_code=409,
            )

        raw_vctx = arb_pre.get("last_vehicle")
        vctx: dict[str, Any] = raw_vctx if isinstance(raw_vctx, dict) else {}
        interface = str(body.get("interface") or vctx.get("interface") or cfg.vehicle.default_interface or "ENET").strip().upper()
        if interface not in _ALLOWED_UI_INTERFACES:
            return JSONResponse(
                {"ok": False, "error_code": "ERR_INVALID_INPUT", "error": f"Unsupported UI interface '{interface}'."},
                status_code=400,
            )
        vctx_iface = str(vctx.get("interface") or "").strip().upper()
        def _ui_iface_family(iface_s: str) -> str:
            if not iface_s:
                return ""
            if iface_s in _SERIAL_UI_INTERFACES:
                return "dcan"
            if iface_s.startswith("ICOM"):
                return "icom"
            return "enet"
        same_iface_family = bool(vctx_iface) and (_ui_iface_family(vctx_iface) == _ui_iface_family(interface))
        if interface in _SERIAL_UI_INTERFACES:
            enet_ip = str(body.get("com_port") or body.get("enet_ip") or (vctx.get("target_ip") if same_iface_family else "") or "").strip()
        else:
            enet_ip = str(body.get("enet_ip") or (vctx.get("target_ip") if same_iface_family else "") or cfg.vehicle.default_enet_ip or "").strip()
        target_err = _validate_ui_enet_target(interface, enet_ip)
        if target_err is not None:
            return JSONResponse(
                {"ok": False, "error_code": "ERR_SAFETY_BLOCKED", "error": target_err},
                status_code=403,
            )
        vin_hint = str(vctx.get("vin") or "").strip().upper()
        if vin_hint and not is_valid_vin(vin_hint):
            vin_hint = ""

        def _poll_once() -> tuple[int, dict[str, Any]]:
            # Serialize concurrent UI live polls so two tabs cannot tear down each other's shared worker session or race _ui_enet_cache
            if not _live_poll_lock.acquire(blocking=False):
                sh_busy = check_ai_priority_shield(cfg, eff_arbiter, eff_event_bus, arbiter_status=_arbiter_status_cached_external())
                return 409, {
                    "ok": False,
                    "error_code": "ERR_AI_PRIORITY_YIELD",
                    "error": "Inna zakładka UI już wykonuje odczyt live — pominięto nakładającą się próbkę.",
                    "error_en": "Another UI tab is already executing a live sample — overlapping poll skipped.",
                    "shield": sh_busy,
                }
            # Re-verify shield right before bus acquire
            ran_ediabas_job = False
            latched_unresolved = False
            client: IstaDotNetClient | None = None
            try:
                sh2 = check_ai_priority_shield(cfg, eff_arbiter, eff_event_bus, arbiter_status=_arbiter_status_cached_external())
                if not sh2["live_polling_allowed"]:
                    return 409, {"ok": False, "error_code": "ERR_AI_PRIORITY_YIELD", "error": sh2["reason_pl"], "error_en": sh2["reason_en"], "shield": sh2}
                client = _get_ista_net()
                eff_enet_ip = enet_ip
                eff_vin_hint = vin_hint
                # Auto-discover ENET/DoIP vehicle IP when UI process has no cached/configured target IP
                if _owns_ista_net and _ui_iface_family(interface) == "enet" and not eff_enet_ip:
                    now_m = time.monotonic()
                    with _ui_enet_cache_lock:
                        if _ui_enet_cache["ip"] and (now_m - float(_ui_enet_cache["ts"])) < 30.0:
                            eff_enet_ip = str(_ui_enet_cache["ip"])
                            if not eff_vin_hint and _ui_enet_cache["vin"]:
                                eff_vin_hint = str(_ui_enet_cache["vin"])
                    if not eff_enet_ip:
                        disc = client.call("enet_discover", {"timeout_ms": 1200}, timeout_s=5.0)
                        if is_unresolved_response(disc):
                            latched_unresolved = True
                            pid_val = disc.get("pid") if isinstance(disc, dict) else None
                            raw_unres_ec = (
                                disc.get("error_code_str")
                                or (disc.get("error_code") if isinstance(disc.get("error_code"), str) and str(disc.get("error_code")).strip() else "ERR_EXECUTION_STATE_UNKNOWN")
                                if isinstance(disc, dict)
                                else "ERR_EXECUTION_STATE_UNKNOWN"
                            )
                            raw_unres_err = (
                                (disc.get("error_text") or disc.get("error"))
                                if isinstance(disc, dict)
                                else ""
                            ) or "UI ENET auto-discovery entered UNKNOWN state"
                            eff_arbiter.mark_unresolved_operation(
                                operation="ui_live_enet_discover",
                                owner="ediabas",
                                process_name=str((disc.get("process_name") if isinstance(disc, dict) else None) or "BmwIstaBridge.exe"),
                                pid=int(pid_val) if isinstance(pid_val, int) and not isinstance(pid_val, bool) and pid_val > 0 else None,
                                vin=eff_vin_hint,
                                error_code=str(raw_unres_ec),
                                reason=str(raw_unres_err),
                            )
                            return 503, {
                                "ok": False,
                                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                                "bus_latched_unresolved": True,
                                "error": "ENET discovery returned UNKNOWN/process_left_running; bus latched safely.",
                            }
                        valid_vs = [
                            v for v in (disc.get("vehicles") or [])
                            if isinstance(v, dict) and str(v.get("ip") or "").strip()
                        ]
                        if not valid_vs:
                            return 503, {
                                "ok": False,
                                "error_code": "ERR_VEHICLE_NOT_FOUND",
                                "error": "Nie wykryto BMW po ENET (HSFZ/DoIP). Sprawdź kabel ENET i zapłon lub wpisz IP.",
                                "error_en": "No BMW found over ENET (HSFZ/DoIP). Check the ENET cable and ignition, or enter an IP.",
                                "shield": check_ai_priority_shield(cfg, eff_arbiter, eff_event_bus, arbiter_status=_arbiter_status_cached_external()),
                            }
                        chosen_v = valid_vs[0]
                        if len(valid_vs) > 1:
                            matched = [
                                v for v in valid_vs
                                if eff_vin_hint and str(v.get("vin") or "").strip().upper() == eff_vin_hint
                            ]
                            if len(matched) != 1:
                                return 409, {
                                    "ok": False,
                                    "error_code": "ERR_AMBIGUOUS_VEHICLE",
                                    "error": f"Wykryto {len(valid_vs)} pojazdy po ENET — podaj konkretne IP pojazdu.",
                                    "error_en": f"Discovered {len(valid_vs)} vehicles over ENET — specify the exact vehicle IP.",
                                    "shield": check_ai_priority_shield(cfg, eff_arbiter, eff_event_bus, arbiter_status=_arbiter_status_cached_external()),
                                }
                            chosen_v = matched[0]
                        cand_ip = str(chosen_v.get("ip") or "").strip()
                        cand_err = _validate_ui_enet_target(interface, cand_ip)
                        if cand_err is not None:
                            return 403, {"ok": False, "error_code": "ERR_SAFETY_BLOCKED", "error": cand_err}
                        cand_vin = str(chosen_v.get("vin") or "").strip().upper()
                        if cand_vin and not is_valid_vin(cand_vin):
                            cand_vin = ""
                        eff_enet_ip = cand_ip
                        if not eff_vin_hint and cand_vin:
                            eff_vin_hint = cand_vin
                        with _ui_enet_cache_lock:
                            _ui_enet_cache["ip"] = cand_ip
                            _ui_enet_cache["vin"] = cand_vin
                            _ui_enet_cache["ts"] = time.monotonic()
                        try:
                            eff_arbiter.record_vehicle_context(
                                interface=interface,
                                target_ip=cand_ip,
                                vin=cand_vin,
                            )
                        except Exception:
                            pass
                readings: dict[str, Any] = {}
                scalars: dict[str, Any] = {}
                skipped_channels: list[str] = []
                budget_exceeded = False
                loop_deadline = time.monotonic() + 18.0
                for idx_it, it in enumerate(validated_items):
                    if time.monotonic() >= loop_deadline:
                        budget_exceeded = True
                        skipped_channels = [str(x["label"]) for x in validated_items[idx_it:]]
                        break
                    sh_it = check_ai_priority_shield(cfg, eff_arbiter, eff_event_bus, arbiter_status=_arbiter_status_cached_external())
                    if not sh_it["live_polling_allowed"]:
                        return 409, {"ok": False, "error_code": "ERR_AI_PRIORITY_YIELD", "error": sh_it["reason_pl"], "error_en": sh_it["reason_en"], "shield": sh_it, "readings": readings, "scalars": scalars}
                    try:
                        with eff_arbiter.acquire(
                            "ediabas",
                            "ui_live_gauges_ro",
                            interface=interface,
                            target_ip=eff_enet_ip,
                            timeout_s=0.15,
                        ):
                            ran_ediabas_job = True
                            rd = client.call(
                                "ediabas_job",
                                {
                                    "sgbd": it["sgbd"],
                                    "job": it["job"],
                                    "args": it["args"],
                                    "interface": interface,
                                    "remote_host": eff_enet_ip,
                                    "timeout_ms": 3000,
                                },
                                timeout_s=4.0,
                            )
                            readings[it["label"]] = rd
                            scalars[it["label"]] = _extract_scalar_reading(
                                rd,
                                prefer_key=it.get("prefer_key", ""),
                                label=it["label"],
                            )
                            if is_unresolved_response(rd):
                                latched_unresolved = True
                                pid_val = rd.get("pid")
                                raw_unres_ec = rd.get("error_code_str") or (
                                    rd.get("error_code") if isinstance(rd.get("error_code"), str) and str(rd.get("error_code")).strip() else "ERR_EXECUTION_STATE_UNKNOWN"
                                )
                                raw_unres_err = rd.get("error_text") or rd.get("error") or "Read-only UI live gauge poll entered UNKNOWN state"
                                eff_arbiter.mark_unresolved_operation(
                                    operation=f"ui_live_{it['sgbd']}_{it['job']}",
                                    owner="ediabas",
                                    process_name=str(rd.get("process_name") or "BmwIstaBridge.exe"),
                                    pid=int(pid_val) if isinstance(pid_val, int) and not isinstance(pid_val, bool) and pid_val > 0 else None,
                                    vin=eff_vin_hint,
                                    error_code=str(raw_unres_ec),
                                    reason=str(raw_unres_err),
                                )
                                return 503, {
                                    "ok": False,
                                    "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                                    "bus_latched_unresolved": True,
                                    "error": "EDIABAS job returned UNKNOWN/process_left_running; bus latched safely.",
                                    "readings": readings,
                                    "scalars": scalars,
                                }
                            if idx_it + 1 < len(validated_items) and time.monotonic() >= loop_deadline:
                                budget_exceeded = True
                                skipped_channels = [str(x["label"]) for x in validated_items[idx_it + 1 :]]
                                break
                    except BusConflictError:
                        raise
                    except Exception as ch_exc:
                        # Isolate per-channel timeout/exception so earlier valid channels are preserved (#292)
                        readings[it["label"]] = {"ok": False, "error": f"{type(ch_exc).__name__}: {ch_exc}"}
                        scalars[it["label"]] = {"ok": False, "value": None, "unit": "", "key": "", "error": f"{type(ch_exc).__name__}: {ch_exc}"}
                        if idx_it + 1 < len(validated_items) and time.monotonic() >= loop_deadline:
                            budget_exceeded = True
                            skipped_channels = [str(x["label"]) for x in validated_items[idx_it + 1 :]]
                            break
                ok_channels = sum(
                    1
                    for lbl, r in readings.items()
                    if isinstance(r, dict)
                    and r.get("ok")
                    and isinstance(scalars.get(lbl), dict)
                    and scalars[lbl].get("ok")
                    and scalars[lbl].get("value") is not None
                )
                all_failed = (len(readings) > 0 and ok_channels == 0) or (len(readings) == 0 and budget_exceeded)
                partial_failed = (0 < ok_channels < len(readings)) or (budget_exceeded and ok_channels > 0)
                if all_failed and _owns_ista_net and _ui_iface_family(interface) == "enet":
                    # Invalidate cached ENET IP cleanly (clearing ip/vin/ts so uptime < 30s doesn't keep stale IP alive)
                    with _ui_enet_cache_lock:
                        if _ui_enet_cache["ip"] == eff_enet_ip:
                            _ui_enet_cache.update({"ip": "", "vin": "", "ts": 0.0})
                elif ok_channels > 0:
                    try:
                        def _finite_float_nonbool(sc_obj: dict[str, Any] | None) -> float | None:
                            if not sc_obj or not sc_obj.get("ok"):
                                return None
                            raw_v = sc_obj.get("value")
                            if isinstance(raw_v, bool) or not isinstance(raw_v, (int, float)):
                                return None
                            fv = float(raw_v)
                            return fv if math.isfinite(fv) else None

                        # Only update safety-relevant telemetry (RPM / speed / KL30) from vetted built-in presets,
                        # never from caller-supplied arbitrary custom item labels, and strictly normalize units.
                        rec_rpm: float | None = None
                        rec_speed_kmh: float | None = None
                        rec_volt: float | None = None
                        if not is_custom_items:
                            rpm_sc = scalars.get("rpm") if isinstance(scalars.get("rpm"), dict) else None
                            ibs_sc = scalars.get("ibs") if isinstance(scalars.get("ibs"), dict) else None
                            spd_sc = scalars.get("vehicle_speed") if isinstance(scalars.get("vehicle_speed"), dict) else None

                            rpm_raw = _finite_float_nonbool(rpm_sc)
                            rpm_unit = str((rpm_sc or {}).get("unit") or "").strip().lower()
                            if rpm_raw is not None and rpm_raw >= 0.0 and rpm_unit in ("", "rpm", "1/min", "u/min", "min-1", "/min"):
                                rec_rpm = rpm_raw

                            spd_raw = _finite_float_nonbool(spd_sc)
                            spd_unit = str((spd_sc or {}).get("unit") or "").strip().lower()
                            if spd_raw is not None and spd_raw >= 0.0:
                                if spd_unit in ("", "km/h", "kmh", "kph"):
                                    rec_speed_kmh = spd_raw
                                elif spd_unit in ("m/s", "mps"):
                                    rec_speed_kmh = round(spd_raw * 3.6, 3)
                                elif spd_unit == "mph":
                                    rec_speed_kmh = round(spd_raw * 1.60934, 3)

                            ibs_raw = _finite_float_nonbool(ibs_sc)
                            ibs_unit = str((ibs_sc or {}).get("unit") or "").strip().lower()
                            if ibs_raw is not None and 0.0 < ibs_raw <= 30.0 and ibs_unit in ("v", "volt", "volts"):
                                rec_volt = ibs_raw

                        eff_arbiter.record_vehicle_context(
                            interface=interface,
                            target_ip=eff_enet_ip,
                            vin=eff_vin_hint,
                            rpm=rec_rpm,
                            vehicle_speed_kmh=rec_speed_kmh,
                            voltage_v=rec_volt,
                        )
                    except Exception:
                        pass
                return 200, {
                    "ok": not all_failed,
                    **({"error_code": "ERR_ALL_CHANNELS_FAILED", "error": "All telemetry channel reads failed."} if all_failed else {}),
                    **({"partial": True} if partial_failed else {}),
                    **({"budget_exceeded": True, "skipped_channels": skipped_channels} if budget_exceeded else {}),
                    **({"items_truncated": True, "max_items": max_ui_items, "requested_items_count": len(full_items)} if items_truncated else {}),
                    "ts": time.time(),
                    "preset": preset_key,
                    "interface": interface,
                    "enet_ip": eff_enet_ip,
                    "scalars": scalars,
                    "readings": readings,
                    "shield": check_ai_priority_shield(cfg, eff_arbiter, eff_event_bus, arbiter_status=_arbiter_status_cached_external()),
                }
            except BusConflictError as bce:
                return 409, {
                    "ok": False,
                    "error_code": "ERR_AI_PRIORITY_YIELD",
                    "error": f"Magistrala zajęta — UI ustąpiło: {bce}",
                    "error_en": f"Bus busy — the UI yielded: {bce}",
                    "shield": check_ai_priority_shield(cfg, eff_arbiter, eff_event_bus, arbiter_status=_arbiter_status_cached_external()),
                }
            except Exception as exc:
                return 502, {"ok": False, "error_code": "ERR_LIVE_READ_FAILED", "error": f"{type(exc).__name__}: {exc}"}
            finally:
                # Immediately warm-release HSFZ TCP 6801 / COM handle so MCP/AI never gets blocked by an idle UI worker
                try:
                    if _owns_ista_net and ran_ediabas_job and not latched_unresolved and client is not None:
                        released = False
                        try:
                            if hasattr(client, "release_ediabas_session"):
                                released = bool(client.release_ediabas_session())
                        except Exception:
                            released = False
                        if not released and hasattr(client, "release_enet_session"):
                            try:
                                client.release_enet_session()
                            except Exception:
                                pass
                finally:
                    _live_poll_lock.release()

        status_code, payload = await asyncio.to_thread(_poll_once)
        return JSONResponse(_sanitize_json_strict(payload), status_code=status_code)

    routes = [
        Route("/", index_page, methods=["GET"]),
        Route("/fonts/{filename:str}", static_font, methods=["GET"]),
        Route("/static/fonts/{filename:str}", static_font, methods=["GET"]),
        Route("/static/{filename:str}", static_asset, methods=["GET"]),
        Route("/{filename:str}", static_asset, methods=["GET"]),
        Route("/api/state", api_state, methods=["GET"]),
        Route("/api/events/stream", api_events_stream, methods=["GET"]),
        Route("/api/ista/search", api_ista_search, methods=["GET"]),
        Route("/api/ista/fault/{fault_hex:str}", api_ista_fault, methods=["GET"]),
        Route("/api/ista/document/{doc_id:str}", api_ista_document, methods=["GET"]),
        Route("/api/ista/wiring/{doc_id:str}", api_ista_wiring, methods=["GET"]),
        Route("/api/ista/torques", api_ista_torques, methods=["GET"]),
        Route("/api/ista/vin/{vin:str}", api_ista_vin, methods=["GET"]),
        Route("/api/media/{relpath:path}", api_media, methods=["GET"]),
        Route("/api/esys/overview", api_esys_overview, methods=["GET"]),
        Route("/api/esys/cheatsheets", api_esys_cheatsheets, methods=["GET"]),
        Route("/api/esys/file", api_esys_file, methods=["GET"]),
        Route("/api/telemetry/presets", api_telemetry_presets, methods=["GET"]),
        Route("/api/live/sample", api_live_sample, methods=["POST"]),
    ]

    app = Starlette(debug=False, routes=routes, lifespan=_lifespan)
    app.state.shutdown_flag = _shutdown_flag
    app.state.shutdown_ev = None
    app.state.loop = None
    app.add_middleware(_SecurityHeadersMiddleware)
    return app


def run_ui_server(
    cfg: BridgeConfig,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = False,
) -> int:
    """Starts the strictly loopback-only Zero-Write BMW AI Cockpit Web UI server."""
    h = (host or "127.0.0.1").strip().lower()
    if h not in _ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(f"Refusing to bind BMW AI Cockpit UI to non-loopback host '{host}'. Allowed: 127.0.0.1, localhost, ::1.")
    p = int(port)
    if not (1024 <= p <= 65535):
        raise ValueError(f"Port {p} is outside safe range [1024, 65535].")

    import uvicorn

    cfg.ensure_data_dirs()
    app = create_ui_app(cfg)
    url_host = f"[{h}]" if ":" in h else h
    url = f"http://{url_host}:{p}/"

    class _GracefulSseServer(uvicorn.Server):
        async def startup(self, sockets: list[Any] | None = None) -> None:
            await super().startup(sockets=sockets)
            if self.started:
                print(f"[BMW AI Cockpit • ZERO-WRITE] Listening on {url} (Ctrl+C to stop)")
                if open_browser:
                    threading.Timer(0.4, lambda: webbrowser.open(url)).start()

        def handle_exit(self, sig: int, frame: Any) -> None:
            try:
                flag = getattr(app.state, "shutdown_flag", None)
                if flag is not None:
                    flag.set()
                ev = getattr(app.state, "shutdown_ev", None)
                loop = getattr(app.state, "loop", None)
                if ev is not None:
                    if loop is not None and not loop.is_closed():
                        loop.call_soon_threadsafe(ev.set)
                    else:
                        ev.set()
            except Exception:
                pass
            super().handle_exit(sig, frame)

    uv_cfg = uvicorn.Config(app, host=h, port=p, log_level="warning", timeout_graceful_shutdown=2)
    _GracefulSseServer(uv_cfg).run()
    return 0
