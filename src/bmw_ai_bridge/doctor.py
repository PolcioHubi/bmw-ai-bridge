from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path
from typing import Any

from .config import BridgeConfig
from .worker_contract import CONTRACT_MARKER, PROTOCOL_VERSION, REBUILD_REMEDIATION

# The bridge targets Windows (E-Sys, ISTA+ and EDIABAS are Windows-only), but this module-scope
# import was the single reason nothing that reaches `server.py` could even be *imported* elsewhere --
# which meant tests/test_bridge.py and tests/test_invariant_matrix.py could not run in CI at all, and
# the platform-neutral two thirds of the codebase went unexercised. `clients/ista_client.py` already
# imports winreg lazily inside the four functions that use it; this matches that pattern. Every
# registry call below is inside a function, so nothing here needs winreg at import time.
try:
    import winreg
except ImportError:  # not Windows. ImportError, not ModuleNotFoundError: it also covers a blocked
    winreg = None  # type: ignore[assignment]  # import, which is how the test simulates non-Windows.

# Hive handles resolved once, so call sites stay readable and do not need their own guard. The 0
# fallback is never used: _read_reg_value and _require_winreg refuse before any call that would.
_HKLM: int = getattr(winreg, "HKEY_LOCAL_MACHINE", 0)
_HKCU: int = getattr(winreg, "HKEY_CURRENT_USER", 0)

_REQUIRED_JAVA_WORKER_CLASSES: tuple[str, ...] = (
    "EsysPsdzWorker.class",
    "PsdzCafdInspector.class",
    "PsdzFaService.class",
    "PsdzFdlDiffHelper.class",
    "PsdzKisService.class",
    "PsdzLiveVehicleService.class",
    "PsdzNcdBlocks.class",
    "PsdzNcdDiffService.class",
    "PsdzNcdPatcher.class",
    "PsdzPathXmlUtils.class",
    "PsdzSecurityService.class",
    "PsdzSessionManager.class",
    "PsdzSvtTalKisService.class",
    "PsdzWorkerContract.class",
)


def _speaks_current_contract(path: Path, encoding: str) -> bool:
    """True when a compiled worker carries the marker of the current message contract; an older build lacks it."""
    try:
        return CONTRACT_MARKER.encode(encoding) in path.read_bytes()
    except OSError:
        return False


def _require_winreg(action: str) -> dict[str, Any] | None:
    """Returns an error payload when a registry *write* is attempted off-Windows, else None."""
    if winreg is None:
        return {
            "ok": False,
            "error": f"{action} requires the Windows registry; this host has no winreg module.",
            "actions": [],
        }
    return None


def _read_reg_value(root: int, subkey: str, name: str) -> str | None:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(root, subkey) as k:
            val, _ = winreg.QueryValueEx(k, name)
            return str(val)
    except OSError:
        return None


def _run_version(cmd: list[str]) -> str | None:
    try:
        p = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if p.returncode != 0:
            return None
        combined = "\n".join(part for part in (p.stdout, p.stderr) if part)
        lines = [ln.strip() for ln in combined.splitlines() if ln.strip()]
        # Skip JVM banner noise such as "Picked up JAVA_TOOL_OPTIONS: ..." and prefer a line carrying a version number (#519, #681)
        filtered = [ln for ln in lines if not ln.lower().startswith("picked up ")]
        import re as _re_ver
        for ln in filtered:
            if _re_ver.search(r'"\d+|\b\d+\.\d+', ln):
                return ln
        if filtered:
            return filtered[0]
        return lines[0] if lines else None
    except Exception:
        return None


def _dir_has_any_file(root: Path, *, name_prefix: str = "") -> bool:
    """Returns True if `root` is a directory containing at least one regular file matching optional prefix (#521, #677)."""
    if not root.is_dir():
        return False
    pref = name_prefix.lower()
    for _dp, _dns, fns in os.walk(root):
        if not pref:
            if fns:
                return True
        else:
            if any(fn.lower().startswith(pref) for fn in fns):
                return True
    return False


def _is_valid_pe_exe(path: Path) -> bool:
    """Checks that `path` is a regular file with a valid Windows PE ('MZ' + 'PE\\0\\0') header (#518)."""
    if not path.is_file():
        return False
    try:
        sz = path.stat().st_size
        if sz < 512:
            return False
        with path.open("rb") as f:
            dos = f.read(64)
            if len(dos) < 64 or dos[:2] != b"MZ":
                return False
            pe_off = int.from_bytes(dos[60:64], "little")
            if pe_off < 64 or pe_off + 4 > sz:
                return False
            f.seek(pe_off)
            return f.read(4) == b"PE\x00\x00"
    except OSError:
        return False


def _read_pe_arch(path: Path) -> str | None:
    """Pure-Python PE COFF machine reader returning 'x64' (0x8664), 'x86' (0x014C), or None."""
    if not path.is_file():
        return None
    try:
        sz = path.stat().st_size
        if sz < 64:
            return None
        with path.open("rb") as f:
            dos = f.read(64)
            if len(dos) < 64 or dos[:2] != b"MZ":
                return None
            pe_off = int.from_bytes(dos[60:64], "little")
            if pe_off < 64 or pe_off + 6 > sz:
                return None
            f.seek(pe_off)
            hdr = f.read(6)
            if len(hdr) < 6 or hdr[:4] != b"PE\x00\x00":
                return None
            machine = int.from_bytes(hdr[4:6], "little")
            if machine == 0x8664:
                return "x64"
            if machine == 0x014C:
                return "x86"
            return None
    except OSError:
        return None


class _VS_FIXEDFILEINFO(ctypes.Structure):
    _fields_ = [
        ("dwSignature", ctypes.c_uint32),
        ("dwStrucVersion", ctypes.c_uint32),
        ("dwFileVersionMS", ctypes.c_uint32),
        ("dwFileVersionLS", ctypes.c_uint32),
        ("dwProductVersionMS", ctypes.c_uint32),
        ("dwProductVersionLS", ctypes.c_uint32),
        ("dwFileFlagsMask", ctypes.c_uint32),
        ("dwFileFlags", ctypes.c_uint32),
        ("dwFileOS", ctypes.c_uint32),
        ("dwFileType", ctypes.c_uint32),
        ("dwFileSubtype", ctypes.c_uint32),
        ("dwFileDateMS", ctypes.c_uint32),
        ("dwFileDateLS", ctypes.c_uint32),
    ]


def _read_pe_file_version(path: Path) -> str | None:
    """Reads Windows PE VS_FIXEDFILEINFO FileVersion ('M.m.b.r') via version.dll; returns None off-Windows."""
    if os.name != "nt" or not path.is_file():
        return None
    windll_cls = getattr(ctypes, "WinDLL", None)
    if windll_cls is None:
        return None
    try:
        ver_dll = windll_cls("version")
        ver_dll.GetFileVersionInfoSizeW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
        ver_dll.GetFileVersionInfoSizeW.restype = ctypes.c_uint32
        ver_dll.GetFileVersionInfoW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        ver_dll.GetFileVersionInfoW.restype = ctypes.c_int
        ver_dll.VerQueryValueW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        ver_dll.VerQueryValueW.restype = ctypes.c_int

        handle = ctypes.c_uint32(0)
        size = int(ver_dll.GetFileVersionInfoSizeW(str(path), ctypes.byref(handle)))
        if size <= 0:
            return None
        buf = ctypes.create_string_buffer(size)
        if not ver_dll.GetFileVersionInfoW(str(path), 0, size, buf):
            return None
        ptr = ctypes.c_void_p()
        length = ctypes.c_uint32(0)
        if not ver_dll.VerQueryValueW(buf, "\\", ctypes.byref(ptr), ctypes.byref(length)):
            return None
        if not ptr.value or length.value < ctypes.sizeof(_VS_FIXEDFILEINFO):
            return None
        ffi = _VS_FIXEDFILEINFO.from_address(int(ptr.value))
        if ffi.dwSignature != 0xFEEF04BD:
            return None
        v1 = (ffi.dwFileVersionMS >> 16) & 0xFFFF
        v2 = ffi.dwFileVersionMS & 0xFFFF
        v3 = (ffi.dwFileVersionLS >> 16) & 0xFFFF
        v4 = ffi.dwFileVersionLS & 0xFFFF
        return f"{v1}.{v2}.{v3}.{v4}"
    except Exception:
        return None


def _read_ista_config_settings(config_path: Path) -> dict[str, str]:
    """Reads <appSettings><add key=... value=.../></appSettings> from ISTAGUI.exe.config."""
    if not config_path.is_file():
        return {}
    out: dict[str, str] = {}
    try:
        tree = ET.parse(config_path)
        root = tree.getroot()
        app_settings = root.find("appSettings")
        if app_settings is None:
            return {}
        for elem in app_settings.findall("add"):
            key = elem.attrib.get("key")
            val = elem.attrib.get("value")
            if key is not None and val is not None:
                out[key.strip()] = val.strip()
    except Exception:
        return {}
    return out


def _safe_iterdir(directory: Path) -> list[Path]:
    """Lists direct children of `directory`, returning [] when missing or unreadable."""
    try:
        if not directory.is_dir():
            return []
        return list(directory.iterdir())
    except OSError:
        return []


def _safe_glob(directory: Path, pattern: str) -> list[Path]:
    """Globs `pattern` under `directory`, returning [] when missing or unreadable."""
    try:
        if not directory.is_dir():
            return []
        return list(directory.glob(pattern))
    except OSError:
        return []


def _find_psdz_lib_dir(esys_home: Path) -> Path | None:
    """Resolves `esys_home/lib/PsdZ`, falling back to a case-insensitive 'psdz' subdir under `lib`."""
    lib_dir = esys_home / "lib"
    psdz_dir = lib_dir / "PsdZ"
    try:
        if psdz_dir.is_dir():
            return psdz_dir
    except OSError:
        return None
    for entry in sorted(_safe_iterdir(lib_dir), key=lambda p: p.name.lower()):
        try:
            if entry.is_dir() and entry.name.lower() == "psdz":
                return entry
        except OSError:
            continue
    return None


def _find_file_ci(directory: Path, names: tuple[str, ...]) -> Path:
    """Finds the first existing file matching any candidate casing in `directory`, falling back to `directory / names[0]`."""
    for name in names:
        cand = directory / name
        if cand.is_file():
            return cand
    wanted = {n.lower() for n in names}
    for entry in _safe_iterdir(directory):
        if entry.is_file() and entry.name.lower() in wanted:
            return entry
    return directory / names[0]


def _find_sqlite_interop_info(ista_release_bin: Path, worker_arch: str | None) -> dict[str, Any]:
    """Inspects x64/x86/root SQLite.Interop.dll bitness under ISTA TesterGUI\\bin\\Release."""
    candidates = (
        ("x64_subdir", ista_release_bin / "x64" / "SQLite.Interop.dll"),
        ("x86_subdir", ista_release_bin / "x86" / "SQLite.Interop.dll"),
        ("root", ista_release_bin / "SQLite.Interop.dll"),
    )
    available_arches: list[str] = []
    paths: dict[str, str] = {}
    for label, path in candidates:
        if path.is_file():
            arch = _read_pe_arch(path)
            if arch:
                paths[label] = f"{path} ({arch})"
                if arch not in available_arches:
                    available_arches.append(arch)
            else:
                paths[label] = str(path)
    matches_worker: bool | None = None
    if worker_arch is not None and available_arches:
        matches_worker = worker_arch in available_arches
    return {
        "available_arches": available_arches,
        "paths": paths,
        "matches_worker": matches_worker,
    }


def _parse_valid_java_class_major(path: Path) -> int | None:
    """Validates basic JVM .class file structure (magic, constant pool, class header) and returns major version or None (#518)."""
    if not path.is_file():
        return None
    try:
        data = path.read_bytes()
    except OSError:
        return None
    n = len(data)
    if n < 24 or data[:4] != b"\xca\xfe\xba\xbe":
        return None
    major = int.from_bytes(data[6:8], "big")
    if major < 45:
        return None
    cp_count = int.from_bytes(data[8:10], "big")
    if cp_count < 1:
        return None
    pos = 10
    idx = 1
    while idx < cp_count:
        if pos >= n:
            return None
        tag = data[pos]
        pos += 1
        if tag == 1:  # Utf8
            if pos + 2 > n:
                return None
            ulen = int.from_bytes(data[pos : pos + 2], "big")
            pos += 2 + ulen
        elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
            pos += 4
        elif tag in (5, 6):  # Long / Double occupy 2 slots
            pos += 8
            idx += 1
        elif tag in (7, 8, 16, 19, 20):
            pos += 2
        elif tag == 15:
            pos += 3
        else:
            return None
        if pos > n:
            return None
        idx += 1
    # Require access_flags(2) + this_class(2) + super_class(2) + interfaces_count(2)
    if pos + 8 > n:
        return None
    return major


def _is_legacy_psdz_api(esys_home: Path) -> bool:
    """True for E-Sys 3.x, whose psdz-api jars lack SecureCoding: the Java worker cannot be built there (same rule as setup.ps1)."""
    inspected = False
    for jar in _safe_iterdir(_find_psdz_lib_dir(esys_home) or esys_home):
        if not (jar.name.lower().startswith("psdz-api") and jar.suffix.lower() == ".jar"):
            continue
        try:
            with zipfile.ZipFile(jar) as zf:
                if "com/bmw/psdz/api/SecureCoding.class" in zf.namelist():
                    return False
                inspected = True
        except (OSError, zipfile.BadZipFile):
            continue
    return inspected


def _inspect_psdz_api_class_major(esys_home: Path) -> int | None:
    """Inspect bytes 6..7 of the first valid .class entry inside lib/PsdZ/psdz-api*.jar.

    Prefers exact psdz-api.jar and falls back to sorted psdz-api*.jar under
    lib/PsdZ (or a case-insensitive 'psdz' subdirectory under lib).
    Returns the JVM class file major version (e.g. 52 for E-Sys 23.10/25.10,
    61 for E-Sys 26.10.01) or None if unavailable/unreadable.
    """
    psdz_dir = _find_psdz_lib_dir(esys_home)
    if psdz_dir is None:
        return None

    jar_path = psdz_dir / "psdz-api.jar"
    if not jar_path.is_file():
        candidates = sorted(
            (
                p
                for p in _safe_iterdir(psdz_dir)
                if p.is_file()
                and p.name.lower().startswith("psdz-api")
                and p.suffix.lower() == ".jar"
            ),
            key=lambda p: (0 if p.name.lower() == "psdz-api.jar" else 1, p.name.lower(), p.name),
        )
        if not candidates:
            return None
        jar_path = candidates[0]

    try:
        with zipfile.ZipFile(jar_path, "r") as zf:
            for name in zf.namelist():
                if not name.endswith(".class"):
                    continue
                try:
                    with zf.open(name, "r") as fp:
                        header = fp.read(8)
                except (OSError, zipfile.BadZipFile, RuntimeError, zlib.error, EOFError, NotImplementedError):
                    continue
                if len(header) >= 8 and header[:4] == b"\xca\xfe\xba\xbe":
                    major = int.from_bytes(header[6:8], "big")
                    if major >= 45:
                        return major
    except (OSError, zipfile.BadZipFile, RuntimeError, zlib.error, EOFError, NotImplementedError):
        return None
    return None


_VIRTUAL_VPN_ADAPTER_TOKENS = (
    "tailscale",
    "nordvpn",
    "openvpn",
    "wireguard",
    "zerotier",
    "mullvad",
    "protonvpn",
    "expressvpn",
    "surfshark",
    "wintun",
    "tap-windows",
    "vethernet",
    "hyper-v",
    "vmware",
    "virtualbox",
    "wsl",
    "loopback",
)


def check_enet_routing_conflict(routes: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Detect Windows 169.254.0.0/16 link-local route conflicts where a VPN/virtual adapter (e.g. Tailscale,
    VirtualBox Host-Only) has lower or equal total metric than a physical Ethernet adapter, which breaks
    E-Sys/PSdZ TCP 6801 ENET links."""
    parsed_routes: list[dict[str, Any]] = []
    if routes is not None:
        parsed_routes = [dict(r) for r in routes if isinstance(r, dict)]
    elif os.name == "nt":
        ps_script = (
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            "$ad = @{}; "
            "Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | ForEach-Object { $ad[$_.ifIndex] = $_ }; "
            "Get-NetRoute -DestinationPrefix 169.254.0.0/16 -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { "
            "$a = $ad[$_.InterfaceIndex]; "
            "[PSCustomObject]@{ "
            "InterfaceAlias = $_.InterfaceAlias; "
            "InterfaceIndex = $_.InterfaceIndex; "
            "RouteMetric = $_.RouteMetric; "
            "InterfaceMetric = $_.InterfaceMetric; "
            "HardwareInterface = if ($null -ne $a) { [bool]$a.HardwareInterface } else { $null }; "
            "InterfaceDescription = if ($null -ne $a) { [string]$a.InterfaceDescription } else { '' }; "
            "MediaType = if ($null -ne $a) { [string]$a.NdisPhysicalMedium } else { '' } "
            "} } | ConvertTo-Json -Compress"
        )
        try:
            res = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    ps_script,
                ],
                capture_output=True,
                text=True,
                timeout=8.0,
                encoding="utf-8",
                errors="replace",
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if res.returncode != 0:
                return {"checked": False, "conflict": False, "routes_count": 0}
            raw = (res.stdout or "").strip()
            if raw:
                import json as _json

                obj = _json.loads(raw)
                if isinstance(obj, dict):
                    parsed_routes = [obj]
                elif isinstance(obj, list):
                    parsed_routes = [r for r in obj if isinstance(r, dict)]
        except (OSError, subprocess.SubprocessError, ValueError):
            return {"checked": False, "conflict": False, "routes_count": 0}
    else:
        return {"checked": False, "conflict": False, "routes_count": 0}

    if not parsed_routes:
        return {"checked": True, "conflict": False, "routes_count": 0}

    eth_adapters: list[dict[str, Any]] = []
    vpn_adapters: list[dict[str, Any]] = []
    extra_virtual_tokens = _VIRTUAL_VPN_ADAPTER_TOKENS + (
        "virtualbox",
        "vmware",
        "vbox",
        "nordlynx",
        "warp",
        "cloudflare",
        "wintun",
        "tap-windows",
        "host-only",
        "hyper-v",
    )
    wifi_tokens = ("wi-fi", "wifi", "wireless", "wlan", "802.11", "bluetooth")
    for r in parsed_routes:
        alias = str(r.get("InterfaceAlias") or "").strip()
        if not alias:
            continue
        try:
            if_idx = int(r.get("InterfaceIndex") or 0)
            r_met = int(r.get("RouteMetric") or 0)
            i_met = int(r.get("InterfaceMetric") or 0)
        except (TypeError, ValueError):
            continue
        hw_flag = r.get("HardwareInterface")
        desc = str(r.get("InterfaceDescription") or "").strip()
        media = str(r.get("MediaType") or "").strip().lower()
        entry = {
            "interface_alias": alias,
            "interface_index": if_idx,
            "route_metric": r_met,
            "interface_metric": i_met,
            "total_metric": r_met + i_met,
        }
        if desc:
            entry["interface_description"] = desc
        al_low = alias.lower()
        desc_low = desc.lower()
        combined_low = f"{al_low} {desc_low}"
        if any(tok in combined_low for tok in extra_virtual_tokens):
            vpn_adapters.append(entry)
        elif (
            media in ("1", "8", "9", "10", "wirelesslan", "wirelesswan", "native 802.11", "bluetooth")
            or "802.11" in media
            or "wireless" in media
            or "bluetooth" in media
            or any(wt in combined_low for wt in wifi_tokens)
        ):
            # Exclude wireless/WWAN/Bluetooth/Wi-Fi Direct adapters regardless of whether HardwareInterface was populated.
            # On Windows Get-NetAdapter, NdisPhysicalMedium: 1=WirelessLan, 8=WirelessWan, 9=Native 802.11, 10=Bluetooth, 14=802.3 Ethernet.
            continue
        elif hw_flag is False:
            vpn_adapters.append(entry)
        elif hw_flag is True:
            eth_adapters.append(entry)
        elif any(tok in combined_low for tok in ("ethernet", "enet", "lan", "realtek", "intel", "usb", "local area", "lokalne")):
            eth_adapters.append(entry)

    if not eth_adapters or not vpn_adapters:
        return {
            "checked": True,
            "conflict": False,
            "routes_count": len(parsed_routes),
            "ethernet_adapters": eth_adapters,
            "vpn_adapters": vpn_adapters,
        }

    best_eth = min(eth_adapters, key=lambda x: x["total_metric"])
    blocking_vpns = [v for v in vpn_adapters if v["total_metric"] <= best_eth["total_metric"]]
    if not blocking_vpns:
        return {
            "checked": True,
            "conflict": False,
            "routes_count": len(parsed_routes),
            "ethernet_adapters": eth_adapters,
            "vpn_adapters": vpn_adapters,
        }

    eth_idx = best_eth["interface_index"]
    return {
        "checked": True,
        "conflict": True,
        "routes_count": len(parsed_routes),
        "ethernet_adapters": eth_adapters,
        "blocking_vpn_adapters": blocking_vpns,
        "fix_command": f"Set-NetIPInterface -InterfaceIndex {eth_idx} -AddressFamily IPv4 -InterfaceMetric 1",
        "note": (
            f"VPN/virtual adapter(s) {[v['interface_alias'] for v in blocking_vpns]} have lower/equal route metric "
            f"on 169.254.0.0/16 than Ethernet '{best_eth['interface_alias']}' (metric {best_eth['total_metric']}). "
            f"This can prevent E-Sys/PSdZ from reaching ENET TCP 6801. Run as Administrator: "
            f"Set-NetIPInterface -InterfaceIndex {eth_idx} -AddressFamily IPv4 -InterfaceMetric 1 (or pause VPN)."
        ),
    }


def run_doctor(cfg: BridgeConfig) -> dict[str, Any]:
    """Comprehensive offline environment & configuration health check."""
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: Any, severity: str = "error") -> None:
        checks.append(
            {
                "name": name,
                "ok": ok,
                "severity": "ok" if ok else severity,
                "detail": detail,
            }
        )

    # 1. E-Sys (22.06-26.10+)
    esys_bat = cfg.paths.esys_bat
    psdz_dir = _find_psdz_lib_dir(cfg.paths.esys_home)
    psdz_jars = [p for p in _safe_iterdir(psdz_dir) if p.is_file() and p.suffix.lower() == ".jar"] if psdz_dir is not None else []
    psdz_api_major = _inspect_psdz_api_class_major(cfg.paths.esys_home)
    esys_min_java_major = max(11, psdz_api_major - 44) if psdz_api_major is not None else 11
    add(
        "esys_installation",
        esys_bat.is_file() and len(psdz_jars) > 0,
        {
            "esys_home": str(cfg.paths.esys_home),
            "esys_bat_exists": esys_bat.is_file(),
            "psdz_jar_count": len(psdz_jars),
            "psdz_api_class_major": psdz_api_major,
            "esys_min_java_major": esys_min_java_major,
        },
    )

    # 2. PSdZData Full (universal across all installed Baureihenverbunde)
    psdzdata = cfg.paths.psdzdata_dir
    ms_dir = psdzdata / "mainseries"
    kiswb_dir = psdzdata / "kiswb"
    installed_mainseries = sorted(d.name for d in _safe_iterdir(ms_dir) if d.is_dir())
    installed_kiswb = sorted(d.name for d in _safe_iterdir(kiswb_dir) if d.is_dir())
    cafd_dir = psdzdata / "swe" / "cafd"
    swfl_dir = psdzdata / "swe" / "swfl"
    swe_cafd = _dir_has_any_file(cafd_dir, name_prefix="cafd_")
    swe_swfl = _dir_has_any_file(swfl_dir, name_prefix="swfl_")
    add(
        "psdzdata",
        psdzdata.is_dir() and (len(installed_kiswb) > 0 or len(installed_mainseries) > 0) and swe_cafd and swe_swfl,
        {
            "path": str(psdzdata),
            "exists": psdzdata.is_dir(),
            "mainseries_count": len(installed_mainseries),
            "installed_mainseries": installed_mainseries,
            "kiswb_count": len(installed_kiswb),
            "swe_cafd": swe_cafd,
            "swe_swfl": swe_swfl,
        },
        severity="warning",
    )

    # 3. ISTA+ files & SQLiteDBs
    import sqlite3
    ista_gui = cfg.paths.ista_release_bin / "ISTAGUI.exe"
    conwoy_dll = cfg.paths.ista_release_bin / "RheingoldConWoyDataConnector.dll"
    sqlite_connector_dll = cfg.paths.ista_release_bin / "RheingoldDatabaseSQLiteConnector.dll"
    op_exe = cfg.paths.ista_release_bin / "IstaOperation.exe"
    ta_exe = cfg.paths.ista_release_bin / "TestAutomation.exe"
    lang = cfg.vehicle.default_language.upper()
    required_dbs = (
        "DiagDocDb.sqlite",
        f"xmlvalueprimitive_{lang}.sqlite",
        "xmlvalueprimitive_OTHER.sqlite",
        "streamdataprimitive_OTHER.sqlite",
    )
    # ConWoyDb.sqlite is absent on some ISTA+ Standalone builds (e.g. 4.39.20, 4.57.30) and not required by clients/ista_kb/.
    optional_dbs = ("ConWoyDb.sqlite", f"streamdataprimitive_{lang}.sqlite")
    encrypted_ista_dbs = {"DiagDocDb.sqlite", "ConWoyDb.sqlite"}
    dbs: dict[str, float | None] = {}
    db_valid: dict[str, bool] = {}
    for db in (*required_dbs, *optional_dbs):
        p = cfg.paths.ista_sqlitedbs / db
        if p.is_file():
            sz = p.stat().st_size
            dbs[db] = round(sz / (1024**3), 2)
            valid_sq = False
            if db in encrypted_ista_dbs:
                # DiagDocDb.sqlite & ConWoyDb.sqlite use BMW SQLite encryption (MUST NOT have plain SQLite 3 header #678).
                # Reject zero-filled / constant dummy files by checking non-trivial byte diversity (#523).
                if sz >= 4096:
                    try:
                        with p.open("rb") as f_enc:
                            sample = f_enc.read(4096)
                        is_plain_sqlite = sample.startswith(b"SQLite format 3\x00")
                        valid_sq = (not is_plain_sqlite) and len(sample) == 4096 and len(set(sample)) >= 16
                    except OSError:
                        valid_sq = False
            elif sz >= 100:
                try:
                    con = sqlite3.connect(f"{p.resolve().as_uri()}?mode=ro", uri=True, timeout=2.0)
                    try:
                        expected_tbl = "xmlvalueprimitive" if db.lower().startswith("xmlvalueprimitive_") else "streamdataprimitive"
                        row_tbl = con.execute(
                            "SELECT name FROM sqlite_master WHERE type IN ('table', 'view') AND lower(name) = ? LIMIT 1",
                            (expected_tbl,),
                        ).fetchone()
                        valid_sq = row_tbl is not None
                    finally:
                        con.close()
                except Exception:
                    valid_sq = False
            db_valid[db] = valid_sq
        else:
            dbs[db] = None
            db_valid[db] = False
    leftover_xzw = _safe_glob(cfg.paths.ista_sqlitedbs, "*_xzw_*")
    ista_gui_ok = _is_valid_pe_exe(ista_gui)
    ista_gui_arch = _read_pe_arch(ista_gui)
    worker_arch = _read_pe_arch(cfg.workers.ista_dotnet_exe)
    sqlite_interop = _find_sqlite_interop_info(cfg.paths.ista_release_bin, worker_arch)
    worker_matches_ista_arch: bool | None = (
        (worker_arch == ista_gui_arch) if (worker_arch is not None and ista_gui_arch is not None) else None
    )
    sqlite_interop_matches_worker: bool | None = sqlite_interop["matches_worker"]
    bitness_mismatch = (worker_matches_ista_arch is False) or (sqlite_interop_matches_worker is False)
    conwoy_dll_ok = _is_valid_pe_exe(conwoy_dll)
    sqlite_connector_ok = _is_valid_pe_exe(sqlite_connector_dll)
    data_connector_ok = conwoy_dll_ok or sqlite_connector_ok
    op_exe_ok = _is_valid_pe_exe(op_exe)
    ta_exe_ok = _is_valid_pe_exe(ta_exe)
    ista_install_detail: dict[str, Any] = {
        "ista_home": str(cfg.paths.ista_home),
        "istagui_exists": ista_gui_ok,
        "istagui_arch": ista_gui_arch,
        "conwoy_dll_exists": conwoy_dll_ok,
        "sqlite_connector_exists": sqlite_connector_ok,
        "data_connector_exists": data_connector_ok,
        "worker_arch": worker_arch,
        "worker_arch_matches_ista": worker_matches_ista_arch,
        "sqlite_interop_arches": sqlite_interop["available_arches"],
        "sqlite_interop_matches_worker": sqlite_interop_matches_worker,
        "ista_operation_exists": op_exe_ok,
        "test_automation_exists": ta_exe_ok,
        "sqlitedbs_gb": dbs,
        "sqlitedbs_valid": db_valid,
        "unjoined_xzw_count": len(leftover_xzw),
    }
    if bitness_mismatch:
        ista_install_detail["bitness_warning"] = (
            f"Worker BmwIstaBridge.exe is {worker_arch}, while ISTAGUI.exe is {ista_gui_arch or 'unknown'} "
            f"and SQLite.Interop.dll provides {sqlite_interop['available_arches'] or ['none']}. "
            f"Re-run setup.ps1 to build the matching {ista_gui_arch or 'x86'} worker."
        )
    add(
        "ista_installation",
        ista_gui_ok
        and data_connector_ok
        and all(dbs[db] is not None and db_valid[db] for db in required_dbs)
        and len(leftover_xzw) == 0,
        ista_install_detail,
    )
    add(
        "ista_operation_and_test_automation",
        op_exe_ok and ta_exe_ok,
        {
            "ista_operation_exists": op_exe_ok,
            "test_automation_exists": ta_exe_ok,
        },
        severity="warning",
    )

    # 4. ISTA Registry & ISPIDATA (fall back to WOW6432Node, ISTAGUI.exe PE FileVersion & ISTAGUI.exe.config for standalone installs)
    _hive_native = r"SOFTWARE\BMWGroup\ISPI"
    _hive_wow64 = r"SOFTWARE\WOW6432Node\BMWGroup\ISPI"

    def _matches_ista_home(candidate: str | None) -> bool:
        if not candidate:
            return False
        try:
            return os.path.normcase(os.path.normpath(str(Path(candidate).resolve()))) == os.path.normcase(
                os.path.normpath(str(cfg.paths.ista_home.resolve()))
            )
        except OSError:
            return os.path.normcase(os.path.normpath(candidate)) == os.path.normcase(
                os.path.normpath(str(cfg.paths.ista_home))
            )

    reg_install_native = _read_reg_value(_HKLM, rf"{_hive_native}\ISTA", "InstallLocation")
    reg_install_wow64 = _read_reg_value(_HKLM, rf"{_hive_wow64}\ISTA", "InstallLocation")
    native_matches = _matches_ista_home(reg_install_native)
    wow64_matches = _matches_ista_home(reg_install_wow64)

    if native_matches and wow64_matches:
        primary_hive, alt_hive = (_hive_wow64, _hive_native) if ista_gui_arch == "x86" else (_hive_native, _hive_wow64)
    elif wow64_matches:
        primary_hive, alt_hive = _hive_wow64, _hive_native
    elif native_matches:
        primary_hive, alt_hive = _hive_native, _hive_wow64
    elif ista_gui_arch == "x86":
        primary_hive, alt_hive = _hive_wow64, _hive_native
    elif reg_install_wow64 and not reg_install_native:
        primary_hive, alt_hive = _hive_wow64, _hive_native
    else:
        primary_hive, alt_hive = _hive_native, _hive_wow64

    reg_install_by_hive = {
        _hive_native: reg_install_native,
        _hive_wow64: reg_install_wow64,
    }
    reg_install = reg_install_by_hive[primary_hive] or reg_install_by_hive[alt_hive]
    reg_ver = _read_reg_value(_HKLM, rf"{primary_hive}\ISTA", "ProductVersion") or _read_reg_value(
        _HKLM, rf"{alt_hive}\ISTA", "ProductVersion"
    )
    reg_prog = _read_reg_value(
        _HKLM, rf"{primary_hive}\Rheingold", "BMW.Rheingold.Programming.Enabled"
    ) or _read_reg_value(_HKLM, rf"{alt_hive}\Rheingold", "BMW.Rheingold.Programming.Enabled")
    reg_psdz = _read_reg_value(
        _HKLM, rf"{primary_hive}\Rheingold", "BMW.Rheingold.Programming.PsdzDataPath"
    ) or _read_reg_value(_HKLM, rf"{alt_hive}\Rheingold", "BMW.Rheingold.Programming.PsdzDataPath")
    ispidata = os.environ.get("ISPIDATA") or _read_reg_value(
        _HKLM, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "ISPIDATA"
    )
    reg_install_matches = native_matches or wow64_matches
    pe_file_ver = _read_pe_file_version(ista_gui) if ista_gui_ok else None
    ista_cfg_settings = _read_ista_config_settings(cfg.paths.ista_release_bin / "ISTAGUI.exe.config")
    cfg_prog = ista_cfg_settings.get("BMW.Rheingold.Programming.Enabled")
    cfg_psdz = ista_cfg_settings.get("BMW.Rheingold.Programming.PsdzDataPath")

    if reg_ver and reg_install_matches:
        effective_ver: str | None = reg_ver
        ver_source: str | None = "registry"
    elif pe_file_ver:
        effective_ver = pe_file_ver
        ver_source = "pe_file_version"
    elif reg_ver:
        effective_ver = reg_ver
        ver_source = "registry"
    else:
        effective_ver = None
        ver_source = None

    if reg_prog is not None and reg_install_matches:
        effective_prog: str | None = reg_prog
        prog_source: str | None = "registry"
    elif cfg_prog is not None:
        effective_prog = cfg_prog
        prog_source = "istagui_config"
    elif reg_prog is not None:
        effective_prog = reg_prog
        prog_source = "registry"
    else:
        effective_prog = None
        prog_source = None

    if reg_psdz is not None and reg_install_matches:
        effective_psdz: str | None = reg_psdz
    elif cfg_psdz is not None:
        effective_psdz = cfg_psdz
    else:
        effective_psdz = reg_psdz

    prog_enabled = str(effective_prog or "").strip().lower() == "true"
    from .file_io import verify_data_swi_link

    data_swi_info = verify_data_swi_link(cfg.paths.ista_data_swi, cfg.paths.psdz_home)
    data_swi_ok = bool(data_swi_info.get("is_dir"))
    psdz_data_path_ok = False
    if isinstance(effective_psdz, str) and effective_psdz.strip():
        try:
            cand_psdz = Path(effective_psdz.strip())
            resolved_psdz = cand_psdz if cand_psdz.is_absolute() else (cfg.paths.ista_release_bin / cand_psdz).resolve()
            psdz_data_path_ok = resolved_psdz.is_dir()
        except OSError:
            psdz_data_path_ok = False
    prog_data_ok = data_swi_ok or psdz_data_path_ok
    reg_ok = bool(reg_install) and reg_install_matches and bool(ispidata) and (not prog_enabled or prog_data_ok)
    # Standalone ISTA+ installs (e.g. 4.39.20, 4.57.30) often omit HKLM InstallLocation/ISPIDATA and ship
    # ISTAGUI.exe.config with Programming.Enabled=true even for diagnosis-only installs without optional SDP
    # (PSdZ\data_swi) -> downgrade missing-only registry and config-only missing data_swi to warning,
    # while keeping registry mismatch or registry-enabled missing programming data_swi/PsdzDataPath as a hard error.
    reg_hard_error = (
        (bool(reg_install) and not reg_install_matches)
        or (prog_enabled and not prog_data_ok and prog_source == "registry")
        or (not ista_gui_ok)
    )
    add(
        "ista_registry_and_env",
        reg_ok,
        {
            "InstallLocation": reg_install,
            "InstallLocationMatchesConfig": reg_install_matches,
            "ProductVersion": effective_ver,
            "RegistryProductVersion": reg_ver,
            "PeFileVersion": pe_file_ver,
            "VersionSource": ver_source,
            "ProgrammingEnabled": effective_prog,
            "ProgrammingSource": prog_source,
            "PsdzDataPath": effective_psdz,
            "PsdzDataPathExists": psdz_data_path_ok,
            "ISPIDATA": ispidata,
            "data_swi_exists": data_swi_ok,
            "data_swi_linked": bool(data_swi_info.get("linked")),
            "data_swi_status": data_swi_info.get("status"),
        },
        severity="error" if reg_hard_error else "warning",
    )

    # 5. EDIABAS & SGBD (.prg / .grp) catalog
    api64_eff = _find_file_ci(cfg.paths.ediabas_bin, ("api64.dll", "Api64.dll"))
    ebas64_eff = _find_file_ci(cfg.paths.ediabas_bin, ("ebas64.dll", "Ebas64.dll"))
    api64_exe_eff = _find_file_ci(cfg.paths.ediabas_bin, ("API64.EXE", "api64.exe"))
    api32_eff = _find_file_ci(cfg.paths.ediabas_bin, ("api32.dll", "Api32.dll"))
    ebas32_eff = _find_file_ci(cfg.paths.ediabas_bin, ("ebas32.dll", "Ebas32.dll"))
    obd32_eff = _find_file_ci(cfg.paths.ediabas_bin, ("OBD32.dll", "obd32.dll"))
    api64_ok = api64_eff.is_file()
    ebas64_ok = ebas64_eff.is_file()
    api64_exe_ok = api64_exe_eff.is_file()
    api32_ok = api32_eff.is_file()
    ebas32_ok = ebas32_eff.is_file()
    obd32_ok = obd32_eff.is_file()
    ediabas_bin_is_ediabaslib = (
        _find_file_ci(cfg.paths.ediabas_bin, ("EdiabasLib.dll", "EdiabasLib.config")).is_file()
    )
    # EDIABAS 7.3.0 (ISTA 4.39.20) ships a 24 KB api64.dll thunk that spawns API64.EXE, which is absent,
    # alongside no ebas64.dll. Native 64-bit EDIABAS 7.7+ ships ebas64.dll; EdiabasLib ships EdiabasLib.dll/config.
    api64_broken_730_stub = api64_ok and (not ebas64_ok) and (not api64_exe_ok) and (not ediabas_bin_is_ediabaslib)
    ediabas_x64_valid = api64_ok and (not api64_broken_730_stub)
    ediabas_x86_valid = api32_ok and (ebas32_ok or ediabas_bin_is_ediabaslib)

    ediabas_error: str | None = None
    if worker_arch == "x86":
        ediabas_runtime_ok = ediabas_x86_valid
        if not ediabas_runtime_ok:
            ediabas_error = (
                "BmwIstaBridge.exe is 32-bit (x86), but api32.dll + ebas32.dll were not found in "
                f"'{cfg.paths.ediabas_bin}'. Point [paths].ediabas_bin to a 32-bit EDIABAS BIN directory "
                "or rebuild BmwIstaBridge.exe as x64 to match 64-bit EDIABAS."
            )
    elif worker_arch == "x64":
        ediabas_runtime_ok = ediabas_x64_valid
        if api64_broken_730_stub:
            ediabas_error = (
                f"Detected broken EDIABAS 7.3.0 api64.dll stub at '{api64_eff}' (ebas64.dll and API64.EXE are missing) "
                "while BmwIstaBridge.exe is 64-bit (x64). This ISTA installation ships 32-bit x86 EDIABAS "
                "(api32.dll + ebas32.dll). Re-run setup.ps1 (which auto-selects the x86 worker build) or build with "
                "-p:PlatformTarget=x86 -p:OutputPath=bin\\Release\\x86\\ and point [workers].ista_dotnet_exe to it."
            )
        elif not ediabas_runtime_ok and ediabas_x86_valid:
            ediabas_error = (
                f"BmwIstaBridge.exe is 64-bit (x64), but '{cfg.paths.ediabas_bin}' only provides 32-bit EDIABAS "
                "(api32.dll + ebas32.dll). Re-run setup.ps1 to build and select the x86 worker."
            )
    else:
        ediabas_runtime_ok = ediabas_x64_valid or (ediabas_x86_valid and ista_gui_arch == "x86")
        if api64_broken_730_stub and not ediabas_runtime_ok:
            ediabas_error = (
                f"Detected broken EDIABAS 7.3.0 api64.dll stub at '{api64_eff}' (ebas64.dll and API64.EXE are missing)."
            )

    ediabaslib_dir = cfg.paths.ista_home / "EdiabasLib"
    ediabaslib_api64_ok = (ediabaslib_dir / "api64.dll").is_file() or (ediabaslib_dir / "Api64.dll").is_file()
    ediabaslib_api32_ok = (ediabaslib_dir / "api32.dll").is_file() or (ediabaslib_dir / "Api32.dll").is_file()
    is_x86_target = worker_arch == "x86" or (worker_arch is None and ista_gui_arch == "x86")
    dcan_ready = (ediabaslib_api32_ok or obd32_ok) if is_x86_target else ediabaslib_api64_ok
    ecu_entries = _safe_iterdir(cfg.paths.ediabas_ecu)
    prg_count = sum(1 for p in ecu_entries if p.is_file() and p.suffix.lower() == ".prg")
    grp_count = sum(1 for p in ecu_entries if p.is_file() and p.suffix.lower() == ".grp")
    tm_count = sum(1 for p in _safe_iterdir(cfg.paths.ista_testmodules) if p.is_file() and p.suffix.lower() == ".dll")
    ediabas_detail: dict[str, Any] = {
        "api64_dll": str(api64_eff),
        "api64_exists": api64_ok,
        "ebas64_exists": ebas64_ok,
        "api64_exe_exists": api64_exe_ok,
        "api64_broken_730_stub": api64_broken_730_stub,
        "api32_dll": str(api32_eff),
        "api32_exists": api32_ok,
        "ebas32_exists": ebas32_ok,
        "obd32_exists": obd32_ok,
        "ediabas_arch": "x86" if (is_x86_target and ediabas_x86_valid) else ("x64" if ediabas_x64_valid else ("x86" if ediabas_x86_valid else None)),
        "worker_arch": worker_arch,
        "ediabaslib_dcan_exists": ediabaslib_api64_ok,
        "sgbd_prg_count": prg_count,
        "sgbd_grp_count": grp_count,
        "abl_testmodule_dll_count": tm_count,
    }
    if ediabas_error:
        ediabas_detail["error"] = ediabas_error
    add(
        "ediabas_and_testmodules",
        ediabas_runtime_ok and prg_count > 100,
        ediabas_detail,
    )
    add(
        "ista_abl_testmodules",
        tm_count > 0,
        {"ista_testmodules": str(cfg.paths.ista_testmodules), "abl_testmodule_dll_count": tm_count},
        severity="warning",
    )
    add(
        "ediabaslib_dcan",
        dcan_ready,
        {
            "ediabaslib_dir": str(ediabaslib_dir),
            "ediabaslib_dcan_exists": ediabaslib_api64_ok,
            "ediabaslib_api32_exists": ediabaslib_api32_ok,
            "native_obd32_exists": obd32_ok,
            "dcan_backend": (
                "ediabaslib"
                if (ediabaslib_api32_ok if is_x86_target else ediabaslib_api64_ok)
                else ("native_obd32" if (is_x86_target and obd32_ok) else "none")
            ),
        },
        severity="warning",
    )

    # 6. Toolchains & Compiled Bridge Workers
    import re as _re
    java_bin_name = "java.exe" if os.name == "nt" else "java"
    cfg_java_exe = cfg.paths.java_home / "bin" / java_bin_name
    java_home_exists = cfg_java_exe.is_file()
    java_exe = cfg_java_exe if java_home_exists else Path(shutil.which("java") or "java")
    java_ver = _run_version([str(java_exe), "-version"])
    dotnet_ver = _run_version(["dotnet", "--version"])
    dotnet_built = _is_valid_pe_exe(cfg.workers.ista_dotnet_exe)
    # Parse Java runtime feature version and .class bytecode major version across all required worker classes (#242, #518, #519)
    java_runtime_major: int | None = None
    m_jv = _re.search(r'"(\d+)(?:\.(\d+))?', java_ver or "")
    if m_jv:
        v1 = int(m_jv.group(1))
        java_runtime_major = int(m_jv.group(2)) if (v1 == 1 and m_jv.group(2)) else v1
    java_class_majors: dict[str, int | None] = {
        cls_name: _parse_valid_java_class_major(cfg.workers.esys_java_classes / cls_name)
        for cls_name in _REQUIRED_JAVA_WORKER_CLASSES
    }
    missing_or_invalid_java_classes = [
        cls_name for cls_name, maj in java_class_majors.items() if maj is None
    ]
    valid_java_majors = [maj for maj in java_class_majors.values() if maj is not None]
    class_major: int | None = (
        max(valid_java_majors)
        if not missing_or_invalid_java_classes and valid_java_majors
        else java_class_majors.get("EsysPsdzWorker.class")
    )
    java_built = len(missing_or_invalid_java_classes) == 0 and bool(valid_java_majors)
    java_runtime_ok = (
        bool(java_ver)
        and java_runtime_major is not None
        and java_runtime_major >= esys_min_java_major
    )
    psdz_api_compat = psdz_api_major is None or (
        java_runtime_major is not None and psdz_api_major <= (44 + java_runtime_major)
    )
    class_compat = (
        java_built
        and java_runtime_major is not None
        and all(45 <= maj <= (44 + java_runtime_major) for maj in valid_java_majors)
        and psdz_api_compat
    )
    toolchain_detail: dict[str, Any] = {
        "java": java_ver,
        "java_major": java_runtime_major,
        "java_home_exists": java_home_exists,
        "java_exe": str(java_exe),
        "dotnet_sdk": dotnet_ver,
        "psdz_api_class_major": psdz_api_major,
        "esys_min_java_major": esys_min_java_major,
        "java_version_compatible": java_runtime_ok,
    }
    if bool(java_ver) and not java_runtime_ok:
        if java_runtime_major is None:
            toolchain_detail["error"] = (
                f"Could not parse Java runtime major version from '{java_ver}'; "
                f"Java {esys_min_java_major}+ is required for the configured E-Sys installation."
            )
        else:
            api_note = (
                f" (psdz-api.jar class major {psdz_api_major})"
                if psdz_api_major is not None
                else ""
            )
            toolchain_detail["error"] = (
                f"Java {java_runtime_major} is too old for the configured E-Sys installation{api_note}; "
                f"Java {esys_min_java_major}+ is required. Point [paths].java_home to a JDK/JRE "
                f"{esys_min_java_major}+ (e.g. Temurin 17 or 21) and re-run setup.ps1."
            )
    add(
        "toolchains",
        java_runtime_ok and (bool(dotnet_ver) or dotnet_built),
        toolchain_detail,
    )

    compiled_workers_detail: dict[str, Any] = {
        "ista_dotnet_exe": str(cfg.workers.ista_dotnet_exe),
        "ista_dotnet_built": dotnet_built,
        "ista_dotnet_arch": worker_arch,
        "istagui_arch": ista_gui_arch,
        "sqlite_interop_arches": sqlite_interop["available_arches"],
        "sqlite_interop_matches_worker": sqlite_interop_matches_worker,
        "bitness_compatible": not bitness_mismatch,
        "esys_java_classes": str(cfg.workers.esys_java_classes),
        "esys_java_built": java_built,
        "esys_java_class_major": class_major,
        "esys_java_runtime_compatible": class_compat,
        "esys_java_required_classes_count": len(_REQUIRED_JAVA_WORKER_CLASSES),
        "esys_java_missing_or_invalid_classes": missing_or_invalid_java_classes,
        "psdz_api_class_major": psdz_api_major,
        "esys_min_java_major": esys_min_java_major,
    }
    if bitness_mismatch:
        target_arch = ista_gui_arch or (sqlite_interop["available_arches"][0] if sqlite_interop["available_arches"] else "x86")
        rebuild_hint = (
            "dotnet build -c Release -p:PlatformTarget=x86 -p:OutputPath=bin\\Release\\x86\\"
            if target_arch == "x86"
            else "dotnet build -c Release"
        )
        compiled_workers_detail["error"] = (
            f"Architecture mismatch: BmwIstaBridge.exe is {worker_arch}, while ISTA+ ISTAGUI.exe is "
            f"{ista_gui_arch or 'unknown'} and SQLite.Interop.dll provides "
            f"{sqlite_interop['available_arches'] or ['none']}. Re-run setup.ps1 (which auto-selects the "
            f"{target_arch} worker build) or rebuild with `{rebuild_hint}`."
        )
    # A worker missing next to its installed BMW software means every tool of that engine fails, so it is not a mere warning.
    unusable_workers: list[str] = []
    if ista_gui_ok and not dotnet_built:
        unusable_workers.append("BmwIstaBridge.exe (ISTA+ and EDIABAS tools)")
    if esys_bat.is_file() and psdz_jars and not java_built and not _is_legacy_psdz_api(cfg.paths.esys_home):
        unusable_workers.append("Java PSdZ worker (E-Sys/PSdZ tools)")
    if not unusable_workers and not dotnet_built and not java_built:
        unusable_workers.append("both native workers")
    # The clients send nothing to the vehicle through a worker that does not speak the current contract.
    outdated_workers: list[str] = []
    if dotnet_built and not _speaks_current_contract(cfg.workers.ista_dotnet_exe, "utf-16-le"):
        outdated_workers.append("BmwIstaBridge.exe")
    if java_built and not _speaks_current_contract(cfg.workers.esys_java_classes / "PsdzWorkerContract.class", "utf-8"):
        outdated_workers.append("Java PSdZ worker")
    compiled_workers_detail["protocol_version"] = PROTOCOL_VERSION
    compiled_workers_detail["outdated_workers"] = outdated_workers
    if outdated_workers and not bitness_mismatch:
        compiled_workers_detail["error"] = (
            f"Outdated build without message contract version {PROTOCOL_VERSION}: {', '.join(outdated_workers)}. "
            f"Every command that reaches the vehicle is refused. {REBUILD_REMEDIATION}"
        )
    if unusable_workers and not bitness_mismatch:
        compiled_workers_detail["unusable_workers"] = unusable_workers
        compiled_workers_detail["error"] = (
            f"Not built: {', '.join(unusable_workers)}. Run setup.ps1 (it needs a .NET SDK with the .NET Framework 4.8 Developer Pack "
            f"for the C# worker and JDK {esys_min_java_major}+ for the Java worker)."
        )
    add(
        "compiled_workers",
        dotnet_built and java_built and class_compat and (not bitness_mismatch) and not outdated_workers,
        compiled_workers_detail,
        severity="error" if bitness_mismatch or unusable_workers or outdated_workers else "warning",
    )

    # 7. Dynamic Disk Space across all configured drives / mount points
    drives: dict[str, float] = {}
    seen_devs: set[int] = set()
    for p in (cfg.paths.esys_home, cfg.paths.psdz_home, cfg.paths.ista_home, cfg.paths.data_dir):
        try:
            probe = p.resolve()
        except OSError:
            probe = p
        while not probe.exists() and probe.parent != probe:
            probe = probe.parent
        if not probe.exists():
            fallback_root = Path("C:\\" if os.name == "nt" else "/")
            probe = fallback_root if fallback_root.exists() else probe
        if not probe.exists():
            continue
        try:
            st_dev = os.stat(probe).st_dev
            if st_dev in seen_devs:
                continue
            seen_devs.add(st_dev)
            label = probe.anchor if (os.name == "nt" and probe.anchor and probe.parent == probe) else str(probe)
            if os.name == "nt" and probe.anchor:
                try:
                    if os.stat(probe.anchor).st_dev == st_dev:
                        label = probe.anchor
                except OSError:
                    pass
            drives[label] = round(shutil.disk_usage(probe).free / (1024**3), 2)
        except OSError:
            pass
    min_free = min(drives.values()) if drives else 0.0
    add(
        "disk_space",
        min_free >= 20.0,
        {"free_gb_by_drive": drives, "min_free_gb": min_free},
        severity="warning",
    )

    # 8. OpenCAFDMap untrimmed CAFD name maps & offline SA/FA tables (informational)
    from .opencafdmap import OpenCafdMapStore

    ocm_info = OpenCafdMapStore(cfg.paths.opencafdmap_dir, cheatsheets_dir=cfg.paths.cheatsheets_dir).summary()
    add(
        "opencafdmap",
        bool(ocm_info.get("available")),
        ocm_info,
        severity="info",
    )

    # 9. ENET 169.254.0.0/16 routing conflict check (VPN / Tailscale vs Ethernet metric)
    enet_route_info = check_enet_routing_conflict()
    add(
        "enet_routing",
        not bool(enet_route_info.get("conflict")),
        enet_route_info,
        severity="warning",
    )

    errors = [c for c in checks if not c["ok"] and c["severity"] == "error"]
    warnings = [c for c in checks if not c["ok"] and c["severity"] == "warning"]
    return {
        "healthy": len(errors) == 0,
        "ready_full": len(errors) == 0 and len(warnings) == 0,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "checks": checks,
    }


def merge_ista_kb_health(report: dict[str, Any], kb_health: Any) -> dict[str, Any]:
    """Single shared KB health aggregator used by BOTH `bmw://status/health` resource and `bridge_doctor`
    BEFORE any compact truncation so `healthy`, `ready_full`, `checks`, and `error_count` match identically (P2-03)."""
    kb_ok = isinstance(kb_health, dict) and (kb_health.get("ok") is True)
    report["ista_kb"] = kb_health
    checks_list = report.get("checks")
    if not isinstance(checks_list, list):
        checks_list = []
        report["checks"] = checks_list
    if not kb_ok:
        report["healthy"] = False
        report["ready_full"] = False
        existing_idx = next(
            (i for i, c in enumerate(checks_list) if isinstance(c, dict) and c.get("name") == "ista_kb_health"),
            None,
        )
        kb_check = {"name": "ista_kb_health", "ok": False, "severity": "error", "detail": kb_health}
        if existing_idx is None:
            checks_list.append(kb_check)
        else:
            checks_list[existing_idx] = kb_check
    errors = [c for c in checks_list if isinstance(c, dict) and not c.get("ok") and c.get("severity") == "error"]
    warnings = [c for c in checks_list if isinstance(c, dict) and not c.get("ok") and c.get("severity") == "warning"]
    report["error_count"] = len(errors)
    report["warning_count"] = len(warnings)
    if errors:
        report["healthy"] = False
        report["ready_full"] = False
    report["ok"] = bool(report.get("healthy"))
    return report


def _is_windows_junction_or_link(p: Path) -> bool:
    """Cross-version (Python 3.11+) junction/symlink detector delegating to shared file_io primitive (P2-05)."""
    from .file_io import is_windows_junction_or_link

    return is_windows_junction_or_link(p)


def run_setup(
    cfg: BridgeConfig,
    *,
    enable_ista_programming: bool | None = None,
    interface_mode: str | None = None,
    link_data_swi: bool = False,
) -> dict[str, Any]:
    """Idempotent configuration helper for ISTA/E-Sys paths and MCP data folders."""
    # Validate all inputs and platform preconditions BEFORE performing any filesystem or registry mutation (#248)!
    im_clean: str | None = None
    if interface_mode is not None:
        im_clean = interface_mode.strip().upper()
        if im_clean not in ("ENET", "ICOM", "DCAN"):
            return {"ok": False, "error": f"Invalid interface_mode '{interface_mode}'. Must be ENET, ICOM, or DCAN.", "actions": []}

    if link_data_swi:
        if os.name != "nt":
            return {
                "ok": False,
                "error": "Creating an NTFS data_swi junction requires Windows (PowerShell New-Item -ItemType Junction is not available on this OS).",
                "actions": [],
            }
        if not cfg.paths.psdzdata_dir.is_dir():
            return {
                "ok": False,
                "error": f"Cannot create data_swi junction: PSdZData directory '{cfg.paths.psdzdata_dir}' does not exist or is not a directory.",
                "actions": [],
            }

    if enable_ista_programming is not None:
        if (blocked := _require_winreg("Toggling ISTA programming")) is not None:
            return {**blocked, "actions": []}

    if im_clean is not None:
        if (blocked := _require_winreg("Setting the ISTA VCI default interface")) is not None:
            return {**blocked, "actions": []}

    actions: list[str] = []
    cfg.ensure_data_dirs()
    actions.append(f"Ensured data directories under {cfg.paths.data_dir}")

    if link_data_swi:
        is_link = _is_windows_junction_or_link(cfg.paths.ista_data_swi)
        if not cfg.paths.ista_data_swi.exists() and not is_link:
            try:
                cfg.paths.ista_data_swi.parent.mkdir(parents=True, exist_ok=True)
                env = dict(os.environ)
                env["_BMW_JUNC_SRC"] = str(cfg.paths.ista_data_swi.resolve())
                env["_BMW_JUNC_DST"] = str(cfg.paths.psdz_home.resolve())
                subprocess.run(
                    [
                        "powershell",
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        "New-Item -ItemType Junction -Path $env:_BMW_JUNC_SRC -Target $env:_BMW_JUNC_DST | Out-Null",
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                    env=env,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                # Post-write on-disk verification (#247, P2-05)
                from .file_io import verify_data_swi_link

                swi_created = verify_data_swi_link(cfg.paths.ista_data_swi, cfg.paths.psdz_home)
                if not swi_created.get("linked"):
                    return {
                        "ok": False,
                        "error": swi_created.get("reason")
                        or f"PowerShell reported success, but data_swi junction verification failed at '{cfg.paths.ista_data_swi}'.",
                        "actions": actions,
                    }
                actions.append(f"Created NTFS junction {cfg.paths.ista_data_swi} -> {cfg.paths.psdz_home}")
            except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
                return {"ok": False, "error": f"Failed creating data_swi junction: {e}", "actions": actions}
        else:
            from .file_io import verify_data_swi_link

            swi_existing = verify_data_swi_link(cfg.paths.ista_data_swi, cfg.paths.psdz_home)
            if not swi_existing.get("linked"):
                return {
                    "ok": False,
                    "error": swi_existing.get("reason")
                    or f"Existing data_swi path '{cfg.paths.ista_data_swi}' is not a valid link to '{cfg.paths.psdz_home}'.",
                    "actions": actions,
                }
            actions.append(f"Verified existing data_swi link {cfg.paths.ista_data_swi} -> {cfg.paths.psdz_home}")

    if enable_ista_programming is not None:
        if (blocked := _require_winreg("Toggling ISTA programming")) is not None:
            return {**blocked, "actions": actions}
        val = "true" if enable_ista_programming else "false"
        psdz_rel = r"..\..\..\PSdZ\data_swi" if enable_ista_programming else r"..\..\..\PSdZ\data"
        reg_values = (
            ("BMW.Rheingold.Programming.Enabled", winreg.REG_SZ, val),
            ("BMW.Rheingold.Programming.ExpertMode", winreg.REG_SZ, val),
            ("BMW.Rheingold.ISTAGUI.enableENETprogramming", winreg.REG_SZ, val),
            ("BMW.Rheingold.Programming.PsdzDataPath", winreg.REG_SZ, psdz_rel),
        )
        written_subkeys: list[str] = []
        partial_registry_writes: list[dict[str, Any]] = []

        def _rollback_registry_writes() -> dict[str, Any]:
            if not partial_registry_writes:
                return {"attempted": False, "ok": True, "results": [], "remaining_writes": []}
            rb_results: list[dict[str, Any]] = []
            for entry in reversed(partial_registry_writes):
                sk = str(entry["subkey"])
                vn = str(entry["value_name"])
                w_val = entry["written_value"]
                w_type = entry["written_type"]
                existed = bool(entry["existed_before"])
                prev_v = entry["previous_value"]
                prev_t = entry["previous_type"]
                try:
                    with winreg.CreateKey(_HKLM, sk) as rk:
                        try:
                            cur_v, cur_t = winreg.QueryValueEx(rk, vn)
                        except FileNotFoundError:
                            rb_results.append({
                                "subkey": sk,
                                "value_name": vn,
                                "action": "skipped_already_absent",
                                "ok": True,
                            })
                            continue
                        if (cur_v, cur_t) != (w_val, w_type):
                            rb_results.append({
                                "subkey": sk,
                                "value_name": vn,
                                "action": "skipped_modified_externally",
                                "ok": True,
                                "current_value": cur_v,
                                "current_type": cur_t,
                            })
                            continue
                        if existed:
                            winreg.SetValueEx(rk, vn, 0, prev_t, prev_v)
                            rb_results.append({
                                "subkey": sk,
                                "value_name": vn,
                                "action": "restored_previous",
                                "ok": True,
                                "restored_value": prev_v,
                                "restored_type": prev_t,
                            })
                        else:
                            winreg.DeleteValue(rk, vn)
                            rb_results.append({
                                "subkey": sk,
                                "value_name": vn,
                                "action": "deleted_created_value",
                                "ok": True,
                            })
                except Exception as rb_err:
                    rb_results.append({
                        "subkey": sk,
                        "value_name": vn,
                        "action": "rollback_failed",
                        "ok": False,
                        "error": f"{type(rb_err).__name__}: {rb_err}",
                    })
            remaining = [r for r in rb_results if not r.get("ok")]
            return {
                "attempted": True,
                "ok": len(remaining) == 0,
                "results": rb_results,
                "remaining_writes": remaining,
            }

        try:
            for subkey in (r"SOFTWARE\BMWGroup\ISPI\Rheingold", r"SOFTWARE\WOW6432Node\BMWGroup\ISPI\Rheingold"):
                with winreg.CreateKey(_HKLM, subkey) as k:
                    for vname, vtype, vdata in reg_values:
                        existed_before = False
                        prev_val: Any = None
                        prev_type: Any = None
                        try:
                            prev_val, prev_type = winreg.QueryValueEx(k, vname)
                            existed_before = True
                        except FileNotFoundError:
                            existed_before = False
                        winreg.SetValueEx(k, vname, 0, vtype, vdata)
                        partial_registry_writes.append({
                            "subkey": subkey,
                            "value_name": vname,
                            "written_value": vdata,
                            "written_type": vtype,
                            "existed_before": existed_before,
                            "previous_value": prev_val,
                            "previous_type": prev_type,
                        })
                written_subkeys.append(subkey)
                actions.append(f"Updated HKLM\\{subkey} (programming={val}, PsdzDataPath={psdz_rel})")
        except PermissionError:
            rollback_info = _rollback_registry_writes()
            return {
                "ok": False,
                "error": "Administrator privileges required to modify HKLM BMWGroup\\ISPI\\Rheingold registry keys.",
                "partial_registry_writes": partial_registry_writes,
                "written_subkeys": written_subkeys,
                "registry_rollback": rollback_info,
                "actions": actions,
            }
        except OSError as e:
            rollback_info = _rollback_registry_writes()
            return {
                "ok": False,
                "error": f"Failed writing HKLM BMWGroup\\ISPI\\Rheingold registry keys: {e}",
                "partial_registry_writes": partial_registry_writes,
                "written_subkeys": written_subkeys,
                "registry_rollback": rollback_info,
                "actions": actions,
            }

    if im_clean is not None:
        if (blocked := _require_winreg("Setting the ISTA VCI default interface")) is not None:
            return {**blocked, "actions": actions}
        vci_val = "ediabas" if im_clean == "DCAN" else "ivm"
        try:
            with winreg.CreateKey(_HKCU, r"Software\BMWGroup\ISPI\Rheingold") as k:
                winreg.SetValueEx(k, "TesterGUI.xVM_VCI_DefaultInterfaceType", 0, winreg.REG_SZ, vci_val)
            actions.append(f"Set ISTA VCI default interface to '{vci_val}' ({im_clean})")
        except OSError as e:
            return {"ok": False, "error": f"Failed writing HKCU ISTA VCI interface setting: {e}", "actions": actions}

    return {
        "ok": True,
        "actions": actions,
        "doctor": run_doctor(cfg),
    }
