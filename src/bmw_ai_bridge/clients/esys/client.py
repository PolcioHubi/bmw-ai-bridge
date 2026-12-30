from __future__ import annotations

import hashlib
import os
import re
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
import zlib
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator

from ...arbiter.state_store import cross_process_file_lock
from ...config import BridgeConfig
from .._worker_ipc import (
    BusGuardMixin,
    close_proc_streams_nonblocking as _close_proc_streams_nonblocking,
    note_request_sent,
    terminate_and_reap_process as _terminate_and_reap,
)
from .batch_log import client_server_fields, write_batch_log
from .constants import (
    ESYS_EXIT_CODES,
    HIGH_RISK_BATCH_COMMANDS,
    OFFLINE_LOCAL_BATCH_COMMANDS,
    READ_ONLY_BATCH_COMMANDS,
    SAFE_AUX_PARAM_FLAGS,
    _unique_tag,
    _validate_batch_args,
)
from .properties import EsysPropertiesMixin, _resolve_safe_local_path
from .tal_filter import build_tal_filter_xml as _build_tal_filter_xml
from .tal_status import apply_tal_status

_ESYS_SERVER_START_LOCK = threading.Lock()
_LEGACY_REMOVED_BATCH_ACTIONS = frozenset({"-addtlscertificate", "-service29csr"})
_MANIFEST_IMPL_VERSION_RE = re.compile(r"(?im)^Implementation-Version\s*:\s*([^\r\n]+)")
_POM_VERSION_RE = re.compile(r"(?im)^version\s*=\s*([^\r\n]+)")
_BATCH_HTML_FLAG_RE = re.compile(r"(?<![A-Za-z0-9_])-([A-Za-z][A-Za-z0-9]+|\?)")


def _parse_class_utf8_constants(data: bytes) -> set[str] | None:
    """Extracts all CONSTANT_Utf8 strings from a valid JVM `.class` constant pool, or None if invalid/stub."""
    if len(data) < 10 or data[:4] != b"\xca\xfe\xba\xbe":
        return None
    major = struct.unpack(">H", data[6:8])[0]
    if not (45 <= major <= 80):
        return None
    cp_count = struct.unpack(">H", data[8:10])[0]
    if cp_count < 2:
        return None
    pos = 10
    idx = 1
    out: set[str] = set()
    n = len(data)
    while idx < cp_count:
        if pos >= n:
            return None
        tag = data[pos]
        pos += 1
        if tag == 1:  # CONSTANT_Utf8
            if pos + 2 > n:
                return None
            ln = struct.unpack(">H", data[pos : pos + 2])[0]
            pos += 2
            if pos + ln > n:
                return None
            out.add(data[pos : pos + ln].decode("utf-8", errors="replace"))
            pos += ln
        elif tag in (3, 4):  # Integer, Float
            pos += 4
        elif tag in (5, 6):  # Long, Double (occupies 2 constant-pool slots)
            if idx + 1 >= cp_count:
                return None
            pos += 8
            idx += 1
        elif tag in (7, 8, 16, 19, 20):  # Class, String, MethodType, Module, Package
            pos += 2
        elif tag in (9, 10, 11, 12, 17, 18):  # Fieldref..InvokeDynamic
            pos += 4
        elif tag == 15:  # MethodHandle
            pos += 3
        else:
            return None
        if pos > n:
            return None
        idx += 1
    return out or None


def _kill_process_tree(pid: int) -> bool:
    try:
        res = subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(pid)],
            capture_output=True,
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return res.returncode == 0
    except Exception:
        return False


_ORIG_KILL_PROCESS_TREE = _kill_process_tree


def _resolve_kill_process_tree() -> Callable[[int], bool]:
    """Resolves `_kill_process_tree` dynamically through the `esys_client` facade for monkeypatch compatibility."""
    if _kill_process_tree is not _ORIG_KILL_PROCESS_TREE:
        return _kill_process_tree
    facade = sys.modules.get("bmw_ai_bridge.clients.esys_client")
    if facade is not None:
        fn = getattr(facade, "_kill_process_tree", None)
        if callable(fn) and fn is not _ORIG_KILL_PROCESS_TREE:
            return fn
    return _kill_process_tree


class EsysClient(EsysPropertiesMixin, BusGuardMixin):
    """100% Spec-Compliant wrapper for E-Sys 23.10–26.10+ Batch CLI (`E-Sys.bat`) & Server-Client Mode.

    Every command, config `.properties` file, and `talfilter.xml` adheres strictly to
    `batch_instructions.html` and `xsd/psdz/talfilter.xsd` across E-Sys 23.10, 24.04, 25.10, and 26.10+.
    """

    def __init__(self, cfg: BridgeConfig) -> None:
        self.cfg = cfg
        self._pre_live_guard: Callable[[str, dict[str, Any]], None] | None = None
        self._on_unresolved_hook: Callable[[str, dict[str, Any], dict[str, Any]], None] | None = None
        self._managed_server_lock = threading.Lock()
        self._managed_server_proc: subprocess.Popen[Any] | None = None
        self._managed_server_procs: list[subprocess.Popen[Any]] = []
        self._managed_server_pids: set[int] = set()
        self._sfa_deploy_filter_cache: dict[str, bool] = {}
        self._read_vcm_vpc_cache: dict[str, bool] = {}
        self._core_caps_cache: dict[str, tuple[frozenset[str] | None, frozenset[str] | None, str]] = {}
        self._freshness_tls = threading.local()

    @contextmanager
    def freshness_scope(
        self,
        assert_fresh: Callable[[], dict[str, Any] | None] | None,
    ) -> Iterator[None]:
        """Thread-local pre-dispatch freshness checker scope for helpers invoking run_batch() (#05)."""
        prev = getattr(self._freshness_tls, "checker", None)
        self._freshness_tls.checker = assert_fresh
        try:
            yield
        finally:
            self._freshness_tls.checker = prev

    def supports_sfa_deploy_filter(self) -> bool:
        """Returns True iff installed E-Sys `talfilter.xsd` defines `sfaDeploy` (25.10+; False on 23.10–24.04)."""
        esys_home = self.cfg.paths.esys_home
        cache_key = str(esys_home)
        cached = self._sfa_deploy_filter_cache.get(cache_key)
        if cached is not None:
            return cached

        supported: bool | None = None
        doc_xsd = esys_home / "doc" / "xsd" / "psdz" / "talfilter.xsd"
        if doc_xsd.is_file():
            try:
                supported = b"sfaDeploy" in doc_xsd.read_bytes()
            except OSError:
                supported = None

        if supported is None:
            psdz_dir = esys_home / "lib" / "PsdZ"
            api_candidates: list[Path] = []
            if psdz_dir.is_dir():
                exact_api = psdz_dir / "psdz-api.jar"
                if exact_api.is_file():
                    api_candidates.append(exact_api)
                api_candidates.extend(
                    p for p in sorted(psdz_dir.glob("psdz-api*.jar")) if p != exact_api and p.is_file()
                )
            for api_jar in api_candidates:
                try:
                    with zipfile.ZipFile(api_jar, "r") as zf:
                        supported = b"sfaDeploy" in zf.read("xsd/psdz/talfilter.xsd")
                        break
                except (
                    OSError,
                    zipfile.BadZipFile,
                    zipfile.LargeZipFile,
                    KeyError,
                    zlib.error,
                    EOFError,
                    RuntimeError,
                ):
                    supported = None
                    continue

        result = True if supported is None else supported
        self._sfa_deploy_filter_cache[cache_key] = result
        return result

    def supports_read_vcm_vpc(self) -> bool:
        """Returns True iff installed E-Sys `esysCore.jar` supports `-readVcmVpc` (26.10+; False on 23.10/25.10)."""
        esys_home = self.cfg.paths.esys_home
        cache_key = str(esys_home)
        cached = self._read_vcm_vpc_cache.get(cache_key)
        if cached is not None:
            return cached

        actions = self._load_esys_core_capabilities()[0]
        supported = bool(actions is not None and "readvcmvpc" in actions)
        if not supported:
            core_jar = esys_home / "lib" / "esysCore.jar"
            if core_jar.is_file():
                try:
                    with zipfile.ZipFile(core_jar, "r") as zf:
                        names = set(zf.namelist())
                        probe_entries: list[str] = [
                            name
                            for name in (
                                "com/bmw/esys/domain/batch/BatchAction.class",
                                "com/bmw/esys/domain/batch/BatchParameters.class",
                            )
                            if name in names
                        ]
                        if not probe_entries:
                            probe_entries = [
                                name
                                for name in names
                                if name.endswith(("BatchAction.class", "BatchParameters.class"))
                            ]
                        for entry in probe_entries:
                            data = zf.read(entry)
                            if b"VCM_READ_VPC" in data or b"readVcmVpc" in data:
                                supported = True
                                break
                except (
                    OSError,
                    zipfile.BadZipFile,
                    zipfile.LargeZipFile,
                    KeyError,
                    zlib.error,
                    EOFError,
                    RuntimeError,
                ):
                    supported = False

        self._read_vcm_vpc_cache[cache_key] = supported
        return supported

    def _load_esys_core_capabilities(self) -> tuple[frozenset[str] | None, frozenset[str] | None, str]:
        """Inspects `esysCore.jar` once per `esys_home` for supported batch actions, batch properties, and version.

        Returns `(actions_lower, props_upper, version)`. Either set is `None` when `esysCore.jar` is absent,
        unreadable, or a synthetic test stub without valid JVM classfiles (causing callers to fail-open to True).
        """
        esys_home = self.cfg.paths.esys_home
        cache_key = str(esys_home)
        cached = self._core_caps_cache.get(cache_key)
        if cached is not None:
            return cached

        actions: frozenset[str] | None = None
        props: frozenset[str] | None = None
        version = ""
        core_jar = esys_home / "lib" / "esysCore.jar"

        if core_jar.is_file():
            try:
                with zipfile.ZipFile(core_jar, "r") as zf:
                    names = set(zf.namelist())
                    if "META-INF/MANIFEST.MF" in names:
                        mf_text = zf.read("META-INF/MANIFEST.MF").decode("utf-8", errors="replace")
                        m_ver = _MANIFEST_IMPL_VERSION_RE.search(mf_text)
                        if m_ver:
                            version = m_ver.group(1).strip()
                    if not version:
                        # E-Sys 26.10+ dropped Implementation-Version from esysCore.jar MANIFEST.MF;
                        # read Maven pom.properties inside esysCore.jar as fallback.
                        pom_entry = (
                            "META-INF/maven/com.bmw.esys/esysCore/pom.properties"
                            if "META-INF/maven/com.bmw.esys/esysCore/pom.properties" in names
                            else next((nm for nm in names if nm.endswith("/esysCore/pom.properties")), None)
                        )
                        if pom_entry:
                            pom_text = zf.read(pom_entry).decode("utf-8", errors="replace")
                            m_pom = _POM_VERSION_RE.search(pom_text)
                            if m_pom:
                                version = m_pom.group(1).strip()

                    def _find_entry(canonical: str, suffix: str) -> str | None:
                        if canonical in names:
                            return canonical
                        for nm in names:
                            if nm.endswith(suffix):
                                return nm
                        return None

                    ba_entry = _find_entry("com/bmw/esys/domain/batch/BatchAction.class", "BatchAction.class")
                    bpar_entry = _find_entry("com/bmw/esys/domain/batch/BatchParameters.class", "BatchParameters.class")
                    if ba_entry and bpar_entry:
                        ba_utf8 = _parse_class_utf8_constants(zf.read(ba_entry))
                        bpar_utf8 = _parse_class_utf8_constants(zf.read(bpar_entry))
                        if ba_utf8 is not None and bpar_utf8 is not None:
                            ba_lower = {s.lower() for s in ba_utf8}
                            bpar_lower = {s.lower() for s in bpar_utf8}
                            help_aliases = {s.lower() for s in ("h", "?") if s in bpar_utf8}
                            actions = frozenset((ba_lower & bpar_lower) | help_aliases)

                    bprop_entry = _find_entry("com/bmw/esys/domain/batch/BatchProperties.class", "BatchProperties.class")
                    if bprop_entry:
                        bprop_utf8 = _parse_class_utf8_constants(zf.read(bprop_entry))
                        if bprop_utf8 is not None:
                            combined_props = set(bprop_utf8)
                            for canon, suf in (
                                (
                                    "com/bmw/esys/domain/batch/config/ConnectionPropertiesReader.class",
                                    "ConnectionPropertiesReader.class",
                                ),
                                (
                                    "com/bmw/esys/domain/batch/config/ConnectionPropertiesReader$ConnectionType.class",
                                    "ConnectionPropertiesReader$ConnectionType.class",
                                ),
                            ):
                                conn_entry = _find_entry(canon, suf)
                                if conn_entry:
                                    conn_utf8 = _parse_class_utf8_constants(zf.read(conn_entry))
                                    if conn_utf8:
                                        combined_props |= conn_utf8
                            props = frozenset(s.upper() for s in combined_props)
            except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile, KeyError, zlib.error, EOFError, RuntimeError):
                actions = None
                props = None
        if not version:
            # Final fallback: read Implementation-Version from lib/PsdZ/psdz-api*.jar
            psdz_dir = esys_home / "lib" / "PsdZ"
            api_candidates: list[Path] = []
            if psdz_dir.is_dir():
                exact_api = psdz_dir / "psdz-api.jar"
                if exact_api.is_file():
                    api_candidates.append(exact_api)
                api_candidates.extend(
                    p for p in sorted(psdz_dir.glob("psdz-api*.jar")) if p != exact_api and p.is_file()
                )
            for api_jar in api_candidates:
                try:
                    with zipfile.ZipFile(api_jar, "r") as azf:
                        if "META-INF/MANIFEST.MF" in azf.namelist():
                            amf = azf.read("META-INF/MANIFEST.MF").decode("utf-8", errors="replace")
                            m_aver = _MANIFEST_IMPL_VERSION_RE.search(amf)
                            if m_aver:
                                version = m_aver.group(1).strip()
                                break
                except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile, KeyError, zlib.error, EOFError, RuntimeError):
                    continue
        if not core_jar.is_file():
            # Fallback to doc/batch_instructions.html only when esysCore.jar itself is absent
            batch_html = esys_home / "doc" / "batch_instructions.html"
            if batch_html.is_file():
                try:
                    html_txt = batch_html.read_text(encoding="utf-8", errors="replace")
                    found = {m.lower() for m in _BATCH_HTML_FLAG_RE.findall(html_txt)}
                    if found:
                        actions = frozenset(found)
                except OSError:
                    actions = None

        result = (actions, props, version)
        self._core_caps_cache[cache_key] = result
        return result

    def installed_esys_version(self) -> str:
        """Returns `Implementation-Version` from `esysCore.jar` manifest, or `""` if unavailable."""
        return self._load_esys_core_capabilities()[2]

    def supports_batch_action(self, action: str) -> bool:
        """Returns True iff installed E-Sys supports `action` (e.g. `'-readSvtReference'`); fails open to True if `esysCore.jar` is absent."""
        raw = str(action or "").strip()
        if not raw:
            return False
        parts = raw.split()
        action_tok = (
            parts[1]
            if parts[0].lower() == "-server" and len(parts) >= 2 and parts[1].startswith("-")
            else parts[0]
        )
        tok = action_tok.lstrip("-").lower()
        if not tok:
            return False
        actions = self._load_esys_core_capabilities()[0]
        if actions is None:
            return True
        return tok in actions

    def supports_batch_property(self, prop_name: str) -> bool:
        """Returns True iff installed E-Sys `BatchProperties` supports `prop_name`; fails open to True if `esysCore.jar` is absent."""
        norm = str(prop_name or "").strip().upper()
        if not norm:
            return False
        props = self._load_esys_core_capabilities()[1]
        if props is None:
            return True
        return norm in props

    def _unsupported_batch_action_error(
        self,
        args: list[str],
        *,
        use_server: bool,
        dry_run: bool,
    ) -> dict[str, Any] | None:
        if not args:
            return None
        first = str(args[0]).strip()
        action_flag = (
            str(args[1]).strip()
            if first.lower() == "-server" and len(args) >= 2 and str(args[1]).strip().startswith("-")
            else first
        )
        if self.supports_batch_action(action_flag):
            return None
        ver = self.installed_esys_version()
        ver_label = f"E-Sys {ver}" if ver else f"installed E-Sys at {self.cfg.paths.esys_home}"
        hint = (
            "This flag was only available in older E-Sys releases (e.g. E-Sys 24.04) and was removed in E-Sys 25.10+."
            if action_flag.lower() in _LEGACY_REMOVED_BATCH_ACTIONS
            else "This action requires a newer E-Sys version (e.g. E-Sys 25.10+ or 26.10+)."
        )
        return {
            "ok": False,
            "dry_run": dry_run,
            "use_server": use_server,
            "error_code": "ERR_UNSUPPORTED_ESYS_VERSION",
            "unsupported_action": action_flag,
            "installed_esys_version": ver,
            "error": (
                f"Batch action '{action_flag}' is not supported by {ver_label} "
                f"(absent from esysCore.jar BatchAction/BatchParameters). {hint}"
            ),
        }

    def _prune_managed_servers_locked(self) -> None:
        alive_procs: list[subprocess.Popen[Any]] = []
        for p in self._managed_server_procs:
            if p.poll() is None:
                alive_procs.append(p)
            elif isinstance(p.pid, int):
                self._managed_server_pids.discard(p.pid)
        self._managed_server_procs = alive_procs
        if self._managed_server_proc is not None and self._managed_server_proc.poll() is not None:
            if isinstance(self._managed_server_proc.pid, int):
                self._managed_server_pids.discard(self._managed_server_proc.pid)
            self._managed_server_proc = alive_procs[-1] if alive_procs else None

    def get_managed_server_pids(self) -> set[int]:
        """Returns the live PID set of our own managed E-Sys Batch Server (if started by this client)."""
        with self._managed_server_lock:
            self._prune_managed_servers_locked()
            return set(self._managed_server_pids)

    def build_tal_filter_xml(
        self,
        *,
        exclude_ecus_hex: list[str] | None = None,
        include_ecus_hex: list[str] | None = None,
        coding_only: bool = False,
        allow_bl_update: bool = True,
        allow_sw_deploy: bool = True,
        allow_cd_deploy: bool = True,
        allow_iba_deploy: bool = True,
        allow_fsc_deploy: bool = False,
        allow_id_restore: bool = False,
        allow_id_backup: bool = True,
        allow_fsc_backup: bool = True,
        allow_ecu_activate: bool = True,
        allow_ecu_poll: bool = True,
        allow_hw_deinstall: bool = False,
        allow_hw_install: bool = False,
        allow_hdd_update: bool = False,
        allow_gateway_table_deploy: bool = False,
        allow_ecu_mirror_deploy: bool = False,
        allow_smac_transfer_start: bool = False,
        allow_smac_transfer_status: bool = False,
        allow_sfa_deploy: bool = False,
        include_sfa_deploy: bool | None = None,
        out_path: Path | None = None,
    ) -> Path:
        """Generates a 100% XSD-valid E-Sys 23.10–26.10+ `talfilter.xml` per `xsd/psdz/talfilter.xsd`."""
        eff_include_sfa = (
            self.supports_sfa_deploy_filter()
            if include_sfa_deploy is None
            else bool(include_sfa_deploy)
        )
        return _build_tal_filter_xml(
            exclude_ecus_hex=exclude_ecus_hex,
            include_ecus_hex=include_ecus_hex,
            coding_only=coding_only,
            allow_bl_update=allow_bl_update,
            allow_sw_deploy=allow_sw_deploy,
            allow_cd_deploy=allow_cd_deploy,
            allow_iba_deploy=allow_iba_deploy,
            allow_fsc_deploy=allow_fsc_deploy,
            allow_id_restore=allow_id_restore,
            allow_id_backup=allow_id_backup,
            allow_fsc_backup=allow_fsc_backup,
            allow_ecu_activate=allow_ecu_activate,
            allow_ecu_poll=allow_ecu_poll,
            allow_hw_deinstall=allow_hw_deinstall,
            allow_hw_install=allow_hw_install,
            allow_hdd_update=allow_hdd_update,
            allow_gateway_table_deploy=allow_gateway_table_deploy,
            allow_ecu_mirror_deploy=allow_ecu_mirror_deploy,
            allow_smac_transfer_start=allow_smac_transfer_start,
            allow_smac_transfer_status=allow_smac_transfer_status,
            allow_sfa_deploy=allow_sfa_deploy,
            include_sfa_deploy=eff_include_sfa,
            out_path=out_path,
            exports_dir=self.cfg.paths.exports_dir,
        )

    def _esys_server_lock_path(self) -> Path:
        """Cross-process lock file keyed by canonical E-Sys.bat path so separate MCP instances serialize start/stop (#32)."""
        try:
            canon = os.path.normcase(str(self.cfg.paths.esys_bat.resolve()))
        except OSError:
            canon = os.path.normcase(str(self.cfg.paths.esys_bat))
        digest = hashlib.sha256(canon.encode("utf-8", errors="replace")).hexdigest()[:16]
        return Path(tempfile.gettempdir()) / f"bmw_ai_bridge_esys_srv_{digest}.lock"

    def start_batch_server(
        self,
        *,
        prop_file: str = "",
        proxy_file: str = "",
        dry_run: bool = True,
        wait_ready_s: float = 45.0,
    ) -> dict[str, Any]:
        extra_cli = ["-startserver"]
        prop_clean = str(prop_file or "").strip()
        if prop_clean:
            if prop_clean.startswith("-"):
                raise ValueError(f"Invalid prop_file (leading '-' flag injection rejected): {prop_file!r}")
            extra_cli += ["-prop", _resolve_safe_local_path(prop_clean)]
        proxy_clean = str(proxy_file or "").strip()
        if proxy_clean:
            if proxy_clean.startswith("-"):
                raise ValueError(f"Invalid proxy_file (leading '-' flag injection rejected): {proxy_file!r}")
            extra_cli += ["-setProxy", _resolve_safe_local_path(proxy_clean)]
        _validate_batch_args(extra_cli)
        bat = self.cfg.paths.esys_bat
        if not bat.exists():
            return {"ok": False, "error": f"E-Sys.bat not found at {bat}"}
        cmd = [str(bat)] + extra_cli
        if dry_run:
            return {"ok": True, "dry_run": True, "command": cmd}
        lock_timeout_s = max(10.0, float(wait_ready_s) + 15.0)
        # Serialize concurrent start/stop calls across BOTH threads and separate MCP processes (#32)
        with _ESYS_SERVER_START_LOCK:
            try:
                with cross_process_file_lock(self._esys_server_lock_path(), timeout_s=lock_timeout_s):
                    return self._start_batch_server_locked(cmd=cmd, wait_ready_s=wait_ready_s)
            except TimeoutError as exc:
                return {
                    "ok": False,
                    "ready": False,
                    "process_owned": False,
                    "ownership_confirmed": False,
                    "error_code": "ERR_ESYS_SERVER_LOCK_TIMEOUT",
                    "error": f"Timed out waiting for cross-process E-Sys Batch Server lock: {exc}",
                    "dry_run": False,
                    "command": cmd,
                }

    def _start_batch_server_locked(self, *, cmd: list[str], wait_ready_s: float) -> dict[str, Any]:
        pre_chk = self.run_batch(["-check"], use_server=True, dry_run=False, timeout_s=8, log_prefix="esys_prestart_check", mutating=False)
        if pre_chk.get("ok"):
            return {
                "ok": True,
                "ready": True,
                "already_running": True,
                "process_owned": False,
                "ownership_confirmed": False,
                "dry_run": False,
                "command": cmd,
                "check": pre_chk,
            }
        # Distinguish confirmed "no server running" (exit_code == 3 without timeout/unresolved state)
        # from ambiguous -check timeout / error where an existing Batch Server may still be busy (#25).
        confirmed_no_server = (
            pre_chk.get("exit_code") == 3
            and not pre_chk.get("timed_out")
            and not pre_chk.get("process_left_running")
            and str(pre_chk.get("execution_state") or "").upper() != "UNKNOWN"
        )
        if not confirmed_no_server:
            return {
                "ok": False,
                "ready": False,
                "process_owned": False,
                "ownership_confirmed": False,
                "error_code": "ERR_ESYS_CHECK_AMBIGUOUS",
                "error": (
                    "Pre-start E-Sys Batch Server -check did not confirm server absence "
                    f"(timed_out={bool(pre_chk.get('timed_out'))}, exit_code={pre_chk.get('exit_code')!r}); "
                    "refusing to spawn a duplicate Batch Server."
                ),
                "dry_run": False,
                "command": cmd,
                "check": pre_chk,
            }
        proc = subprocess.Popen(
            cmd,
            cwd=str(self.cfg.paths.esys_home),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
        )
        # Poll -check until Batch Server responds instead of blindly returning ok=True after Popen
        deadline = time.monotonic() + max(0.0, float(wait_ready_s))
        last_check: dict[str, Any] | None = None
        try:
            while True:
                rem_s = deadline - time.monotonic()
                chk_timeout = max(1, min(10, int(rem_s) if rem_s >= 1.0 else 1))
                chk = self.run_batch(["-check"], use_server=True, dry_run=False, timeout_s=chk_timeout, log_prefix="esys_start_check", mutating=False)
                last_check = chk
                # Check proc.poll() BEFORE treating -check success as proof of ownership (#25, #32).
                rc = proc.poll()
                if chk.get("ok"):
                    if rc is None:
                        with self._managed_server_lock:
                            self._prune_managed_servers_locked()
                            self._managed_server_proc = proc
                            self._managed_server_procs.append(proc)
                            if isinstance(proc.pid, int) and proc.pid > 0:
                                self._managed_server_pids.add(proc.pid)
                        return {
                            "ok": True,
                            "ready": True,
                            "process_owned": True,
                            "ownership_confirmed": True,
                            "owner_host_pid": os.getpid(),
                            "parent_exited": False,
                            "dry_run": False,
                            "pid": proc.pid,
                            "command": cmd,
                            "check": chk,
                        }
                    return {
                        "ok": True,
                        "ready": True,
                        "process_owned": False,
                        "ownership_confirmed": False,
                        "parent_exited": True,
                        "launcher_returncode": rc,
                        "dry_run": False,
                        "pid": proc.pid,
                        "command": cmd,
                        "check": chk,
                        "warning": (
                            f"E-Sys Batch Server responded to -check, but launched process PID {proc.pid} already exited (rc={rc}); "
                            "service readiness is confirmed, but process ownership is NOT confirmed."
                        ),
                    }
                if rc is not None:
                    return {
                        "ok": False,
                        "ready": False,
                        "process_owned": False,
                        "ownership_confirmed": False,
                        "parent_exited": True,
                        "tree_terminated": False,
                        "error_code": "ERR_ESYS_START_FAILED",
                        "error": f"E-Sys Batch Server process exited early (rc={rc}) before responding to -check.",
                        "dry_run": False,
                        "pid": proc.pid,
                        "command": cmd,
                        "check": chk,
                    }
                if time.monotonic() >= deadline:
                    cleanup_info: dict[str, bool] = {
                        "tree_terminated": False,
                        "tree_kill_confirmed": False,
                        "parent_exited": proc.poll() is not None,
                    }
                    if not cleanup_info["parent_exited"]:
                        cleanup_info = _terminate_and_reap(proc, kill_tree_fn=_resolve_kill_process_tree())
                    parent_exited = bool(cleanup_info.get("parent_exited"))
                    tree_terminated = bool(cleanup_info.get("tree_terminated"))
                    process_left_running = not tree_terminated
                    term_desc = (
                        f"terminated PID {proc.pid}"
                        if tree_terminated
                        else f"cleanup NOT fully confirmed for PID {proc.pid} (parent_exited={parent_exited}, tree_terminated={tree_terminated})"
                    )
                    return {
                        "ok": False,
                        "ready": False,
                        "process_owned": False,
                        "ownership_confirmed": False,
                        "parent_exited": parent_exited,
                        "tree_terminated": tree_terminated,
                        "process_left_running": process_left_running,
                        "error_code": "ERR_ESYS_START_TIMEOUT",
                        "error": f"E-Sys Batch Server did not become ready within {wait_ready_s:.1f}s ({term_desc}).",
                        "dry_run": False,
                        "pid": proc.pid,
                        "command": cmd,
                        "check": last_check,
                    }
                time.sleep(0.5)
        except BaseException:
            if proc.poll() is None:
                _terminate_and_reap(proc, kill_tree_fn=_resolve_kill_process_tree())
            raise

    def stop_batch_server(
        self,
        *,
        dry_run: bool = True,
        timeout_s: int = 30,
        force_foreign: bool = False,
    ) -> dict[str, Any]:
        """Stops an owned E-Sys Batch Server under the cross-process lock; never stops a foreign server unless forced (#32)."""
        if dry_run:
            return self.run_batch(["-stop"], use_server=True, dry_run=True, timeout_s=timeout_s)
        lock_timeout_s = max(10.0, float(timeout_s))
        with _ESYS_SERVER_START_LOCK:
            try:
                with cross_process_file_lock(self._esys_server_lock_path(), timeout_s=lock_timeout_s):
                    owned_pids = self.get_managed_server_pids()
                    chk = self.run_batch(
                        ["-check"],
                        use_server=True,
                        dry_run=False,
                        timeout_s=min(10, max(1, int(timeout_s))),
                        log_prefix="esys_prestop_check",
                        mutating=False,
                    )
                    if (
                        chk.get("exit_code") == 3
                        and not chk.get("timed_out")
                        and not chk.get("process_left_running")
                    ):
                        with self._managed_server_lock:
                            self._prune_managed_servers_locked()
                        return {
                            "ok": False,
                            "already_stopped": False,
                            "server_unreachable": True,
                            "exit_code": 3,
                            "process_owned": bool(owned_pids),
                            "ownership_confirmed": bool(owned_pids),
                            "dry_run": False,
                            "check": chk,
                        }
                    if not owned_pids and not force_foreign:
                        return {
                            "ok": False,
                            "error_code": "ERR_ESYS_FOREIGN_SERVER",
                            "foreign_server_detected": True,
                            "process_owned": False,
                            "ownership_confirmed": False,
                            "dry_run": False,
                            "error": (
                                "Refusing to stop E-Sys Batch Server: the running server is NOT owned by this bridge instance "
                                "(no live managed server PID confirmed)."
                            ),
                            "check": chk,
                        }
                    res = self.run_batch(
                        ["-stop"],
                        use_server=True,
                        dry_run=False,
                        timeout_s=timeout_s,
                        log_prefix="esys_stop_server",
                        mutating=False,
                    )
                    with self._managed_server_lock:
                        self._prune_managed_servers_locked()
                    if isinstance(res, dict):
                        res.setdefault("process_owned", bool(owned_pids))
                        res.setdefault("ownership_confirmed", bool(owned_pids))
                    return res
            except TimeoutError as exc:
                return {
                    "ok": False,
                    "error_code": "ERR_ESYS_SERVER_LOCK_TIMEOUT",
                    "process_owned": False,
                    "ownership_confirmed": False,
                    "dry_run": False,
                    "error": f"Timed out waiting for cross-process E-Sys Batch Server lock before stop: {exc}",
                }

    def run_batch(
        self,
        args: list[str],
        *,
        use_server: bool = False,
        dry_run: bool = True,
        timeout_s: int = 1800,
        log_prefix: str = "esys_batch",
        mutating: bool | None = None,
        assert_fresh: Callable[[], dict[str, Any] | None] | None = None,
    ) -> dict[str, Any]:
        # Always validate batch arguments FIRST (even if E-Sys.bat is absent on this machine)
        _validate_batch_args(args)
        while args and str(args[0]).strip().lower() == "-server":
            use_server = True
            args = list(args[1:])
            _validate_batch_args(args)
        unsupported_err = self._unsupported_batch_action_error(args, use_server=use_server, dry_run=dry_run)
        if unsupported_err is not None:
            return unsupported_err
        primary_cmd = str(args[0]).strip().lower()
        cmd_flags = [str(a).strip().lower() for a in args if str(a).strip().startswith("-")]
        non_live_flags = (
            OFFLINE_LOCAL_BATCH_COMMANDS
            | {
                "-version", "-projects", "-getbrv", "-help", "-h", "-?", "-properties",
                "-readvpcfromfa", "-cvncalculation", "-printpublickey",
                "-printclientcertificateexpirationdate", "-printhttpbandwidthlimit",
                "-readstatusproxy", "-hashusername", "-check", "-stop",
                "-closeconnection", "-aborttalexecution", "-startserver",
            }
        )
        non_ecu_lower = (
            {c.lower() for c in READ_ONLY_BATCH_COMMANDS}
            | OFFLINE_LOCAL_BATCH_COMMANDS
            | {"-check", "-version", "-help", "-properties", "-openconnection", "-closeconnection", "-stop", "-aborttalexecution"}
        )
        always_mutating_flags = (
            ({c.lower() for c in HIGH_RISK_BATCH_COMMANDS} - OFFLINE_LOCAL_BATCH_COMMANDS)
            | {"-talexecution", "-swtaction", "-writevcmmaster", "-writevcmbackup"}
        )
        pdxedit_offline_flags = {"-config", "-out", "-uncompressedpdx", "-saveextractedpdxfolder", "-loadextractedpdx"}
        is_offline_pdxedit = (
            primary_cmd == "-pdxedit"
            and not use_server
            and all(fl in pdxedit_offline_flags for fl in cmd_flags[1:])
        )
        has_mandatory_mut_flag = any(f in always_mutating_flags for f in cmd_flags)
        if mutating is None:
            eff_mutating = (
                has_mandatory_mut_flag
                or (not cmd_flags)
                or (primary_cmd not in non_ecu_lower)
                or (not is_offline_pdxedit and any(f not in (non_ecu_lower | SAFE_AUX_PARAM_FLAGS) for f in cmd_flags[1:]))
            )
        else:
            eff_mutating = bool(mutating) or has_mandatory_mut_flag
        is_emergency_abort = cmd_flags == ["-aborttalexecution"]
        talcalc_is_live = False
        if primary_cmd == "-talcalculation":
            if use_server:
                talcalc_is_live = True
            elif len(args) >= 2:
                try:
                    t_txt = Path(str(args[1])).read_text(encoding="utf-8", errors="replace")
                    if re.search(r"(?im)^\s*CONNECTION(?:\s*[=:]|\s+)\s*\S", t_txt) or re.search(
                        r"(?im)^\s*TAL_TYPE(?:\s*[=:]|\s+)\s*idr(?:backup|restore)\b", t_txt
                    ):
                        talcalc_is_live = True
                except OSError:
                    talcalc_is_live = True  # fail-closed if properties file unreadable
        is_live_batch = (not dry_run) and (not is_emergency_abort) and (
            eff_mutating
            or talcalc_is_live
            or not cmd_flags
            or (primary_cmd not in non_live_flags)
            or (not is_offline_pdxedit and any(fl not in (non_live_flags | SAFE_AUX_PARAM_FLAGS) for fl in cmd_flags[1:]))
        )
        guard_meta = {"args": list(args), "use_server": use_server, "mutating": eff_mutating}
        if is_live_batch and self._pre_live_guard is not None:
            self._pre_live_guard(primary_cmd, guard_meta)
        res = self._run_batch_inner(
            args,
            use_server=use_server,
            dry_run=dry_run,
            timeout_s=timeout_s,
            log_prefix=log_prefix,
            mutating=eff_mutating,
            is_live_batch=is_live_batch,
            assert_fresh=assert_fresh,
        )
        if is_live_batch and isinstance(res, dict) and self._is_unresolved_result(res):
            if self._on_unresolved_hook is not None:
                self._on_unresolved_hook(primary_cmd, guard_meta, res)
        return res

    def _run_batch_inner(
        self,
        args: list[str],
        *,
        use_server: bool = False,
        dry_run: bool = True,
        timeout_s: int = 1800,
        log_prefix: str = "esys_batch",
        mutating: bool | None = None,
        is_live_batch: bool | None = None,
        assert_fresh: Callable[[], dict[str, Any] | None] | None = None,
    ) -> dict[str, Any]:
        # Always validate batch arguments FIRST (even if E-Sys.bat is absent on this machine)
        _validate_batch_args(args)
        while args and str(args[0]).strip().lower() == "-server":
            use_server = True
            args = list(args[1:])
            _validate_batch_args(args)
        unsupported_err = self._unsupported_batch_action_error(args, use_server=use_server, dry_run=dry_run)
        if unsupported_err is not None:
            return unsupported_err
        bat = self.cfg.paths.esys_bat
        if not bat.exists():
            return {"ok": False, "error_code": "ERR_FILE_NOT_FOUND", "error": f"E-Sys.bat not found at {bat}"}
        non_ecu_lower = (
            {c.lower() for c in READ_ONLY_BATCH_COMMANDS}
            | OFFLINE_LOCAL_BATCH_COMMANDS
            | {"-check", "-version", "-help", "-properties", "-openconnection", "-closeconnection", "-stop", "-aborttalexecution"}
        )
        always_mutating_flags = (
            ({c.lower() for c in HIGH_RISK_BATCH_COMMANDS} - OFFLINE_LOCAL_BATCH_COMMANDS)
            | {"-talexecution", "-swtaction", "-writevcmmaster", "-writevcmbackup"}
        )
        primary_cmd = str(args[0]).strip().lower() if args else ""
        cmd_flags = [str(a).strip().lower() for a in args if str(a).strip().startswith("-")]
        has_mandatory_mut_flag = any(f in always_mutating_flags for f in cmd_flags)
        if mutating is None:
            # Fail-closed: primary command must be explicitly read-only/offline AND any secondary flags must be safe aux params
            is_mut = (
                has_mandatory_mut_flag
                or (not cmd_flags)
                or (primary_cmd not in non_ecu_lower)
                or any(f not in (non_ecu_lower | SAFE_AUX_PARAM_FLAGS) for f in cmd_flags[1:])
            )
        else:
            is_mut = bool(mutating) or has_mandatory_mut_flag
        eff_is_live = bool(is_live_batch) if is_live_batch is not None else is_mut
        prefix = ["-server"] if use_server else []
        full_args = [str(bat)] + prefix + args

        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "use_server": use_server,
                "command": full_args,
                "note": "Dry-run mode active. Pass dry_run=False (with preflight checks passing) to execute.",
            }

        t0 = time.monotonic()
        self.cfg.paths.audit_dir.mkdir(parents=True, exist_ok=True)
        tag = _unique_tag()
        log_file = self.cfg.paths.audit_dir / f"{log_prefix}_{tag}.log"
        eff_assert_fresh = assert_fresh if assert_fresh is not None else getattr(self._freshness_tls, "checker", None)
        child_env = os.environ.copy()

        def _stale_refusal() -> dict[str, Any] | None:
            # #05: Final telemetry freshness check. Everything slow (properties, directories, log files) comes before it,
            # so that only the process start itself follows.
            stale_pre_popen = eff_assert_fresh() if eff_assert_fresh is not None else None
            if stale_pre_popen is None:
                return None
            out_stale = dict(stale_pre_popen)
            out_stale.setdefault("execution_outcome", "NOT_SENT")
            out_stale.setdefault("completed_steps", [])
            return out_stale

        timed_out = False
        process_left_running = False
        stdout = ""
        stderr = ""

        stdout_path: Path | None = None
        stderr_path: Path | None = None
        if is_mut:
            # For mutating E-Sys commands, detach process & redirect stdio to real files (NEVER PIPE!) so if a timeout
            # occurs or the MCP server shuts down, no broken-pipe signal can interrupt an active ECU flash/coding!
            stdout_path = self.cfg.paths.audit_dir / f"{log_prefix}_{tag}.stdout.log"
            stderr_path = self.cfg.paths.audit_dir / f"{log_prefix}_{tag}.stderr.log"
            creation_flags = (
                getattr(subprocess, "DETACHED_PROCESS", 0)
                | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            )
            out_f = None
            err_f = None
            stale_refusal: dict[str, Any] | None = None
            try:
                out_f = stdout_path.open("w", encoding="cp850", errors="replace")
                err_f = stderr_path.open("w", encoding="cp850", errors="replace")
                stale_refusal = _stale_refusal()
                if stale_refusal is None:
                    note_request_sent()
                    proc: subprocess.Popen[Any] = subprocess.Popen(
                        full_args,
                        stdout=out_f,
                        stderr=err_f,
                        stdin=subprocess.DEVNULL,
                        cwd=str(self.cfg.paths.esys_home),
                        env=child_env,
                        creationflags=creation_flags,
                    )
            finally:
                # Close parent's file descriptors immediately; child retains its inherited OS file handles cleanly
                if out_f is not None:
                    out_f.close()
                if err_f is not None:
                    err_f.close()
            if stale_refusal is not None:
                for unused_log in (stdout_path, stderr_path):
                    try:
                        unused_log.unlink(missing_ok=True)
                    except OSError:
                        pass
                return stale_refusal
            try:
                proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                timed_out = True
                process_left_running = True
            except BaseException as exc:
                if self._on_unresolved_hook is not None:
                    mut_srv_pid: int | None = None
                    if use_server:
                        with self._managed_server_lock:
                            if self._managed_server_proc is not None and self._managed_server_proc.poll() is None:
                                mut_srv_pid = self._managed_server_proc.pid
                    if use_server and mut_srv_pid:
                        eff_pid: int | None = mut_srv_pid
                        eff_proc_name = "java.exe"
                    elif use_server and proc.poll() is not None:
                        eff_pid = None
                        eff_proc_name = "java.exe"
                    else:
                        eff_pid = getattr(proc, "pid", None)
                        eff_proc_name = "E-Sys.bat"
                    self._on_unresolved_hook(
                        str(args[0]).strip().lower() if args else "esys_batch",
                        {"args": list(args), "use_server": use_server, "mutating": True},
                        {
                            "ok": False,
                            "execution_state": "UNKNOWN",
                            "process_left_running": True,
                            "pid": eff_pid,
                            "process_name": eff_proc_name,
                            "error": f"Interrupted while waiting for mutating E-Sys batch ({type(exc).__name__}: {exc})",
                        },
                    )
                raise
            if not timed_out:
                try:
                    stdout = stdout_path.read_text(encoding="cp850", errors="replace")
                except OSError:
                    stdout = ""
                try:
                    stderr = stderr_path.read_text(encoding="cp850", errors="replace")
                except OSError:
                    stderr = ""
        else:
            stale_refusal = _stale_refusal()
            if stale_refusal is not None:
                return stale_refusal
            note_request_sent()
            proc = subprocess.Popen(
                full_args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="cp850",
                errors="replace",
                cwd=str(self.cfg.paths.esys_home),
                env=child_env,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            tree_terminated = False
            parent_exited_on_timeout: bool | None = None
            try:
                stdout, stderr = proc.communicate(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                timed_out = True
                cleanup_info = _terminate_and_reap(proc, kill_tree_fn=_resolve_kill_process_tree())
                second_comm_ok = False
                try:
                    stdout, stderr = proc.communicate(timeout=2)
                    second_comm_ok = True
                except Exception:
                    stdout, stderr = "", ""
                parent_exited = proc.poll() is not None
                parent_exited_on_timeout = parent_exited
                if parent_exited:
                    if second_comm_ok:
                        for fh in (proc.stdout, proc.stderr):
                            if fh is not None:
                                try:
                                    fh.close()
                                except Exception:
                                    pass
                    else:
                        # Windows handle-inheritance hardening: when a descendant still holds inherited
                        # stdout/stderr pipe handles, synchronous fh.close() blocks on communicate()'s reader thread.
                        _close_proc_streams_nonblocking(proc)
                tree_terminated = bool(
                    isinstance(cleanup_info, dict)
                    and cleanup_info.get("tree_terminated") is True
                    and parent_exited
                    and second_comm_ok
                )
                if not tree_terminated:
                    process_left_running = True
            except BaseException as exc:
                _terminate_and_reap(proc, kill_tree_fn=_resolve_kill_process_tree())
                _close_proc_streams_nonblocking(proc)
                server_still_running = bool(eff_is_live and use_server)
                if eff_is_live and (proc.poll() is None or use_server) and self._on_unresolved_hook is not None:
                    intr_srv_pid: int | None = None
                    if server_still_running:
                        with self._managed_server_lock:
                            if self._managed_server_proc is not None and self._managed_server_proc.poll() is None:
                                intr_srv_pid = self._managed_server_proc.pid
                    if server_still_running and intr_srv_pid:
                        eff_pid = intr_srv_pid
                        eff_proc_name = "java.exe"
                    elif server_still_running and proc.poll() is not None:
                        eff_pid = None
                        eff_proc_name = "java.exe"
                    else:
                        eff_pid = getattr(proc, "pid", None)
                        eff_proc_name = "E-Sys.bat"
                    err_msg = (
                        f"Interrupted during live E-Sys -server batch ({type(exc).__name__}: {exc}); killing the thin CLI forwarder "
                        "does not stop the persistent E-Sys Batch Server JVM on the vehicle bus."
                        if (server_still_running and proc.poll() is not None)
                        else f"Interrupted during E-Sys batch and process survived termination ({type(exc).__name__}: {exc})"
                    )
                    self._on_unresolved_hook(
                        str(args[0]).strip().lower() if args else "esys_batch",
                        {"args": list(args), "use_server": use_server, "mutating": False},
                        {
                            "ok": False,
                            "execution_state": "UNKNOWN",
                            "process_left_running": True,
                            "pid": eff_pid,
                            "process_name": eff_proc_name,
                            "error": err_msg,
                        },
                    )
                raise

        elapsed = round(time.monotonic() - t0, 2)
        managed_srv_pid: int | None = None
        if use_server:
            with self._managed_server_lock:
                if self._managed_server_proc is not None and self._managed_server_proc.poll() is None:
                    managed_srv_pid = self._managed_server_proc.pid
        proc_fields = client_server_fields(
            client_pid=getattr(proc, "pid", None),
            client_running=timed_out and proc.poll() is None,
            use_server=use_server,
            server_pid=managed_srv_pid,
        )

        if timed_out:
            # With use_server=True, E-Sys.bat -server is a thin forwarder; killing the thin client leaves the
            # persistent Batch Server JVM still executing on the live vehicle bus -> must latch UNKNOWN!
            server_still_running = bool(eff_is_live and use_server)
            if is_mut or process_left_running or server_still_running:
                if server_still_running and managed_srv_pid:
                    eff_pid = managed_srv_pid
                    eff_proc_name = "java.exe"
                elif server_still_running and proc.poll() is not None:
                    eff_pid = None
                    eff_proc_name = "java.exe"
                else:
                    eff_pid = proc.pid
                    eff_proc_name = "E-Sys.bat"
                res_unk: dict[str, Any] = {
                    "ok": False,
                    "timed_out": True,
                    "execution_state": "UNKNOWN",
                    "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                    "process_left_running": True,
                    "pid": eff_pid,
                    "process_name": eff_proc_name,
                    "error": (
                        f"Mutating E-Sys command timed out after {timeout_s}s. Process (PID {proc.pid}) was NOT "
                        "terminated to avoid interrupting an active ECU write/flash. Execution state is UNKNOWN: "
                        "wait for E-Sys to finish and verify ECU state (SVT_ist / FS_LESEN) before any retry."
                        if is_mut
                        else (
                            f"Live E-Sys -server batch command timed out after {timeout_s}s; killing the thin CLI forwarder "
                            "does not stop the persistent E-Sys Batch Server JVM on the vehicle bus (execution_state=UNKNOWN)."
                            if server_still_running
                            else (
                                f"Read-only E-Sys batch command timed out after {timeout_s}s; parent process exited, "
                                f"but full process tree termination for PID {proc.pid} could NOT be confirmed (execution_state=UNKNOWN)."
                                if proc.poll() is not None
                                else f"Read-only E-Sys batch command timed out after {timeout_s}s and process (PID {proc.pid}) could NOT be confirmed terminated."
                            )
                        )
                    ),
                    "parent_exited": bool(parent_exited_on_timeout) if not is_mut and parent_exited_on_timeout is not None else (proc.poll() is not None),
                    "tree_terminated": False,
                    "dry_run": False,
                    "use_server": use_server,
                    "elapsed_s": elapsed,
                    "command": full_args,
                    "log_file": str(log_file),
                    "stdout_path": str(stdout_path) if stdout_path else "",
                    "stderr_path": str(stderr_path) if stderr_path else "",
                    **proc_fields,
                }
                write_batch_log(log_file, res_unk, exit_code=proc.returncode, stdout=stdout, stderr=stderr)
                return res_unk
            res_to: dict[str, Any] = {
                "ok": False,
                "timed_out": True,
                "execution_state": "FAILED",
                "error_code": "ERR_WORKER_TIMEOUT",
                "process_left_running": False,
                "tree_terminated": True,
                "error": f"Read-only E-Sys batch command timed out after {timeout_s}s and process tree was terminated.",
                "dry_run": False,
                "use_server": use_server,
                "elapsed_s": elapsed,
                "command": full_args,
                "log_file": str(log_file),
                "stdout_tail": "\n".join(stdout.splitlines()[-40:]),
                "stderr_tail": "\n".join(stderr.splitlines()[-30:]),
                **proc_fields,
            }
            write_batch_log(log_file, res_to, exit_code=proc.returncode, stdout=stdout, stderr=stderr)
            return res_to

        out_res: dict[str, Any] = {
            "ok": proc.returncode in (0, 4),
            "warning": proc.returncode == 4,
            "dry_run": False,
            "use_server": use_server,
            "exit_code": proc.returncode,
            "exit_meaning": ESYS_EXIT_CODES.get(proc.returncode, "Unknown exit code"),
            "elapsed_s": elapsed,
            "command": full_args,
            "log_file": str(log_file),
            "stdout_tail": "\n".join(stdout.splitlines()[-60:]),
            "stderr_tail": "\n".join(stderr.splitlines()[-40:]),
        }
        # For mutating E-Sys operations, any exit code other than clean success (0, 4) or guaranteed
        # pre-execution refusal (3=server unavailable, 5=action not processed) leaves ECU state indeterminate -> UNKNOWN!
        if is_mut and proc.returncode not in (0, 3, 4, 5):
            out_res["execution_state"] = "UNKNOWN"
            out_res["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN"
            out_res["partial_execution"] = proc.returncode == 2
            out_res["requires_ecu_state_verification"] = True
            out_res["error"] = (
                f"Mutating E-Sys command finished with exit_code={proc.returncode} "
                f"({ESYS_EXIT_CODES.get(proc.returncode, 'Unknown')}). ECU state may be partially updated "
                "(execution_state=UNKNOWN): inspect SVT_ist / FS_LESEN before any further vehicle operation."
            )
        out_res.update(proc_fields)
        out_res = apply_tal_status(out_res, cmd_flags, stdout)
        write_batch_log(log_file, out_res, exit_code=proc.returncode, stdout=stdout, stderr=stderr)
        return out_res
