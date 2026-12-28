from __future__ import annotations

import math
import os
import re
import tomllib
from dataclasses import dataclass, field, fields as dataclass_fields
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "bridge.toml"

# Single source of truth for policy safety thresholds (AGENTS.md §8)
MIN_VOLTAGE_CLEAR_FAULTS_V: float = 10.5
MIN_VOLTAGE_CODING_V: float = 12.2
MIN_VOLTAGE_FLASH_V: float = 13.2
ELEVATED_VOLTAGE_WARN_V: float = 15.2
MAX_SAFE_VOLTAGE_V: float = 15.8
MAX_STATIONARY_SPEED_KMH: float = 0.0
DEFAULT_TELEMETRY_MAX_AGE_SECONDS: float = 15.0
MAX_TELEMETRY_AGE_CAP_SECONDS: float = 30.0
HIGH_RISK_TELEMETRY_AGE_CAP_SECONDS: float = 10.0


def effective_telemetry_max_age_seconds(
    cfg_or_safety: Any,
    risk: str = "coding",
) -> float:
    """Single source of truth for effective live telemetry TTL across SafetyGate, Orchestrator, resources, and prompts (P2-02).

    Default cap is 30.0s (configured default 15.0s); `flash` and `security_lifecycle` are hard-capped at 10.0s.
    """
    safety_obj = getattr(cfg_or_safety, "safety", cfg_or_safety)
    raw_max_age = getattr(safety_obj, "telemetry_max_age_seconds", None)
    try:
        cfg_age = float(raw_max_age) if raw_max_age is not None else DEFAULT_TELEMETRY_MAX_AGE_SECONDS
    except (TypeError, ValueError):
        cfg_age = DEFAULT_TELEMETRY_MAX_AGE_SECONDS
    risk_l = str(risk or "coding").strip().lower()
    hard_cap = (
        HIGH_RISK_TELEMETRY_AGE_CAP_SECONDS
        if risk_l in ("flash", "security_lifecycle")
        else MAX_TELEMETRY_AGE_CAP_SECONDS
    )
    return max(0.5, min(cfg_age, hard_cap))


def telemetry_freshness_limits(cfg_or_safety: Any) -> dict[str, float]:
    """Returns configured and effective per-risk telemetry freshness limits derived from one shared helper (P2-02)."""
    safety_obj = getattr(cfg_or_safety, "safety", cfg_or_safety)
    raw_max_age = getattr(safety_obj, "telemetry_max_age_seconds", None)
    try:
        cfg_age = float(raw_max_age) if raw_max_age is not None else DEFAULT_TELEMETRY_MAX_AGE_SECONDS
    except (TypeError, ValueError):
        cfg_age = DEFAULT_TELEMETRY_MAX_AGE_SECONDS
    return {
        "configured_max_age_seconds": cfg_age,
        "default_max_age_seconds": effective_telemetry_max_age_seconds(safety_obj, "coding"),
        "flash_max_age_seconds": effective_telemetry_max_age_seconds(safety_obj, "flash"),
        "security_lifecycle_max_age_seconds": effective_telemetry_max_age_seconds(safety_obj, "security_lifecycle"),
    }


def effective_min_voltage_v(cfg_or_safety: Any, risk: str = "coding") -> float:
    """Single source of truth for effective SafetyGate minimum voltage thresholds (#34).

    Enforces immutable hard floors (`MIN_VOLTAGE_CLEAR_FAULTS_V`, `MIN_VOLTAGE_CODING_V`,
    `MIN_VOLTAGE_FLASH_V`) even if config attributes were modified after validation.
    """
    safety_obj = getattr(cfg_or_safety, "safety", cfg_or_safety)
    risk_l = str(risk or "coding").strip().lower()
    if risk_l == "clear_faults":
        return MIN_VOLTAGE_CLEAR_FAULTS_V
    is_high_risk = risk_l in ("flash", "security_lifecycle")
    hard_floor_v = MIN_VOLTAGE_FLASH_V if is_high_risk else MIN_VOLTAGE_CODING_V
    raw_cfg = (
        getattr(safety_obj, "min_voltage_flash_v", hard_floor_v)
        if is_high_risk
        else getattr(safety_obj, "min_voltage_coding_v", hard_floor_v)
    )
    if isinstance(raw_cfg, (int, float)) and not isinstance(raw_cfg, bool) and math.isfinite(float(raw_cfg)):
        return max(float(raw_cfg), hard_floor_v)
    return hard_floor_v


def effective_voltage_limits(cfg_or_safety: Any) -> dict[str, float]:
    """Returns effective SafetyGate voltage thresholds across all risk tiers from one shared helper (#34)."""
    coding_v = effective_min_voltage_v(cfg_or_safety, "coding")
    flash_v = effective_min_voltage_v(cfg_or_safety, "flash")
    return {
        "clear_faults_min_v": MIN_VOLTAGE_CLEAR_FAULTS_V,
        "coding_min_v": coding_v,
        "service_actuation_min_v": coding_v,
        "fsc_min_v": coding_v,
        "flash_min_v": flash_v,
        "security_lifecycle_min_v": flash_v,
        "max_safe_v": MAX_SAFE_VOLTAGE_V,
    }


def resolve_voltage_bounds(
    voltage_v: Any,
    voltage_min_v: Any = None,
    voltage_max_v: Any = None,
) -> tuple[float | None, float | None, str | None]:
    """Resolves exact unrounded `(eff_min_v, eff_max_v, invalid_reason)` across scalar and min/max readings (#06).

    Never averages or rounds before threshold comparison. Returns `(None, None, None)` when all
    inputs are absent, or `(None, None, reason)` when any provided value is non-numeric/non-finite/bool.
    """
    vals: list[float] = []
    for label, raw in (("voltage_v", voltage_v), ("voltage_min_v", voltage_min_v), ("voltage_max_v", voltage_max_v)):
        if raw is None:
            continue
        if isinstance(raw, bool):
            return None, None, f"{label}={raw!r}"
        try:
            fv = float(raw)
        except (TypeError, ValueError):
            return None, None, f"{label}={raw!r}"
        if not math.isfinite(fv):
            return None, None, f"{label}={raw!r}"
        vals.append(fv)
    if not vals:
        return None, None, None
    return min(vals), max(vals), None


@dataclass
class PathsConfig:
    esys_home: Path
    psdz_home: Path
    ista_home: Path
    ediabas_bin: Path
    ediabas_ecu: Path
    ista_sqlitedbs: Path
    ista_testmodules: Path
    java_home: Path
    data_dir: Path

    @property
    def esys_bat(self) -> Path:
        return self.esys_home / "E-Sys.bat"

    @property
    def psdzdata_dir(self) -> Path:
        return self.psdz_home / "psdzdata"

    @property
    def ista_release_bin(self) -> Path:
        return self.ista_home / "TesterGUI" / "bin" / "Release"

    @property
    def ista_data_swi(self) -> Path:
        return self.ista_home / "PSdZ" / "data_swi"

    @property
    def backups_dir(self) -> Path:
        return self.data_dir / "backups"

    @property
    def exports_dir(self) -> Path:
        return self.data_dir / "exports"

    @property
    def audit_dir(self) -> Path:
        return self.data_dir / "audit"

    @property
    def cheatsheets_dir(self) -> Path:
        return self.data_dir / "cheatsheets"

    @property
    def opencafdmap_dir(self) -> Path:
        return self.data_dir / "opencafdmap"


@dataclass
class WorkersConfig:
    ista_dotnet_exe: Path
    esys_java_classes: Path
    java_heap_mb: int = 2048

    def __post_init__(self) -> None:
        if isinstance(self.java_heap_mb, bool) or not isinstance(self.java_heap_mb, int):
            raise ValueError(f"workers.java_heap_mb must be an integer (MB), got {self.java_heap_mb!r}")
        if not (512 <= self.java_heap_mb <= 16384):
            raise ValueError(f"workers.java_heap_mb={self.java_heap_mb} is outside safe bounds [512, 16384] MB")


@dataclass
class VehicleConfig:
    default_interface: str = "ENET"
    default_enet_ip: str = ""
    default_language: str = "ENGB"

    def __post_init__(self) -> None:
        if not isinstance(self.default_interface, str) or not self.default_interface.strip():
            raise ValueError(f"vehicle.default_interface must be a non-empty string, got {self.default_interface!r}")
        self.default_interface = self.default_interface.strip().upper()
        allowed_ifaces = {
            "ENET",
            "ETHERNET",
            "DOIP",
            "ICOM",
            "ICOM_ENET",
            "ICOM_DIRECT",
            "ICOM_P",
            "ICOM_DOIP",
            "ICOM_VCPI",
            "ICOM_DCAN",
            "ICOM_D",
            "DCAN",
            "K+DCAN",
            "KDCAN",
            "KCAN",
            "SERIAL",
            "STD:OBD",
            "OBD",
            "OMITEC",
        }
        if self.default_interface not in allowed_ifaces:
            raise ValueError(
                f"vehicle.default_interface='{self.default_interface}' is invalid "
                f"(allowed: {sorted(allowed_ifaces)})"
            )
        if not isinstance(self.default_enet_ip, str):
            raise ValueError(f"vehicle.default_enet_ip must be a string, got {self.default_enet_ip!r}")
        if any(ord(c) < 32 or ord(c) == 127 or c in ("\r", "\n", "\0") for c in self.default_enet_ip):
            raise ValueError("vehicle.default_enet_ip contains invalid control characters")
        self.default_enet_ip = self.default_enet_ip.strip()
        if self.default_enet_ip:
            if any(ch.isspace() for ch in self.default_enet_ip) or not re.fullmatch(r"[A-Za-z0-9._:\-\[\]]{1,253}", self.default_enet_ip):
                raise ValueError(
                    f"vehicle.default_enet_ip='{self.default_enet_ip}' is invalid (expected IPv4/IPv6/hostname without spaces, or empty for auto-discovery)"
                )
        if not isinstance(self.default_language, str) or not self.default_language.strip():
            raise ValueError(f"vehicle.default_language must be a non-empty string, got {self.default_language!r}")
        self.default_language = self.default_language.strip().upper()
        if self.default_language == "OTHER" or not re.fullmatch(r"[A-Z0-9]{2,8}", self.default_language):
            raise ValueError(
                f"vehicle.default_language='{self.default_language}' is invalid (expected 2-8 ASCII alphanumeric language code, e.g. ENGB, PLPL, DEDE; not 'OTHER')"
            )


@dataclass
class PsdzIdentityConfig:
    """Optional, explicitly validated PSdZ caller/environment identifiers.

    Leave all fields empty in standard/diagnostic setups so PSdZ uses its native
    E-Sys defaults instead of fabricated DealerID/PlantID/tester values.
    """
    dealer_id: str = ""
    plant_id: str = ""
    tester_serial: str = ""
    tester_usage_code: str = ""
    programming_use_case: str = ""

    def __post_init__(self) -> None:
        def _norm_psdz_str(val: Any, field_name: str, *, upper: bool = False) -> str:
            if val is None:
                return ""
            if isinstance(val, bool):
                raise ValueError(f"Invalid psdz.{field_name}: expected string, not bool ({val!r})")
            if isinstance(val, int):
                s = str(val)
            elif isinstance(val, str):
                s = val.strip()
            else:
                raise ValueError(f"Invalid psdz.{field_name}: expected string, got {type(val).__name__}")
            return s.upper() if upper else s

        self.dealer_id = _norm_psdz_str(self.dealer_id, "dealer_id")
        self.plant_id = _norm_psdz_str(self.plant_id, "plant_id", upper=True)
        self.tester_serial = _norm_psdz_str(self.tester_serial, "tester_serial")
        self.tester_usage_code = _norm_psdz_str(self.tester_usage_code, "tester_usage_code", upper=True)
        self.programming_use_case = _norm_psdz_str(self.programming_use_case, "programming_use_case", upper=True)

        if self.dealer_id and not re.fullmatch(r"[0-9]{1,6}", self.dealer_id):
            raise ValueError(f"Invalid psdz.dealer_id '{self.dealer_id}' (expected 1-6 digits)")
        if self.plant_id and not re.fullmatch(r"[A-Z0-9]{1,6}", self.plant_id):
            raise ValueError(f"Invalid psdz.plant_id '{self.plant_id}' (expected 1-6 alphanumeric chars)")
        if self.tester_serial and not re.fullmatch(r"[0-9]{1,10}", self.tester_serial):
            raise ValueError(f"Invalid psdz.tester_serial '{self.tester_serial}' (expected 1-10 digits)")
        if self.tester_usage_code and not re.fullmatch(r"[A-Z]", self.tester_usage_code):
            raise ValueError(f"Invalid psdz.tester_usage_code '{self.tester_usage_code}' (expected single uppercase A-Z letter)")
        if self.programming_use_case and self.programming_use_case not in {"DEVELOPMENT", "SERVICE", "PLANT", "AFTERMARKET"}:
            raise ValueError(
                f"Invalid psdz.programming_use_case '{self.programming_use_case}' "
                "(allowed: DEVELOPMENT, SERVICE, PLANT, AFTERMARKET)"
            )


@dataclass
class SafetyConfig:
    min_voltage_coding_v: float = MIN_VOLTAGE_CODING_V
    min_voltage_flash_v: float = MIN_VOLTAGE_FLASH_V
    require_engine_off: bool = True
    protect_dme: bool = True
    protect_dme_address_hex: str = "12"
    protect_dme_addresses_hex: list[str] = field(default_factory=lambda: ["12", "13"])
    require_golden_backup: bool = True
    backup_max_age_hours: int = 168
    default_dry_run: bool = True
    require_measured_telemetry_for_live_writes: bool = True
    telemetry_max_age_seconds: float = 15.0
    # Block live vehicle writes while ISTAGUI/IstaOperation/E-Sys GUI may hold the bus; unknown detection state also blocks
    block_writes_on_external_bus_holders: bool = True
    allow_unknown_external_bus_state: bool = False
    # Host-wide cross-session Windows Global\ mutex & shared %PROGRAMDATA%\bmw-ai-bridge\bus_state.json across ALL accounts/sessions
    bus_mutex_name: str = r"Global\BmwAiBridge_VehicleBus"
    bus_state_file: str = ""

    def __post_init__(self) -> None:
        import math

        for bname in (
            "require_engine_off",
            "protect_dme",
            "require_golden_backup",
            "default_dry_run",
            "require_measured_telemetry_for_live_writes",
            "block_writes_on_external_bus_holders",
            "allow_unknown_external_bus_state",
        ):
            bval = getattr(self, bname)
            if not isinstance(bval, bool):
                raise ValueError(f"safety.{bname} must be a boolean (true/false), got {bval!r}")
        if not self.default_dry_run:
            raise ValueError(
                "safety.default_dry_run=false is not supported: all vehicle-mutating MCP tools enforce "
                "dry_run=True by default and require explicit one-shot confirm_plan_hash for live writes (P2-02)."
            )
        if not isinstance(self.bus_mutex_name, str):
            raise ValueError("safety.bus_mutex_name must be a non-empty string (cannot disable cross-process bus mutex)")
        if any(ord(c) < 32 or ord(c) == 127 for c in self.bus_mutex_name):
            raise ValueError(f"safety.bus_mutex_name contains illegal control characters: {self.bus_mutex_name!r}")
        self.bus_mutex_name = self.bus_mutex_name.strip()
        if not self.bus_mutex_name:
            raise ValueError("safety.bus_mutex_name must be a non-empty string (cannot disable cross-process bus mutex)")
        if len(self.bus_mutex_name) > 240:
            raise ValueError(
                f"safety.bus_mutex_name exceeds maximum length of 240 characters (got {len(self.bus_mutex_name)})"
            )
        mutex_body = self.bus_mutex_name
        for _prefix in ("Global\\", "Local\\"):
            if mutex_body.startswith(_prefix):
                mutex_body = mutex_body[len(_prefix) :]
                break
        if not mutex_body:
            raise ValueError(
                f"safety.bus_mutex_name must include a non-empty object name after namespace prefix: {self.bus_mutex_name!r}"
            )
        if "\\" in mutex_body:
            raise ValueError(
                "safety.bus_mutex_name must not contain '\\' in the object name body "
                f"(only an optional 'Global\\' or 'Local\\' prefix is allowed): {self.bus_mutex_name!r}"
            )
        if not isinstance(self.bus_state_file, str):
            raise ValueError(f"safety.bus_state_file must be a string, got {self.bus_state_file!r}")
        if any(ord(c) < 32 or ord(c) == 127 for c in self.bus_state_file):
            raise ValueError(f"safety.bus_state_file contains illegal control characters: {self.bus_state_file!r}")
        self.bus_state_file = self.bus_state_file.strip()

        if self.protect_dme_addresses_hex is not None and not isinstance(self.protect_dme_addresses_hex, (list, tuple, set)):
            raise ValueError("safety.protect_dme_addresses_hex must be a list of hex ECU addresses")
        for fname, lo, hi in (
            ("min_voltage_coding_v", MIN_VOLTAGE_CODING_V, MAX_SAFE_VOLTAGE_V),
            ("min_voltage_flash_v", MIN_VOLTAGE_FLASH_V, MAX_SAFE_VOLTAGE_V),
        ):
            val = getattr(self, fname)
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
                raise ValueError(f"safety.{fname} must be a finite number, got {val!r}")
            if not (lo <= float(val) <= hi):
                raise ValueError(f"safety.{fname}={val} is outside safe bounds [{lo}, {hi}]")
        if float(self.min_voltage_flash_v) < float(self.min_voltage_coding_v):
            raise ValueError(
                f"safety.min_voltage_flash_v ({self.min_voltage_flash_v}) must be >= safety.min_voltage_coding_v ({self.min_voltage_coding_v})"
            )
        if (
            isinstance(self.backup_max_age_hours, bool)
            or not isinstance(self.backup_max_age_hours, (int, float))
            or not math.isfinite(float(self.backup_max_age_hours))
            or float(self.backup_max_age_hours) < 1
        ):
            raise ValueError(f"safety.backup_max_age_hours must be >= 1, got {self.backup_max_age_hours!r}")
        if (
            isinstance(self.telemetry_max_age_seconds, bool)
            or not isinstance(self.telemetry_max_age_seconds, (int, float))
            or not math.isfinite(float(self.telemetry_max_age_seconds))
            or not (0.5 <= float(self.telemetry_max_age_seconds) <= 30.0)
        ):
            raise ValueError(
                f"safety.telemetry_max_age_seconds={self.telemetry_max_age_seconds!r} is outside safe freshness bounds [0.5, 30.0]"
            )

        def _norm_dme_hex(raw: Any, fname: str) -> str:
            if raw is None:
                return ""
            if not isinstance(raw, str):
                raise ValueError(
                    f"Invalid {fname} entry {raw!r}: expected hex string (e.g. '12' or '0x12'), got {type(raw).__name__}"
                )
            tok = raw.strip().lower().removeprefix("0x")
            if not tok:
                return ""
            if not re.fullmatch(r"[0-9a-f]+", tok) or not (0 <= int(tok, 16) <= 0xFF):
                raise ValueError(f"Invalid hex ECU address {raw!r} in {fname} (expected 0x00..0xFF)")
            return f"{int(tok, 16):02x}"

        primary = _norm_dme_hex(self.protect_dme_address_hex, "safety.protect_dme_address_hex")
        raw_list = list(self.protect_dme_addresses_hex) if self.protect_dme_addresses_hex else []
        validated_list: list[str] = []
        for raw in raw_list:
            tok = _norm_dme_hex(raw, "safety.protect_dme_addresses_hex")
            if tok and tok not in validated_list:
                validated_list.append(tok)

        if not self.protect_dme:
            self.protect_dme_addresses_hex = []
            self.protect_dme_address_hex = ""
            return

        if not validated_list:
            validated_list = [primary, "13"] if primary else ["12", "13"]
        seen: list[str] = []
        for tok in ([primary] if primary else []) + validated_list:
            if tok and tok not in seen:
                seen.append(tok)
        self.protect_dme_addresses_hex = seen or ["12", "13"]
        self.protect_dme_address_hex = primary or self.protect_dme_addresses_hex[0]


@dataclass
class UiConfig:
    """Zero-Write Cockpit UI preferences. `language` is the install-wide default the browser falls back to (#7)."""

    language: str = "pl"

    def __post_init__(self) -> None:
        if not isinstance(self.language, str):
            raise ValueError(f"ui.language must be a string ('pl' or 'en'), got {self.language!r}")
        lang = self.language.strip().lower().replace("_", "-").split("-")[0]
        if lang not in ("pl", "en"):
            raise ValueError(f"ui.language must be 'pl' or 'en', got {self.language!r}")
        self.language = lang


@dataclass
class BridgeConfig:
    paths: PathsConfig
    workers: WorkersConfig
    vehicle: VehicleConfig = field(default_factory=VehicleConfig)
    safety: SafetyConfig = field(default_factory=SafetyConfig)
    psdz: PsdzIdentityConfig = field(default_factory=PsdzIdentityConfig)
    ui: UiConfig = field(default_factory=UiConfig)
    config_path: Path = DEFAULT_CONFIG_PATH

    def ensure_data_dirs(self) -> None:
        for d in (
            self.paths.data_dir,
            self.paths.backups_dir,
            self.paths.exports_dir,
            self.paths.audit_dir,
            self.paths.cheatsheets_dir,
            self.paths.opencafdmap_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)


def load_config(path: Path | str | None = None, *, ensure_dirs: bool = True) -> BridgeConfig:
    if path is not None:
        if isinstance(path, str) and not path.strip():
            raise ValueError("Explicit config path must not be empty or whitespace.")
        explicit: Path | str | None = str(path).strip() if isinstance(path, str) else path
    else:
        env_cfg = os.environ.get("BMW_AI_BRIDGE_CONFIG")
        explicit = env_cfg.strip() if isinstance(env_cfg, str) and env_cfg.strip() else None
    if explicit is not None:
        cfg_path = Path(explicit).resolve()
        if cfg_path.is_dir():
            raise ValueError(f"Config path '{cfg_path}' is a directory, not a TOML file.")
        cfg_base = cfg_path.parent
        raw = tomllib.loads(cfg_path.read_text(encoding="utf-8-sig"))
    elif DEFAULT_CONFIG_PATH.is_file():
        cfg_path = DEFAULT_CONFIG_PATH.resolve()
        cfg_base = cfg_path.parent
        raw = tomllib.loads(cfg_path.read_text(encoding="utf-8-sig"))
    elif (Path.cwd() / "config" / "bridge.toml").is_file():
        # #757: When installed as a wheel outside the repo, prefer a local ./config/bridge.toml in CWD over the bundled template
        cfg_path = (Path.cwd() / "config" / "bridge.toml").resolve()
        cfg_base = cfg_path.parent
        raw = tomllib.loads(cfg_path.read_text(encoding="utf-8-sig"))
    else:
        bundled = Path(__file__).resolve().parent / "default_bridge.toml"
        if not bundled.is_file():
            raise FileNotFoundError(f"Default config not found at {DEFAULT_CONFIG_PATH} or {bundled}")
        cfg_path = bundled
        cfg_base = Path.cwd().resolve()
        raw = tomllib.loads(bundled.read_text(encoding="utf-8-sig"))

    # #669, #670, #671: Validate top-level TOML section names and table types explicitly
    allowed_sections = {"paths", "workers", "vehicle", "safety", "psdz", "ui"}
    unknown_sections = sorted(set(raw.keys()) - allowed_sections)
    if unknown_sections:
        raise ValueError(
            f"Unknown config section(s) in '{cfg_path}': {unknown_sections} (allowed: {sorted(allowed_sections)})"
        )

    def _require_table(sec_name: str, *, required: bool = False) -> dict[str, Any]:
        if sec_name not in raw:
            if required:
                raise ValueError(f"Missing required TOML table [{sec_name}] in '{cfg_path}'")
            return {}
        val = raw[sec_name]
        if not isinstance(val, dict):
            raise ValueError(f"Config section [{sec_name}] must be a TOML table/dict, got {type(val).__name__}")
        return dict(val)

    def _checked_table(sec_name: str, tbl: dict[str, Any], dc: type) -> dict[str, Any]:
        """Rejects unknown keys in a section that is splatted into its dataclass.

        [paths] and [workers] validate their keys by hand; the other four sections used to splat
        straight into the dataclass, so a typo surfaced as `TypeError: UiConfig.__init__() got an
        unexpected keyword argument 'lang'` -- naming neither the file nor the section, leaking an
        internal class name, and raising the type Python reserves for programming errors rather than
        the ValueError every other check in this function raises (#10).

        The allowed set is derived from the dataclass fields rather than hardcoded, so it cannot
        drift as fields are added.
        """
        allowed = {f.name for f in dataclass_fields(dc) if f.init}
        unknown = sorted(set(tbl) - allowed)
        if unknown:
            raise ValueError(
                f"Unknown key(s) in [{sec_name}] of '{cfg_path}': {unknown} (allowed: {sorted(allowed)})"
            )
        return tbl

    def _resolve_cfg_path(raw_val: Any) -> Path:
        if not isinstance(raw_val, str) or not raw_val.strip():
            raise ValueError(f"Config path value must be a non-empty string, got {raw_val!r}")
        if any(ord(c) < 32 or ord(c) == 127 for c in raw_val):
            raise ValueError(f"Config path contains illegal control characters: {raw_val!r}")
        s_val = raw_val.strip()
        if re.match(r"^[A-Za-z]:(?![\\/])", s_val):
            raise ValueError(f"Drive-relative config path is not allowed: {raw_val!r}")
        if os.name != "nt" and re.match(r"^[A-Za-z]:[\\/]", s_val):
            return Path(s_val)
        cand = Path(s_val)
        return cand if cand.is_absolute() else (cfg_base / cand).resolve()

    p = _require_table("paths", required=True)
    w = _require_table("workers", required=True)
    req_paths = {
        "esys_home",
        "psdz_home",
        "ista_home",
        "ediabas_bin",
        "ediabas_ecu",
        "ista_sqlitedbs",
        "ista_testmodules",
        "java_home",
        "data_dir",
    }
    missing_p = sorted(req_paths - set(p.keys()))
    if missing_p:
        raise ValueError(f"Missing required key(s) in [paths] of '{cfg_path}': {missing_p}")
    unknown_p = sorted(set(p.keys()) - req_paths)
    if unknown_p:
        raise ValueError(f"Unknown key(s) in [paths] of '{cfg_path}': {unknown_p}")
    req_workers = {"ista_dotnet_exe", "esys_java_classes"}
    allowed_workers = req_workers | {"java_heap_mb"}
    missing_w = sorted(req_workers - set(w.keys()))
    if missing_w:
        raise ValueError(f"Missing required key(s) in [workers] of '{cfg_path}': {missing_w}")
    unknown_w = sorted(set(w.keys()) - allowed_workers)
    if unknown_w:
        raise ValueError(f"Unknown key(s) in [workers] of '{cfg_path}': {unknown_w}")
    v = _require_table("vehicle")
    s = _require_table("safety")
    if isinstance(s.get("bus_state_file"), str):
        raw_bsf = s["bus_state_file"]
        if any(ord(c) < 32 or ord(c) == 127 for c in raw_bsf):
            raise ValueError(f"safety.bus_state_file contains illegal control characters: {raw_bsf!r}")
        bsf = raw_bsf.strip()
        s["bus_state_file"] = str(_resolve_cfg_path(bsf)) if bsf else ""
    ps = _require_table("psdz")
    ui_tbl = _require_table("ui")
    env_heap = os.environ.get("BMW_AI_BRIDGE_JAVA_HEAP_MB")
    if env_heap is not None and env_heap.strip() != "":
        try:
            heap_val: Any = int(env_heap.strip())
        except ValueError as exc:
            raise ValueError(
                f"Environment variable BMW_AI_BRIDGE_JAVA_HEAP_MB must be an integer, got {env_heap!r}"
            ) from exc
    else:
        heap_val = w.get("java_heap_mb", 2048)
    ista_exe_resolved = _resolve_cfg_path(w["ista_dotnet_exe"])
    # Backward-compat upgrade fallback: if an older bridge.toml points to net481/BmwIstaBridge.exe
    # which no longer exists after rebuilding on net48, transparently resolve to sibling net48/.
    if not ista_exe_resolved.is_file() and ista_exe_resolved.parent.name.lower() == "net481":
        net48_sibling = ista_exe_resolved.parent.parent / "net48" / ista_exe_resolved.name
        if net48_sibling.is_file():
            ista_exe_resolved = net48_sibling
    cfg = BridgeConfig(
        paths=PathsConfig(
            esys_home=_resolve_cfg_path(p["esys_home"]),
            psdz_home=_resolve_cfg_path(p["psdz_home"]),
            ista_home=_resolve_cfg_path(p["ista_home"]),
            ediabas_bin=_resolve_cfg_path(p["ediabas_bin"]),
            ediabas_ecu=_resolve_cfg_path(p["ediabas_ecu"]),
            ista_sqlitedbs=_resolve_cfg_path(p["ista_sqlitedbs"]),
            ista_testmodules=_resolve_cfg_path(p["ista_testmodules"]),
            java_home=_resolve_cfg_path(p["java_home"]),
            data_dir=_resolve_cfg_path(p["data_dir"]),
        ),
        workers=WorkersConfig(
            ista_dotnet_exe=ista_exe_resolved,
            esys_java_classes=_resolve_cfg_path(w["esys_java_classes"]),
            java_heap_mb=heap_val,
        ),
        vehicle=VehicleConfig(**_checked_table("vehicle", v, VehicleConfig)),
        safety=SafetyConfig(**_checked_table("safety", s, SafetyConfig)),
        psdz=PsdzIdentityConfig(**_checked_table("psdz", ps, PsdzIdentityConfig)),
        ui=UiConfig(**_checked_table("ui", ui_tbl, UiConfig)),
        config_path=cfg_path,
    )
    if ensure_dirs:
        cfg.ensure_data_dirs()
    return cfg
