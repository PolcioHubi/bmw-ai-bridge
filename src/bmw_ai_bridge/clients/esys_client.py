from __future__ import annotations

import os
import re
import subprocess
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Callable

from ..config import BridgeConfig
from ._worker_ipc import BusGuardMixin, terminate_and_reap_process as _terminate_and_reap

_ESYS_SERVER_START_LOCK = threading.Lock()

# Official E-Sys 25.10 Batch command catalog (verified against batch_instructions.html & BatchParameters.class)
ESYS_BATCH_CATALOG: dict[str, list[str]] = {
    "server": [
        "-startserver", "-server -check", "-server -stop",
        "-server -openconnection", "-server -closeconnection", "-server -aborttalexecution",
    ],
    "read_data": [
        "-version", "-projects", "-getbrv", "-help", "-readfa", "-readsvt",
        "-readSvtReference", "-readsvtsmac", "-readVPCFromFA", "-properties",
        "-setLogPath", "-setHttpBandwidthLimit", "-printHttpBandwidthLimit",
        "-setProxy", "-removeProxy", "-readStatusProxy", "-hashUsername",
    ],
    "vcm": [
        "-readVcmMaster", "-readVcmBackup", "-writeVcmMaster", "-writeVcmBackup",
        "-readVinFromMaster", "-readVinFromBackup", "-readVcmStatusMaster",
        "-readVcmStatusBackup", "-readVcmVersionsinfoMaster", "-readVcmVersionsinfoBackup",
        "-readVcmVcp",
    ],
    "coding": [
        "-readNcd", "-generateNcd", "-fwl2Ncd", "-signNcd", "-generateNcdFromSvt",
        "-createCustomerNcd", "-generateTestNcds", "-unsignedTokenCreation",
        "-authenticationCoding", "-backendCheckSigning", "-importSwlSecCertificate",
    ],
    "tal": ["-talcalculation", "-talexecution", "-isTokenForSecureFlashRequired"],
    "fsc_swt": ["-swtstatus", "-swtaction"],
    "cvn_obd": ["-comparecvn", "-cvncalculation"],
    "ecu_modes_sfa_lcs": [
        "-switchEcuMode", "-switchEcuModeField", "-switchEcuModeOnline", "-createRequestEcuMode",
        "-readLcs", "-setLcs", "-writeLcsToken", "-readAcl", "-activateAcl", "-deactivateAcl",
        "-readBasicSecurityFeatures", "-verifySecureTokens", "-verifySecureTokensVehicle",
        "-readSecureTokenImportStatus", "-createRequestNewestPackage", "-createRequestPackageForOrder",
        "-writeSecureTokens", "-writeNewestPackageOnline", "-writePackageForOrderOnline",
        "-discoverAllFeatureStatus", "-readShortStatus", "-readSoftwareVersion",
        "-clearSecureToken", "-deleteSecureToken", "-getResponseFromRequest",
        "-authenticationSfa", "-removeAuthenticationSfa",
    ],
    "tsl": ["-tslstatus", "-updatetsl"],
    "cert_secoc_ipsec": [
        "-certexecution", "-checkCERT", "-checkPersistentCert", "-readCERT",
        "-deleteCert", "-deleteCertKeys", "-deleteCertTimestamps",
        "-writeBindings", "-generateCSR", "-writeCsrToFile", "-getCbbResponseFromRequest",
        "-printPublicKey", "-printClientCertificateExpirationDate", "-getTLSCertificates",
        "-deleteExpiredTLSCertificate", "-importClientCertificate", "-importService29Cert",
        "-readSecOCState", "-readSecOCDetails", "-getSecOCCounter", "-setSecOCCounter",
        "-getSecOCMasterCounter", "-setSecOCMasterCounter", "-activateSecOC", "-deactivateSecOC",
        "-readIPsecStatus", "-readIpsecBitmask", "-generateWriteIpsecBitmask", "-writeIpsecBitmask",
        "-activateIPsec", "-deactivateIPsec", "-lockIPsec",
        "-activateMACsec", "-deactivateMACsec", "-lockMACsec",
    ],
    "pdx_fa": [
        "-convertorderxml", "-pdximport", "-pdxcontainer", "-pdxupdate",
        "-mergepdxcontainer", "-updateSvt", "-generateSvtFromPdx", "-anflash", "-executeFv",
    ],
}

# Commands that do NOT take a `-connection` CLI flag (offline or config-file driven)
NO_CONNECTION_FLAG_COMMANDS = {
    "-anflash", "-executeFv", "-certexecution", "-generateNcdFromSvt",
    "-createCustomerNcd", "-signNcd", "-generateTestNcds", "-fwl2Ncd",
    "-generateNcd", "-talcalculation", "-talexecution", "-swtaction",
    "-properties", "-getbrv", "-projects", "-version", "-help", "-?",
    "-pdximport", "-pdxcontainer", "-pdxupdate", "-mergepdxcontainer",
    "-updateSvt", "-generateSvtFromPdx", "-convertorderxml", "-readVPCFromFA",
    "-cvncalculation", "-setLogPath", "-setHttpBandwidthLimit", "-printHttpBandwidthLimit",
    "-printPublicKey", "-writeCsrToFile", "-printClientCertificateExpirationDate",
    "-getTLSCertificates", "-deleteExpiredTLSCertificate", "-importClientCertificate", "-importService29Cert",
    "-importSwlSecCertificate", "-authenticationCoding", "-authenticationSfa",
    "-removeAuthenticationSfa", "-backendCheckSigning", "-setProxy", "-removeProxy",
    "-readStatusProxy", "-hashUsername", "-unsignedTokenCreation",
    "-createRequestNewestPackage", "-createRequestPackageForOrder", "-getResponseFromRequest",
    "-startserver", "-check", "-stop", "-openconnection", "-closeconnection", "-aborttalexecution",
}

# Strictly read-only batch commands allowed without mutating preflight
READ_ONLY_BATCH_COMMANDS = {
    "-version", "-projects", "-getbrv", "-help", "-?", "-readfa", "-readsvt",
    "-readSvtReference", "-readsvtsmac", "-readVPCFromFA", "-readNcd",
    "-readVcmMaster", "-readVcmBackup", "-readVcmVcp", "-readVinFromMaster",
    "-readVinFromBackup", "-readVcmStatusMaster", "-readVcmStatusBackup",
    "-readVcmVersionsinfoMaster", "-readVcmVersionsinfoBackup", "-swtstatus",
    "-comparecvn", "-cvncalculation", "-tslstatus", "-readLcs", "-readAcl",
    "-readBasicSecurityFeatures", "-verifySecureTokens", "-verifySecureTokensVehicle",
    "-readSecureTokenImportStatus", "-discoverAllFeatureStatus", "-readShortStatus",
    "-readSoftwareVersion", "-readIpsecBitmask", "-readIPsecStatus", "-checkCERT",
    "-checkPersistentCert", "-readCERT", "-readSecOCState", "-readSecOCDetails",
    "-getSecOCCounter", "-getSecOCMasterCounter", "-printPublicKey",
    "-printClientCertificateExpirationDate", "-getTLSCertificates",
    "-printHttpBandwidthLimit", "-isTokenForSecureFlashRequired", "-readStatusProxy",
    "-backendCheckSigning", "-hashUsername", "-check",
}

# Offline / local-only batch commands (no live ECU write/flash transaction; safe to kill on timeout and never latch UNKNOWN ECU state)
OFFLINE_LOCAL_BATCH_COMMANDS = {
    "-talcalculation", "-fwl2ncd", "-generatencd", "-signncd", "-generatencdfromsvt",
    "-createcustomerncd", "-generatetestncds", "-convertorderxml", "-pdximport",
    "-pdxcontainer", "-pdxupdate", "-mergepdxcontainer", "-updatesvt",
    "-generatesvtfrompdx", "-setlogpath", "-sethttpbandwidthlimit", "-setproxy",
    "-removeproxy", "-unsignedtokencreation", "-writecsrtofile",
}

# Dedicated security-lifecycle risk tier (SecOC counters/activation, IPsec/MACsec, certificates, SFA/tokens, LCS/ACL, ECU mode, VCM writes)
SECURITY_LIFECYCLE_BATCH_COMMANDS = {
    # SecOC counters & activation
    "-setsecoccounter", "-setsecocmastercounter", "-activatesecoc", "-deactivatesecoc",
    # IPsec / MACsec configuration & locking
    "-generatewriteipsecbitmask", "-writeipsecbitmask",
    "-activateipsec", "-deactivateipsec", "-lockipsec",
    "-activatemacsec", "-deactivatemacsec", "-lockmacsec",
    # Certificate lifecycle & key/binding management
    "-certexecution", "-deletecert", "-deletecertkeys", "-deletecerttimestamps",
    "-writebindings", "-generatecsr", "-writecsrtofile", "-getcbbresponsefromrequest",
    "-deleteexpiredtlscertificate", "-importclientcertificate", "-importservice29cert",
    "-importswlseccertificate",
    # SFA / Secure Tokens / LCS / ACL / ECU operating modes
    "-switchecumode", "-switchecumodefield", "-switchecumodeonline", "-createrequestecumode",
    "-setlcs", "-writelcstoken", "-activateacl", "-deactivateacl",
    "-createrequestnewestpackage", "-createrequestpackagefororder",
    "-writesecuretokens", "-writenewestpackageonline", "-writepackagefororderonline",
    "-clearsecuretoken", "-deletesecuretoken", "-getresponsefromrequest",
    "-authenticationsfa", "-removeauthenticationsfa", "-authenticationcoding",
    "-unsignedtokencreation",
    # VCM Master / Backup writes
    "-writevcmmaster", "-writevcmbackup",
}

# Flash-level batch commands
FLASH_BATCH_COMMANDS = {
    "-anflash", "-executefv", "-updatetsl",
}

# Combined high-risk set (flash + security_lifecycle)
HIGH_RISK_BATCH_COMMANDS = FLASH_BATCH_COMMANDS | SECURITY_LIFECYCLE_BATCH_COMMANDS

# Strict allowlist derived directly from official ESYS_BATCH_CATALOG
# (excluding -talexecution/-swtaction and server lifecycle flags which have dedicated guarded paths)
SERVER_BATCH_COMMANDS: set[str] = {
    "-startserver", "-check", "-stop", "-openconnection", "-closeconnection", "-aborttalexecution",
}
ALLOWED_BATCH_COMMANDS: set[str] = {
    tok.lower()
    for cmds in ESYS_BATCH_CATALOG.values()
    for entry in cmds
    for tok in [entry.split()[-1]]
    if tok.lower() not in ({"-talexecution", "-swtaction"} | SERVER_BATCH_COMMANDS)
} | {"-?"}

# Single source of truth for benign auxiliary option flags permitted on read-only E-Sys batch commands.
# Shared between esys_client.py (run_batch / _run_batch_inner) and server.py (esys_ecu_advanced).
SAFE_AUX_PARAM_FLAGS: frozenset[str] = frozenset({
    "-connection", "-out", "-in", "-fa", "-svt", "-sg", "-trace", "-xmlreport",
    "-log", "-file", "-dir", "-list", "-diagaddress", "-basevariant", "-caf",
    "-svtvcm", "-svtvcmist", "-svtvcmsoll", "-svtecu", "-get", "-info", "-help", "-key",
    "-project", "-vehicleinfo", "-vin", "-fsc", "-appid", "-upgradeindex",
    "-format", "-verbose", "-quiet", "-language", "-lang", "-timeout",
    # Official E-Sys 25.10 read-only command flags (-isTokenForSecureFlashRequired, -checkCERT,
    # -checkPersistentCert, -readCERT, -getSecOCCounter, -readSecOC*, -readLcs, -readShortStatus,
    # -backendCheckSigning, -readNcd)
    "-tal", "-retries", "-full", "-type", "-value", "-lcsname",
    "-blacklist", "-whitelist", "-featureid", "-sgbmno", "-notreadvin",
})

# All 18 categories from C:\EC-APPS\E-Sys2510\doc\xsd\psdz\talfilter.xsd (v25.10.00)
ALL_TAL_CATEGORIES = (
    "blUpdate", "cdDeploy", "fscBackup", "fscDeploy",
    "hwDeinstall", "hwInstall", "idBackup", "idRestore",
    "swDeploy", "ibaDeploy", "hddUpdate", "gatewayTableDeploy",
    "ecuActivate", "ecuPoll", "ecuMirrorDeploy",
    "smacTransferStart", "smacTransferStatus", "sfaDeploy",
)

ESYS_EXIT_CODES = {
    0: "OK",
    1: "Exception / invalid parameters or fatal error",
    2: "Completed with errors",
    3: "Cannot connect to E-Sys batch server",
    4: "Completed without errors, with warnings",
    5: "Action not processed",
    6: "Action aborted by user",
}


_CMD_META_RE = re.compile(r'[&|<>^%!\r\n"\x00]')
_GW_HOST_PORT_RE = re.compile(r"^[A-Za-z0-9._-]+(?::\d{1,5})?$")
_HEX_RE = re.compile(r"^(?:0[xX])?[0-9A-Fa-f]{1,8}$")
# Exact E-Sys 25.10 DomainUtils.buildCafPartIdentificationType() NCD filename contract:
#   <8-hex BTLD or 00000000>_<8-hex CAFD>.caf.<main>_<sub>_<patch>[suffix].ncd
# Non-matching NCD names in NCD_LIST throw EsysException("C256") before any vehicle I/O.
ESYS_NCD_FILENAME_RE = re.compile(
    r"^([A-Fa-f0-9]{8})_([A-Fa-f0-9]{8})\.(?:CAF|caf)\.(\d{1,3})_(\d{1,3})_(\d{1,3}).*$"
)
_CAFD_SGBMID_PREFIXED_RE = re.compile(
    r"(?:^|[^0-9A-Fa-f])cafd[_-]?([0-9A-Fa-f]{8})(?:\.(?:caf|CAF)\.|[-_])(\d{1,3})_(\d{1,3})_(\d{1,3})(?:$|[^0-9])",
    re.IGNORECASE,
)
_CAFD_SGBMID_BARE_RE = re.compile(
    r"(?:^|[^0-9A-Fa-f])([0-9A-Fa-f]{8})\.(?:caf|CAF)\.(\d{1,3})_(\d{1,3})_(\d{1,3})(?:$|[^0-9])"
)
_BTLD_HEX8_RE = re.compile(r"(?:btld[_-]?)?([0-9A-Fa-f]{8})", re.IGNORECASE)


def is_valid_esys_ncd_filename(name_or_path: str | Path) -> bool:
    """Returns True iff basename matches E-Sys 25.10 DomainUtils.createCafdSGBMIDfromNcdFilename() with 0..255 version segments."""
    m = ESYS_NCD_FILENAME_RE.match(Path(str(name_or_path or "")).name)
    if not m:
        return False
    ma, su, pa = int(m.group(3)), int(m.group(4)), int(m.group(5))
    return 0 <= ma <= 255 and 0 <= su <= 255 and 0 <= pa <= 255


def parse_cafd_sgbmid(text: str) -> tuple[str, int, int, int] | None:
    """Extracts (cafd_hex8_lower, main, sub, patch) from E-Sys/PSdZ CAFD IDs or NCD filenames."""
    s = str(text or "").strip()
    if not s:
        return None
    m = ESYS_NCD_FILENAME_RE.match(Path(s).name)
    if m:
        cafd8, ma, su, pa = m.group(2).lower(), int(m.group(3)), int(m.group(4)), int(m.group(5))
        if 0 <= ma <= 255 and 0 <= su <= 255 and 0 <= pa <= 255:
            return cafd8, ma, su, pa
    for pat in (_CAFD_SGBMID_PREFIXED_RE, _CAFD_SGBMID_BARE_RE):
        m = pat.search(s)
        if m:
            cafd8, ma, su, pa = m.group(1).lower(), int(m.group(2)), int(m.group(3)), int(m.group(4))
            if 0 <= ma <= 255 and 0 <= su <= 255 and 0 <= pa <= 255:
                return cafd8, ma, su, pa
    return None


def extract_cafd_id_from_name(text: str) -> str | None:
    """Extracts lowercase 8-hex CAFD ID from either E-Sys canonical NCD names or 'cafd_XXXXXXXX' forms."""
    s = str(text or "").strip()
    if not s:
        return None
    base = Path(s).name
    m_esys = ESYS_NCD_FILENAME_RE.match(base)
    if m_esys:
        return m_esys.group(2).lower()
    m_cafd = re.search(r"cafd[_-]?([0-9A-Fa-f]{8})", s, re.IGNORECASE)
    if m_cafd:
        return m_cafd.group(1).lower()
    m_bare = re.search(r"(?:^|[^0-9A-Fa-f])([0-9A-Fa-f]{8})\.(?:caf|CAF)\.", s)
    if m_bare:
        return m_bare.group(1).lower()
    return None


def format_esys_ncd_filename(caf_id_or_name: str, *, btld: str = "", tag: str = "") -> str | None:
    """Formats a canonical E-Sys 25.10 NCD filename accepted by TalExecutionPropertiesReader (NCD_LIST)."""
    parsed = parse_cafd_sgbmid(caf_id_or_name)
    if parsed is None:
        return None
    cafd8, ma, su, pa = parsed
    btld8 = "00000000"
    if str(btld or "").strip():
        mb = _BTLD_HEX8_RE.search(str(btld).strip())
        if mb:
            btld8 = mb.group(1).lower()
    clean_tag = re.sub(r"[^A-Za-z0-9_-]+", "_", str(tag or "").strip()).strip("_")
    suffix = f"_{clean_tag}" if clean_tag else ""
    return f"{btld8}_{cafd8}.caf.{ma:03d}_{su:03d}_{pa:03d}{suffix}.ncd"


def _prop_val(val: str, *, field_name: str = "property") -> str:
    """Rejects newline/CR/NUL injection and escapes backslashes & non-ASCII for Java .properties (ISO-8859-1)."""
    s = str(val or "").strip()
    if any(ch in s for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Illegal newline/NUL character in E-Sys {field_name}: {s!r}")
    out: list[str] = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ord(ch) > 0xFFFF:
            u16 = ch.encode("utf-16-be")
            hi = (u16[0] << 8) | u16[1]
            lo = (u16[2] << 8) | u16[3]
            out.append(f"\\u{hi:04x}\\u{lo:04x}")
        elif ord(ch) > 0x7E:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out)


def _prop_path(p: str | Path, *, reject_semicolon: bool = False) -> str:
    raw = str(p or "").strip()
    if not raw:
        return ""
    norm_raw = raw.replace("/", "\\")
    if norm_raw.startswith("\\\\") or "\x00" in raw:
        raise ValueError(f"UNC/device/NUL path is not allowed in E-Sys .properties: {raw!r}")
    colon_start = 2 if (len(norm_raw) >= 2 and norm_raw[1] == ":" and norm_raw[0].isalpha()) else 0
    if ":" in norm_raw[colon_start:]:
        raise ValueError(f"NTFS Alternate Data Stream (':') is not allowed in E-Sys .properties: {raw!r}")
    try:
        resolved = str(Path(raw).resolve())
    except OSError:
        resolved = raw
    if resolved.replace("/", "\\").startswith("\\\\"):
        raise ValueError(f"Resolved UNC/device path is not allowed in E-Sys .properties: {resolved!r}")
    if reject_semicolon and ";" in resolved:
        raise ValueError(f"Semicolon ';' is not allowed in E-Sys list path: {resolved!r}")
    return _prop_val(resolved.replace("\\", "/"), field_name="path")


def _validate_batch_args(args: list[str]) -> None:
    """Rejects empty args, spaces in command flag, and Windows cmd.exe metacharacters before E-Sys.bat (%*)."""
    if not args:
        raise ValueError("E-Sys batch args must not be empty")
    first = str(args[0]).strip()
    if not first or any(ch.isspace() for ch in first):
        raise ValueError(f"Invalid E-Sys batch command flag: {args[0]!r}")
    for a in args:
        s = str(a)
        if _CMD_META_RE.search(s):
            raise ValueError(f"Unsafe cmd.exe metacharacter in E-Sys batch argument: {s!r}")


def resolve_installed_esys_project(
    psdzdata_dir: str | Path,
    project: str = "",
    vehicle_info: str = "",
) -> tuple[str, str]:
    """Resolves bare mainseries (e.g. 'F056') to latest installed versioned MCD project name under psdzdata/mainseries.

    E-Sys 25.10 ConnectionPropertiesReader requires BOTH PROJECT and VEHICLEINFO (throws C367 if either is absent),
    and MCDSystem.selectProjectByName(PROJECT) matches the exact versioned directory name (e.g.
    'F056_26_07_530_V_004_000_001') rather than bare 'F056'. Falls back cleanly to bare mainseries if psdzdata
    is absent (e.g. offline unit tests).
    """
    p_in = (project or "").strip()
    v_in = (vehicle_info or "").strip()
    if any(ch in p_in for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Illegal newline/NUL character in E-Sys PROJECT: {project!r}")
    if any(ch in v_in for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Illegal newline/NUL character in E-Sys VEHICLEINFO: {vehicle_info!r}")
    if not p_in and not v_in:
        return "", ""

    p_is_direct = p_in.upper().endswith("_DIRECT")
    p_base = p_in[:-7] if p_is_direct else p_in
    v_base = v_in[:-7] if v_in.upper().endswith("_DIRECT") else v_in
    p_ms = p_base.split("_", 1)[0] if p_base else ""
    v_ms = v_base.split("_", 1)[0] if v_base else ""
    if p_ms and v_ms and p_ms.upper() != v_ms.upper():
        raise ValueError(
            f"Conflicting E-Sys PROJECT '{project}' (mainseries '{p_ms}') and VEHICLEINFO '{vehicle_info}' (mainseries '{v_ms}')."
        )
    ms = p_ms or v_ms

    eff_v = v_in or (f"{ms}_DIRECT" if p_is_direct else ms)
    # If caller already passed a full versioned MCD project name (contains '_', excluding '<ms>_DIRECT'), preserve it verbatim.
    if p_in and not p_is_direct and "_" in p_in:
        return p_in, eff_v

    eff_p = p_base or ms
    try:
        ms_dir = Path(psdzdata_dir) / "mainseries" / ms
        if ms_dir.is_dir():
            ver_re = re.compile(rf"^{re.escape(ms)}_\d+(?:_\d+)+(?:_V_\d+(?:_\d+)*)?$", re.IGNORECASE)
            cands = [
                d.name
                for d in ms_dir.iterdir()
                if d.is_dir() and ver_re.fullmatch(d.name)
            ]
            if cands:
                def _ver_key(name: str) -> tuple[tuple[int, ...], str]:
                    nums = tuple(int(tok) for tok in re.findall(r"\d+", name))
                    return (nums, name)

                cands.sort(key=_ver_key, reverse=True)
                eff_p = cands[0]
    except OSError:
        pass
    return eff_p, eff_v


def is_nhtsa_valid_vin(vin: str) -> bool:
    """Returns True iff 17-char VIN satisfies BMW PSdZ Header.isValidVIN() (US NHTSA mod-11 check digit at pos 9)."""
    v = (vin or "").strip().upper()
    if len(v) != 17 or not re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", v):
        return False
    trans = {
        "A": 1, "B": 2, "C": 3, "D": 4, "E": 5, "F": 6, "G": 7, "H": 8,
        "J": 1, "K": 2, "L": 3, "M": 4, "N": 5, "P": 7, "R": 9,
        "S": 2, "T": 3, "U": 4, "V": 5, "W": 6, "X": 7, "Y": 8, "Z": 9,
    }
    weights = (8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2)
    total = 0
    for ch, w in zip(v, weights):
        val = int(ch) if ch.isdigit() else trans[ch]
        total += val * w
    rem = total % 11
    expected = "X" if rem == 10 else str(rem)
    return v[8] == expected


def _unique_tag() -> str:
    return f"{int(time.time())}_{uuid.uuid4().hex[:6]}"


def normalize_gateway_url(raw_host: str, default_port: int) -> str:
    """Normalizes host / host:port / tcp://host:port into a validated `tcp://host:port` URI."""
    s = _prop_val(raw_host, field_name="gateway_url")
    if not s:
        return ""
    s = re.sub(r"^(?:tcp|http|https)://", "", s, flags=re.IGNORECASE).rstrip("/")
    if not _GW_HOST_PORT_RE.fullmatch(s):
        raise ValueError(f"Invalid gateway host/port '{raw_host}'")
    if ":" in s:
        host, port_str = s.rsplit(":", 1)
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ValueError(f"Gateway port out of range (1..65535): {port}")
        return f"tcp://{host}:{port}"
    return f"tcp://{s}:{default_port}"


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


class EsysClient(BusGuardMixin):
    """100% Spec-Compliant wrapper for E-Sys 25.10 Batch CLI (`E-Sys.bat`) & Server-Client Mode.

    Every command, config `.properties` file, and `talfilter.xml` adheres strictly to
    `C:\\EC-APPS\\E-Sys2510\\doc\\batch_instructions.html` and `doc\\xsd\\psdz\\talfilter.xsd` (v25.10.00).
    """

    def __init__(self, cfg: BridgeConfig) -> None:
        self.cfg = cfg
        self._pre_live_guard: Callable[[str, dict[str, Any]], None] | None = None
        self._on_unresolved_hook: Callable[[str, dict[str, Any], dict[str, Any]], None] | None = None
        self._managed_server_lock = threading.Lock()
        self._managed_server_proc: subprocess.Popen[Any] | None = None
        self._managed_server_procs: list[subprocess.Popen[Any]] = []
        self._managed_server_pids: set[int] = set()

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
        out_path: Path | None = None,
    ) -> Path:
        """Generates a 100% XSD-valid E-Sys 25.10 `talfilter.xml` per `doc/xsd/psdz/talfilter.xsd`."""
        root = ET.Element("talfilter")
        all_ecu = ET.SubElement(root, "allEcu")

        def _parse_addr(raw_hex: str) -> int:
            dec = int(raw_hex.strip().lower().removeprefix("0x"), 16)
            if dec < 0 or dec > 0xFF:
                raise ValueError(f"ECU diagnostic address '{raw_hex}' out of valid 0x00..0xFF range")
            return dec

        raw_excl = [str(h) for h in (exclude_ecus_hex or []) if str(h).strip()]
        raw_incl = [str(h) for h in (include_ecus_hex or []) if str(h).strip()]
        if include_ecus_hex is not None and not raw_incl:
            raise ValueError("include_ecus_hex was explicitly provided but contains no valid ECU diagnostic addresses (refusing to fall back to allEcu).")
        excluded_set = {_parse_addr(h) for h in raw_excl}
        included_set = {_parse_addr(h) for h in raw_incl} - excluded_set
        if include_ecus_hex is not None and not included_set:
            raise ValueError("include_ecus_hex became empty after applying exclude_ecus_hex (refusing to emit empty/allEcu TAL filter).")
        default_off = bool(raw_incl)

        def set_all_blocked(parent: ET.Element) -> None:
            for tag in ALL_TAL_CATEGORIES:
                el = ET.SubElement(parent, tag)
                el.set("action", "mustNotBeTreated")

        def set_coding_only(parent: ET.Element, *, cd_action: str) -> None:
            for tag in ALL_TAL_CATEGORIES:
                el = ET.SubElement(parent, tag)
                el.set("action", cd_action if tag == "cdDeploy" else "mustNotBeTreated")

        def set_flash_profile(parent: ET.Element) -> None:
            overrides = {
                "blUpdate": "allowedToBeTreated" if allow_bl_update else "mustNotBeTreated",
                "swDeploy": "allowedToBeTreated" if allow_sw_deploy else "mustNotBeTreated",
                "cdDeploy": "allowedToBeTreated" if allow_cd_deploy else "mustNotBeTreated",
                "ibaDeploy": "allowedToBeTreated" if allow_iba_deploy else "mustNotBeTreated",
                "fscDeploy": "allowedToBeTreated" if allow_fsc_deploy else "mustNotBeTreated",
                "idBackup": "allowedToBeTreated" if allow_id_backup else "mustNotBeTreated",
                "idRestore": "allowedToBeTreated" if allow_id_restore else "mustNotBeTreated",
                "fscBackup": "allowedToBeTreated" if allow_fsc_backup else "mustNotBeTreated",
                "ecuActivate": "allowedToBeTreated" if allow_ecu_activate else "mustNotBeTreated",
                "ecuPoll": "allowedToBeTreated" if allow_ecu_poll else "mustNotBeTreated",
                "hwDeinstall": "allowedToBeTreated" if allow_hw_deinstall else "mustNotBeTreated",
                "hwInstall": "allowedToBeTreated" if allow_hw_install else "mustNotBeTreated",
                "hddUpdate": "allowedToBeTreated" if allow_hdd_update else "mustNotBeTreated",
                "gatewayTableDeploy": "allowedToBeTreated" if allow_gateway_table_deploy else "mustNotBeTreated",
                "ecuMirrorDeploy": "allowedToBeTreated" if allow_ecu_mirror_deploy else "mustNotBeTreated",
                "smacTransferStart": "allowedToBeTreated" if allow_smac_transfer_start else "mustNotBeTreated",
                "smacTransferStatus": "allowedToBeTreated" if allow_smac_transfer_status else "mustNotBeTreated",
                "sfaDeploy": "allowedToBeTreated" if allow_sfa_deploy else "mustNotBeTreated",
            }
            for tag in ALL_TAL_CATEGORIES:
                el = ET.SubElement(parent, tag)
                el.set("action", overrides.get(tag, "mustNotBeTreated"))

        if default_off:
            set_all_blocked(all_ecu)
        elif coding_only:
            set_coding_only(all_ecu, cd_action="allowedToBeTreated")
        else:
            set_flash_profile(all_ecu)

        for dec in sorted(included_set):
            ef = ET.SubElement(root, "ecuFilter")
            adr = ET.SubElement(ef, "diagAdr")
            adr.text = str(dec)
            st = ET.SubElement(ef, "setting")
            if coding_only:
                set_coding_only(st, cd_action="mustBeTreated")
            else:
                set_flash_profile(st)

        for dec in sorted(excluded_set):
            ef = ET.SubElement(root, "ecuFilter")
            adr = ET.SubElement(ef, "diagAdr")
            adr.text = str(dec)
            st = ET.SubElement(ef, "setting")
            set_all_blocked(st)

        target = out_path or (self.cfg.paths.exports_dir / f"TALFilter_{_unique_tag()}.xml")
        target.parent.mkdir(parents=True, exist_ok=True)
        tree = ET.ElementTree(root)
        ET.indent(tree, space="  ")
        tree.write(target, encoding="utf-8", xml_declaration=True)
        return target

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
        require_explicit_target: bool = False,
    ) -> list[str]:
        """Generates official E-Sys 25.10 section-20 connection `.properties` lines (universal across all BMW series)."""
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
                    is_17_vin = bool(re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", v)) and len(set(v)) > 1
                    is_diagadr_vin = bool(re.fullmatch(r"(?:AUTODETECT|[A-HJ-NPR-Z0-9]{17})_DIAGADR[0-9A-F]{1,4}", v))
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
                require_explicit_target=require_explicit_target,
            )
        # E-Sys 25.10 still requires PROJECT & VEHICLEINFO even in server/offline mode (C367 if omitted).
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
        include_connection: bool = True,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        vin: str = "",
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
        lines += [
            f"SVT_IST = {_prop_path(svt_ist_path)}",
            f"SVT_SOLL = {_prop_path(svt_soll_path)}",
            f"GENERATED_TAL = {_prop_path(generated_tal_path)}",
            f"TAL_TYPE = {tt_clean}",
            f"ENFORCE_UDS_FLASH = {'on' if enforce_uds_flash else 'off'}",
            f"SEPARATE_RESET_FROM_CODING = {'on' if separate_reset_from_coding else 'off'}",
        ]
        if tal_filter_path:
            lines.append(f"TAL_FILTER = {_prop_path(tal_filter_path)}")
        if idr_backup_path:
            lines.append(f"IDR_BACKUP_PATH = {_prop_path(idr_backup_path)}")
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
            if not re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", vc) or len(set(vc)) <= 1:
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
                f"SWT_ACTION={act} requires either fa_path or vin (E-Sys 25.10 FaVinReader throws C183 when both FA and VIN are omitted)."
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

    def start_batch_server(
        self,
        *,
        prop_file: str = "",
        proxy_file: str = "",
        dry_run: bool = True,
        wait_ready_s: float = 15.0,
    ) -> dict[str, Any]:
        extra_cli = ["-startserver"]
        prop_clean = str(prop_file or "").strip()
        if prop_clean:
            if prop_clean.startswith("-"):
                raise ValueError(f"Invalid prop_file (leading '-' flag injection rejected): {prop_file!r}")
            _prop_path(prop_clean)
            extra_cli += ["-prop", str(Path(prop_clean).resolve())]
        proxy_clean = str(proxy_file or "").strip()
        if proxy_clean:
            if proxy_clean.startswith("-"):
                raise ValueError(f"Invalid proxy_file (leading '-' flag injection rejected): {proxy_file!r}")
            _prop_path(proxy_clean)
            extra_cli += ["-setProxy", str(Path(proxy_clean).resolve())]
        _validate_batch_args(extra_cli)
        bat = self.cfg.paths.esys_bat
        if not bat.exists():
            return {"ok": False, "error": f"E-Sys.bat not found at {bat}"}
        cmd = [str(bat)] + extra_cli
        if dry_run:
            return {"ok": True, "dry_run": True, "command": cmd}
        # Serialize concurrent start_batch_server calls so two callers cannot race -check and spawn two E-Sys JVMs
        with _ESYS_SERVER_START_LOCK:
            pre_chk = self.run_batch(["-check"], use_server=True, dry_run=False, timeout_s=8, log_prefix="esys_prestart_check", mutating=False)
            if pre_chk.get("ok"):
                return {"ok": True, "ready": True, "already_running": True, "dry_run": False, "command": cmd, "check": pre_chk}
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
                    if chk.get("ok"):
                        with self._managed_server_lock:
                            self._prune_managed_servers_locked()
                            self._managed_server_proc = proc
                            self._managed_server_procs.append(proc)
                            if isinstance(proc.pid, int) and proc.pid > 0:
                                self._managed_server_pids.add(proc.pid)
                        return {"ok": True, "ready": True, "dry_run": False, "pid": proc.pid, "command": cmd, "check": chk}
                    rc = proc.poll()
                    if rc is not None:
                        return {
                            "ok": False,
                            "ready": False,
                            "error_code": "ERR_ESYS_START_FAILED",
                            "error": f"E-Sys Batch Server process exited early (rc={rc}) before responding to -check.",
                            "dry_run": False,
                            "pid": proc.pid,
                            "command": cmd,
                            "check": chk,
                        }
                    if time.monotonic() >= deadline:
                        if proc.poll() is None:
                            _terminate_and_reap(proc, kill_tree_fn=_kill_process_tree)
                        return {
                            "ok": False,
                            "ready": False,
                            "error_code": "ERR_ESYS_START_TIMEOUT",
                            "error": f"E-Sys Batch Server did not become ready within {wait_ready_s:.1f}s (terminated PID {proc.pid}).",
                            "dry_run": False,
                            "pid": proc.pid,
                            "command": cmd,
                            "check": last_check,
                        }
                    time.sleep(0.5)
            except BaseException:
                if proc.poll() is None:
                    _terminate_and_reap(proc, kill_tree_fn=_kill_process_tree)
                raise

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
        include_connection: bool = True,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        out_path: Path | None = None,
        require_explicit_target: bool = False,
    ) -> Path:
        ct_clean = _prop_val(coding_type, field_name="CODING_TYPE").lower()
        if ct_clean not in {"fa", "shipment", "ncd"}:
            raise ValueError(f"Invalid CODING_TYPE '{coding_type}'. Allowed: 'fa', 'shipment', 'ncd'")
        if ct_clean == "ncd" and not [str(n).strip() for n in (ncd_list or []) if str(n).strip()]:
            raise ValueError(
                "CODING_TYPE='ncd' requires a non-empty ncd_list (E-Sys 25.10 throws EsysAppException C547 without NCD_LIST)."
            )

        lines = self._connection_or_project_lines(
            include_connection=include_connection,
            project=project,
            vehicle_info=vehicle_info,
            interface=interface,
            enet_ip=enet_ip,
            vin=vin,
            require_explicit_target=require_explicit_target,
        )
        if not str(tal_path or "").strip():
            raise ValueError("tal_path is required for -talexecution.")
        lines.append(f"TAL = {_prop_path(tal_path)}")
        if not str(fa_path).strip():
            raise ValueError(
                "fa_path is required for -talexecution (E-Sys 25.10 TalExecutionBatchLogic unconditionally reads FA via FaReader and throws C367 if FA is omitted)."
            )
        lines.append(f"FA = {_prop_path(fa_path)}")

        if str(svt_path).strip():
            lines.append(f"SVT = {_prop_path(svt_path)}")
        if tal_filter_path:
            lines.append(f"TAL_FILTER = {_prop_path(tal_filter_path)}")
        if idr_backup_path:
            lines.append(f"IDR_BACKUP_PATH = {_prop_path(idr_backup_path)}")

        lines += [
            f"CODING_TYPE = {ct_clean}",
            f"USE_LOCAL_NCD = {'on' if use_local_ncd else 'off'}",
            f"PARALLEL_PROGRAMMING = {'on' if parallel_programming else 'off'}",
            f"CHECK_PROGRAMMING_COUNTER = {'on' if check_programming_counter else 'off'}",
            f"SEPARATE_RESET_FROM_CODING = {'on' if separate_reset_from_coding else 'off'}",
            "EVENT = all",
        ]
        if ncd_list:
            clean_ncds = [str(n).strip() for n in ncd_list if str(n or "").strip()]
            if clean_ncds:
                def _ncd_item_prop(item: str) -> str:
                    if ";" in item:
                        raise ValueError(f"Semicolon not allowed in NCD_LIST entry: {item!r}")
                    # Bare filename (no directory/drive): resolve relative to path_ncd if provided, or keep basename (never resolve against arbitrary CWD)
                    p_it = Path(item)
                    if not p_it.is_absolute() and p_it.parent == Path("."):
                        if path_ncd:
                            return _prop_path(str(Path(path_ncd) / item), reject_semicolon=True)
                        if ":" in item:
                            raise ValueError(f"NTFS Alternate Data Stream (':') is not allowed in NCD_LIST entry: {item!r}")
                        return _prop_val(item, field_name="NCD_LIST")
                    return _prop_path(item, reject_semicolon=True)
                lines.append("NCD_LIST = " + ";".join(_ncd_item_prop(n) for n in clean_ncds))
        if path_ncd:
            lines.append(f"PATH_NCD = {_prop_path(path_ncd)}")

        return self._write_properties_file(lines, prefix="esys_talexec", out_path=out_path)

    def run_batch(
        self,
        args: list[str],
        *,
        use_server: bool = False,
        dry_run: bool = True,
        timeout_s: int = 1800,
        log_prefix: str = "esys_batch",
        mutating: bool | None = None,
    ) -> dict[str, Any]:
        # Always validate batch arguments FIRST (even if E-Sys.bat is absent on this machine)
        _validate_batch_args(args)
        primary_cmd = str(args[0]).strip().lower()
        cmd_flags = [str(a).strip().lower() for a in args if str(a).strip().startswith("-")]
        non_live_flags = (
            OFFLINE_LOCAL_BATCH_COMMANDS
            | {
                "-version", "-projects", "-getbrv", "-help", "-?", "-properties",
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
        has_mandatory_mut_flag = any(f in always_mutating_flags for f in cmd_flags)
        if mutating is None:
            eff_mutating = (
                has_mandatory_mut_flag
                or (not cmd_flags)
                or (primary_cmd not in non_ecu_lower)
                or any(f not in (non_ecu_lower | SAFE_AUX_PARAM_FLAGS) for f in cmd_flags[1:])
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
                    if re.search(r"(?im)^\s*CONNECTION\s*=", t_txt) or re.search(r"(?im)^\s*TAL_TYPE\s*=\s*idr(?:backup|restore)\b", t_txt):
                        talcalc_is_live = True
                except OSError:
                    talcalc_is_live = True  # fail-closed if properties file unreadable
        is_live_batch = (not dry_run) and (not is_emergency_abort) and (
            eff_mutating
            or talcalc_is_live
            or not cmd_flags
            or (primary_cmd not in non_live_flags)
            or any(fl not in (non_live_flags | SAFE_AUX_PARAM_FLAGS) for fl in cmd_flags[1:])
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
    ) -> dict[str, Any]:
        # Always validate batch arguments FIRST (even if E-Sys.bat is absent on this machine)
        _validate_batch_args(args)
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
            try:
                out_f = stdout_path.open("w", encoding="cp850", errors="replace")
                err_f = stderr_path.open("w", encoding="cp850", errors="replace")
                proc: subprocess.Popen[Any] = subprocess.Popen(
                    full_args,
                    stdout=out_f,
                    stderr=err_f,
                    stdin=subprocess.DEVNULL,
                    cwd=str(self.cfg.paths.esys_home),
                    env=os.environ.copy(),
                    creationflags=creation_flags,
                )
            finally:
                # Close parent's file descriptors immediately; child retains its inherited OS file handles cleanly
                if out_f is not None:
                    out_f.close()
                if err_f is not None:
                    err_f.close()
            try:
                proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                timed_out = True
                process_left_running = True
            except BaseException as exc:
                if self._on_unresolved_hook is not None:
                    self._on_unresolved_hook(
                        str(args[0]).strip().lower() if args else "esys_batch",
                        {"args": list(args), "use_server": use_server, "mutating": True},
                        {
                            "ok": False,
                            "execution_state": "UNKNOWN",
                            "process_left_running": True,
                            "pid": getattr(proc, "pid", None),
                            "process_name": "E-Sys.bat",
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
            proc = subprocess.Popen(
                full_args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="cp850",
                errors="replace",
                cwd=str(self.cfg.paths.esys_home),
                env=os.environ.copy(),
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            try:
                stdout, stderr = proc.communicate(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                timed_out = True
                _terminate_and_reap(proc)
                try:
                    stdout, stderr = proc.communicate(timeout=2)
                except Exception:
                    stdout, stderr = "", ""
                if proc.poll() is not None:
                    for fh in (proc.stdout, proc.stderr):
                        if fh is not None:
                            try:
                                fh.close()
                            except Exception:
                                pass
                if proc.poll() is None:
                    process_left_running = True
            except BaseException as exc:
                _terminate_and_reap(proc)
                for fh in (proc.stdout, proc.stderr):
                    if fh is not None:
                        try:
                            fh.close()
                        except Exception:
                            pass
                if eff_is_live and proc.poll() is None and self._on_unresolved_hook is not None:
                    self._on_unresolved_hook(
                        str(args[0]).strip().lower() if args else "esys_batch",
                        {"args": list(args), "use_server": use_server, "mutating": False},
                        {
                            "ok": False,
                            "execution_state": "UNKNOWN",
                            "process_left_running": True,
                            "pid": getattr(proc, "pid", None),
                            "process_name": "E-Sys.bat",
                            "error": f"Interrupted during E-Sys batch and process survived termination ({type(exc).__name__}: {exc})",
                        },
                    )
                raise

        elapsed = round(time.monotonic() - t0, 2)
        log_write_error = ""
        try:
            log_file.write_text(
                f"COMMAND: {full_args}\nTIMED_OUT: {timed_out}\nPROCESS_LEFT_RUNNING: {process_left_running}\n"
                f"EXIT_CODE: {proc.returncode}\n\n"
                f"=== STDOUT ===\n{stdout}\n\n=== STDERR ===\n{stderr}\n",
                encoding="utf-8",
                errors="replace",
            )
        except OSError as log_err:
            log_write_error = f"{type(log_err).__name__}: {log_err}"

        if timed_out:
            # With use_server=True, E-Sys.bat -server is a thin forwarder; killing the thin client leaves the
            # persistent Batch Server JVM still executing on the live vehicle bus -> must latch UNKNOWN!
            server_still_running = bool(eff_is_live and use_server)
            if is_mut or process_left_running or server_still_running:
                managed_srv_pid: int | None = None
                if server_still_running:
                    with self._managed_server_lock:
                        if self._managed_server_proc is not None and self._managed_server_proc.poll() is None:
                            managed_srv_pid = self._managed_server_proc.pid
                eff_pid = managed_srv_pid if server_still_running and managed_srv_pid else proc.pid
                res_unk: dict[str, Any] = {
                    "ok": False,
                    "timed_out": True,
                    "execution_state": "UNKNOWN",
                    "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                    "process_left_running": True,
                    "pid": eff_pid,
                    "process_name": "java.exe" if (server_still_running and managed_srv_pid) else "E-Sys.bat",
                    "error": (
                        f"Mutating E-Sys command timed out after {timeout_s}s. Process (PID {proc.pid}) was NOT "
                        "terminated to avoid interrupting an active ECU write/flash. Execution state is UNKNOWN: "
                        "wait for E-Sys to finish and verify ECU state (SVT_ist / FS_LESEN) before any retry."
                        if is_mut
                        else (
                            f"Live E-Sys -server batch command timed out after {timeout_s}s; killing the thin CLI forwarder "
                            "does not stop the persistent E-Sys Batch Server JVM on the vehicle bus (execution_state=UNKNOWN)."
                            if server_still_running
                            else f"Read-only E-Sys batch command timed out after {timeout_s}s and process (PID {proc.pid}) could NOT be confirmed terminated."
                        )
                    ),
                    "dry_run": False,
                    "use_server": use_server,
                    "elapsed_s": elapsed,
                    "command": full_args,
                    "log_file": str(log_file),
                    "stdout_path": str(stdout_path) if stdout_path else "",
                    "stderr_path": str(stderr_path) if stderr_path else "",
                }
                if log_write_error:
                    res_unk["log_write_error"] = log_write_error
                return res_unk
            res_to: dict[str, Any] = {
                "ok": False,
                "timed_out": True,
                "error_code": "ERR_WORKER_TIMEOUT",
                "error": f"Read-only E-Sys batch command timed out after {timeout_s}s and process tree was terminated.",
                "dry_run": False,
                "use_server": use_server,
                "elapsed_s": elapsed,
                "command": full_args,
                "log_file": str(log_file),
                "stdout_tail": "\n".join(stdout.splitlines()[-40:]),
                "stderr_tail": "\n".join(stderr.splitlines()[-30:]),
            }
            if log_write_error:
                res_to["log_write_error"] = log_write_error
            return res_to

        out_res: dict[str, Any] = {
            "ok": proc.returncode in (0, 4),
            "warning": proc.returncode == 4,
            "dry_run": False,
            "use_server": use_server,
            "exit_code": proc.returncode,
            "exit_meaning": ESYS_EXIT_CODES.get(proc.returncode, "Unknown exit code"),
            **({"log_write_error": log_write_error} if log_write_error else {}),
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
        return out_res
