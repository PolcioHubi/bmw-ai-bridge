from __future__ import annotations

import re
import time
import uuid
from pathlib import Path

# Official E-Sys 23.10–26.10+ Batch command catalog (verified against batch_instructions.html & BatchParameters/BatchAction.class)
ESYS_BATCH_CATALOG: dict[str, list[str]] = {
    "server": [
        "-startserver", "-server -check", "-server -stop",
        "-server -openconnection", "-server -closeconnection", "-server -aborttalexecution",
    ],
    "read_data": [
        "-version", "-projects", "-getbrv", "-help", "-h", "-readfa", "-readsvt",
        "-readSvtReference", "-readsvtsmac", "-readVPCFromFA", "-properties",
        "-setLogPath", "-setHttpBandwidthLimit", "-printHttpBandwidthLimit",
        "-setProxy", "-removeProxy", "-readStatusProxy", "-hashUsername",
    ],
    "vcm": [
        "-readVcmMaster", "-readVcmBackup", "-writeVcmMaster", "-writeVcmBackup",
        "-readVinFromMaster", "-readVinFromBackup", "-readVcmStatusMaster",
        "-readVcmStatusBackup", "-readVcmVersionsinfoMaster", "-readVcmVersionsinfoBackup",
        "-readVcmVcp", "-readVcmVpc",
    ],
    "coding": [
        "-readNcd", "-generateNcd", "-fwl2Ncd", "-ncd2Fwl", "-signNcd", "-generateNcdFromSvt",
        "-createCustomerNcd", "-generateTestNcds", "-unsignedTokenCreation",
        "-authenticationCoding", "-backendCheckSigning", "-importSwlSecCertificate",
    ],
    "tal": ["-talcalculation", "-talexecution", "-isTokenForSecureFlashRequired"],
    "fsc_swt": ["-swtstatus", "-swtaction"],
    "cvn_obd": ["-comparecvn", "-cvncalculation"],
    "ecu_modes_sfa_lcs": [
        "-switchEcuMode", "-switchEcuModeField", "-switchEcuModeOnline", "-createRequestEcuMode",
        "-readEcuMode", "-resetEcu",
        "-readLcs", "-setLcs", "-writeLcsToken", "-readAcl", "-activateAcl", "-deactivateAcl",
        "-readBasicSecurityFeatures", "-verifySecureTokens", "-verifySecureTokensVehicle",
        "-readSecureTokenImportStatus", "-createRequestNewestPackage", "-createRequestPackageForOrder",
        "-writeSecureTokens", "-writeNewestPackageOnline", "-writePackageForOrderOnline",
        "-writeSecureTokenToOBDFirewall",
        "-discoverAllFeatureStatus", "-readShortStatus", "-readSoftwareVersion",
        "-clearSecureToken", "-deleteSecureToken", "-getResponseFromRequest",
        "-authenticationSfa", "-removeAuthenticationSfa",
    ],
    "tsl": ["-tslstatus", "-updatetsl"],
    "cert_secoc_ipsec": [
        "-certexecution", "-checkCERT", "-checkPersistentCert", "-readCERT",
        "-readEcusCertificateCRL", "-writeEcuCertificateCRL", "-deleteEcusCertificateCRL",
        "-readEcusCA", "-readEcuUIDs",
        "-deleteCert", "-deleteCertKeys", "-deleteCertTimestamps",
        "-writeBindings", "-generateCSR", "-writeCsrToFile", "-getCbbResponseFromRequest",
        "-printPublicKey", "-printClientCertificateExpirationDate", "-getTLSCertificates",
        "-addTLSCertificate", "-deleteExpiredTLSCertificate", "-importClientCertificate",
        "-service29Csr", "-importService29Cert",
        "-readSecOCState", "-readSecOCDetails", "-getSecOCCounter", "-setSecOCCounter",
        "-getSecOCMasterCounter", "-setSecOCMasterCounter", "-activateSecOC", "-deactivateSecOC",
        "-readIPsecStatus", "-readIpsecBitmask", "-generateWriteIpsecBitmask", "-writeIpsecBitmask",
        "-activateIPsec", "-deactivateIPsec", "-lockIPsec",
        "-readMACsecStatus", "-activateMACsec", "-deactivateMACsec", "-lockMACsec",
    ],
    "pdx_fa": [
        "-convertorderxml", "-pdximport", "-pdxcontainer", "-pdxupdate",
        "-mergepdxcontainer", "-pdxEdit", "-listPdxSweVersions",
        "-updateSvt", "-generateSvtFromPdx", "-generateSvtFromSwlCockpit",
        "-anflash", "-executeFv",
    ],
}

# Commands that do NOT take a `-connection` CLI flag (offline or config-file driven)
NO_CONNECTION_FLAG_COMMANDS = {
    "-anflash", "-executeFv", "-certexecution", "-generateNcdFromSvt",
    "-createCustomerNcd", "-signNcd", "-generateTestNcds", "-fwl2Ncd", "-ncd2Fwl",
    "-generateNcd", "-talcalculation", "-talexecution", "-swtaction",
    "-properties", "-getbrv", "-projects", "-version", "-help", "-h", "-?",
    "-pdximport", "-pdxcontainer", "-pdxupdate", "-mergepdxcontainer", "-pdxEdit",
    "-listPdxSweVersions", "-updateSvt", "-generateSvtFromPdx", "-convertorderxml", "-readVPCFromFA",
    "-cvncalculation", "-setLogPath", "-setHttpBandwidthLimit", "-printHttpBandwidthLimit",
    "-printPublicKey", "-writeCsrToFile", "-printClientCertificateExpirationDate",
    "-getTLSCertificates", "-addTLSCertificate", "-deleteExpiredTLSCertificate",
    "-importClientCertificate", "-service29Csr", "-importService29Cert",
    "-importSwlSecCertificate", "-authenticationCoding", "-authenticationSfa",
    "-removeAuthenticationSfa", "-backendCheckSigning", "-setProxy", "-removeProxy",
    "-readStatusProxy", "-hashUsername", "-unsignedTokenCreation",
    "-createRequestNewestPackage", "-createRequestPackageForOrder", "-getResponseFromRequest",
    "-startserver", "-check", "-stop", "-openconnection", "-closeconnection", "-aborttalexecution",
}

# Strictly read-only batch commands allowed without mutating preflight
READ_ONLY_BATCH_COMMANDS = {
    "-version", "-projects", "-getbrv", "-help", "-h", "-?", "-readfa", "-readsvt",
    "-readSvtReference", "-readsvtsmac", "-readVPCFromFA", "-readNcd",
    "-readVcmMaster", "-readVcmBackup", "-readVcmVcp", "-readVcmVpc", "-readVinFromMaster",
    "-readVinFromBackup", "-readVcmStatusMaster", "-readVcmStatusBackup",
    "-readVcmVersionsinfoMaster", "-readVcmVersionsinfoBackup", "-swtstatus",
    "-comparecvn", "-cvncalculation", "-tslstatus", "-readEcuMode", "-readLcs", "-readAcl",
    "-readBasicSecurityFeatures", "-verifySecureTokens", "-verifySecureTokensVehicle",
    "-readSecureTokenImportStatus", "-discoverAllFeatureStatus", "-readShortStatus",
    "-readSoftwareVersion", "-readIpsecBitmask", "-readIPsecStatus", "-readMACsecStatus",
    "-checkCERT", "-checkPersistentCert", "-readCERT",
    "-readEcusCertificateCRL", "-readEcusCA", "-readEcuUIDs",
    "-readSecOCState", "-readSecOCDetails",
    "-getSecOCCounter", "-getSecOCMasterCounter", "-printPublicKey",
    "-printClientCertificateExpirationDate", "-getTLSCertificates",
    "-printHttpBandwidthLimit", "-isTokenForSecureFlashRequired", "-readStatusProxy",
    "-backendCheckSigning", "-hashUsername", "-listPdxSweVersions", "-check",
}

# Offline / local-only batch commands (no live ECU write/flash transaction; safe to kill on timeout and never latch UNKNOWN ECU state)
OFFLINE_LOCAL_BATCH_COMMANDS = {
    "-talcalculation", "-fwl2ncd", "-ncd2fwl", "-generatencd", "-signncd", "-generatencdfromsvt",
    "-createcustomerncd", "-generatetestncds", "-convertorderxml", "-pdximport",
    "-pdxcontainer", "-pdxupdate", "-mergepdxcontainer", "-pdxedit", "-listpdxsweversions",
    "-updatesvt", "-generatesvtfrompdx", "-setlogpath", "-sethttpbandwidthlimit", "-setproxy",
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
    "-writeecucertificatecrl", "-deleteecuscertificatecrl",
    "-writebindings", "-generatecsr", "-writecsrtofile", "-getcbbresponsefromrequest",
    "-addtlscertificate", "-deleteexpiredtlscertificate", "-importclientcertificate",
    "-service29csr", "-importservice29cert",
    "-importswlseccertificate",
    # SFA / Secure Tokens / LCS / ACL / ECU operating modes
    "-switchecumode", "-switchecumodefield", "-switchecumodeonline", "-createrequestecumode",
    "-resetecu",
    "-setlcs", "-writelcstoken", "-activateacl", "-deactivateacl",
    "-createrequestnewestpackage", "-createrequestpackagefororder",
    "-writesecuretokens", "-writenewestpackageonline", "-writepackagefororderonline",
    "-writesecuretokentoobdfirewall",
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
    # Official E-Sys 23.10–26.10+ read-only command flags (-isTokenForSecureFlashRequired, -checkCERT,
    # -checkPersistentCert, -readCERT, -getSecOCCounter, -readSecOC*, -readLcs, -readShortStatus,
    # -backendCheckSigning, -readNcd, -help/-h -filter, -listPdxSweVersions -processClass, -properties -usage)
    "-tal", "-retries", "-full", "-type", "-value", "-lcsname",
    "-blacklist", "-whitelist", "-featureid", "-sgbmno", "-notreadvin",
    "-filter", "-processclass", "-usage",
})

# All 18 categories from doc/xsd/psdz/talfilter.xsd (E-Sys 25.10–26.10+; E-Sys 23.10–24.04 omits sfaDeploy)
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
# Exact E-Sys 23.10–26.10+ DomainUtils.buildCafPartIdentificationType() NCD filename contract:
#   <8-hex BTLD or 00000000>_<8-hex CAFD>.caf.<main>_<sub>_<patch>[suffix].ncd
# Non-matching NCD names in NCD_LIST throw EsysException("C256") before any vehicle I/O.
ESYS_NCD_FILENAME_RE = re.compile(
    r"^([A-Fa-f0-9]{8})_([A-Fa-f0-9]{8})\.(?:CAF|caf)\.(\d{1,3})_(\d{1,3})_(\d{1,3})(?![0-9A-Za-z]).*$"
)
_CAFD_SGBMID_PREFIXED_RE = re.compile(
    r"(?:^|[^0-9A-Fa-f])cafd[_-]?([0-9A-Fa-f]{8})(?:\.(?:caf|CAF)\.|[-_])(\d{1,3})_(\d{1,3})_(\d{1,3})(?![0-9A-Za-z])",
    re.IGNORECASE,
)
_CAFD_SGBMID_BARE_RE = re.compile(
    r"(?:^|[^0-9A-Fa-f])([0-9A-Fa-f]{8})\.(?:caf|CAF)\.(\d{1,3})_(\d{1,3})_(\d{1,3})(?![0-9A-Za-z])"
)
_ATTEMPTED_DOT_CAF_VER_RE = re.compile(r"\.(?:caf|CAF)\.\d+", re.IGNORECASE)
_BTLD_HEX8_RE = re.compile(r"(?:btld[_-]?)?([0-9A-Fa-f]{8})", re.IGNORECASE)


def is_valid_esys_ncd_filename(name_or_path: str | Path) -> bool:
    """Returns True iff basename matches E-Sys 23.10–26.10+ DomainUtils.createCafdSGBMIDfromNcdFilename() with 0..255 version segments."""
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
        return None
    for pat in (_CAFD_SGBMID_PREFIXED_RE, _CAFD_SGBMID_BARE_RE):
        m = pat.search(s)
        if m:
            cafd8, ma, su, pa = m.group(1).lower(), int(m.group(2)), int(m.group(3)), int(m.group(4))
            if 0 <= ma <= 255 and 0 <= su <= 255 and 0 <= pa <= 255:
                return cafd8, ma, su, pa
    return None


def extract_cafd_id_from_name(text: str) -> str | None:
    """Extracts lowercase 8-hex CAFD ID from either E-Sys canonical NCD names or 'cafd_XXXXXXXX' forms.

    Never rescues a malformed/out-of-range full version (e.g. '.caf.001_002_256' or '1234') by falling back to bare ID (#19).
    """
    s = str(text or "").strip()
    if not s:
        return None
    base = Path(s).name
    if _ATTEMPTED_DOT_CAF_VER_RE.search(base):
        parsed = parse_cafd_sgbmid(base)
        return parsed[0] if parsed is not None else None
    m_esys = ESYS_NCD_FILENAME_RE.match(base)
    if m_esys:
        ma, su, pa = int(m_esys.group(3)), int(m_esys.group(4)), int(m_esys.group(5))
        return m_esys.group(2).lower() if (0 <= ma <= 255 and 0 <= su <= 255 and 0 <= pa <= 255) else None
    m_cafd = re.search(r"cafd[_-]?([0-9A-Fa-f]{8})", s, re.IGNORECASE)
    if m_cafd:
        return m_cafd.group(1).lower()
    m_bare = re.search(r"(?:^|[^0-9A-Fa-f])([0-9A-Fa-f]{8})\.(?:caf|CAF)\.", s)
    if m_bare:
        return m_bare.group(1).lower()
    return None


def extract_esys_ncd_btld(name_or_path: str | Path) -> str | None:
    """Extracts lowercase 8-hex BTLD prefix from a canonical E-Sys NCD filename, or None if not matching."""
    m = ESYS_NCD_FILENAME_RE.match(Path(str(name_or_path or "")).name)
    if not m:
        return None
    ma, su, pa = int(m.group(3)), int(m.group(4)), int(m.group(5))
    if not (0 <= ma <= 255 and 0 <= su <= 255 and 0 <= pa <= 255):
        return None
    return m.group(1).lower()


def replace_placeholder_btld_in_ncd_filename(filename: str, resolved_btld: str) -> str | None:
    """Replaces confirmed `00000000` BTLD placeholder in an automatic E-Sys NCD filename with a non-zero 8-hex BTLD (#27)."""
    base = Path(str(filename or "")).name
    m = ESYS_NCD_FILENAME_RE.match(base)
    if not m or m.group(1) != "00000000":
        return None
    mb = _BTLD_HEX8_RE.search(str(resolved_btld or "").strip())
    if not mb:
        return None
    btld8 = mb.group(1).lower()
    if btld8 == "00000000":
        return None
    return f"{btld8}_{base[9:]}"


def format_esys_ncd_filename(caf_id_or_name: str, *, btld: str = "", tag: str = "") -> str | None:
    """Formats a canonical E-Sys 23.10–26.10+ NCD filename accepted by TalExecutionPropertiesReader (NCD_LIST)."""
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

    E-Sys 23.10–26.10+ ConnectionPropertiesReader requires BOTH PROJECT and VEHICLEINFO (throws C367 if either is absent),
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
    from .properties import _prop_val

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
