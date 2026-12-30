from __future__ import annotations

import re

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


# Explicit allowlist of verified low-risk maintenance/reset/fault-clear mutating jobs
# that do NOT modify persistent coding, EEPROM, security keys, or flash memory.
# Any mutating job NOT listed here defaults fail-closed to "coding" (requiring Golden Backup).
_KNOWN_SERVICE_ACTUATION_JOBS = frozenset({
    "FS_LOESCHEN",
    "FS_LOESCHEN_FUNKTIONAL",
    "IS_LOESCHEN",
    "IS_LOESCHEN_FUNKTIONAL",
    "STEUERGERAETE_RESET",
    "ECU_RESET",
    "CBS_RESET",
    "REGENERATION_STARTEN",
    "REGENERATION_SPERREN",
    "BATTERIETAUSCH_REGISTRIEREN",
    "STEUERN_BATTERIETAUSCH_REGISTRIEREN",
    "LENKWINKEL_ABGLEICH",
    "ADAPTIONSWERTE_LOESCHEN",
})


# Words that by themselves mark a persistent write (as opposed to the fail-closed "coding" default for unknown jobs).
CODING_JOB_TOKENS = ("CODIER", "CAFD", "EEPROM", "SCHREIBEN", "WRITE")


def is_ediabas_job_mutating(job_name: str) -> bool:
    """Strict fail-closed EDIABAS job classifier: read-only ONLY if exact-allowlisted (zero prefix/suffix heuristics)."""
    j = (job_name or "").strip().upper()
    if not j or not re.fullmatch(r"[A-Z0-9_]+", j):
        return True

    return j not in _READ_ONLY_EXACT_JOBS


def classify_ediabas_mutating_risk(job_name: str) -> str:
    """Fail-closed risk tier classifier for mutating EDIABAS jobs.

    Escalation priority:
      1. Flash / bootloader keywords -> 'flash'
      2. Security / VIN / EWS / ISN / SFA / SecOC / cert / token keywords -> 'security_lifecycle'
      3. FSC / SWT keywords -> 'fsc'
      4. Coding / EEPROM / memory-write keywords -> 'coding'
      5. Exact match in `_KNOWN_SERVICE_ACTUATION_JOBS` -> 'service_actuation'
      6. Fail-closed default for ANY unknown mutating job -> 'coding' (enforces Golden Backup)
    """
    j = (job_name or "").strip().upper()
    if any(
        tok in j
        for tok in (
            "FLASH",
            "PROGRAMMIER",
            "BOOT",
            "BTLD",
            "SWFL",
            "SWFK",
            "FLSL",
            "AIF_SCHREIBEN",
            "PROG_START",
            "PROG_ENDE",
            "C_PROG_",
            "SPEICHER_LOESCHEN",
            "ERASE_MEMORY",
            "REQUEST_DOWNLOAD",
            "TRANSFER_DATA",
        )
    ):
        return "flash"
    if any(
        tok in j
        for tok in (
            "EWS",
            "ISN",
            "SK_SCHREIBEN",
            "SFA",
            "C_FG_SCHREIBEN",
            "C_FG_AENDERN",
            "FG_NR_SCHREIBEN",
            "FG_NR_AENDERN",
            "FG_SCHREIBEN",
            "FAHRGESTELLNUMMER",
            "VIN_SCHREIBEN",
            "VIN_WRITE",
            "WRITE_VIN",
            "SECOC",
            "IPSEC",
            "MACSEC",
            "CERT",
            "ZERTIFIKAT",
            "TOKEN",
            "LCS",
            "ACL",
            "KEY_SCHREIBEN",
            "KEY_WRITE",
            "SCHLUESSEL",
            "IMMO",
            "SEED_KEY",
            "KILOMETERSTAND_SCHREIBEN",
            "GWSZ_SCHREIBEN",
        )
    ):
        return "security_lifecycle"
    if any(tok in j for tok in ("FSC", "SWT")):
        return "fsc"
    if any(tok in j for tok in CODING_JOB_TOKENS):
        return "coding"
    if j in _KNOWN_SERVICE_ACTUATION_JOBS:
        return "service_actuation"
    return "coding"
