from __future__ import annotations

import re
from dataclasses import dataclass

# Regexes matching OpenCAFDMap / PSdZ identifiers
_TRIMMED_DOT_RE = re.compile(r"^\.+$")
_GENERIC_WERT_RE = re.compile(r"^wert[_\s-]*\d+$", re.I)
_RULE_SA_RE = re.compile(r"(?:\bSA|SALAPA\s*\(\s*)([0-9A-Z]{3})\b", re.I)
_UNVERIFIED_RE = re.compile(
    r"(?:\[\s*unverified\s*\]|\bunverified\b|\bname\s+from\s+cafd\b)",
    re.I,
)
_VER_TRIPLET = r"[0-9]{1,3}_[0-9]{1,3}_[0-9]{1,3}"
_VER_MAIN = r"[0-9]{1,3}"
_VER_TOKEN_RE = re.compile(
    rf"^(?:{_VER_TRIPLET}-{_VER_TRIPLET}|{_VER_TRIPLET}-|-{_VER_TRIPLET}|{_VER_TRIPLET}"
    rf"|{_VER_MAIN}-{_VER_MAIN}|{_VER_MAIN}-|-{_VER_MAIN}|{_VER_MAIN})$",
    re.ASCII,
)
_EXACT_TRIPLET_RE = re.compile(r"^([0-9]{1,3})_([0-9]{1,3})_([0-9]{1,3})$", re.ASCII)

_MY_NAMES_HEADER = (
    "# Open CAFD Map local / AI-discovered names (compatible with upstream OpenCAFDMap TSV).\n"
    "# cafd_id\taddress\tstart\tend\tmask\tvalue_hex\tname\tcomment[\tversions]\n"
    "#  - group name:    start/end/mask/value_hex empty\n"
    "#  - function name: value_hex empty      - value name: all columns\n"
    "#  - comment-only function row: name empty, comment set\n"
    "#  - rows tagged '[unverified]' in comment are treated as RE hypotheses (verified=False).\n"
)


@dataclass(frozen=True)
class NameHit:
    name: str
    source: str
    verified: bool
    comment: str = ""
