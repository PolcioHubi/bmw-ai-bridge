"""Shared rules for what an FDL patch may target: function-id selector, protected datagroups, backend choice."""

from __future__ import annotations

import re
from typing import Any

# Same order as the Java worker; `function_id` is the canonical key sent to it.
_FUNCTION_ID_ALIASES: tuple[str, ...] = ("function_id", "functionId", "id")

_PROTECTED_CLASSES: frozenset[str] = frozenset({"SYSTEM", "SIGNATURE", "TL_ID", "CAF_ID"})
_PROTECTED_NAME_TOKENS: tuple[str, ...] = ("SIGNATURE", "TL_ID", "CAF_ID", "SYSTEM", "CPS")

# Only the CAF-wide refusals of patch_ncd (wrong coding generation / word layout). Selector and value errors may also
# mention "Coding 2/3" or a name containing ML_WORD and must stay final.
_FDL_BACKEND_REQUIRED_RE = re.compile(r"(?:Coding 2/3|Word-layout CAF)\b.*?patching is not supported", re.IGNORECASE | re.DOTALL)


def normalize_patch_function_id_aliases(patch: dict[str, Any], *, context: str = "") -> str:
    """Folds `function_id` / `functionId` / `id` into `function_id` in place and rejects disagreeing aliases."""
    prefix = f"{context}: " if context else ""
    found: list[tuple[str, str]] = []
    for ak in _FUNCTION_ID_ALIASES:
        raw_v = patch.get(ak)
        if raw_v is None or (isinstance(raw_v, str) and not raw_v.strip()):
            continue
        if isinstance(raw_v, bool) or not isinstance(raw_v, (str, int)):
            raise ValueError(f"{prefix}{ak} must be a function id string, not {type(raw_v).__name__}.")
        found.append((ak, str(raw_v).strip()))
    for cur_k, cur_v in found[1:]:
        if cur_v.lower() != found[0][1].lower():
            raise ValueError(
                f"{prefix}conflicting function id aliases: {found[0][0]}='{found[0][1]}' vs {cur_k}='{cur_v}'."
            )
    for ak in _FUNCTION_ID_ALIASES:
        patch.pop(ak, None)
    if not found:
        return ""
    patch["function_id"] = found[0][1]
    return found[0][1]


def caf_function_id(fn: dict[str, Any]) -> str:
    """Function id of a PSdZ `inspect_caf` function row ('' when the CAF does not carry one)."""
    return str(fn.get("function_id") or fn.get("id") or "").strip()


def protected_datagroup_reason(rec: dict[str, Any]) -> str:
    """Why a datagroup / diff row must not become a coding change ('' for ordinary configuration).

    One sign is enough: the worker recognises SIGNATURE / TL_ID by address too, so the name can look neutral, and a row
    whose flag and class disagree is not safe to export either.
    """
    kind = str(rec.get("metadata_kind") or "").strip().upper()
    if rec.get("metadata_block") or kind:
        return f"metadata block {kind}".rstrip()
    dg_class = str(rec.get("datagroup_class") or "").strip().upper()
    if dg_class in _PROTECTED_CLASSES:
        return f"datagroup class {dg_class}"
    dg_name = str(rec.get("datagroup") or rec.get("name") or "").strip().upper()
    if any(tok in dg_name for tok in _PROTECTED_NAME_TOKENS):
        return f"datagroup name {dg_name}"
    return ""


def patch_ncd_needs_fdl_backend(res: Any) -> bool:
    """True only when patch_ncd refused the whole CAF type, never after a selector contradiction or value error."""
    if not isinstance(res, dict) or res.get("ok"):
        return False
    return res.get("fallback_command") == "patch_fdl" or bool(_FDL_BACKEND_REQUIRED_RE.search(str(res.get("error") or "")))


__all__ = [
    "caf_function_id",
    "normalize_patch_function_id_aliases",
    "patch_ncd_needs_fdl_backend",
    "protected_datagroup_reason",
]
