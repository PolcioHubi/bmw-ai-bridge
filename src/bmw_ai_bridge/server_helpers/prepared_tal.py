"""TAL files calculated during a dry run, so that the live phase sends an already reviewed and hashed file."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from ..mcp_helpers import safe_filename_slug
from ..safety import sha256_file


def prepared_coding_tal_path(
    exports_dir: Path,
    *,
    inputs: list[str],
    ecu_diag_hex: str,
    params: dict[str, str],
) -> Path:
    """Returns the same path for the same input contents and parameters, so the live phase finds the TAL of its dry run.

    The name only locates the file. What may be executed is decided by the SHA-256 bound into the plan.
    """
    identity = {
        "inputs": [sha256_file(Path(p)) for p in inputs],
        "ecu": ecu_diag_hex.lower(),
        "params": {k: str(v or "").strip().upper() for k, v in params.items()},
    }
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True).encode("utf-8")).hexdigest()
    return (exports_dir / "prepared_tal" / f"TAL_cdDeploy_{safe_filename_slug(ecu_diag_hex)}_{digest[:24]}.xml").resolve()
