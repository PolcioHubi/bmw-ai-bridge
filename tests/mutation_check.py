"""Breaks one safety rule at a time in a copy of the sources and checks that the policy tests notice (stage 7).

Run by hand after a rule was moved or changed: `python tests/mutation_check.py`. pytest does not collect it, and it never
edits the repository. Exit code 1 means that a rule can be weakened without any policy test failing.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# (what is weakened, file below src/bmw_ai_bridge, original text, broken text, tests that must fail)
MUTATIONS: list[tuple[str, str, str, str, str]] = [
    ("coding voltage 0.1 V lower", "config.py", "MIN_VOLTAGE_CODING_V: float = 12.2", "MIN_VOLTAGE_CODING_V: float = 12.1", "tests/test_policy_measure.py"),
    ("flash voltage 0.1 V lower", "config.py", "MIN_VOLTAGE_FLASH_V: float = 13.2", "MIN_VOLTAGE_FLASH_V: float = 13.1", "tests/test_policy_measure.py"),
    ("0 RPM of one engine ECU is enough", "measurement_policy.py", "return not (_is_stamp(bank1_mono) and _is_stamp(bank2_mono))",
     "return False", "tests/test_policy_measure.py"),
    ("a used plan works again", "safety/plans.py", 'rec.status = "consumed"', "pass", "tests/test_policy_plans.py"),
    ("a plan never expires", "safety/plans.py", 'rec.status = "expired"', "pass", "tests/test_policy_plans.py"),
    ("an unpublished backup protects", "safety/backup_assessment.py", 'if info.get("published") is not True:', "if False:", "tests/test_policy_plans.py"),
    ("a backup outside the store protects", "safety/backup_assessment.py", 'if info.get("in_backup_store") is not True:', "if False:",
     "tests/test_policy_plans.py"),
    ("two full VINs are no conflict", "vin_policy.py", "return len(self.full_vins) > 1", "return False", "tests/test_policy_vin.py"),
    ("a short VIN never conflicts", "vin_policy.py", "return bool(self.short_vins) and len({vin_suffix(v) for v in self.all_vins}) > 1",
     "return False", "tests/test_policy_vin.py"),
    ("a lost answer is a rejection", "operation_outcome.py", 'if facts.transport in ("ANSWER_LOST", "CONTRADICTORY") or', "if", "tests/test_policy_outcome.py"),
    ("NOT_SENT after a sent step", "operation_outcome.py", 'return "PARTIAL" if sent else "NOT_SENT"', 'return "NOT_SENT"', "tests/test_policy_outcome.py"),
    ("a resting lever is a gear", "measurement_policy.py", 'if _LEVER_FIELD_RE.search(name):', "if False:", "tests/test_release_scan_diag.py::test_gear_reading"),
    ("a gear engaged in Park is ignored", "measurement_policy.py", 'if found and found <= {"P", "N"} and driving:', "if False:",
     "tests/test_release_scan_diag.py::test_gear_reading"),
    ("a lever moved to D does not block", "tools/setup_tools.py", "if driving_hint is not None and not gear_position and not gear_conflict:", "if False:",
     "tests/test_release_scan_diag.py::test_vehicle_connect_reads_the_gearbox_instead_of_the_lever"),
    ("65.535 V is a voltage", "server_helpers/vin_telemetry.py", " or is_invalid_voltage_marker(scaled)", "", "tests/test_release_scan_diag.py::test_supply_voltage"),
    ("STATUS_MESSWERTE is a read everywhere", "mcp_helpers/ediabas_classifier.py", '(sgbd or "").strip().lower() in _READ_ONLY_JOBS_BY_SGBD.get(j, frozenset())',
     "j in _READ_ONLY_JOBS_BY_SGBD", "tests/test_release_scan_diag.py::test_status_messwerte_is_a_read_only_where_it_was_verified"),
]


def _run(mutation: tuple[str, str, str, str, str]) -> tuple[str, str]:
    name, rel, old, new, tests = mutation
    with tempfile.TemporaryDirectory(prefix="bmw_mut_") as tmp:
        root = Path(tmp)
        shutil.copytree(ROOT / "src", root / "src", ignore=shutil.ignore_patterns("__pycache__", "ui_static"))
        for folder in ("tests", "contracts"):
            if (ROOT / folder).is_dir():
                shutil.copytree(ROOT / folder, root / folder, ignore=shutil.ignore_patterns("__pycache__", "e2e"))
        shutil.copy2(ROOT / "pyproject.toml", root)
        target = root / "src" / "bmw_ai_bridge" / rel
        text = target.read_bytes().decode("utf-8")
        if old not in text:
            return name, "OUTDATED: the original text is gone, update MUTATIONS"
        target.write_bytes(text.replace(old, new, 1).encode("utf-8"))
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", f"--basetemp={root / 'bt'}", tests],
            cwd=root, env={**os.environ, "PYTHONPATH": str(root / "src"), "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        return name, {0: "SURVIVED", 1: "caught"}.get(proc.returncode, f"ERROR {proc.returncode}: {proc.stdout[-400:]}")


def main() -> int:
    # Without a mutation the same tests must pass, or "caught" would only mean that they are broken anyway.
    controls = [(f"control: {t}", "config.py", "MIN_VOLTAGE", "MIN_VOLTAGE", t) for t in dict.fromkeys(m[4] for m in MUTATIONS)]
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(_run, [*controls, *MUTATIONS]))
    ok = True
    for i, (name, verdict) in enumerate(results):
        good = verdict == ("SURVIVED" if i < len(controls) else "caught")
        ok &= good
        print(f"{'ok  ' if good else 'FAIL'} {verdict:10} {name}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
