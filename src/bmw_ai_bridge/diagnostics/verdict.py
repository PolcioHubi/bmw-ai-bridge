from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

CheckStatus = Literal["OK", "WARN", "FAIL", "UNAVAILABLE"]
AuditVerdict = Literal["HIGH_RISK", "REVIEW", "PASS", "INCOMPLETE"]


@dataclass(frozen=True)
class AuditCheck:
    name: str
    status: CheckStatus
    message: str = ""
    required_for_pass: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "message": self.message,
            "required_for_pass": self.required_for_pass,
        }


class AuditVerdictBuilder:
    """Fail-closed forensic audit verdict aggregator.

    Mathematical by-construction invariant:
      `verdict == "PASS"` is IMPOSSIBLE unless:
        1. `vehicle_responded` is True
        2. `red_flags` is empty (no FAIL checks)
        3. `warnings` is empty (no WARN or UNAVAILABLE checks)
        4. At least ONE `required_for_pass=True` check was recorded
        5. EVERY `required_for_pass=True` check AND every declared `required_checks` name
           was explicitly recorded with `status == "OK"` (omitted branches CANNOT slip into PASS!)
    """

    def __init__(self, *, required_checks: list[str] | tuple[str, ...] | None = None) -> None:
        self._checks: list[AuditCheck] = []
        self._red_flags: list[str] = []
        self._warnings: list[str] = []
        self._expected_required: list[str] = list(dict.fromkeys(str(c).strip() for c in (required_checks or []) if str(c).strip()))

    def add_required(self, *names: str) -> None:
        """Declares additional mandatory check names that MUST be explicitly recorded as OK before PASS is allowed."""
        for n in names:
            ns = str(n or "").strip()
            if ns and ns not in self._expected_required:
                self._expected_required.append(ns)

    def ok(self, name: str, message: str = "", *, required_for_pass: bool = True) -> None:
        self._checks.append(AuditCheck(name=name, status="OK", message=message, required_for_pass=required_for_pass))

    def warn(self, name: str, message: str, *, required_for_pass: bool = True) -> None:
        eff_msg = message or f"Audit check '{name}' reported a warning."
        self._checks.append(AuditCheck(name=name, status="WARN", message=eff_msg, required_for_pass=required_for_pass))
        self._warnings.append(eff_msg)

    def unavailable(self, name: str, message: str, *, required_for_pass: bool = True) -> None:
        eff_msg = message or f"Audit check '{name}' was unavailable."
        self._checks.append(AuditCheck(name=name, status="UNAVAILABLE", message=eff_msg, required_for_pass=required_for_pass))
        self._warnings.append(eff_msg)

    def fail(self, name: str, message: str, *, required_for_pass: bool = True) -> None:
        eff_msg = message or f"Audit check '{name}' failed."
        self._checks.append(AuditCheck(name=name, status="FAIL", message=eff_msg, required_for_pass=required_for_pass))
        self._red_flags.append(eff_msg)

    def require(
        self,
        name: str,
        passed: bool,
        *,
        ok_message: str = "",
        fail_message: str = "",
        is_red_flag: bool = False,
        unavailable_on_fail: bool = False,
    ) -> None:
        if passed:
            self.ok(name, ok_message, required_for_pass=True)
        elif is_red_flag:
            self.fail(name, fail_message, required_for_pass=True)
        elif unavailable_on_fail:
            self.unavailable(name, fail_message, required_for_pass=True)
        else:
            self.warn(name, fail_message, required_for_pass=True)

    @property
    def red_flags(self) -> list[str]:
        return list(self._red_flags)

    @property
    def warnings(self) -> list[str]:
        return list(self._warnings)

    def build(self, *, vehicle_responded: bool = True) -> dict[str, Any]:
        checks = list(self._checks)
        red_flags = list(self._red_flags)
        warnings = list(self._warnings)

        # Fail-closed enforcement: any declared mandatory check omitted by skipped `if` branches (or marked non-required) becomes UNAVAILABLE!
        recorded_required_names = {c.name for c in checks if c.required_for_pass}
        if vehicle_responded:
            for req_name in self._expected_required:
                if req_name not in recorded_required_names:
                    msg = f"Mandatory audit check '{req_name}' was not completed; refusing to emit PASS (fail-closed)."
                    checks.append(AuditCheck(name=req_name, status="UNAVAILABLE", message=msg, required_for_pass=True))
                    warnings.append(msg)

        req_checks = [c for c in checks if c.required_for_pass]
        unmet_required = [c for c in req_checks if c.status != "OK"]

        verdict: AuditVerdict
        if red_flags:
            verdict = "HIGH_RISK"
        elif not vehicle_responded:
            verdict = "INCOMPLETE"
        elif warnings:
            verdict = "REVIEW"
        elif req_checks and not unmet_required:
            verdict = "PASS"
        else:
            verdict = "INCOMPLETE"
            if not req_checks:
                warnings.append("No required audit checks were completed; refusing to emit PASS (fail-closed).")
            elif unmet_required:
                names = [c.name for c in unmet_required]
                warnings.append(f"Required audit check(s) not OK ({names}); refusing to emit PASS (fail-closed).")

        return {
            "verdict": verdict,
            "red_flags": red_flags,
            "warnings": warnings,
            "audit_checks": [c.to_dict() for c in checks],
            "required_checks_total": len(req_checks),
            "required_checks_ok": sum(1 for c in req_checks if c.status == "OK"),
        }
