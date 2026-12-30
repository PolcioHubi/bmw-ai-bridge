"""Write guards that exist in Python and in the C# worker must decide alike and never call a doubtful write settled."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from bmw_ai_bridge.clients.ista_client import IstaDotNetClient
from bmw_ai_bridge.mcp_helpers import classify_test_automation_config
from bmw_ai_bridge.mcp_helpers.ta_classifier import _TA_ALLOWED_RO_CONFIG_KEYS
from bmw_ai_bridge.orchestrator.post_exec import _AMBIGUOUS_MUTATING_JOB_STATUS_TOKENS, detect_unresolved_mutating_result
from bmw_ai_bridge.safety.validators import DME_SGBD_EXACT, DME_SGBD_PREFIXES, is_dme_sgbd
from bmw_ai_bridge.server_helpers.vin_telemetry import _ENGINE_GROUP_KEYS

_CS = Path(__file__).resolve().parents[1] / "workers" / "ista-dotnet" / "Safety"


def _cs_strings(file: str, name: str) -> set[str]:
    m = re.search(name + r"\s*=[^{;]*\{(.*?)\};", (_CS / file).read_text(encoding="utf-8-sig"), re.DOTALL)
    assert m, f"{name} not found in {file}"
    return set(re.findall(r'"([^"]*)"', m.group(1)))


def test_python_and_csharp_lists_are_identical() -> None:
    assert _cs_strings("TestAutomationClassifier.cs", "AllowedRoConfigKeys") == set(_TA_ALLOWED_RO_CONFIG_KEYS)
    assert _cs_strings("WorkerSafetyGuard.cs", "AmbiguousMutatingJobStatusTokens") == set(_AMBIGUOUS_MUTATING_JOB_STATUS_TOKENS)


def test_engine_names_are_identical_and_cover_every_engine_group() -> None:
    assert _cs_strings("WorkerSafetyGuard.cs", "DmeSgbdPrefixes") == set(DME_SGBD_PREFIXES)
    assert _cs_strings("WorkerSafetyGuard.cs", "DmeSgbdExact") == set(DME_SGBD_EXACT)
    for name in (*_ENGINE_GROUP_KEYS, "tee4_60"):
        assert is_dme_sgbd(name), name
    for name in ("g_cas", "g_zgw", "d_0040", "g_egs"):
        assert not is_dme_sgbd(name), name


def _config(key: str, value: str, result_dir: str = r"C:\ista_results") -> dict:
    return {
        "TestAutomationResult": result_dir,
        "GlobalActions": [{
            "Name": "ConfigurationChangeAction",
            "Parameters": {"RestartFzgSimulation": False, "Configuration": [{"Key": key, "Value": value}]},
        }],
    }


def _change(key: str, value: str) -> str:
    raw = json.dumps(_config(key, value)).encode()
    return classify_test_automation_config(Path("ta.json"), config_bytes=raw)[0]


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("OPAPI.UseNetworkVehicleConnections", "true"),
        ("TesterGUI.xVM_VCI_DefaultInterfaceType", "ENET"),
        ("TesterGUI.xVM_VCI_EnetIp", "169.254.1.1"),
        ("TesterGUI.xVM_VCI_IcomIp", "169.254.1.1"),
        ("BMW.Rheingold.ApiMode", "true"),
        ("BMW.Rheingold.ApiMode.DefaultDirectoryForSavingFiles", r"C:\ista_results"),
    ],
)
def test_keys_written_by_the_bridge_stay_read_only(key: str, value: str) -> None:
    assert _change(key, value) == "read"


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("BMW.Rheingold.VehicleCommunication.ECUKom.EcuPath", r"D:\drop\Ecu"),
        ("BMW.Rheingold.VehicleCommunication.Ediabas.IFHServerPath", r"D:\drop"),
        ("BMW.Rheingold.VehicleCommunication.PassThruDIniPath", r"D:\drop\p.ini"),
        ("BMW.Rheingold.xVM.Anything", "1"),
        ("BMW.Rheingold.ApiModeExtra", "1"),
        ("TesterGUI.SomethingNew", "1"),
        ("BMW.Rheingold.ApiMode.DefaultDirectoryForSavingFiles", r"C:\%TEMP%\x"),
        ("TesterGUI.xVM_VCI_DefaultInterfaceType", "%IFACE%"),
    ],
)
def test_any_other_key_or_expandable_value_needs_the_write_path(key: str, value: str) -> None:
    assert _change(key, value) != "read"


def test_worker_refuses_a_redirected_ecu_folder(cfg) -> None:
    """The same file goes to the built worker, which must refuse it without a write grant."""
    if not cfg.workers.ista_dotnet_exe.is_file():
        pytest.skip("C# worker not built")
    client = IstaDotNetClient(cfg)
    try:
        for name, key in (("ecu", "BMW.Rheingold.VehicleCommunication.ECUKom.EcuPath"), ("var", "TesterGUI.xVM_VCI_DefaultInterfaceType")):
            path = cfg.paths.exports_dir / f"ta_{name}.json"
            path.write_text(json.dumps(_config(key, r"C:\%TEMP%\Ecu", str(cfg.paths.exports_dir / "res"))), encoding="utf-8")
            res = client.call("ista_test_automation", {"config_json_path": str(path), "dry_run": False}, timeout_s=15.0)
            assert res.get("ok") is False and res.get("blocked_by_worker_guard") is True, res
    finally:
        client.close()


def _job(status: str, job: str = "FS_LOESCHEN") -> dict:
    """Shape of the worker's reply to a job whose JOB_STATUS was read and is not OKAY."""
    return {
        "ok": False, "api_ok": True, "sgbd": "ihka", "job": job, "job_status": status, "job_statuses": [status],
        "ecu_ok": False, "execution_outcome": "CONFIRMED_REJECTED", "is_broadcast": False, "sets_count": 2,
        "error": f"ECU JOB_STATUS error: {status}", "error_text": f"ECU JOB_STATUS error: {status}",
    }


@pytest.mark.parametrize(
    "status",
    [
        "ERROR_ECU_NO_RESPONSE",
        "ERROR_ECU_NO_RESPONSE_FROM_SUBNET_COMPONENT",
        "ERROR_ECU_REQUEST_CORRECTLY_RECEIVED__RESPONSE_PENDING",
        "ERROR_ECU_INCORRECT_LEN",
        "ERROR_ECU_INCORRECT_RESPONSE_ID",
        "ERROR_ECU_SA_RESPONSE_NOT_TA_REQUEST",
        "ERROR_ECU_RESPONSE_TOO_LESS_DATA",
        "ERROR_ECU_GENERAL_PROGRAMMING_FAILURE",
        "ERROR_VERIFY",
    ],
)
def test_write_without_a_usable_answer_is_unresolved(status: str) -> None:
    assert detect_unresolved_mutating_result(_job(status), bus_owner="ediabas") is not None
    assert detect_unresolved_mutating_result(_job(status, "FS_LESEN"), bus_owner="ediabas") is None


@pytest.mark.parametrize(
    "status",
    [
        "ERROR_ECU_CONDITIONS_NOT_CORRECT",
        "ERROR_ECU_SERVICE_NOT_SUPPORTED",
        "ERROR_ECU_GENERAL_REJECT",
        "ERROR_ECU_REQUEST_OUT_OF_RANGE",
        "ERROR_ECU_INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT",
        "ERROR_ECU_INVALID_KEY",
        "ERROR_ARGUMENT",
    ],
)
def test_clear_refusal_stays_a_refusal(status: str) -> None:
    assert detect_unresolved_mutating_result(_job(status), bus_owner="ediabas") is None
