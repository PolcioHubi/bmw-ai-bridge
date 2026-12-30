"""Stage 2: one message contract for Python, Java and C#. Offline: scripted processes, or real workers without PSdZ or ISTA."""

from __future__ import annotations

import json
import os
import queue
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge import worker_contract as wc
from bmw_ai_bridge.clients import _worker_ipc
from bmw_ai_bridge.clients._worker_ipc import WorkerHandshakeError, requests_sent_count
from bmw_ai_bridge.clients.esys_java_client import EsysJavaWorkerClient
from bmw_ai_bridge.clients.ista.client import IstaDotNetClient
from bmw_ai_bridge.operation_outcome import is_unresolved_response
from tests import _contract_schema as contract
from tests._helpers import CURRENT_CONTRACT_MARK

TESTS_THE_HANDSHAKE = True  # conftest: no ready-made agreement for the stand-ins of this file

ROOT = Path(__file__).resolve().parents[1]
JAVA_DIR, CS_DIR = ROOT / "workers" / "esys-java", ROOT / "workers" / "ista-dotnet"
WORKERS = (wc.ESYS_JAVA, wc.ISTA_DOTNET)
EXAMPLES = contract.load("examples.json")
REQUESTS, REPLIES, SAMPLES = EXAMPLES["requests"], EXAMPLES["replies"], EXAMPLES["samples"]
CONTRACT_REFUSALS = {wc.ERR_REQUEST_INVALID, wc.ERR_COMMAND_UNKNOWN, wc.ERR_PROTOCOL_INCOMPATIBLE}


def _fill(worker: str, message: dict[str, Any]) -> dict[str, Any]:
    """Replaces '$<class>' by the sample command of that class."""
    command = message.get("command")
    if not (isinstance(command, str) and command.startswith("$")):
        return dict(message)
    sample = SAMPLES[worker][command[1:]]
    return {"params": sample["params"], **message, "command": sample["command"]}


def _cases(examples: list[dict[str, Any]]) -> list[Any]:
    return [
        pytest.param(w, e, id=f"{w}-{e['name'].replace(' ', '_')}") for w in WORKERS for e in examples if e.get("worker", w) == w
    ]


# --- The four descriptions of the contract are the same ----------------------------------------------------------------


def test_the_contract_files_and_python_agree() -> None:
    table = contract.load("commands.json")
    assert (table["protocol_version"], table["protocol_min"]) == (wc.PROTOCOL_VERSION, wc.MIN_PROTOCOL_VERSION)
    assert table["contract_marker"] == wc.CONTRACT_MARKER
    for worker in WORKERS:
        entry = table["workers"][worker]
        assert entry["commands"] == wc.COMMANDS[worker]
        assert entry["write_evidence"] == {k: list(v) for k, v in wc.WRITE_EVIDENCE[worker].items()}
        assert entry["transport"] == vars(wc.TRANSPORTS[worker])


def test_the_worker_sources_list_the_same_commands_and_versions() -> None:
    java = (JAVA_DIR / "PsdzWorkerContract.java").read_text(encoding="utf-8")
    groups = re.findall(r'new String\[\] \{(.*?)\}\)\s*\{?\s*m\.put\(c, "(\w+)"\)', java, re.S)
    assert {c: cls for names, cls in groups for c in re.findall(r'"(\w+)"', names)} == wc.COMMANDS[wc.ESYS_JAVA]
    cs = (CS_DIR / "Safety" / "WorkerContract.cs").read_text(encoding="utf-8")
    classes = {"lifecycle", "offline_read", "offline_write", "live_read", "mutating"}
    assert {c: cls for c, cls in re.findall(r'\["(\w+)"\] = "(\w+)"', cs) if cls in classes} == wc.COMMANDS[wc.ISTA_DOTNET]
    for text in (java, cs):
        assert wc.CONTRACT_MARKER in text
        versions = [int(v) for v in re.findall(r"(?i)int (?:MIN_?)?PROTOCOL_?VERSION = (\d+)", text)]
        assert sorted(versions) == sorted([wc.MIN_PROTOCOL_VERSION, wc.PROTOCOL_VERSION])


def test_every_command_has_a_handler_and_every_handler_a_class() -> None:
    java = (JAVA_DIR / "EsysPsdzWorker.java").read_text(encoding="utf-8")
    handled = set(re.findall(r'case "(\w+)"|"(\w+)"\.equals\(cmd\)', java[java.index("dispatchJson(String cmd, JsonObject req)"):]))
    assert {a or b for a, b in handled} == set(wc.COMMANDS[wc.ESYS_JAVA]) - {"hello", "quit", "exit"}
    cs = (CS_DIR / "Program.cs").read_text(encoding="utf-8")
    assert set(re.findall(r'case "([a-z_]+)":', cs)) == set(wc.COMMANDS[wc.ISTA_DOTNET])


def test_commands_the_clients_repeat_by_themselves_are_offline_reads() -> None:
    known = wc.COMMANDS[wc.ESYS_JAVA]
    assert {known[c] for c in EsysJavaWorkerClient._READONLY_RETRYABLE_COMMANDS if c in known} == {"offline_read"}


def test_the_adapters_write_the_shape_that_the_contract_describes() -> None:
    for worker in WORKERS:
        for version in (None, 1):
            message = {"request_id": "r", "command": "c", "params": {"a": 1}, **({"protocol_version": 1} if version else {})}
            sent = wc.build_request(worker, "c", {"a": 1}, request_id="r", protocol_version=version)
            assert sent == contract.to_wire(worker, message)
    # A parameter cannot pose as the envelope.
    forged = {"_protocol_version": 1, "_req_id": "x", "cmd": "live_read_vcm"}
    assert wc.build_request(wc.ESYS_JAVA, "info", forged, request_id="r", protocol_version=None) == {"cmd": "info", "_req_id": "r"}


# --- Requests: contract files, Java and C# give the same verdict --------------------------------------------------------


@pytest.mark.parametrize("worker,example", _cases(REQUESTS))
def test_the_contract_files_judge_the_request_examples(worker: str, example: dict[str, Any]) -> None:
    message = _fill(worker, example["message"]) if "message" in example else None
    assert contract.request_verdict(worker, message) == example["verdict"]


def _run_examples(worker: str, argv: list[str], *, cwd: Path, env: dict[str, str], stop: str) -> None:
    """Sends `hello` and all request examples to one real process and compares its verdicts."""
    chosen = [e for e in REQUESTS if e.get("worker", worker) == worker]
    lines = [json.dumps(wc.build_request(worker, "hello", {}, request_id="h", protocol_version=1))]
    lines += [e["raw"] if "raw" in e else json.dumps(contract.to_wire(worker, _fill(worker, e["message"]))) for e in chosen]
    run = subprocess.run(
        argv, input="\n".join([*lines, stop, ""]), capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=120, cwd=cwd, env=env,
    )
    replies = [json.loads(ln) for ln in run.stdout.splitlines() if ln.startswith("{") and '"event"' not in ln]
    assert len(replies) == len(lines) + 1, (run.returncode, run.stderr[-1500:], replies)
    hello, *answers, _bye = (contract.reply_from_wire(worker, r) for r in replies)
    assert contract.errors(contract.load("handshake.schema.json"), hello) == []
    assert hello["commands"] == wc.COMMANDS[worker] and hello["contract"] == wc.CONTRACT_MARKER
    assert wc.read_handshake(worker, replies[0]).version == wc.PROTOCOL_VERSION
    for example, answer in zip(chosen, answers, strict=True):
        code = answer.get("error_code")
        assert (code if code in CONTRACT_REFUSALS else "accept") == example["verdict"], (example["name"], answer)
        sent_id = example.get("message", {}).get("request_id")
        if example["verdict"] != "accept" or code == "ERR_PSDZ_INIT_FAILED":
            assert contract.errors(contract.load("error.schema.json"), answer) == [], answer
        else:
            assert contract.errors(contract.load("reply.schema.json"), answer) == [], answer
        if isinstance(sent_id, str):
            assert answer["request_id"] == sent_id
        if example["verdict"] == "accept" and "$mutating" == example["message"]["command"]:
            assert answer["ok"] is False, "a sample write must stop at its own check"


@pytest.mark.parametrize("build", ["x64", "x86", "dcan"])
def test_the_csharp_worker_judges_the_request_examples(tmp_path: Path, build: str) -> None:
    release = CS_DIR / "bin" / "Release"
    exe = (release / "x86" if build == "x86" else release / "net48") / "BmwIstaBridge.exe"
    if not exe.is_file():
        pytest.skip(f"{exe} is not built")
    (tmp_path / "TesterGUI" / "bin" / "Release").mkdir(parents=True)
    argv = [str(exe), "--ista-home", str(tmp_path), "--exports-dir", str(tmp_path / "exports")]
    env = {**os.environ, "BMW_BRIDGE_WORKER_TOKEN": "contract-test"}
    stop = '{"cmd":"shutdown"}'  # as an old client writes it: no id, no version
    _run_examples(wc.ISTA_DOTNET, argv + (["--dcan-worker"] if build == "dcan" else []), cwd=tmp_path, env=env, stop=stop)


def test_the_java_worker_judges_the_request_examples(cfg: Any, tmp_path: Path) -> None:
    """With a missing PSdZ folder every accepted command ends as ERR_PSDZ_INIT_FAILED, and refused ones never start PSdZ."""
    client = EsysJavaWorkerClient(cfg)
    if not (cfg.workers.esys_java_classes / "PsdzWorkerContract.class").is_file() or not (cfg.paths.esys_home / "lib" / "PsdZ").is_dir():
        pytest.skip("Compile the Java worker against a local E-Sys first")
    argv = [str(client._java_exe()), "-cp", client._classpath(), "EsysPsdzWorker", "--psdz-root", str(tmp_path / "missing"), "--stdio"]
    _run_examples(wc.ESYS_JAVA, argv, cwd=cfg.paths.esys_home / "lib" / "environment", env=dict(os.environ), stop='{"cmd":"quit"}')


# --- Scripted worker processes ------------------------------------------------------------------------------------------


class _FakeWorker:
    """Stands in for subprocess.Popen: speaks the wire shape of its worker and answers as the test's script says."""

    started: list[_FakeWorker]
    hello: Any  # function (worker, message) -> reply lines
    info: Any  # the offline question that starts PSdZ before the first live command
    answer: Any

    def __init__(self, argv: list[str], **_kw: Any) -> None:
        self.args, self.pid, self.returncode = argv, 4_000_000 + len(self.started), None
        self.worker = wc.ESYS_JAVA if "EsysPsdzWorker" in argv else wc.ISTA_DOTNET
        self.received: list[dict[str, Any]] = []
        self.psdz_starts: list[dict[str, Any]] = []
        self.lines: queue.Queue[str | None] = queue.Queue()
        self.stdin, self.closed = self, False
        self.started.append(self)
        if self.worker == wc.ISTA_DOTNET:
            self.lines.put('{"event":"ready"}\n')

    @property
    def stdout(self) -> _FakeWorker:
        return self

    def __iter__(self) -> Any:
        return iter(self.lines.get, None)

    def write(self, text: str) -> None:
        message = json.loads(text)
        script = {"hello": type(self).hello, "info": type(self).info}.get(message["cmd"], type(self).answer)
        if message["cmd"] == "info":
            self.psdz_starts.append(message)
        elif message["cmd"] != "hello":
            self.received.append(message)
        for line in script(self, message):
            if line is None:
                self.returncode = 1
            self.lines.put(line if line is None else (line if isinstance(line, str) else json.dumps(line)) + "\n")

    def flush(self) -> None: ...

    def close(self) -> None:
        self.closed = True
        self.lines.put(None)

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        self.returncode = 0 if self.returncode is None else self.returncode
        return self.returncode

    terminate = kill = wait


def _id_field(worker: str) -> str:
    return wc.TRANSPORTS[worker].request_id


def _hello(low: Any = 1, high: Any = 1, **changed: Any) -> Any:
    def reply(proc: _FakeWorker, msg: dict[str, Any]) -> list[Any]:
        fields = {"ok": True, "worker": proc.worker, "protocol_min": low, "protocol_max": high, "commands": wc.COMMANDS[proc.worker]}
        return [{_id_field(proc.worker): msg[_id_field(proc.worker)], **fields, **changed}]

    return reply


def _old_build(proc: _FakeWorker, msg: dict[str, Any]) -> list[Any]:
    text = "IllegalArgumentException: Unsupported command: hello" if proc.worker == wc.ESYS_JAVA else "Unknown cmd: hello"
    return [{"ok": False, "error": text, _id_field(proc.worker): msg[_id_field(proc.worker)]}]


def _done(proc: _FakeWorker, msg: dict[str, Any]) -> list[Any]:
    """What a current worker answers: the result, its evidence and the envelope of the request."""
    shape = wc.TRANSPORTS[proc.worker]
    reply = {"ok": True, "value": 7, **SAMPLES[proc.worker]["evidence"], shape.request_id: msg[shape.request_id]}
    if shape.protocol_version in msg:
        reply.update({shape.protocol_version: msg[shape.protocol_version], shape.command_echo: msg["cmd"]})
    return [reply]


@pytest.fixture
def scripted(cfg: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Returns start(worker, hello=..., answer=...) -> (client, list of started processes, list of latched replies)."""
    exe, classes = tmp_path / "BmwIstaBridge.exe", tmp_path / "classes"
    classes.mkdir()
    exe.write_bytes(b"stub")
    (classes / "EsysPsdzWorker.class").write_bytes(b"stub")
    cfg.workers.ista_dotnet_exe, cfg.workers.esys_java_classes = exe, classes
    monkeypatch.setattr(EsysJavaWorkerClient, "_java_exe", lambda _self: tmp_path / "java.exe")
    clients: list[Any] = []

    def start(worker: str, *, hello: Any = None, answer: Any = _done, info: Any = _done) -> Any:
        scripts = {"hello": staticmethod(hello or _hello()), "answer": staticmethod(answer), "info": staticmethod(info)}
        fake = type("Fake", (_FakeWorker,), {"started": [], **scripts})

        def kill(pid: int) -> bool:
            next(p for p in fake.started if p.pid == pid).close()
            next(p for p in fake.started if p.pid == pid).returncode = -9
            return True

        monkeypatch.setattr(subprocess, "Popen", fake)
        monkeypatch.setattr(_worker_ipc, "kill_process_tree", kill)
        client = (EsysJavaWorkerClient if worker == wc.ESYS_JAVA else IstaDotNetClient)(cfg)
        latched: list[dict[str, Any]] = []
        client.set_bus_guard(None, lambda _cmd, _params, res: latched.append(dict(res)))
        clients.append(client)
        return client, fake.started, latched

    yield start
    for client in clients:
        client._proc = None
        client.close()


def _call(client: Any, command_class: str, *, timeout_s: float = 5.0) -> dict[str, Any]:
    worker = client._worker_name
    sample = SAMPLES[worker][command_class]
    kw: dict[str, Any] = {}
    if command_class == "mutating":
        kw = {"mutating": True} if worker == wc.ESYS_JAVA else {"authorize_write": True, "plan_hash": "ab"}
    return client.call(sample["command"], dict(sample["params"]), timeout_s=timeout_s, **kw)


STRONG = ("offline_write", "live_read", "mutating")


@pytest.mark.parametrize("worker", WORKERS)
@pytest.mark.parametrize("command_class", ("offline_read", *STRONG))
def test_a_current_worker_serves_every_class_and_the_reply_keeps_its_format(scripted: Any, worker: str, command_class: str) -> None:
    client, started, latched = scripted(worker)
    res = _call(client, command_class)
    shape = wc.TRANSPORTS[worker]
    kept = {"id"} if worker == wc.ISTA_DOTNET else set()  # the fields that callers saw before the contract existed
    assert res["ok"] is True and set(res) == {"ok", "value", *SAMPLES[worker]["evidence"]} | kept, res
    assert [m[shape.protocol_version] for p in started for m in p.received] == [wc.PROTOCOL_VERSION]
    assert latched == []


@pytest.mark.parametrize("worker", WORKERS)
@pytest.mark.parametrize("hello,why", [
    (_old_build, "older build"),
    (_hello(2, 3), "2 to 3"),
    (_hello(3, 2), "3 to 2"),
    (_hello(None, 1), "incomplete"),
    (_hello("1", "1"), "incomplete"),
    (_hello(True, True), "incomplete"),
    (_hello(commands=None), "incomplete"),
    (_hello(worker="someone-else"), "someone-else"),
    (_hello(ok="true"), "older build"),
])
def test_without_a_common_version_only_offline_reads_are_sent(scripted: Any, worker: str, hello: Any, why: str) -> None:
    client, started, latched = scripted(worker, hello=hello)
    before = requests_sent_count()
    for command_class in STRONG:
        res = _call(client, command_class)
        assert (res["ok"], res["execution_outcome"], res["error_code"]) == (False, "NOT_SENT", wc.ERR_PROTOCOL_INCOMPATIBLE), res
        assert why in res["error"] and "ebuild" in res["remediation"]
    assert started[0].received == [] and requests_sent_count() == before and latched == []
    assert _call(client, "offline_read")["ok"] is True
    assert len(started) == 1 and [sorted(m) for m in started[0].received] == [
        sorted(contract.to_wire(worker, {"request_id": "", **SAMPLES[worker]["offline_read"]}))
    ], "an old worker must get the old format"


@pytest.mark.parametrize("worker", WORKERS)
@pytest.mark.parametrize("how", ["exit", "silence"])
def test_an_unanswered_handshake_sends_nothing(scripted: Any, monkeypatch: pytest.MonkeyPatch, worker: str, how: str) -> None:
    monkeypatch.setattr(_worker_ipc, "HANDSHAKE_TIMEOUT_S", 0.2)
    client, started, latched = scripted(worker, hello=lambda _p, _m: [None] if how == "exit" else ["noise"])
    before = requests_sent_count()
    res = _call(client, "mutating")
    assert (res["ok"], res["execution_outcome"], res["error_code"]) == (False, "NOT_SENT", wc.ERR_HANDSHAKE_FAILED), res
    with pytest.raises(WorkerHandshakeError) as err:
        _call(client, "offline_read")
    assert isinstance(err.value, TimeoutError) is (how == "silence")
    assert all(p.received == [] and p.returncode is not None for p in started)
    assert requests_sent_count() == before and latched == []


@pytest.mark.parametrize("worker", WORKERS)
def test_the_handshake_is_repeated_after_a_restart_and_only_then(scripted: Any, worker: str) -> None:
    asked: list[_FakeWorker] = []
    builds = [_hello(), _old_build]

    def hello(proc: _FakeWorker, msg: dict[str, Any]) -> list[Any]:
        asked.append(proc)
        return builds[len(asked) - 1](proc, msg)

    client, started, _latched = scripted(worker, hello=hello)
    assert _call(client, "mutating")["ok"] is _call(client, "mutating")["ok"] is True
    assert len(asked) == 1
    started[0].returncode = 1  # the worker dies; somebody put an old build in its place
    assert _call(client, "mutating")["error_code"] == wc.ERR_PROTOCOL_INCOMPATIBLE
    assert len(started) == len(asked) == 2 and started[1].received == []


def test_the_dcan_worker_has_its_own_handshake(scripted: Any) -> None:
    client, started, _latched = scripted(wc.ISTA_DOTNET, hello=lambda p, m: (_old_build if len(p.started) == 2 else _hello())(p, m))
    params = SAMPLES[wc.ISTA_DOTNET]["mutating"]["params"]
    assert client.call("ediabas_job", params, authorize_write=True, use_dcan_worker=False)["ok"] is True
    res = client.call("ediabas_job", params, authorize_write=True, use_dcan_worker=True)
    assert res["error_code"] == wc.ERR_PROTOCOL_INCOMPATIBLE and started[1].received == []
    assert client.call("ediabas_job", params, authorize_write=True, use_dcan_worker=False)["ok"] is True


@pytest.mark.parametrize("worker", WORKERS)
def test_a_command_the_worker_does_not_list_is_refused(scripted: Any, worker: str) -> None:
    client, started, _latched = scripted(worker, hello=_hello(commands={"info": "offline_read", "ping": "offline_read"}))
    assert _call(client, "mutating")["error_code"] == wc.ERR_COMMAND_UNKNOWN
    assert client.call("no_such_command", {})["error_code"] == wc.ERR_COMMAND_UNKNOWN
    assert started[0].received == []


def test_a_session_can_be_closed_on_an_old_worker(scripted: Any) -> None:
    client, started, _latched = scripted(wc.ISTA_DOTNET, hello=_old_build)
    assert client.call("ping")["ok"] is True
    client.ediabas_end()
    assert [m["cmd"] for m in started[0].received] == ["ping", "ediabas_end"]


def test_a_java_worker_whose_psdz_did_not_start_is_replaced(scripted: Any) -> None:
    refused = {"ok": False, "error_code": "ERR_PSDZ_INIT_FAILED", "execution_outcome": "NOT_SENT", "error": "no folder"}
    client, started, latched = scripted(wc.ESYS_JAVA, answer=lambda _p, m: [{**refused, "_req_id": m["_req_id"]}])
    assert _call(client, "offline_read")["execution_outcome"] == "NOT_SENT"
    assert started[0].returncode is not None and latched == []
    _call(client, "offline_read")
    assert len(started) == 2


# --- PSdZ starts before the last freshness check ------------------------------------------------------------------------


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """A clock that stands still until a test moves it."""
    now = [1000.0]
    monkeypatch.setattr("time.monotonic", lambda: now[0])
    return now


def _slow_info(clock: list[float], seconds: float) -> Any:
    def info(proc: _FakeWorker, msg: dict[str, Any]) -> list[Any]:
        clock[0] += seconds
        return _done(proc, msg)

    return info


def _write(client: Any, clock: list[float], *, measured: float, max_age_s: float = 15.0) -> dict[str, Any]:
    def assert_fresh() -> dict[str, Any] | None:
        too_old = clock[0] - measured > max_age_s
        return {"ok": False, "error_code": "ERR_TELEMETRY_STALE", "execution_outcome": "NOT_SENT"} if too_old else None

    sample = SAMPLES[wc.ESYS_JAVA]["mutating"]
    return client.call(sample["command"], dict(sample["params"]), timeout_s=120.0, mutating=True, assert_fresh=assert_fresh)


@pytest.mark.parametrize("start_s,sent", [(14.0, True), (15.0, True), (15.1, False), (20.0, False)])
def test_a_cold_psdz_start_counts_into_the_age_of_the_measurements(scripted: Any, clock: list[float], start_s: float, sent: bool) -> None:
    client, started, latched = scripted(wc.ESYS_JAVA, info=_slow_info(clock, start_s))
    before = requests_sent_count()
    res = _write(client, clock, measured=clock[0])
    assert len(started[0].psdz_starts) == 1 and latched == []
    if sent:
        assert res["ok"] is True and len(started[0].received) == 1 and requests_sent_count() == before + 1
        return
    assert (res["error_code"], res["execution_outcome"]) == ("ERR_TELEMETRY_STALE", "NOT_SENT"), res
    assert started[0].received == [] and requests_sent_count() == before
    # The worker stays warm, so a new measurement is enough.
    assert _write(client, clock, measured=clock[0])["ok"] is True
    assert len(started) == 1 and len(started[0].psdz_starts) == 1


def test_psdz_is_started_once_per_process_and_only_for_live_commands(scripted: Any) -> None:
    client, started, _latched = scripted(wc.ESYS_JAVA)
    for command_class in ("offline_read", "offline_write", "live_read", "mutating"):
        assert _call(client, command_class)["ok"] is True
    client.call("idr_tal", {"mode": "restore_offline"})
    assert started[0].psdz_starts == [], "the first offline command has already started PSdZ"
    started[0].returncode = 1
    for command_class in ("live_read", "mutating"):
        assert _call(client, command_class)["ok"] is True
    assert len(started) == 2 and len(started[1].psdz_starts) == 1


def test_the_dry_run_starts_psdz_so_that_the_first_write_is_not_stale(scripted: Any, clock: list[float]) -> None:
    client, started, _latched = scripted(wc.ESYS_JAVA, info=_slow_info(clock, 20.0))
    before = requests_sent_count()
    assert client.prepare_live_use() == {}
    after_start = clock[0]
    assert after_start == 1020.0, "the slow start happened in the dry run"
    assert client.prepare_live_use() == {} and clock[0] == after_start, "PSdZ already runs"
    assert _write(client, clock, measured=clock[0])["ok"] is True
    assert len(started) == 1 and clock[0] == after_start and requests_sent_count() > before


def test_a_failed_start_in_the_dry_run_is_only_a_warning(scripted: Any) -> None:
    client, _started, latched = scripted(wc.ESYS_JAVA, info=lambda _p, m: [{"ok": False, "error": "no such folder", "_req_id": m["_req_id"]}])
    assert "no such folder" in client.prepare_live_use()["worker_start_warning"] and latched == []


def test_a_worker_that_reported_unknown_ends_so_that_the_lock_can_be_released(scripted: Any) -> None:
    unknown = {"ok": False, "execution_state": "UNKNOWN", "execution_outcome": "UNKNOWN", "error": "unlock without an answer"}
    client, started, latched = scripted(wc.ESYS_JAVA, answer=lambda _p, m: [{**unknown, "_req_id": m["_req_id"]}])
    res = _call(client, "mutating")
    assert res["execution_state"] == "UNKNOWN" and res["pid"] == started[0].pid and len(latched) == 1
    assert res["worker_channel_retired"] is True and started[0].closed, "stdin was closed, so the idle process ends by itself"
    assert started[0].returncode != -9, "it is never killed"


def test_a_refused_command_does_not_count_as_a_psdz_start(scripted: Any) -> None:
    refused = {"ok": False, "error_code": wc.ERR_REQUEST_INVALID, "execution_outcome": "NOT_SENT", "blocked_by_worker_guard": True}
    offline = SAMPLES[wc.ESYS_JAVA]["offline_read"]["command"]
    client, started, _latched = scripted(
        wc.ESYS_JAVA, answer=lambda p, m: [{**refused, "_req_id": m["_req_id"]}] if m["cmd"] == offline else _done(p, m)
    )
    assert _call(client, "offline_read")["ok"] is False
    assert _call(client, "mutating")["ok"] is True and len(started[0].psdz_starts) == 1


@pytest.mark.parametrize("how", ["error", "exit", "silence", "no_ok"])
def test_a_failed_psdz_start_sends_nothing(scripted: Any, clock: list[float], how: str) -> None:
    failed = {"ok": False, "error_code": wc.ERR_PSDZ_INIT_FAILED, "error": "PSdZ did not start: no such folder"}

    def info(_proc: _FakeWorker, msg: dict[str, Any]) -> list[Any]:
        if how == "silence":
            clock[0] += 91.0  # beyond the limit of the start, but within the 120 s of the command
        return {"error": [{**failed, "_req_id": msg["_req_id"]}], "exit": [None], "silence": ["noise"], "no_ok": [{"_req_id": msg["_req_id"]}]}[how]

    client, started, latched = scripted(wc.ESYS_JAVA, info=info)
    before = requests_sent_count()
    res = _write(client, clock, measured=clock[0])
    assert (res["ok"], res["execution_outcome"], res["error_code"]) == (False, "NOT_SENT", wc.ERR_PSDZ_INIT_FAILED), res
    assert how != "error" or "no such folder" in res["error"]
    assert started[0].received == [] and started[0].returncode is not None and requests_sent_count() == before and latched == []
    _write(client, clock, measured=clock[0])
    assert len(started) == 2, "the next attempt gets a new process"


# --- Replies: the shared examples through the real clients ---------------------------------------------------------------


@pytest.mark.parametrize("worker,example", _cases(REPLIES))
def test_both_clients_judge_the_reply_examples(scripted: Any, monkeypatch: pytest.MonkeyPatch, worker: str, example: dict[str, Any]) -> None:
    extra = SAMPLES[worker]["evidence"] if example.get("evidence") else {}

    def answer(_proc: _FakeWorker, msg: dict[str, Any]) -> list[Any]:
        out: list[Any] = []
        for line in example["lines"]:
            if isinstance(line, dict):
                line = {**_fill(worker, line), **extra}
                line.pop("params", None)
                if line.get("request_id") == "req-1":
                    line["request_id"] = msg[_id_field(worker)]
                line = contract.reply_to_wire(worker, line)
            out.append(line)
        return out if example["verdict"] != "no_reply" else [*out, None]

    if "schema_valid" in example:
        message = {**example["lines"][0], **extra}
        assert (contract.errors(contract.load("reply.schema.json"), message) == []) is example["schema_valid"]
    client, started, latched = scripted(worker, answer=answer)
    res = _call(client, example["to"])
    verdict = example["verdict"]
    if verdict == "ok":
        assert res["ok"] is True and "protocol_error" not in res and latched == []
    elif verdict == "failed":
        assert res["ok"] is False and not is_unresolved_response(res) and latched == []
    elif verdict == "invalid":
        assert (res["ok"], res["error_code"]) == (False, wc.ERR_REPLY_INVALID) and res["protocol_error"] and latched == []
    else:
        assert res["ok"] is False and is_unresolved_response(res) and len(latched) == 1, res
        assert res["pid"] == started[0].pid and res["process_name"], "the latch must name the process"
    assert len(started) == 1 and len(started[0].received) == 1, "a command that may have been carried out is never repeated"


@pytest.mark.parametrize("worker", WORKERS)
def test_a_write_without_a_reply_in_time_is_unknown_and_not_repeated(scripted: Any, monkeypatch: pytest.MonkeyPatch, worker: str) -> None:
    client, started, latched = scripted(worker, answer=lambda _p, _m: ["still busy"])
    module = __import__(type(client).__module__, fromlist=["time"])
    offset = [0.0]
    real = module.time.monotonic
    monkeypatch.setattr(_FakeWorker, "flush", lambda self: offset.__setitem__(0, 60.0 if self.received else 0.0))
    monkeypatch.setattr(module.time, "monotonic", lambda: real() + offset[0])
    res = _call(client, "mutating")
    assert res["execution_state"] == "UNKNOWN" and res["timed_out"] is True and len(latched) == 1
    assert len(started) == 1 and len(started[0].received) == 1 and started[0].returncode is None, "a running write is not killed"


# --- Doctor -------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("old", ["dotnet", "java"])
def test_doctor_reports_a_worker_from_before_the_contract(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, old: str) -> None:
    from bmw_ai_bridge.doctor import run_doctor
    from tests.test_esys24_ista439_compat import _check_by_name, _patch_doctor_host_probes, _populate_synthetic_ista_439_layout

    cfg = _populate_synthetic_ista_439_layout(tmp_path, worker_arch="x86")
    _patch_doctor_host_probes(monkeypatch)
    assert _check_by_name(run_doctor(cfg), "compiled_workers")["detail"]["outdated_workers"] == []
    path = Path(cfg.workers.ista_dotnet_exe if old == "dotnet" else cfg.workers.esys_java_classes / "PsdzWorkerContract.class")
    data = path.read_bytes()
    marker = wc.CONTRACT_MARKER.encode()
    path.write_bytes(data.replace(CURRENT_CONTRACT_MARK, b"") if old == "dotnet" else data.replace(marker, b"x" * len(marker)))
    check = _check_by_name(run_doctor(cfg), "compiled_workers")
    assert check["ok"] is False and check["severity"] == "error" and len(check["detail"]["outdated_workers"]) == 1
    assert "setup.ps1" in check["detail"]["error"]
