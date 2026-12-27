"""Offline regression tests for Audit P0-05 (.properties fail-closed dependency collection,
atomic rewrite & read-back verification, output path durability) and P0-03 (tools/context.py
pre-dispatch telemetry freshness hook).
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bmw_ai_bridge.orchestrator.models import LiveExecutionGrant, ResolvedExecutionContext
from bmw_ai_bridge.server_helpers.esys_properties import (
    _collect_existing_artifact_paths,
    _collect_properties_dependency_map,
    _iter_java_prop_kvs,
    _rewrite_snapshotted_properties_files,
)
from bmw_ai_bridge.tools.context import ServerContext

VIN_TEST = "WBA12345678901234"
IP_TEST = "169.254.42.10"


def _make_stub_server_context(
    tmp_path: Path,
    *,
    freshness_result: dict[str, Any] | None = None,
) -> tuple[ServerContext, list[dict[str, Any]], list[tuple[Any, Any]]]:
    """Builds a minimal offline ServerContext with a spy E-Sys client and configurable freshness hook."""
    esys_home = tmp_path / "esys_home"
    (esys_home / "lib" / "environment").mkdir(parents=True, exist_ok=True)
    exports_dir = tmp_path / "exports"
    exports_dir.mkdir(parents=True, exist_ok=True)
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)

    audit_dir = data_dir / "audit"
    audit_dir.mkdir(parents=True, exist_ok=True)
    cfg = SimpleNamespace(
        paths=SimpleNamespace(
            esys_home=esys_home,
            exports_dir=exports_dir,
            data_dir=data_dir,
            audit_dir=audit_dir,
            opencafdmap_dir=data_dir / "ocm",
            cheatsheets_dir=data_dir / "cheatsheets",
        )
    )

    run_batch_calls: list[dict[str, Any]] = []
    freshness_calls: list[tuple[Any, Any]] = []

    class _FakeEsysCli:
        def write_connection_config(self, **_kw: Any) -> Path:
            p = tmp_path / "conn.properties"
            p.write_text(f"URL = tcp://{IP_TEST}:6801\n", encoding="latin-1")
            return p

        def run_batch(
            self,
            args: list[str],
            *,
            use_server: bool = False,
            dry_run: bool = False,
            log_prefix: str = "",
        ) -> dict[str, Any]:
            rec = {
                "args": list(args),
                "use_server": use_server,
                "dry_run": dry_run,
                "log_prefix": log_prefix,
            }
            run_batch_calls.append(rec)
            return {"ok": True, "args": list(args), "dry_run": dry_run}

    class _FakeOrch:
        def __init__(self) -> None:
            self.arbiter = SimpleNamespace()
            self.safety = SimpleNamespace()
            self.ista_kb = SimpleNamespace()
            self.ista_net = SimpleNamespace()
            self.esys_cli = _FakeEsysCli()
            self.esys_java = SimpleNamespace()
            self._freshness_result = freshness_result

        def assert_telemetry_fresh_before_mutation(self, spec: Any, ctx: Any) -> dict[str, Any] | None:
            freshness_calls.append((spec, ctx))
            return self._freshness_result

    ctx_obj = ServerContext(cfg, _FakeOrch())  # type: ignore[arg-type]
    return ctx_obj, run_batch_calls, freshness_calls


def _make_resolved_ctx() -> ResolvedExecutionContext:
    return ResolvedExecutionContext(
        vin=VIN_TEST,
        voltage_v=13.6,
        rpm=0.0,
        enet_ip=IP_TEST,
        interface="ENET",
        project="S15A",
        vehicle_info="S15A",
        drivetrain="ICE",
        telemetry_verified=True,
        telemetry_source="live_ediabas",
    )


def _setup_properties_fixture(tmp_path: Path) -> dict[str, Path]:
    """Creates original and snapshot directories with relative, absolute, list inputs and durable output."""
    orig_dir = tmp_path / "orig"
    snap_dir = tmp_path / "snap"
    exports_dir = tmp_path / "exports_durable"
    orig_dir.mkdir(parents=True, exist_ok=True)
    snap_dir.mkdir(parents=True, exist_ok=True)
    exports_dir.mkdir(parents=True, exist_ok=True)

    rel_fa = orig_dir / "rel_fa.xml"
    abs_svt = orig_dir / "abs_svt.xml"
    list_a = orig_dir / "list_a.xml"
    list_b = orig_dir / "list_b.xml"
    durable_out = exports_dir / "durable_out.xml"

    for p, content in (
        (rel_fa, "<fa>rel</fa>"),
        (abs_svt, "<svt>abs</svt>"),
        (list_a, "<a/>"),
        (list_b, "<b/>"),
        (durable_out, "<existing_out/>"),
    ):
        p.write_text(content, encoding="utf-8")

    orig_prop = orig_dir / "job.properties"
    abs_svt_esc = str(abs_svt).replace("\\", "\\\\")
    list_b_esc = str(list_b).replace("\\", "\\\\")
    prop_text = (
        f"URL = tcp://{IP_TEST}:6801\n"
        f"GATEWAY_VIN = {VIN_TEST}\n"
        "FA = rel_fa.xml\n"
        f"SVT = {abs_svt_esc}\n"
        f"FILES = list_a.xml;{list_b_esc}\n"
    )
    orig_prop.write_bytes(prop_text.encode("latin-1"))

    snap_prop = snap_dir / "job.properties"
    snap_rel_fa = snap_dir / "rel_fa.xml"
    snap_abs_svt = snap_dir / "abs_svt.xml"
    snap_list_a = snap_dir / "list_a.xml"
    snap_list_b = snap_dir / "list_b.xml"
    for src, dst in (
        (orig_prop, snap_prop),
        (rel_fa, snap_rel_fa),
        (abs_svt, snap_abs_svt),
        (list_a, snap_list_a),
        (list_b, snap_list_b),
    ):
        dst.write_bytes(src.read_bytes())

    return {
        "orig_dir": orig_dir,
        "snap_dir": snap_dir,
        "exports_dir": exports_dir,
        "orig_prop": orig_prop,
        "rel_fa": rel_fa,
        "abs_svt": abs_svt,
        "list_a": list_a,
        "list_b": list_b,
        "durable_out": durable_out,
        "snap_prop": snap_prop,
        "snap_rel_fa": snap_rel_fa,
        "snap_abs_svt": snap_abs_svt,
        "snap_list_a": snap_list_a,
        "snap_list_b": snap_list_b,
    }


def test_p0_05_source_read_error_fails_closed_zero_client_calls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Simulated source .properties read OSError MUST raise/abort at plan collection and live rewrite (client call count == 0)."""
    fx = _setup_properties_fixture(tmp_path)
    orig_read_bytes = Path.read_bytes

    def _fail_orig_read(self: Path) -> bytes:
        if self.resolve() == fx["orig_prop"].resolve():
            raise PermissionError(f"Simulated read error on {self}")
        return orig_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", _fail_orig_read)

    # 1. Plan-time artifact collection must NOT silently skip unreadable .properties
    with pytest.raises(PermissionError, match="Simulated read error"):
        _collect_existing_artifact_paths([str(fx["orig_prop"]), "-out", str(fx["durable_out"])])

    # 2. Explicit dependency map collection must NOT silently skip unreadable .properties
    with pytest.raises(PermissionError, match="Simulated read error"):
        _collect_properties_dependency_map([str(fx["orig_prop"]), "-out", str(fx["durable_out"])])

    # 3. _build_guarded_esys_batch_callbacks must abort at plan creation with 0 client calls
    srv_ctx, run_batch_calls, _ = _make_stub_server_context(tmp_path)
    with pytest.raises(PermissionError, match="Simulated read error"):
        srv_ctx._build_guarded_esys_batch_callbacks(
            cmd="-anflash",
            extras=[str(fx["orig_prop"]), "-out", str(fx["durable_out"])],
            no_conn_lower={"-anflash"},
            should_attach_conn=False,
            use_server=False,
            log_prefix="test_p0_05",
        )
    assert len(run_batch_calls) == 0

    # 4. If snapshot read fails during _live_cb, abort before invoking E-Sys client (call count == 0)
    monkeypatch.setattr(Path, "read_bytes", orig_read_bytes)
    _, live_cb = srv_ctx._build_guarded_esys_batch_callbacks(
        cmd="-anflash",
        extras=[str(fx["orig_prop"]), "-out", str(fx["durable_out"])],
        no_conn_lower={"-anflash"},
        should_attach_conn=False,
        use_server=False,
        log_prefix="test_p0_05",
    )

    def _fail_snap_read(self: Path) -> bytes:
        if self.resolve() == fx["snap_prop"].resolve():
            raise OSError(f"Simulated snapshot read error on {self}")
        return orig_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", _fail_snap_read)
    grant = LiveExecutionGrant(
        plan_hash="a" * 64,
        risk="flash",
        vin=VIN_TEST,
        allow_dme_write=False,
        allow_mutating_ta=False,
        verified_path_map={
            str(fx["orig_prop"]): str(fx["snap_prop"]),
            str(fx["rel_fa"]): str(fx["snap_rel_fa"]),
            str(fx["abs_svt"]): str(fx["snap_abs_svt"]),
            str(fx["list_a"]): str(fx["snap_list_a"]),
            str(fx["list_b"]): str(fx["snap_list_b"]),
        },
    )
    res = live_cb(_make_resolved_ctx(), SimpleNamespace(passed=True), grant)
    assert res["ok"] is False
    assert res["blocked_by_safety"] is True
    assert "Simulated snapshot read error" in res["error"]
    assert len(run_batch_calls) == 0


def test_p0_05_copy_write_oserror_permission_denied_zero_client_calls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Simulated copy write OSError / PermissionError MUST abort before invoking E-Sys client (call count == 0)."""
    fx = _setup_properties_fixture(tmp_path)
    srv_ctx, run_batch_calls, _ = _make_stub_server_context(tmp_path)
    _, live_cb = srv_ctx._build_guarded_esys_batch_callbacks(
        cmd="-anflash",
        extras=[str(fx["orig_prop"]), "-out", str(fx["durable_out"])],
        no_conn_lower={"-anflash"},
        should_attach_conn=False,
        use_server=False,
        log_prefix="test_p0_05_write_err",
    )

    path_map = {
        str(fx["orig_prop"]): str(fx["snap_prop"]),
        str(fx["rel_fa"]): str(fx["snap_rel_fa"]),
        str(fx["abs_svt"]): str(fx["snap_abs_svt"]),
        str(fx["list_a"]): str(fx["snap_list_a"]),
        str(fx["list_b"]): str(fx["snap_list_b"]),
    }

    def _deny_atomic_write(target_path: Path, _write_fn: Any, **_kw: Any) -> None:
        raise PermissionError(f"Simulated permission denied writing {target_path}")

    monkeypatch.setattr(
        "bmw_ai_bridge.server_helpers.esys_properties.atomic_write_file",
        _deny_atomic_write,
    )

    # Direct helper MUST raise PermissionError (no `except OSError: pass`)
    with pytest.raises(PermissionError, match="Simulated permission denied"):
        _rewrite_snapshotted_properties_files(
            [str(fx["snap_prop"])],
            path_map,
            inspect_all_text=True,
        )

    # Guarded live callback MUST abort before calling E-Sys client (call count == 0)
    grant = LiveExecutionGrant(
        plan_hash="b" * 64,
        risk="flash",
        vin=VIN_TEST,
        allow_dme_write=False,
        allow_mutating_ta=False,
        verified_path_map=path_map,
    )
    res = live_cb(_make_resolved_ctx(), SimpleNamespace(passed=True), grant)
    assert res["ok"] is False
    assert res["blocked_by_safety"] is True
    assert "Simulated permission denied" in res["error"]
    assert len(run_batch_calls) == 0


def test_p0_05_readback_verification_detects_unrewritten_original_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If atomic write fails to persist rewritten snapshot paths, post-write read-back MUST abort (client call count == 0)."""
    fx = _setup_properties_fixture(tmp_path)
    srv_ctx, run_batch_calls, _ = _make_stub_server_context(tmp_path)
    _, live_cb = srv_ctx._build_guarded_esys_batch_callbacks(
        cmd="-anflash",
        extras=[str(fx["orig_prop"]), "-out", str(fx["durable_out"])],
        no_conn_lower={"-anflash"},
        should_attach_conn=False,
        use_server=False,
        log_prefix="test_p0_05_readback",
    )

    path_map = {
        str(fx["orig_prop"]): str(fx["snap_prop"]),
        str(fx["rel_fa"]): str(fx["snap_rel_fa"]),
        str(fx["abs_svt"]): str(fx["snap_abs_svt"]),
        str(fx["list_a"]): str(fx["snap_list_a"]),
        str(fx["list_b"]): str(fx["snap_list_b"]),
    }

    # Simulate a silent no-op write leaving original paths inside snap_prop
    monkeypatch.setattr(
        "bmw_ai_bridge.server_helpers.esys_properties.atomic_write_file",
        lambda _target, _write_fn, **_kw: None,
    )

    grant = LiveExecutionGrant(
        plan_hash="c" * 64,
        risk="flash",
        vin=VIN_TEST,
        allow_dme_write=False,
        allow_mutating_ta=False,
        verified_path_map=path_map,
    )
    res = live_cb(_make_resolved_ctx(), SimpleNamespace(passed=True), grant)
    assert res["ok"] is False
    assert res["blocked_by_safety"] is True
    assert "Post-write verification failed" in res["error"]
    assert len(run_batch_calls) == 0


def test_p0_05_missing_dependency_in_snapshot_map_aborts_before_client(tmp_path: Path) -> None:
    """If a required .properties input dependency is missing from verified_path_map, abort before E-Sys client."""
    fx = _setup_properties_fixture(tmp_path)
    srv_ctx, run_batch_calls, _ = _make_stub_server_context(tmp_path)
    _, live_cb = srv_ctx._build_guarded_esys_batch_callbacks(
        cmd="-anflash",
        extras=[str(fx["orig_prop"]), "-out", str(fx["durable_out"])],
        no_conn_lower={"-anflash"},
        should_attach_conn=False,
        use_server=False,
        log_prefix="test_p0_05_missing_dep",
    )

    # Omit abs_svt from verified_path_map
    incomplete_map = {
        str(fx["orig_prop"]): str(fx["snap_prop"]),
        str(fx["rel_fa"]): str(fx["snap_rel_fa"]),
        str(fx["list_a"]): str(fx["snap_list_a"]),
        str(fx["list_b"]): str(fx["snap_list_b"]),
    }
    grant = LiveExecutionGrant(
        plan_hash="d" * 64,
        risk="flash",
        vin=VIN_TEST,
        allow_dme_write=False,
        allow_mutating_ta=False,
        verified_path_map=incomplete_map,
    )
    res = live_cb(_make_resolved_ctx(), SimpleNamespace(passed=True), grant)
    assert res["ok"] is False
    assert res["blocked_by_safety"] is True
    assert "missing from verified snapshot map" in res["error"]
    assert len(run_batch_calls) == 0


def test_p0_05_success_relative_absolute_list_and_output_durability(tmp_path: Path) -> None:
    """Success path: relative, absolute, and semicolon-list inputs rewrite to verified snapshots; output stays outside temp snapshot dir."""
    fx = _setup_properties_fixture(tmp_path)
    extras = [str(fx["orig_prop"]), "-out", str(fx["durable_out"])]

    # 1. Dependency collection includes all inputs and excludes -out output argument
    artifacts = _collect_existing_artifact_paths(extras, inspect_all_text=True)
    collected_values = {str(Path(v).resolve()) for v in artifacts.values()}
    assert str(fx["orig_prop"].resolve()) in collected_values
    assert str(fx["rel_fa"].resolve()) in collected_values
    assert str(fx["abs_svt"].resolve()) in collected_values
    assert str(fx["list_a"].resolve()) in collected_values
    assert str(fx["list_b"].resolve()) in collected_values
    assert str(fx["durable_out"].resolve()) not in collected_values

    dep_map = _collect_properties_dependency_map(extras, inspect_all_text=True)
    assert str(fx["orig_prop"]) in dep_map
    dep_resolved = {str(Path(d).resolve()) for d in dep_map[str(fx["orig_prop"])]}
    assert dep_resolved == {
        str(fx["rel_fa"].resolve()),
        str(fx["abs_svt"].resolve()),
        str(fx["list_a"].resolve()),
        str(fx["list_b"].resolve()),
    }

    # 2. Even if durable_out accidentally appeared in verified_path_map, -out MUST NOT be rewritten into snap_dir!
    fake_snap_out = fx["snap_dir"] / "ephemeral_out.xml"
    fake_snap_out.write_text("<ephemeral/>", encoding="utf-8")
    path_map = {
        str(fx["orig_prop"]): str(fx["snap_prop"]),
        str(fx["rel_fa"]): str(fx["snap_rel_fa"]),
        str(fx["abs_svt"]): str(fx["snap_abs_svt"]),
        str(fx["list_a"]): str(fx["snap_list_a"]),
        str(fx["list_b"]): str(fx["snap_list_b"]),
        str(fx["durable_out"]): str(fake_snap_out),
    }

    srv_ctx, run_batch_calls, freshness_calls = _make_stub_server_context(tmp_path, freshness_result=None)
    _, live_cb = srv_ctx._build_guarded_esys_batch_callbacks(
        cmd="-anflash",
        extras=extras,
        no_conn_lower={"-anflash"},
        should_attach_conn=False,
        use_server=False,
        log_prefix="test_p0_05_ok",
    )
    grant = LiveExecutionGrant(
        plan_hash="e" * 64,
        risk="flash",
        vin=VIN_TEST,
        allow_dme_write=False,
        allow_mutating_ta=False,
        verified_path_map=path_map,
    )
    res = live_cb(_make_resolved_ctx(), SimpleNamespace(passed=True), grant)
    assert res["ok"] is True, res
    assert len(freshness_calls) == 1
    assert len(run_batch_calls) == 1

    called_args = run_batch_calls[0]["args"]
    assert called_args[0] == "-anflash"
    assert Path(called_args[1]).resolve() == fx["snap_prop"].resolve()
    assert called_args[2] == "-out"
    # Output path durability: MUST stay at durable_out, NOT rewritten into snap_dir!
    assert Path(called_args[3]).resolve() == fx["durable_out"].resolve()
    assert fx["snap_dir"].resolve() not in Path(called_args[3]).resolve().parents

    # Verify rewritten snapshot .properties file on disk points every input to its snapshot copy
    parsed = dict(_iter_java_prop_kvs(fx["snap_prop"].read_bytes().decode("latin-1")))
    assert Path(parsed["FA"]).resolve() == fx["snap_rel_fa"].resolve()
    assert Path(parsed["SVT"]).resolve() == fx["snap_abs_svt"].resolve()
    list_parts = [p.strip() for p in parsed["FILES"].split(";")]
    assert len(list_parts) == 2
    assert Path(list_parts[0]).resolve() == fx["snap_list_a"].resolve()
    assert Path(list_parts[1]).resolve() == fx["snap_list_b"].resolve()


def test_p0_03_freshness_hook_aborts_before_esys_client_invocation(tmp_path: Path) -> None:
    """P0-03: Expired telemetry detected right before E-Sys dispatch MUST abort with 0 client calls."""
    fx = _setup_properties_fixture(tmp_path)
    extras = [str(fx["orig_prop"]), "-out", str(fx["durable_out"])]
    path_map = {
        str(fx["orig_prop"]): str(fx["snap_prop"]),
        str(fx["rel_fa"]): str(fx["snap_rel_fa"]),
        str(fx["abs_svt"]): str(fx["snap_abs_svt"]),
        str(fx["list_a"]): str(fx["snap_list_a"]),
        str(fx["list_b"]): str(fx["snap_list_b"]),
    }
    stale_payload = {
        "ok": False,
        "blocked_by_safety": True,
        "error_code": "ERR_TELEMETRY_STALE",
        "error": "Live telemetry expired during prep/staging.",
    }

    # Case 1: Orchestrator freshness hook reports stale telemetry after staging/rewrite
    srv_ctx, run_batch_calls, freshness_calls = _make_stub_server_context(
        tmp_path, freshness_result=stale_payload
    )
    _, live_cb = srv_ctx._build_guarded_esys_batch_callbacks(
        cmd="-anflash",
        extras=extras,
        no_conn_lower={"-anflash"},
        should_attach_conn=False,
        use_server=False,
        log_prefix="test_p0_03_orch",
    )
    grant = LiveExecutionGrant(
        plan_hash="f" * 64,
        risk="security_lifecycle",
        vin=VIN_TEST,
        allow_dme_write=False,
        allow_mutating_ta=False,
        verified_path_map=path_map,
    )
    res = live_cb(_make_resolved_ctx(), SimpleNamespace(passed=True), grant)
    assert res["ok"] is False
    assert res["error_code"] == "ERR_TELEMETRY_STALE"
    assert len(freshness_calls) == 1
    assert len(run_batch_calls) == 0

    # Case 2: Explicit freshness_check callback passed to _build_guarded_esys_batch_callbacks
    explicit_hits = 0

    def _custom_freshness() -> dict[str, Any]:
        nonlocal explicit_hits
        explicit_hits += 1
        return stale_payload

    srv_ctx2, run_batch_calls2, _ = _make_stub_server_context(tmp_path, freshness_result=None)
    _, live_cb2 = srv_ctx2._build_guarded_esys_batch_callbacks(
        cmd="-anflash",
        extras=extras,
        no_conn_lower={"-anflash"},
        should_attach_conn=False,
        use_server=False,
        log_prefix="test_p0_03_explicit",
        freshness_check=_custom_freshness,
    )
    res2 = live_cb2(_make_resolved_ctx(), SimpleNamespace(passed=True), grant)
    assert res2["ok"] is False
    assert res2["error_code"] == "ERR_TELEMETRY_STALE"
    assert explicit_hits == 1
    assert len(run_batch_calls2) == 0
