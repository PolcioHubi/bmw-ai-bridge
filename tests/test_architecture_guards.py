"""Stage 7 guards: the safety rules keep one owner each, imports stay acyclic, and no tool writes without a grant."""

from __future__ import annotations

import ast
from collections import defaultdict
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "bmw_ai_bridge"

# Imports at module level may only point to a lower number. A new package must be placed here on purpose.
LAYERS: dict[str, int] = {
    # -1: limits and the outcome rule, which other pure rules build on; 0: the other leaves and pure rules
    "config": -1, "operation_outcome": -1, "cafd_norm": 0, "enet_link": 0, "file_io": 0, "measurement_policy": 0, "ncd_header": 0, "presets": 0,
    "telemetry_completeness": 0, "vin_policy": 0, "worker_contract": 0, "xml_namespaces": 0,
    # 1: safety, bus and local tools without vehicle access
    "safety": 1, "doctor": 1, "arbiter": 2, "bmw_dictionaries": 2, "mcp_helpers": 3, "cheatsheets": 4, "diagnostics": 4,
    "opencafdmap": 5, "clients": 5,
    # 3: orchestration; 4-5: helpers, tools, entry points
    "orchestrator": 6, "server_helpers": 7, "ui": 7, "ui_events": 8, "ui_server": 8, "tools": 9,
    "mcp_resources_prompts": 9, "server": 10, "cli": 11,
}
PURE_RULES = ("operation_outcome", "telemetry_completeness", "vin_policy", "measurement_policy", "worker_contract")


def _modules() -> dict[str, Path]:
    out: dict[str, Path] = {}
    for path in SRC.rglob("*.py"):
        parts = path.relative_to(SRC).with_suffix("").parts
        out[".".join(parts[:-1] if parts[-1] == "__init__" else parts)] = path
    return out


MODULES = _modules()
TREES = {name: ast.parse(path.read_text(encoding="utf-8")) for name, path in MODULES.items()}


def _imports(name: str, *, include_lazy: bool) -> set[str]:
    """Own modules that `name` imports; an import inside a function is lazy, one under TYPE_CHECKING never runs."""
    tree = TREES[name]
    package = name if MODULES[name].name == "__init__.py" else name.rpartition(".")[0]
    skip: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and "TYPE_CHECKING" in ast.unparse(node.test):
            skip |= {id(n) for n in ast.walk(node)}
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not include_lazy:
            skip |= {id(n) for n in ast.walk(node)}
    found: set[str] = set()
    for node in ast.walk(tree):
        if id(node) in skip:
            continue
        if isinstance(node, ast.Import):
            found |= {a.name.removeprefix("bmw_ai_bridge.") for a in node.names if a.name.startswith("bmw_ai_bridge.")}
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                parts = package.split(".") if package else []
                parts = parts[: len(parts) - (node.level - 1)]
                base = ".".join([*parts, *([node.module] if node.module else [])])
            elif (node.module or "").split(".")[0] == "bmw_ai_bridge":
                base = (node.module or "").removeprefix("bmw_ai_bridge").lstrip(".")
            else:
                continue
            for alias in node.names:
                full = f"{base}.{alias.name}" if base else alias.name
                found.add(full if full in MODULES else base)
    return found - {name, ""}


def _unit(module: str) -> str:
    return module.split(".")[0]


def test_every_import_points_to_a_lower_layer() -> None:
    wrong: list[str] = []
    for name in MODULES:
        if not name:
            continue
        assert _unit(name) in LAYERS, f"place the new module '{name}' in LAYERS"
        for target in _imports(name, include_lazy=False):
            if _unit(target) != _unit(name) and LAYERS[_unit(target)] >= LAYERS[_unit(name)]:
                # ui_events is a thin facade that tools only use to publish progress; it holds no rule and starts nothing.
                if not (_unit(name) == "tools" and _unit(target) == "ui_events"):
                    wrong.append(f"{name} -> {target}")
    assert not wrong


@pytest.mark.parametrize("rule", PURE_RULES)
def test_pure_rules_depend_on_nothing_above_them(rule: str) -> None:
    lazy_ok = {("operation_outcome", "mcp_helpers")}  # the job classifier is looked up at call time so tests can replace it
    for target in _imports(rule, include_lazy=True):
        assert LAYERS[_unit(target)] <= 0 or (rule, _unit(target)) in lazy_ok, f"{rule} -> {target}"
    for node in ast.walk(TREES[rule]):
        if isinstance(node, ast.Call):
            assert ast.unparse(node.func) not in ("open", "subprocess.run", "subprocess.Popen"), rule


def test_cockpit_cannot_reach_anything_that_writes() -> None:
    banned = {"server", "tools", "server_helpers", "orchestrator"}
    for name in MODULES:
        if _unit(name) in ("ui", "ui_server", "ui_events"):
            assert not {_unit(t) for t in _imports(name, include_lazy=True)} & banned, name


def _enclosing(tree: ast.AST) -> dict[int, list[ast.FunctionDef]]:
    chain: dict[int, list[ast.FunctionDef]] = {}

    def _visit(node: ast.AST, outer: list[ast.FunctionDef]) -> None:
        chain[id(node)] = outer
        inner = [*outer, node] if isinstance(node, ast.FunctionDef) else outer
        for child in ast.iter_child_nodes(node):
            _visit(child, inner)

    _visit(tree, [])
    return chain


def test_write_permission_only_travels_with_a_grant() -> None:
    """`authorize_write` opens the worker's write path, so it may appear only where execute_guarded handed over a grant."""
    seen = 0
    for name, tree in TREES.items():
        if _unit(name) not in ("tools", "server_helpers", "diagnostics"):
            continue
        chain = _enclosing(tree)
        for node in ast.walk(tree):
            pairs: list[tuple[str, ast.expr]] = []
            if isinstance(node, ast.Dict):
                pairs = [(k.value, v) for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant) and isinstance(k.value, str)]
            elif isinstance(node, ast.Call):
                pairs = [(k.arg, k.value) for k in node.keywords if k.arg]
            values = dict(pairs)
            if "authorize_write" not in values or ast.unparse(values["authorize_write"]) == "False":
                continue
            seen += 1
            where = f"{name}:{getattr(node, 'lineno', 0)}"
            assert any(a.arg == "grant" for fn in chain[id(node)] for a in (*fn.args.args, *fn.args.kwonlyargs)), where
            assert "plan_hash" in values and "grant.plan_hash" in ast.unparse(values["plan_hash"]), where
    assert seen >= 4  # reboot, clear faults, single job, ABL / TestAutomation


def test_plan_and_lock_decisions_are_made_by_their_owners() -> None:
    """Tools ask for a guarded run; they never spend a plan, clear a lock or drop an in-flight marker themselves."""
    owners: dict[str, set[str]] = {
        "clear_in_flight_operation": {"arbiter", "orchestrator"},
        "begin_in_flight_operation": {"arbiter", "orchestrator"},
        "mark_plan_outcome": {"safety", "orchestrator"},
        "register_plan": {"safety", "orchestrator"},
    }
    calls: dict[str, set[str]] = defaultdict(set)
    for name, tree in TREES.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                calls[node.func.attr].add(_unit(name))
                if any(k.arg == "consume" and ast.unparse(k.value) != "False" for k in node.keywords):
                    assert _unit(name) in ("safety", "orchestrator"), f"{name}:{node.lineno} spends a plan"
    for method, allowed in owners.items():
        assert calls[method] <= allowed, (method, calls[method])
