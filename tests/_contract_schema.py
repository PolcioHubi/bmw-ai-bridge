"""Reads contracts/worker/ and checks messages against it: only the JSON Schema keywords that those files use."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

CONTRACT_DIR = Path(__file__).resolve().parents[1] / "contracts" / "worker"
_ANNOTATIONS = {"$schema", "title", "description"}
_CHECKS = {"type", "required", "properties", "const", "enum", "pattern", "minimum", "minLength", "allOf", "if", "then"}


def load(name: str) -> dict[str, Any]:
    return json.loads((CONTRACT_DIR / name).read_text(encoding="utf-8"))


def _has_type(value: Any, name: str) -> bool:
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    return isinstance(value, {"object": dict, "string": str, "boolean": bool}[name])


def errors(schema: dict[str, Any], value: Any, where: str = "$") -> list[str]:
    """All violations. An unsupported keyword is a mistake in the schema, never silently ignored."""
    unknown = schema.keys() - _CHECKS - _ANNOTATIONS
    assert not unknown, f"{where}: the validator does not support {unknown}"
    if "type" in schema and not _has_type(value, schema["type"]):
        return [f"{where}: not of type {schema['type']}"]
    found = []
    if "const" in schema and (value != schema["const"] or type(value) is not type(schema["const"])):
        found.append(f"{where}: not {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        found.append(f"{where}: not one of {schema['enum']}")
    if isinstance(value, str) and (len(value) < schema.get("minLength", 0) or not re.search(schema.get("pattern", ""), value)):
        found.append(f"{where}: text does not fit")
    if "minimum" in schema and value < schema["minimum"]:
        found.append(f"{where}: below {schema['minimum']}")
    if isinstance(value, dict):
        found += [f"{where}: no {name}" for name in schema.get("required", ()) if name not in value]
        for name, sub in schema.get("properties", {}).items():
            if name in value:
                found += errors(sub, value[name], f"{where}.{name}")
    for sub in schema.get("allOf", ()):
        found += errors(sub, value, where)
    if "if" in schema and not errors(schema["if"], value, where):
        found += errors(schema["then"], value, where)
    return found


def request_verdict(worker: str, message: Any) -> str:
    """What the contract files say about a request: 'accept' or the error code of the refusal."""
    table = load("commands.json")
    if not isinstance(message, dict):
        return "ERR_WORKER_REQUEST_INVALID"
    command_class = table["workers"][worker]["commands"].get(message.get("command")) if isinstance(message.get("command"), str) else None
    if command_class == "lifecycle":
        return "accept"
    if errors(load("request.schema.json"), message):
        return "ERR_WORKER_REQUEST_INVALID"
    version = message.get("protocol_version")
    if version is not None and not table["protocol_min"] <= version <= table["protocol_version"]:
        return "ERR_WORKER_PROTOCOL_INCOMPATIBLE"
    if command_class is None:
        return "ERR_WORKER_COMMAND_UNKNOWN"
    if version is None and command_class not in table["classes_without_version"]:
        return "ERR_WORKER_PROTOCOL_INCOMPATIBLE"
    return "accept"


def to_wire(worker: str, message: dict[str, Any]) -> dict[str, Any]:
    """A transport-neutral message with the field names of this worker; missing and wrong fields stay as they are."""
    names = load("commands.json")["workers"][worker]["transport"]
    message = dict(message)
    params = message.pop("params", {})
    wire = {names["params"]: params} if names["params"] else dict(params)
    wire.update({names[name]: value for name, value in message.items()})
    return wire


def reply_to_wire(worker: str, message: dict[str, Any]) -> dict[str, Any]:
    names = load("commands.json")["workers"][worker]["transport"]
    renamed = {"request_id": names["request_id"], "protocol_version": names["protocol_version"], "command": names["command_echo"]}
    return {renamed.get(name, name): value for name, value in message.items()}


def reply_from_wire(worker: str, message: dict[str, Any]) -> dict[str, Any]:
    names = load("commands.json")["workers"][worker]["transport"]
    renamed = {names["request_id"]: "request_id", names["protocol_version"]: "protocol_version", names["command_echo"]: "command"}
    return {renamed.get(name, name): value for name, value in message.items()}
