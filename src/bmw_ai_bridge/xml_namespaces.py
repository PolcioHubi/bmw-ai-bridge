"""XML namespace prefixes: scanning a document and registering prefixes with ElementTree for one write only."""

from __future__ import annotations

import contextlib
import io
import re
import threading
import xml.etree.ElementTree as ET
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

# ElementTree keeps its prefixes in one table for the whole process, so everything that registers one takes this lock.
ET_NAMESPACE_LOCK = threading.RLock()


@contextlib.contextmanager
def scoped_namespace_prefixes(uri_to_prefix: Mapping[str, str]) -> Iterator[None]:
    """Registers prefixes for the serialization done inside the block and restores the process-wide table afterwards."""
    table: dict[str, str] = getattr(ET, "_namespace_map")
    with ET_NAMESPACE_LOCK:
        saved = dict(table)
        try:
            for uri, prefix in uri_to_prefix.items():
                ET.register_namespace(prefix, uri)
            yield
        finally:
            table.clear()
            table.update(saved)


def is_generated_prefix(prefix: str) -> bool:
    """`ns0`, `ns1`, ... belong to ElementTree itself and cannot be registered."""
    return bool(re.fullmatch(r"ns\d+", prefix or ""))


def split_qname_text(raw: str) -> tuple[str, str]:
    prefix, sep, local = raw.strip().partition(":")
    return (prefix.strip(), local.strip()) if sep else ("", prefix)


def is_xsi_type_attr(name: Any) -> bool:
    return isinstance(name, str) and (name.endswith("}type") or name.lower() == "xsi:type")


def scan_xml_ns_and_qnames(
    source: Path | io.BytesIO,
) -> tuple[dict[str, set[str]], dict[str, list[str]], list[tuple[str, str, str, str]]]:
    """Scans namespace declarations and the URI each xsi:type value means at its place in the document (#14).

    Returns `prefix -> URIs`, `URI -> prefixes` and `(element tag, prefix, local name, resolved URI)` per xsi:type.
    """
    prefix_to_uris: dict[str, set[str]] = {}
    uri_to_prefixes: dict[str, list[str]] = {}
    xsi_type_bindings: list[tuple[str, str, str, str]] = []
    ns_stack: list[list[tuple[str, str]]] = [[]]
    pending_ns: list[tuple[str, str]] = []

    for event, obj in ET.iterparse(source, events=("start-ns", "start", "end")):
        if event == "start-ns":
            pfx, uri = obj
            prefix_to_uris.setdefault(pfx, set()).add(uri)
            pfxs = uri_to_prefixes.setdefault(uri, [])
            if pfx not in pfxs:
                pfxs.append(pfx)
            pending_ns.append((pfx, uri))
        elif event == "start":
            ns_stack.append(pending_ns)
            pending_ns = []
            active_ns: dict[str, str] = {}
            for frame in ns_stack:
                for fp, fu in frame:
                    active_ns[fp] = fu
            for ak, av in obj.attrib.items():
                if is_xsi_type_attr(ak) and isinstance(av, str) and av.strip():
                    qp, ql = split_qname_text(av)
                    xsi_type_bindings.append((obj.tag, qp, ql, active_ns.get(qp, "")))
        elif event == "end":
            if len(ns_stack) > 1:
                ns_stack.pop()
    return prefix_to_uris, uri_to_prefixes, xsi_type_bindings


def redefined_prefixes(prefix_to_uris: Mapping[str, set[str]]) -> dict[str, list[str]]:
    """Prefixes that mean different URIs in different parts of the document; a flat prefix table cannot keep them."""
    return {p: sorted(u) for p, u in prefix_to_uris.items() if len(u) > 1}
