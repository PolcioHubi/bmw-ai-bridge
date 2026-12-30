"""Parses and evaluates the boolean validity expressions ISTA stores with documents, tables and rows.

Almost every ISTA validity is an expression such as `(Marke="BMW PKW" AND NOT EBezeichnung="F48" AND MOTBaureihe="B48")`.
Reading only the codes in it turns an exclusion or another car's branch into a match.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from functools import lru_cache
from typing import Any

# ("or" | "and", [nodes]) | ("not", node) | ("atom", name, operator, value)
Node = tuple[Any, ...]
# Answers an atom with True, False or None (not known from the model filter).
Facts = Callable[[str, str, str], "bool | None"]

_TOKEN_RE = re.compile(
    r"""\s*(?:(?P<paren>[()])
      |(?P<word>AND|OR|NOT)\b
      |(?P<name>[^\W\d]\w*)\s*(?P<op>>=|<=|!=|<>|=|<|>)\s*(?:"(?P<quoted>[^"]*)"|(?P<bare>[^"()=<>;]+?)(?=\s+(?:AND|OR)\b|\s*[;)]|\s*$)))""",
    re.VERBOSE,
)
_LOOKS_LIKE_EXPR_RE = re.compile(r"[^\W\d]\w*\s*(?:>=|<=|!=|<>|=)\s*(?:\"|[A-Z0-9])")
_MAX_DEPTH = 100


class _SyntaxError(ValueError):
    pass


def looks_like_validity_expression(text: str) -> bool:
    """True when `text` contains at least one `Attribute="value"` comparison."""
    return _LOOKS_LIKE_EXPR_RE.search(text or "") is not None


def _tokenize(text: str) -> list[tuple[str, ...]]:
    tokens: list[tuple[str, ...]] = []
    pos, end = 0, len(text.rstrip())
    while pos < end:
        m = _TOKEN_RE.match(text, pos)
        if m is None:
            raise _SyntaxError(text[pos : pos + 40])
        if m["paren"]:
            tokens.append((m["paren"],))
        elif m["word"]:
            tokens.append((m["word"],))
        else:
            value = m["quoted"] if m["quoted"] is not None else m["bare"]
            tokens.append(("atom", m["name"], m["op"], value.strip()))
        pos = m.end()
    return tokens


class _Parser:
    """Recursive descent: OR binds weakest, then AND, then NOT."""

    def __init__(self, tokens: list[tuple[str, ...]]) -> None:
        self.tokens = tokens
        self.i = 0

    def _peek(self) -> str:
        return self.tokens[self.i][0] if self.i < len(self.tokens) else ""

    def _chain(self, word: str, tag: str, operand: Callable[[int], Node], depth: int) -> Node:
        nodes = [operand(depth)]
        while self._peek() == word:
            self.i += 1
            nodes.append(operand(depth))
        return nodes[0] if len(nodes) == 1 else (tag, nodes)

    def any_of(self, depth: int = 0) -> Node:
        return self._chain("OR", "or", self.all_of, depth)

    def all_of(self, depth: int) -> Node:
        return self._chain("AND", "and", self.unary, depth)

    def unary(self, depth: int) -> Node:
        if depth > _MAX_DEPTH:
            raise _SyntaxError("nested too deeply")
        head = self._peek()
        if head == "NOT":
            self.i += 1
            return ("not", self.unary(depth + 1))
        if head == "(":
            self.i += 1
            node = self.any_of(depth + 1)
            if self._peek() != ")":
                raise _SyntaxError("missing )")
            self.i += 1
            return node
        if head == "atom":
            self.i += 1
            return self.tokens[self.i - 1]
        raise _SyntaxError(head or "unexpected end")


def _split_joined(text: str) -> list[str]:
    """Splits validities the parsers joined with `; `, leaving a `;` inside quotes alone."""
    return [p.strip() for p in re.findall(r'(?:"[^"]*"|[^;"])+', text) if p.strip()]


@lru_cache(maxsize=2048)
def parse_validity(text: str) -> Node | None:
    """Parses a complete expression, or several joined by `;` (all must hold). Returns None for free or cut-off text."""
    try:
        nodes: list[Node] = []
        for part in _split_joined(text):
            parser = _Parser(_tokenize(part))
            nodes.append(parser.any_of())
            if parser.i != len(parser.tokens):
                return None
    except _SyntaxError:
        return None
    if not nodes:
        return None
    return nodes[0] if len(nodes) == 1 else ("and", nodes)


def evaluate(node: Node, facts: Facts) -> bool | None:
    """Three-valued evaluation: an unknown attribute decides nothing, but never hides a proven contradiction."""
    kind = node[0]
    if kind == "atom":
        return facts(node[1], node[2], node[3])
    if kind == "not":
        inner = evaluate(node[1], facts)
        return None if inner is None else not inner
    decisive = kind == "or"
    unknown = False
    for child in node[1]:
        val = evaluate(child, facts)
        if val is decisive:
            return decisive
        unknown = unknown or val is None
    return None if unknown else not decisive


def values_of(node: Node, name: str) -> set[str]:
    """All values the expression compares `name` with."""
    if node[0] == "atom":
        return {node[3]} if node[1] == name else set()
    if node[0] == "not":
        return values_of(node[1], name)
    return set().union(*(values_of(child, name) for child in node[1]))
