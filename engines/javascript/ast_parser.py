"""AST-based JavaScript string extraction with esprima.

Walks the real parse tree: string literals, template literals and call
arguments (``fetch``, ``axios.get``, ``$.ajax`` and similar). Positions come
from esprima ``loc`` when present. If esprima is missing or the code does not
parse, callers fall back to the lexer in ``parser.py``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterator

try:  # optional at runtime; requirements list it as a dependency
    import esprima  # type: ignore[import-untyped]
except Exception:  # noqa: BLE001
    esprima = None  # type: ignore[assignment]


@dataclass(frozen=True)
class AstString:
    value: str
    line: int
    column: int
    context: str = ""
    dynamic: bool = False
    ast: bool = True


def _loc(node: Any) -> tuple[int, int]:
    loc = getattr(node, "loc", None)
    if loc is None:
        return 1, 0
    start = getattr(loc, "start", None)
    if start is None:
        return 1, 0
    return int(getattr(start, "line", 1)), int(getattr(start, "column", 0))


def _node_type(node: Any) -> str:
    return str(getattr(node, "type", "") or "")


def _children(node: Any) -> Iterator[Any]:
    if isinstance(node, list):
        yield from node
        return
    for attr in (
        "body", "expression", "callee", "arguments", "object", "property",
        "value", "key", "elements", "declarations", "init", "argument",
        "test", "consequent", "alternate", "left", "right", "operator",
        "name", "params", "returnType", "template", "quasi", "quasis",
        "expressions", "handler", "finalizer",
    ):
        child = getattr(node, attr, None)
        if child is None:
            continue
        if isinstance(child, list):
            yield from child
        elif hasattr(child, "type"):
            yield child
    # Generic fallback: any attribute that looks like a node or a list of nodes.
    for attr, child in vars(node).items():
        if attr == "loc" or attr == "range":
            continue
        if isinstance(child, list):
            for item in child:
                if hasattr(item, "type"):
                    yield item
        elif hasattr(child, "type") and child is not node:
            yield child


def _walk(root: Any) -> Iterator[Any]:
    seen: set[int] = set()
    stack = [root]
    while stack:
        node = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        yield node
        stack.extend(_children(node))


def _template_text(node: Any) -> tuple[str, bool]:
    template = getattr(node, "template", None) or node
    quasis = getattr(template, "quasis", []) or []
    parts: list[str] = []
    for quasi in quasis:
        value = getattr(quasi, "value", None)
        cooked = getattr(value, "cooked", "") if value is not None else ""
        parts.append(str(cooked or ""))
    expressions = getattr(template, "expressions", []) or []
    return "".join(parts), bool(expressions)


def _call_context(node: Any) -> str:
    callee = getattr(node, "callee", None)
    if callee is None:
        return ""
    name = getattr(callee, "name", "") or ""
    if name:
        return str(name)
    obj = getattr(callee, "object", None)
    prop = getattr(callee, "property", None)
    obj_name = getattr(obj, "name", "") if obj is not None else ""
    prop_name = getattr(prop, "name", "") or (
        str(getattr(prop, "value", "") or "") if prop is not None else ""
    )
    return f"{obj_name}.{prop_name}".strip(".")


def extract_ast_strings(source: str) -> list[AstString]:
    if esprima is None or not source:
        return []
    try:
        tree = esprima.parseScript(source, loc=True, tolerant=True)
    except Exception:  # noqa: BLE001 - unparsable code falls back to the lexer
        return []

    results: list[AstString] = []
    lines = source.splitlines()
    for node in _walk(tree):
        node_type = _node_type(node)
        if node_type == "Literal":
            value = getattr(node, "value", None)
            if isinstance(value, str):
                line, column = _loc(node)
                results.append(AstString(value=value, line=line, column=column))
        elif node_type == "TemplateLiteral":
            text, dynamic = _template_text(node)
            if text:
                line, column = _loc(node)
                results.append(
                    AstString(value=text, line=line, column=column, dynamic=dynamic)
                )
        elif node_type == "CallExpression":
            context = _call_context(node)
            if context:
                for arg in getattr(node, "arguments", []) or []:
                    if _node_type(arg) == "Literal":
                        value = getattr(arg, "value", None)
                        if isinstance(value, str):
                            line, column = _loc(arg)
                            results.append(
                                AstString(
                                    value=value, line=line, column=column, context=context
                                )
                            )
    return results


def snippet_at(source: str, line: int, *, radius: int = 80) -> str:
    rows = source.splitlines()
    if 1 <= line <= len(rows):
        return rows[line - 1].strip()[:radius]
    return ""
