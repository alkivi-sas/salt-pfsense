"""The Salt extensions run on the firewall's Python: 3.7 on pfSense 2.4.5, 3.8 on 2.5 and 2.6.

Annotations written `X | None` or `dict[str, Any]` raise a TypeError at import on those versions unless the
file starts with `from __future__ import annotations`; the Salt loader then drops the module without error.
Expressions evaluated at runtime (type aliases, casts) cannot use them at all.
"""

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SOURCES = sorted(p for d in ("_utils", "_modules", "_states", "_grains") for p in (ROOT / d).glob("*.py"))
BUILTIN_GENERICS = {"dict", "list", "tuple", "set", "frozenset", "type"}


def _has_future_annotations(tree: ast.Module) -> bool:
    return any(
        isinstance(node, ast.ImportFrom)
        and node.module == "__future__"
        and any(alias.name == "annotations" for alias in node.names)
        for node in tree.body
    )


def _annotations(tree: ast.Module) -> list[ast.expr]:
    found: list[ast.expr] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = node.args
            every = args.posonlyargs + args.args + args.kwonlyargs + [a for a in (args.vararg, args.kwarg) if a]
            found.extend(a.annotation for a in every if a.annotation)
            if node.returns:
                found.append(node.returns)
        elif isinstance(node, ast.AnnAssign):
            found.append(node.annotation)
    return found


def _new_syntax(expr: ast.expr) -> list[ast.expr]:
    return [
        node
        for node in ast.walk(expr)
        if (isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr))
        or (isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id in BUILTIN_GENERICS)
    ]


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: str(p.relative_to(ROOT)))
def test_annotations_import_on_python37(path: Path) -> None:
    tree = ast.parse(path.read_text(), str(path))
    if _has_future_annotations(tree):
        return
    lines = sorted({node.lineno for expr in _annotations(tree) for node in _new_syntax(expr)})
    assert (
        not lines
    ), "X | Y or dict[...] in annotations without `from __future__ import annotations`: lines {0}".format(lines)


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: str(p.relative_to(ROOT)))
def test_no_builtin_generics_at_runtime(path: Path) -> None:
    tree = ast.parse(path.read_text(), str(path))
    in_annotations = {id(node) for expr in _annotations(tree) for node in ast.walk(expr)}
    lines = sorted(
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Subscript)
        and isinstance(node.value, ast.Name)
        and node.value.id in BUILTIN_GENERICS
        and id(node) not in in_annotations
    )
    assert not lines, "dict[...] / list[...] evaluated at runtime, use typing.Dict / List: lines {0}".format(lines)
