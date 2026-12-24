"""pfSense CE 2.4.4 runs Salt on Python 2.7 and stays on FauxAPI (out of the pfrest scope).

The pfrest _utils are Python 3 only: importing one raises a SyntaxError there, and the Salt loader then drops the
whole pfsense_* module. Every module of the FauxAPI path must parse on Python 2 and import the Python 3 only
_utils inside a `try/except SyntaxError` that falls back on pfrest_disabled.
"""

import ast
import importlib.abc
import importlib.machinery
import sys
from pathlib import Path
from typing import Any, Callable, Sequence

import pytest

from conftest import FakeFauxapi, Loader

ROOT = Path(__file__).resolve().parent.parent
# pfrest only, or features missing from pfSense 2.4.4 (WireGuard, routed IPsec)
PY3_ONLY = {"pfsense_apply", "pfsense_restapi", "pfsense_ipsec", "pfsense_wireguard"}
SOURCES = sorted(
    p for d in ("_modules", "_states", "_grains") for p in (ROOT / d).glob("*.py") if p.stem not in PY3_ONLY
) + [ROOT / "_utils" / "pfsense.py", ROOT / "_utils" / "pfrest_disabled.py"]


def _future_annotations(tree: ast.Module) -> bool:
    return any(
        isinstance(node, ast.ImportFrom)
        and node.module == "__future__"
        and any(alias.name == "annotations" for alias in node.names)
        for node in tree.body
    )


PY3_UTILS = {p.stem for p in (ROOT / "_utils").glob("*.py") if _future_annotations(ast.parse(p.read_text(), str(p)))}


def _py3_syntax(tree: ast.Module) -> list[int]:
    lines: list[int] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            args = node.args
            every = args.posonlyargs + args.args + args.kwonlyargs + [a for a in (args.vararg, args.kwarg) if a]
            if args.kwonlyargs or args.posonlyargs or any(a.annotation for a in every):
                lines.append(node.lineno)
            if not isinstance(node, ast.Lambda) and node.returns:
                lines.append(node.lineno)
        if isinstance(
            node, (ast.AnnAssign, ast.JoinedStr, ast.Nonlocal, ast.YieldFrom, ast.AsyncFunctionDef, ast.Await)
        ):
            lines.append(node.lineno)
        elif isinstance(node, ast.Raise) and node.cause is not None:
            lines.append(node.lineno)
    if _future_annotations(tree):
        lines.append(1)
    return sorted(set(lines))


def _catches_syntax_error(handlers: Sequence[ast.ExceptHandler]) -> bool:
    for handler in handlers:
        types = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
        if any(isinstance(t, ast.Name) and t.id == "SyntaxError" for t in types):
            return True
    return False


def _unguarded_py3_imports(tree: ast.Module) -> list[str]:
    unguarded: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.Try) and _catches_syntax_error(node.handlers):
            continue
        for sub in ast.walk(node):
            if isinstance(sub, ast.Import):
                unguarded.extend(a.name for a in sub.names if a.name in PY3_UTILS)
            elif isinstance(sub, ast.ImportFrom) and sub.module in PY3_UTILS:
                unguarded.append(sub.module)
    return unguarded


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: str(p.relative_to(ROOT)))
def test_parses_on_python2(path: Path) -> None:
    lines = _py3_syntax(ast.parse(path.read_text(), str(path)))
    assert not lines, "Python 3 only syntax: lines {0}".format(lines)


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: str(p.relative_to(ROOT)))
def test_py3_utils_imported_under_syntax_error_guard(path: Path) -> None:
    unguarded = _unguarded_py3_imports(ast.parse(path.read_text(), str(path)))
    assert not unguarded, "import outside `try/except SyntaxError`: {0}".format(unguarded)


class _Python2Finder(importlib.abc.MetaPathFinder):
    """Imports of the Python 3 only _utils fail as they do on Python 2.7."""

    def find_spec(self, fullname: str, path: Any, target: Any = None) -> importlib.machinery.ModuleSpec | None:
        if fullname in PY3_UTILS:
            raise SyntaxError("invalid syntax ({0}.py, line 27)".format(fullname))
        return None


def test_certificate_loads_on_python2_and_stays_on_fauxapi(
    load_module: Loader, fake_fauxapi: Callable[..., FakeFauxapi], monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in PY3_UTILS:
        monkeypatch.delitem(sys.modules, name, raising=False)
    monkeypatch.setattr(sys, "meta_path", [_Python2Finder()] + sys.meta_path)
    # A pfrest pillar set by mistake on a 2.4.4 must not leave FauxAPI
    salt = {"config.get": lambda key, default=None: "pfrest" if key == "pfsense:api_backend" else default}
    module = load_module("_modules/pfsense_certificate.py", __salt__=salt)
    crl = {"refid": "crl1", "descr": "VPN CRL", "caref": "ca1", "lifetime": "9999", "serial": "1", "method": "internal"}
    client = fake_fauxapi({"crl": [crl]})
    monkeypatch.setattr(module, "_get_client", lambda: client)
    assert list(module.list_crl()) == ["crl1"]
    assert client.calls == [("config_get", None)]
