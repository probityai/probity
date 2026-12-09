"""The verifier holds no signing code: no module of the package, and no module of a runtime dependency that
names a private key, can make a signature or hold a private key.

The scan reads the syntax tree of every module and refuses, as ``line:what``:

- P1, imports. A standard-library import must fall under ``STDLIB_PREFIXES``. Every other import must bind an exact
  dotted name in ``BINDINGS`` (``import m`` binds ``m``, ``from m import n`` binds ``m.n``); there are no
  third-party prefixes, so a module of a dependency nobody read (a signer, an importer by string) is refused by
  not being listed. ``import a.b`` without ``as`` binds ``a`` with the table ``{b}``, and a read of ``a.b`` continues
  into the entry of ``a.b``. A star import is refused; a relative import is the package's own and is scanned.
- P2, module bindings. An entry of ``BINDINGS`` is a value (a class, function or exception) or a module with a
  fixed attribute table. Every module of a dependency, and every standard-library module that holds an import,
  process or code route (``sys``, ``os``, ``importlib.metadata``, ``importlib.resources``, ``asyncio``,
  ``sqlite3``), is a module entry. A name bound to one may be read only as ``name.attr`` with ``attr`` in its
  table, as ``getattr(name, "attr"[, default])`` with ``attr`` in its table, as the first argument of
  ``hasattr``, or as an operand of ``is``; an attribute read on the result of an admitted ``name.attr`` is free.
  Two entries import by string when given one (``importlib.resources.files``, ``uvicorn.run``), so they are only
  called, with the argument shapes ``CALL_GUARDS`` names.
- P3, re-exports and private names. An attribute read, a ``getattr`` literal, a match keyword or an imported name
  is refused when it is a name under which an admitted standard-library module holds a route module
  (``tempfile._os``, ``enum.bltns``, ``ast.sys``): the set is computed from the live interpreter, through every
  module those modules hold. A private name (one leading underscore) is refused in the same positions, except on
  ``self`` or ``cls`` where the module defines it, and on a module of the package itself; a private helper of the
  standard library can import, spawn or run code (``Enum._convert_`` reads any loaded module's globals,
  ``dataclasses._create_fn`` runs source text).
- P4, the belt. A name in ``PRIVATE_KEY_NAMES`` or matching ``PRIVATE_KEY_PATTERN`` (a private-key class, a
  private-key loader, generator or serialiser, cryptography's Rust and OpenSSL bindings, a name that evaluates
  strings) read anywhere; an attribute in ``REFUSED_ATTRIBUTES`` (``.sign`` whether called, bound or passed, and the
  routes to code by name) or matching ``PROCESS_ATTRIBUTE``; a double-underscore attribute outside
  ``ALLOWED_DUNDERS``; a builtin in ``REFUSED_BUILTINS``; ``getattr`` with a computed name; a match-class keyword
  pattern that names any of these.
- P5, tightness. ``test_every_table_entry_is_read`` fails when an entry of ``BINDINGS``, or an attribute of a module
  table, is read by no module of the package or of agent-evidence-vocabulary: the allowlist is what the code uses.

Verifying a signature, loading a public key and computing a MAC to compare are not signing code. A name in a string
or a comment does not count, except as ``getattr``'s literal attribute name. The scan is a guard against a change that
adds signing code, not a proof against an author who hides it. Its residuals, which no syntax tree can follow: a
signature computed in pure Python arithmetic, a run-time route through a value an admitted call returned, and a private
name a class of the package defines, read on ``self`` in a method called with another object in place of ``self``.
"""

from __future__ import annotations

import ast
import hashlib
import importlib
import importlib.metadata
import importlib.util
import pkgutil
import re
import tomllib
import types
from collections.abc import Callable
from pathlib import Path

import pytest
from agent_evidence_verify import execution_evidence
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PACKAGE = Path(__file__).resolve().parents[1]
SOURCE = PACKAGE / "src" / "agent_evidence_verify"

PRIVATE_KEY_NAMES = frozenset(
    {
        "SigningKey",
        "load_pkcs12",
        "load_key_and_certificates",
        "generate_key",
        "from_seed_bytes",
        "attrgetter",
        "methodcaller",
        "import_module",
        "get_type_hints",
        "ForwardRef",
        "entry_points",
        "EntryPoint",
        "EntryPoints",
        "CDLL",
        "PyDLL",
        "cdll",
        "pydll",
        "dlopen",
        "UnsafeLoader",
        "FullLoader",
        "Loader",
        "CLoader",
        "CFullLoader",
        "CUnsafeLoader",
        "unsafe_load",
        "unsafe_load_all",
        "full_load",
        "full_load_all",
        "UnsafeConstructor",
        "FullConstructor",
        "Constructor",
        "add_constructor",
        "add_multi_constructor",
        "evaluate_forward_ref",
        "_eval_type",
        "get_annotations",
        # ``register`` on these evaluates a string annotation (``typing.get_type_hints``).
        "singledispatch",
        "singledispatchmethod",
    }
)
#: Every algorithm's private-key class and numbers (``MLDSA65PrivateKey``), every ``load_*_private_key``,
#: ``generate_private_key``, ``derive_private_key``, ``from_private_bytes``, ``private_bytes``, ``PrivateFormat``, and
#: cryptography's Rust and OpenSSL bindings (``rust_openssl.ed25519.generate_key``), by any module attribute name.
PRIVATE_KEY_PATTERN = re.compile(
    r"PrivateKey|PrivateNumbers|PrivateFormat|private_key|private_bytes|private_numbers"
    r"|(?i:(?:^|_)rust(?:_|$)|openssl)"
)
REFUSED_ATTRIBUTES = frozenset(
    {
        "sign",
        "pkcs12",
        "modules",
        "builtins",
        "_getframe",
        "f_globals",
        "f_locals",
        "f_builtins",
        "f_back",
        "gi_frame",
        "cr_frame",
        "ag_frame",
        "tb_frame",
        "load_extension",
        "enable_load_extension",
        "reload",
    }
)
PROCESS_ATTRIBUTE = re.compile(
    r"system|popen|startfile|fork|forkpty|exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?"
    r"|(create_)?subprocess(_exec|_shell)?"
)
ALLOWED_DUNDERS = frozenset({"__init__", "__name__", "__class__", "__getitem__"})
REFUSED_BUILTINS = frozenset(
    {
        "__import__",
        "eval",
        "exec",
        "compile",
        "globals",
        "locals",
        "vars",
        "breakpoint",
        "__builtins__",
        "__loader__",
        "__spec__",
        "__dict__",
    }
)
#: Standard-library imports, as the dotted name each binds (``from m import n`` is ``m.n``): a prefix admits itself
#: and everything under it. None holds an import, process or code route the scan cannot see; the ones that do are
#: module entries of ``BINDINGS``.
STDLIB_PREFIXES = frozenset(
    {
        "__future__",
        "argparse",
        "ast",
        "base64",
        "binascii",
        "codecs",
        "collections",
        "contextlib",
        "contextvars",
        "copy",
        "dataclasses",
        "datetime",
        "decimal",
        "enum",
        "fractions",
        "functools",
        "hashlib",
        "hmac",
        "html",
        "io",
        "ipaddress",
        "itertools",
        "json",
        "math",
        "pathlib",
        "posixpath",
        "re",
        "shlex",
        "stat",
        "tempfile",
        "typing",
        "unicodedata",
        "urllib",
        "uuid",
        "zipfile",
        # status_list.py inflates a Token Status List with zlib.decompressobj: a codec, with no import, process or
        # code route (zipfile above already reaches the same library).
        "zlib",
    }
)
#: A value entry of ``BINDINGS``: a class, function or exception, used freely.
VALUE = None


def MODULE(*attrs: str) -> frozenset[str]:
    """A module entry of ``BINDINGS``: the module may be read only through these attributes."""
    return frozenset(attrs)


_EC = "cryptography.hazmat.primitives.asymmetric"
#: Every import outside the standard-library prefixes, by the exact dotted name it binds. Adding one means reading it
#: first: a value for signing code, a module for every attribute its table admits.
BINDINGS: dict[str, frozenset[str] | None] = {
    # cryptography: public-key and verify APIs only.
    "cryptography.exceptions.InvalidSignature": VALUE,
    "cryptography.exceptions.UnsupportedAlgorithm": VALUE,
    f"{_EC}.ec": MODULE(
        "ECDSA",
        "EllipticCurvePublicKey",
        "EllipticCurvePublicNumbers",
        "SECP256R1",
        "SECP384R1",
    ),
    f"{_EC}.ed25519": MODULE("Ed25519PublicKey"),
    f"{_EC}.ed25519.Ed25519PublicKey": VALUE,
    f"{_EC}.ed448": MODULE("Ed448PublicKey"),
    f"{_EC}.mldsa": MODULE("MLDSA65PublicKey"),
    f"{_EC}.padding": MODULE("PKCS1v15"),
    f"{_EC}.rsa": MODULE("RSAPublicKey", "RSAPublicNumbers"),
    f"{_EC}.utils.decode_dss_signature": VALUE,
    f"{_EC}.utils.encode_dss_signature": VALUE,
    "cryptography.hazmat.primitives.hashes": MODULE("SHA256", "SHA384", "SHA512"),
    "cryptography.hazmat.primitives.serialization": MODULE(
        "Encoding", "PublicFormat", "load_pem_public_key"
    ),
    "cryptography.hazmat.primitives.serialization.Encoding": VALUE,
    "cryptography.hazmat.primitives.serialization.PublicFormat": VALUE,
    "cryptography.hazmat.primitives.serialization.load_pem_public_key": VALUE,
    "cryptography.x509": MODULE("load_der_x509_certificate"),
    # pyyaml: the safe loaders only.
    "yaml": MODULE("SafeLoader", "CSafeLoader", "load"),
    # Standard-library modules that hold an import, process or code route.
    "asyncio": MODULE("Lock", "Semaphore", "run", "to_thread"),
    "importlib.metadata": MODULE("PackageNotFoundError", "version"),
    "importlib.metadata.Distribution": VALUE,
    "importlib.metadata.distributions": VALUE,
    "importlib.metadata.version": VALUE,
    "importlib.resources": MODULE("files"),
    "importlib.resources.files": VALUE,
    "os": MODULE(
        "O_CLOEXEC",
        "O_DIRECTORY",
        "O_NOFOLLOW",
        "O_NONBLOCK",
        "O_RDONLY",
        "close",
        "fstat",
        "link",
        "name",
        "open",
        "path",
        "read",
        "stat",
        "stat_result",
        "supports_dir_fd",
        "supports_follow_symlinks",
    ),
    "sqlite3": MODULE("Connection", "DatabaseError", "connect"),
    "sys": MODULE("argv", "stderr", "stdin", "stdout"),
    # The optional a2a extra (a2a-sdk, starlette, uvicorn, httpx, protobuf).
    "a2a.client.A2ACardResolver": VALUE,
    "a2a.client.ClientConfig": VALUE,
    "a2a.client.ClientFactory": VALUE,
    "a2a.server.agent_execution.AgentExecutor": VALUE,
    "a2a.server.agent_execution.RequestContext": VALUE,
    "a2a.server.events.EventQueue": VALUE,
    "a2a.server.request_handlers.DefaultRequestHandler": VALUE,
    "a2a.server.routes.create_agent_card_routes": VALUE,
    "a2a.server.routes.create_jsonrpc_routes": VALUE,
    "a2a.server.tasks.InMemoryTaskStore": VALUE,
    "a2a.server.tasks.TaskUpdater": VALUE,
    "a2a.types.AgentCapabilities": VALUE,
    "a2a.types.AgentCard": VALUE,
    "a2a.types.AgentInterface": VALUE,
    "a2a.types.AgentSkill": VALUE,
    "a2a.types.GetTaskRequest": VALUE,
    "a2a.types.Message": VALUE,
    "a2a.types.Part": VALUE,
    "a2a.types.Role": VALUE,
    "a2a.types.SendMessageConfiguration": VALUE,
    "a2a.types.SendMessageRequest": VALUE,
    "a2a.types.Task": VALUE,
    "a2a.types.TaskState": VALUE,
    "a2a.types.TaskStatus": VALUE,
    "a2a.utils.errors.A2AError": VALUE,
    "a2a.utils.errors.InvalidParamsError": VALUE,
    "a2a.utils.errors.UnsupportedOperationError": VALUE,
    "google.protobuf.json_format.MessageToDict": VALUE,
    "httpx": MODULE("AsyncClient", "HTTPError", "InvalidURL"),
    "starlette.applications.Starlette": VALUE,
    "starlette.responses.JSONResponse": VALUE,
    "starlette.responses.PlainTextResponse": VALUE,
    "starlette.routing.Route": VALUE,
    "uvicorn": MODULE("run"),
    # The witness verifier (requirements-witness.txt): its scope reader and two exceptions, never its checkpoint
    # module, which signs.
    "probity_observer.witness.checkpoint.EquivocationError": VALUE,
    "probity_observer.witness.checkpoint.WitnessError": VALUE,
    "probity_observer.witness.scope": MODULE("KeyPin", "verify_witnessed_record"),
    # The probityai command line registers this one.
    "probityai.cli.register_leaf": VALUE,
}
SIGNING_PACKAGES = frozenset(
    {
        "nacl",
        "ecdsa",
        "jwt",
        "jose",
        "jwcrypto",
        "authlib",
        "probity_records",
        "sigstore",
        "securesystemslib",
    }
)
#: The packages the scan reads, as ``importlib.resources.files`` may name them.
SCANNED_PACKAGES = ("agent_evidence_verify", "agent_evidence_vocabulary")
#: Modules that import, spawn or run code, or reach any object by name. P3 refuses every name under which an admitted
#: standard-library module (or a module it holds, transitively) holds one of these or a submodule of one.
ROUTE_MODULES = (
    "sys",
    "os",
    "posix",
    "nt",
    "builtins",
    "importlib",
    "_imp",
    "_frozen_importlib",
    "_frozen_importlib_external",
    "subprocess",
    "_posixsubprocess",
    "asyncio.subprocess",
    "inspect",
    "operator",
    "_operator",
    "types",
    "copyreg",
    "pickle",
    "_pickle",
    "marshal",
    "ctypes",
    "_ctypes",
    "runpy",
    "zipimport",
    "pkgutil",
    "code",
    "codeop",
    "gc",
    "site",
    "multiprocessing",
    "concurrent.futures.process",
    "pty",
    "string",
    "pydoc",
    "timeit",
    "profile",
    "cProfile",
    "trace",
    "doctest",
    "pdb",
    "bdb",
    "unittest",
    "logging.config",
    "shelve",
    "tkinter",
    "_tkinter",
    "webbrowser",
    "rlcompleter",
)


def _is_route(module: types.ModuleType) -> bool:
    return any(
        module.__name__ == r or module.__name__.startswith(r + ".")
        for r in ROUTE_MODULES
    )


def _reexported_route_names() -> frozenset[str]:
    """Every attribute name under which an admitted standard-library module, or a module it holds, holds a route
    module, read from the live interpreter."""
    roots: list[types.ModuleType] = []
    for name in sorted(STDLIB_PREFIXES):
        module = importlib.import_module(name)
        roots.append(module)
        for info in pkgutil.walk_packages(getattr(module, "__path__", []), name + "."):
            if not info.name.endswith("__main__"):
                roots.append(importlib.import_module(info.name))
    names: set[str] = set()
    seen: set[int] = set()
    while roots:
        module = roots.pop()
        if id(module) in seen:
            continue
        seen.add(id(module))
        for attr, value in list(vars(module).items()):
            if isinstance(value, types.ModuleType):
                if _is_route(value):
                    names.add(attr)
                else:
                    roots.append(value)
    return frozenset(names)


REEXPORTED_ROUTES = _reexported_route_names()


def _private(name: str) -> bool:
    return name.startswith("_") and not (name.startswith("__") and name.endswith("__"))


def _stdlib(dotted: str) -> bool:
    return any(dotted == p or dotted.startswith(p + ".") for p in STDLIB_PREFIXES)


def _binding(dotted: str) -> tuple[str, frozenset[str] | None] | None:
    """The ``BINDINGS`` entry an import of ``dotted`` binds, as (name, table); None when no entry admits it."""
    if dotted in BINDINGS:
        return dotted, BINDINGS[dotted]
    return None


def _refused_name(name: str) -> bool:
    return name in PRIVATE_KEY_NAMES or bool(PRIVATE_KEY_PATTERN.search(name))


def _refused_attribute(name: str) -> bool:
    return (
        _refused_name(name)
        or name in REFUSED_ATTRIBUTES
        or bool(PROCESS_ATTRIBUTE.fullmatch(name))
        or (
            name.startswith("__")
            and name.endswith("__")
            and name not in ALLOWED_DUNDERS
        )
    )


def _refused_segment(name: str) -> bool:
    """A part of an imported dotted name: a private-key or refused name (``pkcs12``, ``_rust``), not a dunder rule."""
    return (
        _refused_name(name)
        or name in REFUSED_ATTRIBUTES
        or bool(PROCESS_ATTRIBUTE.fullmatch(name))
    )


_BoundIn = Callable[[ast.Call, str], list[ast.AST]]
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef, ast.Module)


def _files_argument(node: ast.expr, bound_anywhere: Callable[[str], bool]) -> bool:
    """``importlib.resources.files`` imports its anchor by name: only a scanned package, named literally or as the
    calling module's own ``__package__`` or ``__name__``, which the module never rebinds."""
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        return all(_files_argument(v, bound_anywhere) for v in node.values)
    if isinstance(node, ast.Name):
        return node.id in ("__package__", "__name__") and not bound_anywhere(node.id)
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and any(
            node.value == p or node.value.startswith(p + ".") for p in SCANNED_PACKAGES
        )
    )


def _files_call(
    call: ast.Call, bound_in_scope: _BoundIn, bound_anywhere: Callable[[str], bool]
) -> bool:
    return (
        len(call.args) == 1
        and not call.keywords
        and _files_argument(call.args[0], bound_anywhere)
    )


UVICORN_RUN_KEYWORDS = frozenset({"host", "port", "access_log", "limit_concurrency"})


def _uvicorn_run_call(
    call: ast.Call, bound_in_scope: _BoundIn, bound_anywhere: Callable[[str], bool]
) -> bool:
    """``uvicorn.run`` imports by string an app, loop, protocol or logging configuration given as text: one
    positional app, a name its scope binds only to the results of calls, and the four keywords that take no import."""
    if len(call.args) != 1 or not isinstance(call.args[0], ast.Name):
        return False
    values = bound_in_scope(call, call.args[0].id)
    return (
        bool(values)
        and all(isinstance(v, ast.Call) for v in values)
        and all(k.arg in UVICORN_RUN_KEYWORDS for k in call.keywords)
    )


#: Entries that import by string when given one: each is only called, and only in the shape its check admits.
CALL_GUARDS = {
    "importlib.resources.files": _files_call,
    "uvicorn.run": _uvicorn_run_call,
}


def _tree_parents(tree: ast.AST) -> dict[int, ast.AST]:
    parents: dict[int, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[id(child)] = node
    return parents


def _scan(path: Path) -> tuple[list[str], set[str]]:
    """The hits in one module, as ``line:what``, and the ``BINDINGS`` entries and ``entry.attr`` table reads it uses."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: list[str] = []
    used: set[str] = set()
    parents = _tree_parents(tree)

    # What each name is bound to in each scope, for the call guards: the value of a plain assignment, else the
    # binding node itself (a parameter, a loop or ``with`` target, an import, a definition).
    def scope_of(node: ast.AST) -> int:
        scope = parents.get(id(node))
        while scope is not None and not isinstance(scope, _SCOPES):
            scope = parents.get(id(scope))
        return id(scope) if scope is not None else id(tree)

    stores: dict[tuple[int, str], list[ast.AST]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            parent = parents.get(id(node))
            if isinstance(parent, ast.Assign) and any(
                t is node for t in parent.targets
            ):
                value: ast.AST = parent.value
            elif (
                isinstance(parent, (ast.AnnAssign, ast.NamedExpr))
                and parent.target is node
                and parent.value
            ):
                value = parent.value
            else:
                value = node
            stores.setdefault((scope_of(node), node.id), []).append(value)
        elif isinstance(node, ast.arg):  # a parameter belongs to its function's scope
            function = parents.get(id(parents.get(id(node))))
            stores.setdefault((id(function), node.arg), []).append(node)
        elif isinstance(node, ast.alias):
            local = (node.asname or node.name).split(".")[0]
            stores.setdefault((scope_of(node), local), []).append(node)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            stores.setdefault((scope_of(node), node.name), []).append(node)

    def bound_in_scope(call: ast.Call, name: str) -> list[ast.AST]:
        """What ``name`` is bound to in the scope of ``call``; a name bound anywhere else is not followed."""
        return stores.get((scope_of(call), name), [])

    def bound_anywhere(name: str) -> bool:
        return any(key[1] == name for key in stores)

    # The names each class defines: in its body, or stored on ``self`` or ``cls`` inside it.
    class_names: dict[int, set[str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            names = class_names.setdefault(id(node), set())
            for item in node.body:
                if isinstance(
                    item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                ):
                    names.add(item.name)
                elif isinstance(item, (ast.Assign, ast.AnnAssign)):
                    targets = (
                        item.targets if isinstance(item, ast.Assign) else [item.target]
                    )
                    names |= {t.id for t in targets if isinstance(t, ast.Name)}
            for inner in ast.walk(node):
                if (
                    isinstance(inner, ast.Attribute)
                    and isinstance(inner.ctx, ast.Store)
                    and isinstance(inner.value, ast.Name)
                    and inner.value.id in ("self", "cls")
                ):
                    names.add(inner.attr)

    def own_attribute(node: ast.Attribute) -> bool:
        """``self.x`` or ``cls.x`` in a method of a class that defines ``x``, where ``self`` or ``cls`` is the method's
        first parameter, the method is not static and never rebinds it: the class's own, not a stdlib helper."""
        if not (isinstance(node.value, ast.Name) and node.value.id in ("self", "cls")):
            return False
        function = parents.get(id(node))
        while function is not None and not isinstance(
            function, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
        ):
            function = parents.get(id(function))
        owner = parents.get(id(function)) if function is not None else None
        if not isinstance(
            function, (ast.FunctionDef, ast.AsyncFunctionDef)
        ) or not isinstance(owner, ast.ClassDef):
            return False
        params = function.args.posonlyargs + function.args.args
        return (
            bool(params)
            and params[0].arg == node.value.id
            and not any(
                isinstance(d, ast.Name) and d.id == "staticmethod"
                for d in function.decorator_list
            )
            and not any(
                isinstance(n, ast.Name)
                and n.id == node.value.id
                and not isinstance(n.ctx, ast.Load)
                for n in ast.walk(function)
            )
            and node.attr in class_names[id(owner)]
        )

    # P1: every import, and the local name each binds, as (kind, name): ("free", "") for the standard library,
    # ("own", "") for the package, ("value", entry), ("entry", entry) for a module entry, ("parent", dotted) for the
    # top name of ``import a.b``.
    bound: dict[str, set[tuple[str, str]]] = {}
    children: dict[
        str, set[str]
    ] = {}  # implicit parent -> next segments, from ``import a.b`` without ``as``

    def binding_of(dotted: str) -> tuple[str, str]:
        entry = _binding(dotted)
        if entry is None:
            return ("free", "")
        return ("value" if entry[1] is None else "entry", entry[0])

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                parts = a.name.split(".")
                entry = _binding(a.name)
                if (
                    parts[0] in SIGNING_PACKAGES
                    or any(_refused_segment(x) or _private(x) for x in parts)
                    or (a.asname is not None and _refused_segment(a.asname))
                    or (entry is None and not _stdlib(a.name))
                ):
                    found.append(f"{node.lineno}:import {a.name}")
                    continue
                if entry is not None:
                    used.add(entry[0])
                if a.asname is not None or len(parts) == 1:
                    bound.setdefault(a.asname or a.name, set()).add(binding_of(a.name))
                elif _stdlib(parts[0]):
                    bound.setdefault(parts[0], set()).add(("free", ""))
                else:
                    bound.setdefault(parts[0], set()).add(("parent", parts[0]))
                    for i in range(1, len(parts)):
                        children.setdefault(".".join(parts[:i]), set()).add(parts[i])
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                local = a.asname or a.name
                if node.level:
                    # The package's own modules, read by the same scan; a star import still hides the names bound.
                    if (
                        a.name == "*"
                        or _refused_segment(a.name)
                        or (a.asname and _refused_segment(a.asname))
                    ):
                        found.append(
                            f"{node.lineno}:from {'.' * node.level}{node.module or ''} import {a.name}"
                        )
                    else:
                        bound.setdefault(local, set()).add(("own", ""))
                    continue
                dotted = f"{node.module}.{a.name}"
                parts = dotted.split(".")
                if (
                    a.name == "*"
                    or parts[0] in SIGNING_PACKAGES
                    or any(_refused_segment(x) or _private(x) for x in parts)
                    or a.name in REEXPORTED_ROUTES
                    or (a.asname is not None and _refused_segment(a.asname))
                    or (_binding(dotted) is None and not _stdlib(dotted))
                ):
                    found.append(f"{node.lineno}:from {node.module} import {a.name}")
                    continue
                binding = binding_of(dotted)
                if binding[0] != "free":
                    used.add(binding[1])
                bound.setdefault(local, set()).add(binding)

    for local, bindings in sorted(bound.items()):
        if len(bindings) > 1 and any(
            kind in ("value", "entry", "parent") for kind, _ in bindings
        ):
            found.append(f"1:{local} bound by two different imports")

    def table_of(key: str, kind: str) -> frozenset[str]:
        if kind == "parent":
            return frozenset(children.get(key, ()))
        table = BINDINGS[key]
        assert table is not None
        return table

    # The Attribute nodes a table admitted, which P3 does not judge again, and the node -> the BINDINGS entry or
    # ``entry.attr`` it reads, for the call guards.
    admitted_steps: set[int] = set()
    resolved: dict[int, str] = {}

    def bare_read(node: ast.expr, key: str, kind: str) -> None:
        """A module read other than as ``.attr``: only getattr with a literal in its table, hasattr and ``is``."""
        parent = parents.get(id(node))
        if (
            isinstance(parent, ast.Call)
            and isinstance(parent.func, ast.Name)
            and parent.args
            and parent.args[0] is node
        ):
            if parent.func.id == "hasattr":
                return
            literal = parent.args[1] if len(parent.args) >= 2 else None
            if (
                parent.func.id == "getattr"
                and kind == "entry"
                and isinstance(literal, ast.Constant)
                and isinstance(literal.value, str)
            ):
                if (
                    literal.value in table_of(key, kind)
                    and f"{key}.{literal.value}" not in CALL_GUARDS
                ):
                    used.add(f"{key}.{literal.value}")
                else:
                    found.append(
                        f"{node.lineno}:getattr({key}, {literal.value!r}) outside its table"
                    )
                return
        if isinstance(parent, ast.Compare) and all(
            isinstance(op, (ast.Is, ast.IsNot)) for op in parent.ops
        ):
            return
        found.append(f"{node.lineno}:{key} read other than through its table")

    # P2: every read of a name bound to a module entry or an implicit parent.
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)):
            continue
        bindings = bound.get(node.id, set())
        if len(bindings) != 1:
            continue  # unbound here, or bound twice (refused above)
        ((kind, key),) = bindings
        if kind == "value":
            resolved[id(node)] = key
        if kind not in ("entry", "parent"):
            continue
        current: ast.expr = node
        while True:
            parent = parents.get(id(current))
            if not (isinstance(parent, ast.Attribute) and parent.value is current):
                bare_read(current, key, kind)
                break
            if kind == "entry" and parent.attr not in table_of(key, kind):
                found.append(f"{parent.lineno}:{key}.{parent.attr} outside its table")
                break
            if kind == "parent" and parent.attr not in table_of(key, kind):
                found.append(
                    f"{parent.lineno}:{key}.{parent.attr} outside its dotted import"
                )
                break
            admitted_steps.add(id(parent))
            if kind == "entry":
                used.add(f"{key}.{parent.attr}")
                resolved[id(parent)] = f"{key}.{parent.attr}"
                break
            key = f"{key}.{parent.attr}"
            current = parent
            if key not in children:
                kind, key = binding_of(key)
                if kind != "entry":
                    break

    # P2: the call guards, and P3 and P4 over every node.
    literal_getattr: set[int] = (
        set()
    )  # the Name nodes of getattr calls with a literal attribute name
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "getattr"
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
        ):
            name = node.args[1].value
            if _refused_attribute(name) or name in REEXPORTED_ROUTES or _private(name):
                found.append(f"{node.lineno}:getattr {name!r}")
            literal_getattr.add(id(node.func))
    for node in ast.walk(tree):
        guard = CALL_GUARDS.get(resolved.get(id(node), ""))
        if guard is not None:
            parent = parents.get(id(node))
            if not (
                isinstance(parent, ast.Call)
                and parent.func is node
                and guard(parent, bound_in_scope, bound_anywhere)
            ):
                found.append(
                    f"{node.lineno}:{resolved[id(node)]} outside its call shape"
                )
        if isinstance(node, ast.Name):
            if node.id == "getattr" and id(node) not in literal_getattr:
                found.append(f"{node.lineno}:getattr with a computed name")
            elif _refused_name(node.id) or node.id in REFUSED_BUILTINS:
                found.append(f"{node.lineno}:{node.id}")
        elif isinstance(node, ast.Attribute):
            if _refused_attribute(node.attr):
                found.append(f"{node.lineno}:.{node.attr}")
            elif own_attribute(node):
                pass
            elif node.attr in REEXPORTED_ROUTES and id(node) not in admitted_steps:
                found.append(f"{node.lineno}:.{node.attr} re-exports a route module")
            elif _private(node.attr) and not (
                isinstance(node.value, ast.Name)
                and bound.get(node.value.id) == {("own", "")}
            ):
                found.append(f"{node.lineno}:.{node.attr} private")
        elif isinstance(
            node, ast.MatchClass
        ):  # ``case object(sign=s)`` binds ``s`` to the attribute ``sign``
            found += [
                f"{node.lineno}:case ({a}=)"
                for a in node.kwd_attrs
                if _refused_attribute(a) or a in REEXPORTED_ROUTES or _private(a)
            ]
    return found, used


def signing_code(path: Path) -> list[str]:
    """Every use of signing code, or of a route to it the scan cannot follow, in one module, as ``line:what``."""
    return _scan(path)[0]


def _modules(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*.py") if "__pycache__" not in p.parts)


def _dependency_root(module: str) -> Path:
    spec = importlib.util.find_spec(module)
    assert spec is not None and spec.submodule_search_locations
    return Path(next(iter(spec.submodule_search_locations)))


#: Runtime dependencies whose own modules the same scan reads (cryptography is the primitive library: the
#: package may import its public-key and verify APIs, never its private-key names, which the scan above refuses).
SCANNED_DEPENDENCY_MODULES = ("agent_evidence_vocabulary",)
#: The runtime dependencies, by distribution name; adding one means reading it for signing code first.
RUNTIME_DEPENDENCIES = frozenset(
    {"cryptography", "agent-evidence-vocabulary", "pyyaml"}
)


def test_no_module_of_the_package_holds_signing_code() -> None:
    modules = _modules(SOURCE)
    assert len(modules) > 50  # the scan read the package, not an empty directory
    found = {
        str(p.relative_to(SOURCE)): hits for p in modules if (hits := signing_code(p))
    }
    assert found == {}


@pytest.mark.parametrize("module", SCANNED_DEPENDENCY_MODULES)
def test_no_module_of_a_scanned_dependency_holds_signing_code(module: str) -> None:
    root = _dependency_root(module)
    found = {
        str(p.relative_to(root)): hits
        for p in _modules(root)
        if (hits := signing_code(p))
    }
    assert found == {}


def test_every_table_entry_is_read() -> None:
    """P5: the allowlist is only what the code uses. Every ``BINDINGS`` entry is imported, and every attribute of a
    module table read, by a module of the package or of a scanned dependency."""
    paths = _modules(SOURCE) + [
        p for m in SCANNED_DEPENDENCY_MODULES for p in _modules(_dependency_root(m))
    ]
    used: set[str] = set()
    for p in paths:
        used |= _scan(p)[1]
    wanted = set(BINDINGS) | {
        f"{key}.{attr}"
        for key, table in BINDINGS.items()
        if table is not None
        for attr in table
    }
    assert sorted(wanted - used) == []
    assert set(CALL_GUARDS) <= wanted


def test_the_runtime_dependencies_are_the_read_ones() -> None:
    project = tomllib.loads((PACKAGE / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"
    ]
    names = {
        re.split(r"[<>=!~\[; ]", d, maxsplit=1)[0].lower()
        for d in project["dependencies"]
    }
    assert names == RUNTIME_DEPENDENCIES
    installed = importlib.metadata.requires("agent-evidence-verify") or []
    unconditional = {
        re.split(r"[<>=!~\[; ]", r, maxsplit=1)[0].lower()
        for r in installed
        if "extra ==" not in r
    }
    assert unconditional == RUNTIME_DEPENDENCIES


def test_the_reexport_set_holds_the_known_routes() -> None:
    """P3 is computed from the interpreter; these re-exports are in every supported release."""
    assert {
        "_os",
        "_sys",
        "bltns",
        "sys",
        "os",
        "copyreg",
        "operator",
    } <= REEXPORTED_ROUTES


#: Each form the scan must refuse. The first eight are its original cases; the rest are the forms a review found it
#: missed and their siblings, each with the shortest source that holds it.
FORMS = [
    (
        "private class import",
        "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n",
    ),
    (
        "private class by module alias",
        (
            "from cryptography.hazmat.primitives.asymmetric import ed25519 as e\n"
            "k = e.Ed25519PrivateKey\n"
        ),
    ),
    (
        "private loader",
        "import cryptography.hazmat.primitives.serialization as s\ns.load_pem_private_key(b'', None)\n",
    ),
    ("sign call", "key.sign(b'm')\n"),
    ("signing package", "import nacl.signing\n"),
    ("signing package from", "from jwt import encode\n"),
    ("records signer", "from probity_records.core import sign_envelope\n"),
    ("private serialiser", "x = obj.private_bytes(a, b, c)\n"),
    (
        "pkcs12 module then loader",
        (
            "from cryptography.hazmat.primitives.serialization import pkcs12\n"
            "k = pkcs12.load_pkcs12(blob, password).key\n"
        ),
    ),
    (
        "pkcs12 loader by module attribute",
        (
            "from cryptography.hazmat.primitives import serialization\n"
            "k = serialization.pkcs12.load_key_and_certificates(blob, None)\n"
        ),
    ),
    (
        "pkcs12 serialiser import",
        (
            "from cryptography.hazmat.primitives.serialization.pkcs12 import "
            "serialize_key_and_certificates\n"
        ),
    ),
    (
        "pkcs7 builder import",
        "from cryptography.hazmat.primitives.serialization import pkcs7\n",
    ),
    ("bound sign alias", "s = key.sign\nsig = s(message)\n"),
    ("partial sign", "import functools\nf = functools.partial(key.sign)\n"),
    ("sign through the class", "type(key).sign(key, m)\n"),
    ("getattr literal sign", "getattr(key, 'sign')(m)\n"),
    ("getattr escaped literal sign", "getattr(key, '\\x73ign')(m)\n"),
    ("getattr implicit concatenation", "getattr(key, 'si' 'gn')(m)\n"),
    ("getattr computed name", "getattr(key, 'si' + 'gn')(m)\n"),
    (
        "getattr private class by concatenation",
        (
            "from cryptography.hazmat.primitives.asymmetric import ed25519\n"
            "K = getattr(ed25519, 'Ed25519' + 'PrivateKey')\n"
        ),
    ),
    ("getattr bound to another name", "g = getattr\ng(key, 'sign')(m)\n"),
    (
        "getattr passed as a value",
        "import functools\nf = functools.partial(getattr, key)\n",
    ),
    ("dunder getattribute", "key.__getattribute__('sign')(m)\n"),
    ("instance dict", "key.__dict__\n"),
    ("subclass walk", "().__class__.__base__.__subclasses__()\n"),
    (
        "importlib import_module",
        "import importlib\nimportlib.import_module('nacl.signing')\n",
    ),
    (
        "import_module by from",
        "from importlib import import_module\nimport_module('jwt')\n",
    ),
    ("importlib util", "import importlib.util\n"),
    ("dunder import", "__import__('jwt')\n"),
    ("builtins module", "import builtins\nbuiltins.__import__('jwt')\n"),
    (
        "sys modules",
        "import sys\nm = sys.modules['cryptography.hazmat.primitives.asymmetric.ed25519']\n",
    ),
    ("frame globals", "import sys\ng = sys._getframe().f_globals\n"),
    ("entry point load", "from importlib.metadata import entry_points\n"),
    (
        "distribution entry points",
        "from importlib.metadata import distribution\ndistribution('x').entry_points\n",
    ),
    ("type hints evaluate strings", "from typing import get_type_hints\n"),
    ("operator attrgetter", "import operator\noperator.attrgetter('sign')(key)\n"),
    ("operator methodcaller import", "from operator import methodcaller\n"),
    ("eval", "eval('key.sign')(m)\n"),
    ("exec", "exec('from nacl.signing import SigningKey')\n"),
    ("builtin compile", "compile('x', 'm', 'exec')\n"),
    ("globals", "globals()['Ed25519' + 'PrivateKey']\n"),
    ("vars", "vars(ed25519)['Ed25519' + 'PrivateKey']\n"),
    (
        "rust binding generate_key",
        (
            "from cryptography.hazmat.bindings._rust import openssl as o\n"
            "k = o.ed25519.generate_key()\n"
        ),
    ),
    (
        "rust binding by module attribute",
        (
            "from cryptography.hazmat.primitives.asymmetric import ed25519\n"
            "k = ed25519.rust_openssl.ed25519.generate_key()\n"
        ),
    ),
    (
        "rust x509 binding by module attribute",
        "from cryptography import x509\nb = x509.rust_x509\n",
    ),
    ("hazmat backends", "from cryptography.hazmat.backends import default_backend\n"),
    ("bare cryptography", "import cryptography\n"),
    (
        "star import then loader",
        (
            "from cryptography.hazmat.primitives.serialization import *\n"
            "k = load_pem_private_key(b, None)\n"
        ),
    ),
    ("own star import", "from .jose import *\n"),
    (
        "ml-dsa private key",
        (
            "from cryptography.hazmat.primitives.asymmetric import mldsa\n"
            "k = mldsa.MLDSA65PrivateKey.generate()\n"
        ),
    ),
    (
        "ed448 private class by module import",
        (
            "import cryptography.hazmat.primitives.asymmetric.ed448 as e\n"
            "e.Ed448PrivateKey\n"
        ),
    ),
    (
        "ec generator",
        (
            "from cryptography.hazmat.primitives.asymmetric import ec\n"
            "k = ec.generate_private_key(ec.SECP256R1())\n"
        ),
    ),
    (
        "ec derive",
        "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.derive_private_key(1, c)\n",
    ),
    (
        "rsa private numbers",
        "from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.RSAPrivateNumbers\n",
    ),
    ("seed loader", "k = cls.from_seed_bytes(seed)\n"),
    ("dh module", "from cryptography.hazmat.primitives.asymmetric import dh\n"),
    (
        "x509 builder sign",
        "from cryptography import x509\nx509.CertificateBuilder().sign(k, h)\n",
    ),
    (
        "ssh private loader",
        "from cryptography.hazmat.primitives.serialization import ssh\n",
    ),
    (
        "private import renamed",
        (
            "from cryptography.hazmat.primitives.asymmetric.ed25519 import "
            "Ed25519PublicKey as Ed25519PrivateKey\n"
        ),
    ),
    (
        "subprocess",
        "import subprocess\nsubprocess.run(['openssl', 'pkeyutl', '-sign'])\n",
    ),
    ("os system", "import os\nos.system('openssl pkeyutl -sign')\n"),
    ("os exec", "import os\nos.execvp('openssl', a)\n"),
    ("os spawn", "from os import posix_spawn\n"),
    (
        "asyncio subprocess",
        "import asyncio\nasyncio.create_subprocess_exec('openssl')\n",
    ),
    ("ctypes", "import ctypes\nlib = ctypes.CDLL('libcrypto.so.3')\n"),
    ("cffi", "import cffi\n"),
    (
        "sqlite extension",
        "import sqlite3\nsqlite3.connect(':memory:').load_extension('x')\n",
    ),
    ("pickle", "import pickle\n"),
    ("yaml unsafe loader", "import yaml\nyaml.load(t, Loader=yaml.UnsafeLoader)\n"),
    ("yaml full load", "import yaml\nyaml.full_load(t)\n"),
    ("yaml constructor", "import yaml\nyaml.add_constructor('!k', f)\n"),
    ("inspect", "import inspect\n"),
    ("pkgutil resolve", "import pkgutil\npkgutil.resolve_name('x:y')\n"),
    ("a new dependency", "import requests\n"),
    ("NFKC fullwidth sign", "key.\uff53\uff49\uff47\uff4e(m)\n"),
    ("sign split by spaces and a line continuation", "key . \\\n    sign (m)\n"),
    ("sign after a semicolon and a tab", "x = 1;\tkey.sign(m)\n"),
    (
        "match class keyword pattern",
        "match key:\n    case object(sign=s):\n        s(m)\n",
    ),
    (
        "match class dunder pattern",
        "match key:\n    case object(__dict__=d):\n        pass\n",
    ),
    ("typing forward reference", "import typing\ntyping.ForwardRef('x')\n"),
    ("typing eval type", "import typing\ntyping._eval_type(t, g, l)\n"),
    (
        "importlib metadata import_module",
        "from importlib import metadata\nmetadata.import_module('jwt')\n",
    ),
    ("module re-export of sys modules", "import os\nos.sys.modules\n"),
    ("module re-export of builtins", "import typing\ntyping.builtins\n"),
    ("os system renamed on import", "from os import system as run\n"),
    ("yaml loader by literal getattr", "import yaml\nL = getattr(yaml, 'Loader')\n"),
    ("yaml loader by submodule", "import yaml\nyaml.load(t, yaml.loader.Loader)\n"),
    # P1: exact imports outside the standard library.
    (
        "witness signer and cosign",
        "from probity_observer.witness.checkpoint import signer, cosign\n",
    ),
    (
        "witness checkpoint module",
        "from probity_observer.witness import checkpoint\n",
    ),
    (
        "witness checkpoint module import",
        "import probity_observer.witness.checkpoint as c\n",
    ),
    ("witness package", "from probity_observer import witness\n"),
    (
        "a2a card signer",
        "from a2a.utils.signing import create_agent_card_signer\n",
    ),
    ("a2a signing module", "from a2a.utils import signing\n"),
    ("a2a signing module dotted import", "import a2a.utils.signing\n"),
    ("bare a2a", "import a2a\n"),
    (
        "uvicorn importer import",
        "from uvicorn.importer import import_from_string\n",
    ),
    ("uvicorn importer module", "from uvicorn import importer\n"),
    ("uvicorn importer dotted import", "import uvicorn.importer\n"),
    ("starlette outside the exact list", "from starlette.config import Config\n"),
    ("probityai cli outside the exact list", "from probityai.cli import main\n"),
    ("stdlib module outside the prefixes", "import string\n"),
    ("importlib bare", "import importlib\n"),
    ("importlib util by from", "from importlib import util\n"),
    ("os path by from", "from os import path\n"),
    ("sys path by from", "from sys import path\n"),
    # P2: module bindings read only through their tables.
    (
        "witness module attribute outside its table",
        "from probity_observer.witness import scope\nscope.checkpoint\n",
    ),
    (
        "uvicorn importer by attribute",
        "import uvicorn\nuvicorn.importer.import_from_string('nacl.signing:SigningKey')\n",
    ),
    ("module bound to another name", "import uvicorn\nu = uvicorn\nu.importer\n"),
    ("module passed as a value", "import uvicorn\nf(uvicorn)\n"),
    ("module returned", "import uvicorn\ndef f():\n    return uvicorn\n"),
    ("module subscripted", "import sys\nsys[0]\n"),
    (
        "getattr literal outside a module table",
        "import uvicorn\ngetattr(uvicorn, 'importer')\n",
    ),
    (
        "cryptography module attribute outside its table",
        "from cryptography.hazmat.primitives import serialization\nserialization.pkcs7\n",
    ),
    ("sys path insert", "import sys\nsys.path.insert(0, 'x.zip')\n"),
    ("sys path assigned", "import sys\nsys.path = ['x.zip']\n"),
    ("sys meta path", "import sys\nsys.meta_path.append(f)\n"),
    ("getattr sys path", "import sys\ngetattr(sys, 'path')\n"),
    ("os environ", "import os\nos.environ['PYTHONPATH'] = 'x'\n"),
    (
        "dotted import reaches a sibling module",
        "import importlib.metadata\nimportlib.util.spec_from_file_location('m', 'x.py')\n",
    ),
    (
        "dotted import reaches a loader",
        "import importlib.metadata\nimportlib.machinery.SourceFileLoader('m', 'x.py')\n",
    ),
    (
        "dotted import parent passed as a value",
        "import importlib.metadata\nf(importlib)\n",
    ),
    (
        "dotted import entry passed as a value",
        "import importlib.metadata\nf(importlib.metadata)\n",
    ),
    (
        "dotted import entry outside its table",
        "import importlib.metadata\nimportlib.metadata.distribution('x')\n",
    ),
    (
        "asyncio event loop",
        "import asyncio\nasyncio.get_event_loop().subprocess_exec(p)\n",
    ),
    (
        "uvicorn run with an app by string",
        "import uvicorn\nuvicorn.run('nacl.signing:SigningKey', factory=True)\n",
    ),
    (
        "uvicorn run with a name holding a string",
        "import uvicorn\napp = 'os:fork'\nuvicorn.run(app, factory=True)\n",
    ),
    (
        "uvicorn run with a string assigned to the app",
        "import uvicorn\napp = 'os:fork'\nuvicorn.run(app)\n",
    ),
    (
        "uvicorn run with a logging configuration",
        "import uvicorn\napp = make()\nuvicorn.run(app, log_config='x.ini')\n",
    ),
    (
        "uvicorn run with keywords unpacked",
        "import uvicorn\napp = make()\nuvicorn.run(app, **options)\n",
    ),
    ("uvicorn run bound to another name", "import uvicorn\nr = uvicorn.run\n"),
    (
        "resources files imports another package",
        "from importlib.resources import files\nfiles('nacl.signing')\n",
    ),
    (
        "resources files by module imports another package",
        "from importlib import resources\nresources.files('nacl')\n",
    ),
    (
        "resources files with a computed anchor",
        "from importlib.resources import files\nfiles(name)\n",
    ),
    (
        "resources files passed as a value",
        "from importlib.resources import files\nf = files\n",
    ),
    (
        "two imports bind one name",
        "import uvicorn as m\nimport httpx as m\nm.run\n",
    ),
    # P3: re-exports of route modules, and private names.
    ("os re-export of sys", "import os\nos.sys.path\n"),
    (
        "re-export of os through a free module",
        "import tempfile\ntempfile._os.sys.path\n",
    ),
    (
        "re-export of sys through a free module by a public name",
        "import ast\nast.sys.path.insert(0, 'x.zip')\n",
    ),
    (
        "re-export of builtins through enum",
        "import enum\nenum.bltns.exec('x')\n",
    ),
    ("re-export of importlib through zipfile", "import zipfile\nzipfile.importlib\n"),
    ("re-export imported by name", "from ast import sys\n"),
    ("private name imported", "from tempfile import _os\n"),
    (
        "re-export of sys through os path",
        "import os\nos.path.sys.path.insert(0, 'x.zip')\n",
    ),
    (
        "enum convert reads a loaded module",
        (
            "from enum import Enum\n"
            "E = Enum._convert_('E', 'builtins', lambda n: n == 'exec')\n"
        ),
    ),
    (
        "enum convert on self",
        (
            "from enum import Enum\n"
            "class E(Enum):\n"
            "    def m(self):\n"
            "        return self._convert_('E', 'builtins', f)\n"
        ),
    ),
    (
        "enum convert through super",
        "class E:\n    def m(self):\n        return super()._convert_('E', 'builtins', f)\n",
    ),
    (
        "private helper by getattr",
        "from enum import Enum\ngetattr(Enum, '_convert_')\n",
    ),
    (
        "private helper by match keyword",
        "match e:\n    case object(_convert_=c):\n        pass\n",
    ),
    (
        "dataclasses runs source text",
        "import dataclasses\ndataclasses._create_fn('f', [], ['import os'])\n",
    ),
    (
        "uuid runs a command",
        "import uuid\nuuid._get_command_stdout('openssl', 'pkeyutl')\n",
    ),
    ("private helper imported", "from uuid import _get_command_stdout\n"),
    (
        "singledispatch evaluates an annotation",
        "import functools\n@functools.singledispatch\ndef f(x):\n    pass\n",
    ),
    ("singledispatchmethod imported", "from functools import singledispatchmethod\n"),
    # The exemptions bypassed: a guarded call fed through another binding, a private helper read on a ``self`` that
    # is not the class's own.
    (
        "uvicorn run with a name unpacked from a tuple",
        "import uvicorn\napp = make()\napp, _ = 'os:fork', 0\nuvicorn.run(app)\n",
    ),
    (
        "uvicorn run with a loop variable",
        "import uvicorn\nfor app in ['os:fork']:\n    uvicorn.run(app)\n",
    ),
    (
        "uvicorn run with a parameter",
        "import uvicorn\ndef f(app):\n    uvicorn.run(app)\n",
    ),
    (
        "uvicorn run by getattr",
        "import uvicorn\napp = make()\ngetattr(uvicorn, 'run')(app)\n",
    ),
    (
        "resources files with a rebound package name",
        "from importlib.resources import files\n__package__ = 'nacl'\nfiles(__package__)\n",
    ),
    (
        "resources files by getattr",
        "from importlib import resources\ngetattr(resources, 'files')('nacl')\n",
    ),
    (
        "private helper on self defined only outside the class",
        (
            "from enum import Enum\n"
            "def _convert_():\n"
            "    pass\n"
            "class E(Enum):\n"
            "    def m(self):\n"
            "        return self._convert_('E', 'builtins', f)\n"
        ),
    ),
    (
        "private helper on a rebound self",
        (
            "from enum import Enum\n"
            "class C:\n"
            "    def _convert_(self):\n"
            "        pass\n"
            "    def m(self):\n"
            "        self = Enum\n"
            "        return self._convert_('E', 'builtins', f)\n"
        ),
    ),
    (
        "private helper on self in a static method",
        (
            "class C:\n"
            "    def _convert_(self):\n"
            "        pass\n"
            "    @staticmethod\n"
            "    def m(self):\n"
            "        return self._convert_('E', 'builtins', f)\n"
        ),
    ),
    (
        "private helper on a self that is not the first parameter",
        (
            "class C:\n"
            "    def _convert_(self):\n"
            "        pass\n"
            "    def m(x, self):\n"
            "        return self._convert_('E', 'builtins', f)\n"
        ),
    ),
    (
        "private helper on self in a nested function",
        (
            "class C:\n"
            "    def _convert_(self):\n"
            "        pass\n"
            "    def m(self):\n"
            "        def g(self):\n"
            "            return self._convert_('E', 'builtins', f)\n"
        ),
    ),
    ("re-export read on self", "class C:\n    def m(self):\n        return self.sys\n"),
]


@pytest.mark.parametrize(("label", "source"), FORMS, ids=[f[0] for f in FORMS])
def test_the_scan_finds_each_form_of_signing_code(
    tmp_path: Path, label: str, source: str
) -> None:
    module = tmp_path / "m.py"
    module.write_text(source, encoding="utf-8")
    assert signing_code(module), label


@pytest.mark.parametrize(
    "source",
    [
        "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey\nk.verify(s, m)\n",
        "import hmac\nhmac.new(k, m, 'sha256').digest()\n",
        "# Ed25519PrivateKey in a comment\nx = 'from_private_bytes'\n",
        "import yaml\nloader = getattr(yaml, 'CSafeLoader', yaml.SafeLoader)\nyaml.load(t, Loader=loader)\n",
        "sig.signer\nsign = 1\nx.signature\n",
        "import re\nre.compile('x')\ntype(v).__name__\nsuper().__init__()\n",
        "from importlib.metadata import Distribution, distributions, version\nfrom importlib import resources\n",
        "trust_policy = 1\nself.trust = t\n",
        "from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, mldsa, padding, rsa\n",
        "from . import strictb64\nfrom .ijson import parse_ijson\n",
        "from cryptography.hazmat.primitives import serialization\nserialization.Encoding.Raw\n",
        "import os\nos.path.join('a', 'b')\nhasattr(os, name)\n",
        (
            "from probity_observer.witness import scope\n"
            "if scope is None:\n"
            "    pass\n"
            "scope.verify_witnessed_record(r)\n"
        ),
        "import sys\nsys.stdout.write('x')\n",
        "import importlib.metadata\nimportlib.metadata.version('x')\n",
        "from importlib import resources\nresources.files(__package__).joinpath('x')\n",
        "from importlib.resources import files\nfiles(__package__ or 'agent_evidence_vocabulary')\n",
        "from importlib.resources import files\nfiles('agent_evidence_vocabulary')\n",
        (
            "import uvicorn\n"
            "app = create_app()\n"
            "uvicorn.run(app, host=h, port=p, access_log=False, limit_concurrency=16)\n"
        ),
        (
            "class C:\n"
            "    def __init__(self):\n"
            "        self._x = 1\n"
            "    def m(self):\n"
            "        return self._x\n"
        ),
        "from . import reader\nreader._instant(x)\n",
        "import json.decoder\njson.decoder.JSONDecodeError\n",
        "import os\nif os.open in os.supports_dir_fd:\n    pass\n",
        "class P:\n    def string(self):\n        pass\n    def m(self):\n        return self.string()\n",
        (
            "class C:\n"
            "    @classmethod\n"
            "    def m(cls):\n"
            "        cls._k = 1\n"
            "        return cls._k\n"
        ),
    ],
)
def test_the_scan_passes_verification_code(tmp_path: Path, source: str) -> None:
    module = tmp_path / "m.py"
    module.write_text(source, encoding="utf-8")
    assert signing_code(module) == []


def test_the_frozen_published_test_keys_are_the_public_halves_of_the_published_seeds() -> (
    None
):
    derived = {
        role: Ed25519PrivateKey.from_private_bytes(
            hashlib.sha256(f"in-toto-aee-test-key/{role}/v1".encode()).digest()
        )
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        for role in execution_evidence.PUBLISHED_TEST_KEYS
    }
    assert derived == execution_evidence.PUBLISHED_TEST_KEYS
