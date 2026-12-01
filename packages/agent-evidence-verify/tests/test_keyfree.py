"""The verifier holds no signing code: no module of the package, and no module of a runtime dependency that
names a private key, can make a signature or hold a private key.

The scan reads the syntax tree of every module and refuses, as ``line:what``:

- an import outside ``ALLOWED_IMPORTS``: a fixed list of standard-library modules, the runtime dependencies, the
  optional extras, and from cryptography only the public-key and verify modules and names the package uses. A
  private-key-only module (``serialization.pkcs12``, ``hazmat.bindings``), a signing package, ``importlib`` itself,
  ``ctypes``, ``subprocess``, ``pickle``, ``operator``, ``inspect`` or a new dependency is refused by not being on it;
- a name in ``PRIVATE_KEY_NAMES`` or matching ``PRIVATE_KEY_PATTERN`` (a private-key class, a private-key loader,
  generator or serialiser, cryptography's Rust and OpenSSL bindings) read anywhere: a name, an attribute, an import;
- an attribute in ``REFUSED_ATTRIBUTES`` read anywhere (``.sign`` whether called, bound or passed, and the routes to
  code by name: ``sys.modules``, frames, entry points, native extensions, process spawning, unsafe YAML loaders),
  and a double-underscore attribute outside ``ALLOWED_DUNDERS``;
- a dynamic route the tree cannot follow: ``__import__``, ``eval``, ``exec``, the builtin ``compile``,
  ``globals``, ``locals``, ``vars``, ``breakpoint``, ``__builtins__``, and ``getattr`` unless it is called with a
  literal attribute name that the two rules above admit.

Verifying a signature, loading a public key and computing a MAC to compare are not signing code. A name in a string
or a comment does not count, except as ``getattr``'s literal attribute name. The scan is a guard against a change that
adds signing code, not a proof against an author who hides it: Python can reach an object by routes no fixed list
names, and the scan does not follow a foreign-function call or a program started outside the interpreter (both of
which it refuses at the import).
"""

from __future__ import annotations

import ast
import hashlib
import importlib.metadata
import importlib.util
import re
import tomllib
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
#: Imports, as the dotted name each binds (``from m import n`` is ``m.n``). A prefix admits itself and everything under
#: it; an exact entry admits only itself. Adding one means reading it for signing code first.
ALLOWED_IMPORT_PREFIXES = frozenset(
    {
        "__future__",
        "argparse",
        "ast",
        "asyncio",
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
        "os",
        "pathlib",
        "posixpath",
        "re",
        "shlex",
        "sqlite3",
        "stat",
        "sys",
        "tempfile",
        "typing",
        "unicodedata",
        "urllib",
        "uuid",
        "zipfile",
        "importlib.metadata",
        "importlib.resources",
        "agent_evidence_verify",
        "agent_evidence_vocabulary",
        "yaml",
        "cryptography.exceptions",
        "cryptography.hazmat.primitives.asymmetric.utils",
        # Optional extras, outside the runtime dependency set: a2a (a2a-sdk, starlette, uvicorn, httpx, protobuf), the
        # witness verifier (requirements-witness.txt) and the probityai command line.
        "a2a",
        "google.protobuf.json_format",
        "starlette",
        "uvicorn",
        "httpx",
        "probity_observer.witness",
        "probityai.cli",
    }
)
ALLOWED_IMPORTS_EXACT = frozenset(
    {
        "cryptography.x509",
        "cryptography.hazmat.primitives.hashes",
        "cryptography.hazmat.primitives.serialization",
        "cryptography.hazmat.primitives.serialization.Encoding",
        "cryptography.hazmat.primitives.serialization.PublicFormat",
        "cryptography.hazmat.primitives.serialization.load_pem_public_key",
        *(
            f"cryptography.hazmat.primitives.asymmetric.{m}"
            for m in ("ec", "ed25519", "ed448", "mldsa", "padding", "rsa")
        ),
        "cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PublicKey",
    }
)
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
#: The runtime dependencies, by distribution name; adding one means reading it for signing code first.
RUNTIME_DEPENDENCIES = frozenset(
    {"cryptography", "agent-evidence-vocabulary", "pyyaml"}
)
#: Runtime dependencies whose own modules the same scan reads (cryptography is the primitive library: the
#: package may import its public-key and verify APIs, never its private-key names, which the scan above refuses).
SCANNED_DEPENDENCY_MODULES = ("agent_evidence_vocabulary",)


def _import_allowed(dotted: str) -> bool:
    if dotted.split(".")[0] in SIGNING_PACKAGES or dotted.endswith(".*"):
        return False
    return dotted in ALLOWED_IMPORTS_EXACT or any(
        dotted == p or dotted.startswith(p + ".") for p in ALLOWED_IMPORT_PREFIXES
    )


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


def signing_code(path: Path) -> list[str]:
    """Every use of signing code, or of a route to it the scan cannot follow, in one module, as ``line:what``."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: list[str] = []
    literal_getattr: set[int] = (
        set()
    )  # the Name nodes of getattr calls with an admitted literal attribute name
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "getattr"
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
        ):
            if _refused_attribute(node.args[1].value):
                found.append(f"{node.lineno}:getattr {node.args[1].value!r}")
            literal_getattr.add(id(node.func))
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            if node.id == "getattr" and id(node) not in literal_getattr:
                found.append(f"{node.lineno}:getattr with a computed name")
            elif _refused_name(node.id) or node.id in REFUSED_BUILTINS:
                found.append(f"{node.lineno}:{node.id}")
        elif isinstance(node, ast.Attribute) and _refused_attribute(node.attr):
            found.append(f"{node.lineno}:.{node.attr}")
        elif isinstance(
            node, ast.MatchClass
        ):  # ``case object(sign=s)`` binds ``s`` to the attribute ``sign``
            found += [
                f"{node.lineno}:case ({a}=)"
                for a in node.kwd_attrs
                if _refused_attribute(a)
            ]
        elif isinstance(node, ast.Import):
            for a in node.names:
                if not _import_allowed(a.name) or any(
                    _refused_segment(x) for x in a.name.split(".")
                ):
                    found.append(f"{node.lineno}:import {a.name}")
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                if node.level == 0:
                    dotted = f"{node.module}.{a.name}"
                    bad = not _import_allowed(dotted) or any(
                        _refused_segment(x) for x in dotted.split(".")
                    )
                else:  # the package's own modules, read by the same scan; a star import still hides the names bound
                    bad = a.name == "*" or _refused_segment(a.name)
                if bad or (a.asname and _refused_segment(a.asname)):
                    found.append(
                        f"{node.lineno}:from {'.' * node.level}{node.module or ''} import {a.name}"
                    )
    return found


def _modules(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*.py") if "__pycache__" not in p.parts)


def test_no_module_of_the_package_holds_signing_code() -> None:
    modules = _modules(SOURCE)
    assert len(modules) > 50  # the scan read the package, not an empty directory
    found = {
        str(p.relative_to(SOURCE)): hits for p in modules if (hits := signing_code(p))
    }
    assert found == {}


@pytest.mark.parametrize("module", SCANNED_DEPENDENCY_MODULES)
def test_no_module_of_a_scanned_dependency_holds_signing_code(module: str) -> None:
    spec = importlib.util.find_spec(module)
    assert spec is not None and spec.submodule_search_locations
    root = Path(next(iter(spec.submodule_search_locations)))
    found = {
        str(p.relative_to(root)): hits
        for p in _modules(root)
        if (hits := signing_code(p))
    }
    assert found == {}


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


#: Each form the scan must refuse. The first eight are its original cases; the rest are the forms a review found it
#: missed (a pkcs12 loader, a bound or partial ``.sign``, ``getattr``, dynamic imports, the Rust binding) and their
#: siblings, each with the shortest source that holds it.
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
