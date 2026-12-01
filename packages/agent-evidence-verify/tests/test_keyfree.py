"""The verifier holds no signing code: no module of the package, and no module of a runtime dependency that
names a private key, can make a signature or hold a private key.

"Signing code" here is exact: a name in ``PRIVATE_KEY_NAMES`` (a private-key class, a private-key loader or
generator, a private-key serialiser) read anywhere in a module, an attribute call ``.sign(...)``, or an import of a
package in ``SIGNING_PACKAGES`` (libraries whose purpose is making signatures or tokens). Verifying a signature,
loading a public key and computing a MAC to compare are not signing code. The scan reads the syntax tree of every
module, so a name in a string or a comment does not count and a name reached through an alias does.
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
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent_evidence_verify import execution_evidence

PACKAGE = Path(__file__).resolve().parents[1]
SOURCE = PACKAGE / "src" / "agent_evidence_verify"

PRIVATE_KEY_NAMES = frozenset({
    "Ed25519PrivateKey", "Ed448PrivateKey", "X25519PrivateKey", "X448PrivateKey",
    "EllipticCurvePrivateKey", "EllipticCurvePrivateNumbers", "RSAPrivateKey", "RSAPrivateNumbers",
    "DSAPrivateKey", "DSAPrivateNumbers", "DHPrivateKey",
    "generate_private_key", "derive_private_key", "from_private_bytes", "private_bytes", "private_key",
    "load_pem_private_key", "load_der_private_key", "load_ssh_private_key", "load_key_and_certificates",
    "PrivateFormat", "SigningKey",
})
SIGNING_PACKAGES = frozenset({"nacl", "ecdsa", "jwt", "jose", "jwcrypto", "authlib", "probity_records",
                              "sigstore", "securesystemslib"})
#: The runtime dependencies, by distribution name; adding one means reading it for signing code first.
RUNTIME_DEPENDENCIES = frozenset({"cryptography", "agent-evidence-vocabulary", "pyyaml"})
#: Runtime dependencies whose own modules the same scan reads (cryptography is the primitive library: the
#: package may import its public-key and verify APIs, never its private-key names, which the scan above refuses).
SCANNED_DEPENDENCY_MODULES = ("agent_evidence_vocabulary",)


def signing_code(path: Path) -> list[str]:
    """Every use of signing code in one module, as ``line:what``."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in PRIVATE_KEY_NAMES:
            found.append(f"{node.lineno}:{node.id}")
        elif isinstance(node, ast.Attribute) and node.attr in PRIVATE_KEY_NAMES:
            found.append(f"{node.lineno}:.{node.attr}")
        elif isinstance(node, ast.alias) and node.name.rsplit(".", 1)[-1] in PRIVATE_KEY_NAMES:
            found.append(f"{node.lineno}:import {node.name}")
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and node.func.attr == "sign"):
            found.append(f"{node.lineno}:.sign()")
        elif isinstance(node, ast.Import):
            found += [f"{node.lineno}:import {a.name}" for a in node.names
                      if a.name.split(".")[0] in SIGNING_PACKAGES]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            if node.module.split(".")[0] in SIGNING_PACKAGES:
                found.append(f"{node.lineno}:from {node.module}")
    return found


def _modules(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*.py") if "__pycache__" not in p.parts)


def test_no_module_of_the_package_holds_signing_code() -> None:
    modules = _modules(SOURCE)
    assert len(modules) > 50  # the scan read the package, not an empty directory
    found = {str(p.relative_to(SOURCE)): hits for p in modules if (hits := signing_code(p))}
    assert found == {}


@pytest.mark.parametrize("module", SCANNED_DEPENDENCY_MODULES)
def test_no_module_of_a_scanned_dependency_holds_signing_code(module: str) -> None:
    spec = importlib.util.find_spec(module)
    assert spec is not None and spec.submodule_search_locations
    root = Path(next(iter(spec.submodule_search_locations)))
    found = {str(p.relative_to(root)): hits for p in _modules(root) if (hits := signing_code(p))}
    assert found == {}


def test_the_runtime_dependencies_are_the_read_ones() -> None:
    project = tomllib.loads((PACKAGE / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    names = {re.split(r"[<>=!~\[; ]", d, maxsplit=1)[0].lower() for d in project["dependencies"]}
    assert names == RUNTIME_DEPENDENCIES
    installed = importlib.metadata.requires("agent-evidence-verify") or []
    unconditional = {re.split(r"[<>=!~\[; ]", r, maxsplit=1)[0].lower() for r in installed if "extra ==" not in r}
    assert unconditional == RUNTIME_DEPENDENCIES


@pytest.mark.parametrize("source", [
    "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n",
    "from cryptography.hazmat.primitives.asymmetric import ed25519 as e\nk = e.Ed25519PrivateKey\n",
    "import cryptography.hazmat.primitives.serialization as s\ns.load_pem_private_key(b'', None)\n",
    "key.sign(b'm')\n",
    "import nacl.signing\n",
    "from jwt import encode\n",
    "from probity_records.core import sign_envelope\n",
    "x = obj.private_bytes(a, b, c)\n",
])
def test_the_scan_finds_each_form_of_signing_code(tmp_path: Path, source: str) -> None:
    module = tmp_path / "m.py"
    module.write_text(source, encoding="utf-8")
    assert signing_code(module)


@pytest.mark.parametrize("source", [
    "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey\nk.verify(s, m)\n",
    "import hmac\nhmac.new(k, m, 'sha256').digest()\n",
    "# Ed25519PrivateKey in a comment\nx = 'from_private_bytes'\n",
])
def test_the_scan_passes_verification_code(tmp_path: Path, source: str) -> None:
    module = tmp_path / "m.py"
    module.write_text(source, encoding="utf-8")
    assert signing_code(module) == []


def test_the_frozen_published_test_keys_are_the_public_halves_of_the_published_seeds() -> None:
    derived = {
        role: Ed25519PrivateKey.from_private_bytes(
            hashlib.sha256(f"in-toto-aee-test-key/{role}/v1".encode()).digest()
        ).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        for role in execution_evidence.PUBLISHED_TEST_KEYS
    }
    assert derived == execution_evidence.PUBLISHED_TEST_KEYS
