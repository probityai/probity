"""The agent credential cases: SD-JWT VC presentations, KB-JWTs and status list JWTs, built from fixed seeds.

This file imports nothing from agent_evidence_verify, so a case it builds is evidence the package must judge, not a
value the package produced. Every key comes from a fixed seed, every salt from a counter, and both signature
algorithms sign deterministically (Ed25519 by definition, ES256 by RFC 6979), so the same call builds the same bytes.

    python generate.py --example <dir>   writes the recipe example (case.json, policy.json and its two artifacts)
    python generate.py --check <dir>     exits 1 when the example in <dir> differs from what this file builds
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import zlib
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ISS = "https://issuer.example"
VCT = "https://credentials.example/agent/v1"
URI = "https://issuer.example/statuslists/1"
AUD = "https://verifier.example"
NONCE = "request-nonce-0001"
T = 1_900_000_000
IDX = 3
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def compact(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def digest(text: str) -> str:
    return b64(hashlib.sha256(text.encode("ascii")).digest())


class Key:
    """A signing key from a fixed seed: Ed25519 (EdDSA) or P-256 (ES256)."""

    def __init__(self, seed: str, alg: str) -> None:
        raw = hashlib.sha256(seed.encode()).digest()
        self.alg = alg
        if alg == "EdDSA":
            self.private: Any = Ed25519PrivateKey.from_private_bytes(raw)
            pub = self.private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            self.jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64(pub)}
        else:
            self.private = ec.derive_private_key(int.from_bytes(raw, "big") % (P256_ORDER - 1) + 1, ec.SECP256R1())
            numbers = self.private.public_key().public_numbers()
            self.jwk = {"kty": "EC", "crv": "P-256", "x": b64(numbers.x.to_bytes(32, "big")),
                        "y": b64(numbers.y.to_bytes(32, "big"))}

    def sign(self, message: bytes) -> bytes:
        if self.alg == "EdDSA":
            return self.private.sign(message)
        der = self.private.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        r, s = decode_dss_signature(der)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def jws(header: dict[str, Any], payload: dict[str, Any], key: Key) -> str:
    head = b64(compact(header)) + "." + b64(compact(payload))
    return head + "." + b64(key.sign(head.encode("ascii")))


class World:
    """One issuer, one holder and one verifier request; each method builds one part of a case."""

    def __init__(self, issuer_alg: str = "EdDSA", holder_alg: str = "ES256") -> None:
        self.issuer = Key("issuer-" + issuer_alg, issuer_alg)
        self.stranger = Key("stranger-" + issuer_alg, issuer_alg)
        self.holder = Key("holder-" + holder_alg, holder_alg)
        self._salt = 0

    def salt(self) -> str:
        self._salt += 1
        return b64(hashlib.sha256(f"salt-{self._salt}".encode()).digest()[:16])

    def disclose(self, *members: Any, salt: str | None = None) -> str:
        return b64(compact([self.salt() if salt is None else salt, *members]))

    def payload(self, **over: Any) -> dict[str, Any]:
        base: dict[str, Any] = {
            "iss": ISS, "iat": T - 600, "exp": T - 600 + 3600, "vct": VCT,
            "cnf": {"jwk": self.holder.jwk},
            "status": {"status_list": {"idx": IDX, "uri": URI}}, "_sd_alg": "sha-256"}
        for name, value in over.items():
            if value is None:
                base.pop(name, None)
            else:
                base[name] = value
        return base

    def standard(self) -> tuple[dict[str, Any], list[str]]:
        """A payload with two disclosable claims and one disclosable array element, and those disclosures."""
        name = self.disclose("agent_name", "example-agent")
        operator = self.disclose("operator", "Example Operator")
        element = self.disclose("read")
        payload = self.payload(_sd=sorted([digest(name), digest(operator)]),
                               capabilities=[{"...": digest(element)}, "write"])
        return payload, [name, operator, element]

    def issue(self, payload: dict[str, Any], disclosures: list[str], header: dict[str, Any] | None = None,
              key: Key | None = None) -> str:
        head = header if header is not None else {"alg": (key or self.issuer).alg, "typ": "dc+sd-jwt"}
        return jws(head, payload, key or self.issuer) + "~" + "".join(d + "~" for d in disclosures)

    def present(self, sd_jwt_text: str, nonce: str = NONCE, aud: str = AUD, iat: int = T - 5,
                key: Key | None = None, header: dict[str, Any] | None = None, bound: str | None = None,
                extra: dict[str, Any] | None = None) -> str:
        signer = key or self.holder
        claims = {"nonce": nonce, "aud": aud, "iat": iat,
                  "sd_hash": bound if bound is not None else digest(sd_jwt_text), **(extra or {})}
        return sd_jwt_text + jws(header or {"alg": signer.alg, "typ": "kb+jwt"}, claims, signer)

    def presentation(self, **over: Any) -> str:
        payload, disclosures = self.standard()
        return self.present(self.issue(payload, disclosures), **over)

    def status_token(self, statuses: dict[int, int] | None = None, bits: int = 2, size: int = 64,
                     iat: Any = T - 60, ttl: Any = 3600, exp: Any = None, sub: str = URI,
                     typ: str = "statuslist+jwt", key: Key | None = None, lst: str | None = None,
                     raw: bytes | None = None, header: dict[str, Any] | None = None,
                     over: dict[str, Any] | None = None, drop: tuple[str, ...] = ()) -> str:
        """A status list JWT; ``over`` sets claims (a None value is written as JSON null), ``drop`` removes them."""
        if lst is None:
            if raw is None:
                data = bytearray(size * bits // 8)
                per = 8 // bits
                for idx, value in (statuses or {}).items():
                    data[idx // per] |= value << ((idx % per) * bits)
                raw = bytes(data)
            lst = b64(zlib.compress(raw, 9))
        claims: dict[str, Any] = {"sub": sub, "iat": iat, "status_list": {"bits": bits, "lst": lst}}
        if ttl is not None:
            claims["ttl"] = ttl
        if exp is not None:
            claims["exp"] = exp
        claims.update(over or {})
        for name in drop:
            claims.pop(name, None)
        signer = key or self.issuer
        return jws(header if header is not None else {"alg": signer.alg, "typ": typ}, claims, signer)

    def assessment(self, **over: Any) -> dict[str, Any]:
        base: dict[str, Any] = {
            "claim_type": "agent_credential/v1", "presentation": "presentation", "vct": VCT,
            "status_list": "status_list",
            "issuer_key_set": {"iss": ISS, "keys": [self.issuer.jwk]},
            "verifier_request": {"nonce": NONCE, "aud": AUD, "at": T, "used_nonces": ["request-nonce-0000"]}}
        for name, value in over.items():
            if value is None:
                base.pop(name, None)
            else:
                base[name] = value
        return base


def write_case(directory: Path, case_id: str, presentation: str, status_token: str | None,
               assessment: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Write the artifacts, case.json and policy.json of one case into ``directory``; return case and policy."""
    directory.mkdir(parents=True, exist_ok=True)
    artifacts = {}
    for name, text in (("presentation", presentation), ("status_list", status_token)):
        if text is None:
            continue
        data = text.encode("ascii")
        path = f"{name.replace('_', '-')}.txt"
        (directory / path).write_bytes(data)
        artifacts[name] = {"path": path, "sha256": hashlib.sha256(data).hexdigest(), "length": len(data)}
    case = {"schema_version": "probity-case/v1", "case_id": case_id, "artifacts": artifacts}
    policy = {"schema_version": "probity-policy/v1", "assessments": {case_id: assessment}}
    for name, value in (("case.json", case), ("policy.json", policy)):
        (directory / name).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return case, policy


def example(directory: Path) -> None:
    """The recipe example: an Ed25519 issuer, a P-256 holder, a status list whose slot holds 0."""
    world = World()
    write_case(directory, "agent-credential-in-force", world.presentation(),
               world.status_token({IDX + 1: 1, IDX + 2: 2}), world.assessment())


def main(argv: list[str]) -> int:
    if len(argv) != 3 or argv[1] not in ("--example", "--check"):
        print(__doc__)
        return 2
    target = Path(argv[2])
    if argv[1] == "--example":
        example(target)
        return 0
    import tempfile
    with tempfile.TemporaryDirectory() as scratch:
        example(Path(scratch))
        differ = [p.name for p in sorted(Path(scratch).iterdir())
                  if not (target / p.name).is_file() or (target / p.name).read_bytes() != p.read_bytes()]
    print("generate: example differs: " + ", ".join(differ) if differ else "generate: example current")
    return 1 if differ else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
