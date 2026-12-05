"""Sign portable proof envelopes in the EIP-191 profile, for tests only.

The verifier never signs, so the signing half lives here. The nonce is derived from the key and
the digest; nothing here is constant-time or fit for a real key.
"""

from __future__ import annotations

import hashlib
import json

from agent_evidence_verify import evmsig, portable_proof

KEY = 0x4C0883A69102937D6231471B5DBB6204FE5129617082792AE468D01A3F362318
OTHER_KEY = 0x2B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFE


def address(key: int) -> str:
    return evmsig.address_of_point(evmsig._mul(key, evmsig.G)).lower()


def sign_digest(digest: bytes, key: int) -> bytes:
    e = int.from_bytes(digest, "big") % evmsig.N
    k = int.from_bytes(hashlib.sha256(key.to_bytes(32, "big") + digest).digest(), "big") % evmsig.N
    point = evmsig._mul(k, evmsig.G)
    r = point[0] % evmsig.N
    s = pow(k, -1, evmsig.N) * (e + r * key) % evmsig.N
    recid = point[1] & 1
    if s > evmsig.HALF_N:
        s, recid = evmsig.N - s, recid ^ 1
    return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([27 + recid])


def envelope(content: dict, key: int = KEY, signed_ms: int = 1_795_395_900_915,
             chain_id: int = 8453) -> dict:
    """A signed envelope whose ``data.content`` is ``content`` as JSON text."""
    wallet = address(key)
    out = {
        "did": f"did:pkh:eip155:{chain_id}:{wallet}",
        "walletAddress": wallet,
        "verifierIds": ["ownership-basic"],
        "data": {"owner": wallet, "content": json.dumps(content, separators=(",", ":"))},
        "signedTimestamp": signed_ms,
        "chainId": chain_id,
        "signatureMethod": "eip191",
    }
    return seal(out, key)


def seal(out: dict, key: int = KEY) -> dict:
    """Recompute the qHash and the signature of ``out`` in place."""
    out["qHash"] = portable_proof.qhash(out)
    digest = portable_proof.personal_sign_digest(portable_proof.message(out))
    out["signature"] = "0x" + sign_digest(digest, key).hex()
    return out
