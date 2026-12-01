"""Check a CAIP-380 portable proof envelope signed under the EIP-191 profile, from its bytes alone.

A portable proof envelope carries a statement (``data``), the time it was signed
(``signedTimestamp``), the signer's ``did:pkh:eip155`` identifier and wallet address, a ``qHash``
over a canonical subset of those members, and an EIP-191 ``personal_sign`` signature over a fixed
signer message. :func:`verify` recomputes the qHash, rebuilds the signer message, recovers the
signing address with this package's own secp256k1 code (:mod:`.evmsig`), and names every check
that fails. It needs no network, no wallet library and no code from the envelope's publisher.

What a valid envelope establishes, and what it does not:

- The qHash matches the canonical subset, and the key behind ``walletAddress`` signed exactly
  these members. The DID names the same chain and address.
- Whether that address is one the reader should believe is the consumer's choice:
  :func:`verify` takes the pinned signer addresses and fails an envelope signed by any other.
  The envelope's own ``walletAddress`` is never its own trust anchor.
- It says nothing about whether the signed statement is true, or whether the authority it
  describes still holds now.

Only the EIP-191 profile with a positive integer ``chainId`` is read. An envelope in another
profile (Ed25519, EIP-1271 contract wallets) fails with a named reason; it is not skipped.
"""

from __future__ import annotations

import json
import re
import unicodedata
from hashlib import shake_256
from typing import Any

from . import evmsig

SIGNER_HEADER = "Portable Proof Verification Request"
SIGNATURE_METHOD = "eip191"
_ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")
_QHASH = re.compile(r"0x[0-9a-f]{64}")
_SIGNATURE = re.compile(r"0x[0-9a-fA-F]{130}")


class EnvelopeError(ValueError):
    """The envelope cannot be put into its canonical form."""


def _string(value: str) -> str:
    """A string as JavaScript's JSON.stringify writes it after NFC normalisation."""
    return json.dumps(unicodedata.normalize("NFC", value), ensure_ascii=False)


def canonical(value: Any) -> str:
    """The canonical JSON of ``value``: object keys in Unicode code-point order, strings NFC.

    Non-integer numbers are refused: the profile's canonical form has no rule for them. Two keys
    that become one string under NFC are refused rather than silently merged.
    """
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not value.is_integer():
            raise EnvelopeError("a non-integer number has no canonical form in this profile")
        return str(int(value))
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, list):
        return "[" + ",".join(canonical(item) for item in value) + "]"
    if isinstance(value, dict):
        entries: dict[str, Any] = {}
        for key, item in value.items():
            normal = unicodedata.normalize("NFC", key)
            if normal in entries:
                raise EnvelopeError(f"two members are one key {normal!r} under NFC")
            entries[normal] = item
        ordered = sorted(entries.items(), key=lambda pair: [ord(ch) for ch in pair[0]])
        return "{" + ",".join(f"{_string(key)}:{canonical(item)}" for key, item in ordered) + "}"
    raise EnvelopeError(f"a {type(value).__name__} has no canonical JSON form")


def _chain_id(envelope: dict[str, Any]) -> int:
    chain_id = envelope.get("chainId")
    if "chain" in envelope or type(chain_id) is not int or chain_id <= 0:
        raise EnvelopeError("the EIP-191 profile needs a positive integer chainId and no chain member")
    return chain_id


def canonical_subset(envelope: dict[str, Any]) -> dict[str, Any]:
    """The members the qHash covers."""
    try:
        return {"did": envelope["did"], "verifierIds": envelope["verifierIds"],
                "data": envelope["data"], "signedTimestamp": envelope["signedTimestamp"],
                "chainId": _chain_id(envelope)}
    except KeyError as exc:
        raise EnvelopeError(f"the envelope has no {exc.args[0]} member") from exc


def qhash(envelope: dict[str, Any]) -> str:
    """The qHash recomputed from the canonical subset (SHAKE-256, 32 bytes, 0x-prefixed)."""
    return "0x" + shake_256(canonical(canonical_subset(envelope)).encode("utf-8")).hexdigest(32)


def message(envelope: dict[str, Any]) -> str:
    """The exact signer message the envelope's signature commits to."""
    subset = canonical_subset(envelope)
    verifiers = subset["verifierIds"]
    if not isinstance(verifiers, list) or not all(isinstance(v, str) for v in verifiers):
        raise EnvelopeError("verifierIds is not a list of strings")
    wallet = envelope.get("walletAddress")
    if not isinstance(wallet, str) or not _ADDRESS.fullmatch(wallet):
        raise EnvelopeError("walletAddress is not a 20-byte hex address")
    if type(subset["signedTimestamp"]) is not int:
        raise EnvelopeError("signedTimestamp is not an integer")
    lines = [SIGNER_HEADER, "Wallet: " + wallet.lower(), "Chain: " + str(subset["chainId"]),
             "Verifiers: " + ",".join(verifiers), "Data: " + canonical(subset["data"]),
             "Timestamp: " + str(subset["signedTimestamp"])]
    return unicodedata.normalize("NFC", "\n".join(lines))


def personal_sign_digest(text: str) -> bytes:
    """The EIP-191 version 0x45 digest of ``text`` (``personal_sign``)."""
    data = text.encode("utf-8")
    return evmsig.keccak256(b"\x19Ethereum Signed Message:\n" + str(len(data)).encode() + data)


def did_address(did: Any) -> tuple[int, str] | None:
    """``did:pkh:eip155:<chainId>:<address>`` as (chainId, lower-case address), else None."""
    if not isinstance(did, str):
        return None
    parts = did.split(":")
    if len(parts) != 5 or parts[:3] != ["did", "pkh", "eip155"]:
        return None
    reference, address = parts[3], parts[4]
    if not (reference.isascii() and reference.isdecimal() and 1 <= len(reference) <= 32
            and str(int(reference)) == reference and int(reference) > 0):
        return None
    if not _ADDRESS.fullmatch(address):
        return None
    return int(reference), address.lower()


def normal_address(value: Any) -> str | None:
    """A 0x address or a did:pkh:eip155 identifier as a lower-case address, else None."""
    if isinstance(value, str) and _ADDRESS.fullmatch(value):
        return value.lower()
    parts = did_address(value)
    return parts[1] if parts else None


def verify(envelope: Any, signers: frozenset[str]) -> dict[str, Any]:
    """Every check of one envelope: ``valid`` only when all pass and the signer is pinned.

    ``signers`` holds the lower-case addresses the consumer trusts. An empty set fails every
    envelope: with no pin there is nothing to trust the signature to.
    """
    errors: list[str] = []
    if not isinstance(envelope, dict):
        return {"valid": False, "signer": None, "errors": ["the envelope is not a JSON object"]}
    stated = envelope.get("qHash")
    if not isinstance(stated, str) or not _QHASH.fullmatch(stated):
        errors.append("qHash is not a 32-byte lower-case hex value")
    try:
        if qhash(envelope) != stated:
            errors.append("qHash does not match the canonical subset")
    except EnvelopeError as exc:
        errors.append(f"qHash cannot be recomputed: {exc}")
    if envelope.get("signatureMethod") != SIGNATURE_METHOD:
        errors.append(f"signatureMethod is {envelope.get('signatureMethod')!r}, not {SIGNATURE_METHOD!r}")
    wallet = normal_address(envelope.get("walletAddress"))
    parts = did_address(envelope.get("did"))
    if parts is None:
        errors.append("did is not a did:pkh:eip155 identifier with a 20-byte address")
    else:
        if parts[0] != envelope.get("chainId"):
            errors.append(f"the did's chain {parts[0]} is not the envelope's chainId")
        if parts[1] != wallet:
            errors.append("the did's address is not walletAddress")
    signer = None
    raw = envelope.get("signature")
    if not isinstance(raw, str) or not _SIGNATURE.fullmatch(raw):
        errors.append("signature is not 65 hex bytes")
    else:
        signature = bytes.fromhex(raw[2:])
        if not evmsig.is_low_s(signature):
            errors.append("signature s is above n/2 (EIP-2); only the low-s form is accepted")
        try:
            recovered = evmsig.recover(personal_sign_digest(message(envelope)), signature)
        except EnvelopeError as exc:
            errors.append(f"the signer message cannot be rebuilt: {exc}")
        else:
            if recovered is None:
                errors.append("no public key recovers from the signature")
            else:
                signer = recovered.lower()
                if signer != wallet:
                    errors.append("the recovered signer is not walletAddress")
    if signer is not None and signer not in signers:
        errors.append(f"signer {signer} is not a pinned signer" if signers
                      else "no signer is pinned, so no signature is trusted")
    return {"valid": not errors, "signer": signer, "errors": errors}
