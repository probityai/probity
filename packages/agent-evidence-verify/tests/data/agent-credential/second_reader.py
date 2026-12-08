"""An independent SD-JWT reader: the Python standard library only, and nothing from agent_evidence_verify.

It reads a compact SD-JWT or SD-JWT+KB by another route than the package's parser: it decodes with ``base64`` and
``json`` directly, finds every digest reference breadth-first over the payload and the disclosed values instead of
rebuilding the payload depth-first, and judges the RFC 9901 section 7.1 rules over that reference list as a whole.
It does not verify signatures; it answers what the digests decide: accept or refuse, the digests used and sd_hash.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import string
from typing import Any

_ALPHABET = set(string.ascii_letters + string.digits + "-_")


def _b64(text: str) -> bytes:
    if not text or set(text) - _ALPHABET or len(text) % 4 == 1:
        raise ValueError("not unpadded base64url")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if base64.urlsafe_b64encode(raw).decode().rstrip("=") != text:
        raise ValueError("not the canonical spelling")
    return raw


def _no_repeats(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    names = [name for name, _ in pairs]
    if len(set(names)) != len(names):
        raise ValueError("a repeated member")
    return dict(pairs)


def _json(raw: bytes) -> Any:
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_repeats,
                      parse_constant=lambda name: (_ for _ in ()).throw(ValueError(name)))


def sha(text: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(text.encode("ascii")).digest()).decode().rstrip("=")


def read(text: str, plain: frozenset[str] = frozenset()) -> dict[str, Any]:
    """``{"verdict": "accept", "digests": [...], "sd_hash": ...}`` or ``{"verdict": "refuse", "why": ...}``."""
    try:
        return _read(text, plain)
    except (ValueError, KeyError, TypeError, IndexError, UnicodeError, binascii.Error) as exc:
        return {"verdict": "refuse", "why": str(exc)}


def _read(text: str, plain: frozenset[str]) -> dict[str, Any]:
    if not text.isascii() or any(c in string.whitespace for c in text):
        raise ValueError("not ASCII without whitespace")
    head, sep, rest = text.partition("~")
    if not sep:
        raise ValueError("no tilde")
    pieces = rest.split("~")
    kb, listed = pieces[-1], pieces[:-1]
    jwt = head.split(".")
    if len(jwt) != 3:
        raise ValueError("issuer JWT shape")
    header, payload = _json(_b64(jwt[0])), _json(_b64(jwt[1]))
    if jwt[2]:
        _b64(jwt[2])
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("issuer JWT parts are objects")
    if kb:
        parts = kb.split(".")
        if len(parts) != 3:
            raise ValueError("KB-JWT shape")
        for part in parts:
            _b64(part)
    found: dict[str, list[Any]] = {}
    for item in listed:
        content = _json(_b64(item))
        if not isinstance(content, list) or len(content) not in (2, 3):
            raise ValueError("disclosure shape")
        if not isinstance(content[0], str) or content[0] == "":
            raise ValueError("salt")
        if len(content) == 3 and (not isinstance(content[1], str) or content[1] in ("_sd", "...")):
            raise ValueError("claim name")
        if sha(item) in found:
            raise ValueError("disclosure repeated")
        found[sha(item)] = content
    if "_sd_alg" in payload and payload["_sd_alg"] != "sha-256":
        raise ValueError("_sd_alg")
    references: list[str] = []
    queue: list[tuple[Any, bool, bool]] = [(payload, True, False)]
    while queue:
        node, top, under_plain = queue.pop(0)
        if isinstance(node, dict):
            if "..." in node or ("_sd_alg" in node and not top):
                raise ValueError("misplaced ... or _sd_alg")
            if under_plain and "_sd" in node:
                raise ValueError("selectively disclosable member under a plain claim")
            sd = node.get("_sd", [])
            if not isinstance(sd, list):
                raise ValueError("_sd shape")
            names = {k for k in node if k not in ("_sd", "_sd_alg")}
            for ref in sd:
                if not isinstance(ref, str) or len(_b64(ref)) != 32:
                    raise ValueError("digest shape")
                references.append(ref)
                if ref in found:
                    content = found[ref]
                    if len(content) != 3:
                        raise ValueError("element disclosure in _sd")
                    if content[1] in names or (top and content[1] in plain):
                        raise ValueError("claim already present or plain")
                    names.add(content[1])
                    queue.append((content[2], False, under_plain))
            for name, value in node.items():
                if name not in ("_sd", "_sd_alg"):
                    queue.append((value, False, under_plain or (top and name in plain)))
        elif isinstance(node, list):
            for element in node:
                if isinstance(element, dict) and "..." in element:
                    if under_plain or len(element) != 1:
                        raise ValueError("element digest shape or under a plain claim")
                    ref = element["..."]
                    if not isinstance(ref, str) or len(_b64(ref)) != 32:
                        raise ValueError("digest shape")
                    references.append(ref)
                    if ref in found:
                        if len(found[ref]) != 2:
                            raise ValueError("claim disclosure in an array")
                        queue.append((found[ref][1], False, under_plain))
                else:
                    queue.append((element, False, under_plain))
    if len(set(references)) != len(references):
        raise ValueError("digest repeated")
    if set(found) - set(references):
        raise ValueError("disclosure unused")
    prefix = text[:len(text) - len(kb)]
    return {"verdict": "accept", "digests": sorted(set(found)), "sd_hash": sha(prefix)}
