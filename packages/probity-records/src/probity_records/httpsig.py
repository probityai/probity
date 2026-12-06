"""The RFC 9421 HTTP message signature pieces this package's two signature profiles share.

The agent stamp (``stamp.py``, label ``probity``) and the possession signature (``possession.check_message_signature``,
label ``pop``) each sign a fixed list of covered components, in a fixed order, with fixed parameters, a fixed tag and a
pinned set of algorithms. What they share is here, read the same way for both:

- ``content_digest``: the RFC 9530 ``Content-Digest`` field of a body, exactly one ``sha-256`` Byte Sequence, computed
  over the content bytes as received, before any content coding is removed (RFC 9421 section 7.2.8, RFC 9530 section
  6.5);
- ``authority``: the ``@authority`` derived component (RFC 9421 section 2.2.3), from the one reader of a target URI in
  this package (``possession.http_uri_parts``);
- ``signature_base``: the section 2.5 signature base of ``@method``, ``@target-uri``, ``@authority``, then the covered
  fields, then ``@signature-params``, built from the request the verifier received, never from the signer's claims;
- ``field_lines``: a request's header lines of the named fields, names compared by ASCII case folding only;
- ``covered_params``: one signature input member checked against its profile's covered list, parameters, tag and
  algorithms.

Structured fields are read and written by the one strict RFC 8941 reader of the tree,
``agent_evidence_verify.structured_fields``, which refuses a repeated dictionary key or parameter.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Final

from agent_evidence_verify import structured_fields as sf  # type: ignore[import-untyped]

from . import (
    possession as _uri,  # possession imports this module; its URI reader is read at call time
)
from .core import ascii_lower

CONTENT_DIGEST_HEADER: Final = "content-digest"
SIGNATURE_INPUT_HEADER: Final = "signature-input"
SIGNATURE_HEADER: Final = "signature"
#: The parameters every profile here carries, exactly these.
PARAMS: Final = ("created", "expires", "nonce", "keyid", "alg", "tag")
MAX_NONCE_BYTES: Final = 128
#: The optional whitespace around a field value (RFC 9110 section 5.5): space and tab. Stripping with no argument
#: also removes U+001C to U+001F and every Unicode space, which JavaScript's ``trim`` does not.
OWS: Final = " \t"

Headers = Mapping[str, str] | Iterable[tuple[str, str]]


class SignatureInputInvalid(ValueError):
    """A signature input member that is not its profile's; the message says which part."""


def pairs(headers: Headers) -> list[tuple[str, str]]:
    return list(headers.items()) if isinstance(headers, Mapping) else [(n, v) for n, v in headers]


def field_lines(headers: Headers, names: Sequence[str]) -> dict[str, list[str]]:
    """The values of each named field, one per header line received, in order. A name compares by ASCII case folding
    only (A to Z): a platform's lower-casing also maps other characters, so ``Signature-ınput`` is not the field."""
    found: dict[str, list[str]] = {}
    for name, value in pairs(headers):
        lower = ascii_lower(name)
        if lower in names:
            found.setdefault(lower, []).append(value)
    return found


def content_digest(body: bytes | None) -> str:
    """The RFC 9530 ``Content-Digest`` field value of a body (None for none: the digest of no bytes)."""
    return sf.serialize_dictionary({"sha-256": sf.Item(hashlib.sha256(body or b"").digest())})


def sha256_member(value: str) -> bytes | None:
    """The digest a ``Content-Digest`` value carries when it is exactly one ``sha-256`` Byte Sequence with no
    parameters, else None (a value that is no RFC 8941 dictionary included)."""
    try:
        digests = sf.parse_dictionary(value)
    except sf.SFError:
        return None
    sha = digests.get("sha-256")
    if set(digests) != {"sha-256"} or not isinstance(sha, sf.Item) or sha.params or not isinstance(sha.value, bytes):
        return None
    return sha.value


def authority(target_uri: str) -> str:
    """The RFC 9421 ``@authority`` of a target URI: the host in lower case, the port only when it is not the default.
    ValueError for a target URI ``http_uri_parts`` refuses or one that carries a fragment."""
    scheme, host, port, _, rest = _uri.http_uri_parts(target_uri)  # one reader of a target URI, with the TypeScript twin
    if "#" in rest:
        raise ValueError(f"a stamped target carries no fragment: {target_uri[:120]!r}")
    return _uri.uri_authority(scheme, host, port)


def signature_base(*, method: str, target_uri: str, fields: Sequence[tuple[str, str]], params: Any) -> bytes:
    """The RFC 9421 section 2.5 signature base: ``@method``, ``@target-uri``, ``@authority``, each covered field (name,
    value received, without its optional whitespace), then ``@signature-params``. ValueError unless every line is
    single-line ASCII."""
    lines = [f'"@method": {method}', f'"@target-uri": {target_uri}', f'"@authority": {authority(target_uri)}',
             *(f'"{name}": {value.strip(OWS)}' for name, value in fields),
             f'"@signature-params": {sf.serialize_inner_list(params)}']  # fmt: skip
    base = "\n".join(lines)
    if not base.isascii() or any(c in base for c in "\r\0"):
        raise ValueError("the signature base is not single-line ASCII per component")
    return base.encode("ascii")


def params_member(covered: Sequence[str], params: Mapping[str, Any]) -> Any:
    """The signature input member for ``covered`` and ``params`` (an ``sf.InnerList``)."""
    return sf.InnerList([sf.Item(c) for c in covered], dict(params))


def covered_params(member: Any, *, covered: Sequence[str], algs: Sequence[str], tag: str) -> dict[str, Any]:
    """The parameters of one signature input member that covers exactly ``covered`` in that order (Strings, no
    parameters), carries exactly ``PARAMS``, an ``alg`` in ``algs`` and the ``tag`` (Strings, never Tokens), Integer
    ``created`` and ``expires``, and non-empty String ``nonce`` (ASCII, at most ``MAX_NONCE_BYTES``) and ``keyid``.
    SignatureInputInvalid otherwise."""
    if not isinstance(member, sf.InnerList):
        raise SignatureInputInvalid("the signature input is an inner list")
    if [i.value for i in member.items] != list(covered) or any(
            i.params or not isinstance(i.value, str) or isinstance(i.value, sf.Token) for i in member.items):
        raise SignatureInputInvalid("the covered components are exactly " + " ".join(covered))
    if set(member.params) != set(PARAMS):
        raise SignatureInputInvalid("the parameters are exactly " + ", ".join(PARAMS))
    p = member.params
    if p["alg"] not in algs or isinstance(p["alg"], sf.Token) or not isinstance(p["alg"], str):
        raise SignatureInputInvalid("alg is one of " + ", ".join(algs))
    if p["tag"] != tag or isinstance(p["tag"], sf.Token):
        raise SignatureInputInvalid(f"tag is {tag!r}")
    for name in ("created", "expires"):
        if isinstance(p[name], bool) or not isinstance(p[name], int):
            raise SignatureInputInvalid(f"{name} is an Integer")
    for name in ("nonce", "keyid"):
        if not isinstance(p[name], str) or isinstance(p[name], sf.Token) or not p[name]:
            raise SignatureInputInvalid(f"{name} is a non-empty String")
    if not p["nonce"].isascii() or len(p["nonce"]) > MAX_NONCE_BYTES:
        raise SignatureInputInvalid(f"nonce is at most {MAX_NONCE_BYTES} bytes")
    return dict(p)
