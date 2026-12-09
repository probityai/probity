"""SD-JWT (RFC 9901): the one parser of the package for selective-disclosure JWTs and their Key Binding JWTs.

Every reader of an SD-JWT presentation goes through this module, so two readers never accept two different
spellings of one presentation or count one disclosure twice. The rules, each a named refusal:

* The compact serialization is ``<issuer JWT>~<disclosure>~...~<disclosure>~<KB-JWT or nothing>`` (RFC 9901
  section 4) in US-ASCII with no whitespace: an empty disclosure (``~~``), a missing final tilde, a trailing
  newline or any other separator variant is ``serialization_malformed``.
* Every component is unpadded base64url in its one canonical spelling (RFC 7515 section 2). A digest is taken over
  the disclosure's exact text, so a padded or standard-alphabet spelling would be a second digest of one disclosure:
  it is ``disclosure_not_canonical``, never re-encoded and re-hashed.
* A disclosure is a JSON array of three members (a claim) or two (an array element), its salt a non-empty string,
  its claim name a string other than ``_sd`` and ``...`` (``disclosure_malformed``).
* ``_sd_alg`` is ``sha-256`` or absent (its default), and only at the top level (``sd_alg_unsupported``). Every
  digest is the canonical base64url of 32 bytes (``digest_malformed``).
* Every digest appears once in the payload and the disclosures it reaches (``digest_repeated``); every disclosure
  is presented once (``disclosure_repeated``) and used once (``disclosure_unused``); a claim disclosure in an array
  slot or an element disclosure in an ``_sd`` list is ``disclosure_kind_mismatch``; a disclosure naming a claim
  already present at its level is ``disclosure_names_present_claim`` (RFC 9901 section 7.1).
* A profile names its plain claims (``plain``): a disclosure naming one at the top level is
  ``disclosure_names_plain_claim``, and an ``_sd`` member or ``...`` element anywhere under one is too, so a holder
  can never withhold one or any of its subclaims.
* ``sd_hash`` is taken over the exact presented bytes up to the last tilde (RFC 9901 section 4.3.1).

A JWS header never supplies a key: the caller passes the keys it pinned, and the algorithm list it accepts.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from . import jose
from .common import CaseError
from .json_input import parse_json

SHA256 = "sha-256"
#: The plain claims of an SD-JWT VC (draft-ietf-oauth-sd-jwt-vc, Registered JWT Claims) and, by the profile of
#: this package, ``iat`` and ``_sd_alg``: never disclosable, nor any of their subclaims.
PLAIN_VC_CLAIMS = frozenset({"iss", "nbf", "exp", "iat", "cnf", "vct", "vct#integrity", "aka_vcts", "status",
                             "_sd_alg"})
#: The signature algorithms an SD-JWT reader of this package verifies, each bound to its key type.
ALGORITHMS = frozenset({"EdDSA", "ES256"})
MAX_PRESENTATION_BYTES = 1 << 20
MAX_DISCLOSURES = 1024
MAX_TIME = 2**53 - 1
_JSON_SHAPE = {"max_depth": 32, "max_nodes": 1 << 16}
_PRIVATE_JWK_MEMBERS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})


class SdJwtError(ValueError):
    """A refusal: ``code`` names the rule the input broke."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def _refuse(code: str, detail: str = "") -> SdJwtError:
    return SdJwtError(code, detail)


def b64url_digest(data: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")


def disclosure_digest(text: str) -> str:
    """The digest of a disclosure: SHA-256 over the US-ASCII bytes of its base64url text (RFC 9901 section 4.2.3)."""
    return b64url_digest(text.encode("ascii"))


def _canonical(text: str, code: str) -> bytes:
    try:
        return jose.b64url_decode(text)
    except ValueError as exc:
        raise _refuse(code, "not canonical unpadded base64url") from exc


def _json(raw: bytes, code: str, *, max_bytes: int) -> Any:
    try:
        return parse_json(raw, max_bytes=max_bytes, **_JSON_SHAPE)
    except CaseError as exc:
        raise _refuse(code, str(exc)) from exc


def whole_seconds(value: Any) -> int | None:
    """A JWT NumericDate this package reads: an integer from 0 to 2**53 - 1, never a bool or a fraction."""
    if type(value) is int and 0 <= value <= MAX_TIME:
        return value
    return None


@dataclass(frozen=True)
class Jws:
    """A compact JWS: its exact text, decoded header and payload, signing input and signature."""

    text: str
    header: dict[str, Any]
    payload: dict[str, Any]
    signing_input: bytes
    signature: bytes


def parse_jws(text: str, code: str, *, max_bytes: int) -> Jws:
    """A compact JWS whose header and payload are JSON objects, in canonical base64url; ``crit`` is refused.

    ``code`` names the refusal for the caller's kind of JWS, and ``max_bytes`` the JSON size limit of each decoded
    part: every caller states its own (a presentation its 1 MiB bound, a status list token its 16 MiB bound). Nesting
    stays at most 32 deep and 65536 nodes. A part decodes to at most three quarters of its text, so this limit never
    binds before the caller's own bound on the text it passes.
    """
    parts = text.split(".")
    if len(parts) != 3 or not all(parts[:2]):
        raise _refuse(code, "not three base64url parts")
    header = _json(_canonical(parts[0], code), code, max_bytes=max_bytes)
    payload = _json(_canonical(parts[1], code), code, max_bytes=max_bytes)
    signature = _canonical(parts[2], code)
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise _refuse(code, "header and payload must be JSON objects")
    if not isinstance(header.get("alg"), str) or "crit" in header:
        raise _refuse(code, "alg must be a string and no crit extension is understood")
    return Jws(text, header, payload, (parts[0] + "." + parts[1]).encode("ascii"), signature)


def key_from_jwk(jwk: Any) -> tuple[str, Any]:
    """The algorithm and key of a public Ed25519 (OKP) or P-256 (EC) JWK; raise ValueError otherwise.

    A JWK carrying a private member, or marked for another use than signing, names no verification key here.
    """
    if not isinstance(jwk, dict) or _PRIVATE_JWK_MEMBERS & set(jwk) or not jose.jwk_signs(jwk):
        raise ValueError("not a public signing JWK")
    if jwk.get("kty") == "OKP" and set(jwk) - {"kid", "use", "key_ops", "alg"} != {"kty", "crv", "x"}:
        raise ValueError("an OKP key has exactly kty, crv and x")
    if jwk.get("kty") == "EC" and set(jwk) - {"kid", "use", "key_ops", "alg"} != {"kty", "crv", "x", "y"}:
        raise ValueError("an EC key has exactly kty, crv, x and y")
    alg, key = jose.public_key({"publicKeyJwk": jwk})
    if alg not in ALGORITHMS or ("alg" in jwk and jwk["alg"] != alg):
        raise ValueError("not an Ed25519 or P-256 key")
    if alg == "EdDSA" and jose.ed25519_weak_key(key):
        raise ValueError("an Ed25519 key that binds no signature")
    return alg, key


def verify_jws(jws: Jws, keys: Iterable[tuple[str, Any]], algorithms: frozenset[str] = ALGORITHMS) -> bool:
    """Whether one of ``keys`` (each bound to its algorithm) signed ``jws`` under an algorithm in ``algorithms``."""
    alg = jws.header["alg"]
    if alg not in algorithms or alg not in ALGORITHMS:
        return False
    return any(key_alg == alg and jose.verify_signature(alg, key, jws.signing_input, jws.signature)
               for key_alg, key in keys)


@dataclass(frozen=True)
class Disclosure:
    """One disclosure: its exact text and digest, salt, claim name (None for an array element) and value."""

    text: str
    digest: str
    salt: str
    name: str | None
    value: Any


def parse_disclosure(text: str) -> Disclosure:
    raw = _canonical(text, "disclosure_not_canonical")
    value = _json(raw, "disclosure_malformed", max_bytes=MAX_PRESENTATION_BYTES)
    if not isinstance(value, list) or len(value) not in (2, 3):
        raise _refuse("disclosure_malformed", "a disclosure is an array of two or three members")
    salt = value[0]
    if not isinstance(salt, str) or not salt:
        raise _refuse("disclosure_malformed", "the salt is a non-empty string")
    name = None
    if len(value) == 3:
        name = value[1]
        if not isinstance(name, str) or name in ("_sd", "..."):
            raise _refuse("disclosure_malformed", "the claim name is a string other than _sd and ...")
    return Disclosure(text, disclosure_digest(text), salt, name, value[-1])


@dataclass(frozen=True)
class Presentation:
    """An SD-JWT or SD-JWT+KB: the issuer-signed JWT, the disclosures in presented order and the KB-JWT, if any.

    ``sd_jwt_text`` is the exact presented prefix ``<issuer JWT>~<D1>~...~<Dn>~`` that ``sd_hash`` covers.
    """

    text: str
    issuer_jwt: Jws
    disclosures: tuple[Disclosure, ...]
    kb_jwt: Jws | None
    sd_jwt_text: str


def parse(text: Any) -> Presentation:
    """Split and decode a compact SD-JWT or SD-JWT+KB; every component is checked before any digest is compared."""
    if not isinstance(text, str) or not text.isascii() or len(text) > MAX_PRESENTATION_BYTES:
        raise _refuse("serialization_malformed", "US-ASCII text within the size bound")
    if any(ch.isspace() or not ch.isprintable() for ch in text):
        raise _refuse("serialization_malformed", "whitespace or a control character")
    parts = text.split("~")
    if len(parts) < 2:
        raise _refuse("serialization_malformed", "no tilde after the issuer-signed JWT")
    middle = parts[1:-1]
    if len(middle) > MAX_DISCLOSURES:
        raise _refuse("serialization_malformed", "too many disclosures")
    if any(part == "" for part in middle):
        raise _refuse("serialization_malformed", "an empty disclosure")
    issuer_jwt = parse_jws(parts[0], "issuer_jwt_malformed", max_bytes=MAX_PRESENTATION_BYTES)
    disclosures = tuple(parse_disclosure(part) for part in middle)
    if len({d.digest for d in disclosures}) != len(disclosures):
        raise _refuse("disclosure_repeated", "one disclosure presented twice")
    kb_jwt = parse_jws(parts[-1], "kb_jwt_malformed", max_bytes=MAX_PRESENTATION_BYTES) if parts[-1] else None
    return Presentation(text, issuer_jwt, disclosures, kb_jwt, text[:len(text) - len(parts[-1])])


def sd_hash(presentation: Presentation) -> str:
    """The base64url SHA-256 of the exact presented ``<issuer JWT>~<D1>~...~<Dn>~`` bytes."""
    return b64url_digest(presentation.sd_jwt_text.encode("ascii"))


def _digest_text(value: Any) -> str:
    if not isinstance(value, str):
        raise _refuse("digest_malformed", "a digest is a string")
    try:
        raw = jose.b64url_decode(value)
    except ValueError as exc:
        raise _refuse("digest_malformed", "a digest is canonical base64url") from exc
    if len(raw) != 32:
        raise _refuse("digest_malformed", "a sha-256 digest is 32 bytes")
    return value


def _forbid_digests(value: Any) -> None:
    """No ``_sd`` member and no ``...`` element anywhere under ``value`` (a plain claim and its subclaims)."""
    if isinstance(value, dict):
        if "_sd" in value or "..." in value or "_sd_alg" in value:
            raise _refuse("disclosure_names_plain_claim", "a plain claim carries a selectively disclosable member")
        for item in value.values():
            _forbid_digests(item)
    elif isinstance(value, list):
        for item in value:
            _forbid_digests(item)


class _Walk:
    """RFC 9901 section 7.1 step 3 over one payload, with the digest and disclosure accounting of steps 4 and 5."""

    def __init__(self, disclosures: Sequence[Disclosure], plain: frozenset[str]) -> None:
        self.by_digest = {d.digest: d for d in disclosures}
        self.seen: set[str] = set()
        self.used: set[str] = set()
        self.plain = plain

    def _see(self, digest: str) -> Disclosure | None:
        if digest in self.seen:
            raise _refuse("digest_repeated", "one digest referenced twice")
        self.seen.add(digest)
        found = self.by_digest.get(digest)
        if found is not None:
            self.used.add(digest)
        return found

    def value(self, value: Any, top: bool = False) -> Any:
        if isinstance(value, dict):
            return self.object(value, top)
        if isinstance(value, list):
            return self.array(value)
        return value

    def object(self, obj: dict[str, Any], top: bool) -> dict[str, Any]:
        if "..." in obj:
            raise _refuse("digest_malformed", "a ... member outside an array element")
        if "_sd_alg" in obj and not top:
            raise _refuse("sd_alg_unsupported", "_sd_alg is a top-level claim")
        out: dict[str, Any] = {}
        for name, item in obj.items():
            if name in ("_sd", "_sd_alg"):
                continue
            if top and name in self.plain:
                _forbid_digests(item)
                out[name] = item
            else:
                out[name] = self.value(item)
        digests = obj.get("_sd", [])
        if not isinstance(digests, list):
            raise _refuse("digest_malformed", "_sd is an array of digests")
        for raw in digests:
            found = self._see(_digest_text(raw))
            if found is None:
                continue  # a decoy, or a claim the holder did not disclose
            if found.name is None:
                raise _refuse("disclosure_kind_mismatch", "an array-element disclosure in an _sd list")
            if top and found.name in self.plain:
                raise _refuse("disclosure_names_plain_claim", f"{found.name} is never disclosable")
            if found.name in obj or found.name in out:
                raise _refuse("disclosure_names_present_claim", f"{found.name} is already present")
            out[found.name] = self.value(found.value)
        return out

    def array(self, items: list[Any]) -> list[Any]:
        out = []
        for item in items:
            if isinstance(item, dict) and "..." in item:
                if len(item) != 1:
                    raise _refuse("digest_malformed", "an array-element digest object has one member")
                found = self._see(_digest_text(item["..."]))
                if found is None:
                    continue
                if found.name is not None:
                    raise _refuse("disclosure_kind_mismatch", "a claim disclosure in an array slot")
                out.append(self.value(found.value))
            else:
                out.append(self.value(item))
        return out


def process(payload: dict[str, Any], disclosures: Sequence[Disclosure],
            plain: frozenset[str] = frozenset()) -> dict[str, Any]:
    """The processed payload (RFC 9901 section 7.1 steps 3 to 5), or a refusal.

    ``plain`` names the top-level claims a profile never lets a holder withhold.
    """
    if "_sd_alg" in payload and payload["_sd_alg"] != SHA256:
        raise _refuse("sd_alg_unsupported", "only sha-256")
    walk = _Walk(disclosures, plain)
    processed = walk.object(payload, top=True)
    if walk.used != set(walk.by_digest):
        raise _refuse("disclosure_unused", "a disclosure no digest references")
    return processed


@dataclass(frozen=True)
class KeyBinding:
    """The verified KB-JWT claims a verifier compares with its own request."""

    iat: int
    aud: str
    nonce: str


def holder_key(cnf: Any) -> tuple[str, Any]:
    """The holder's key from a ``cnf`` claim of exactly one ``jwk`` member (RFC 7800 section 3.2)."""
    if not isinstance(cnf, dict) or set(cnf) != {"jwk"}:
        raise _refuse("cnf_malformed", "cnf holds exactly one jwk")
    try:
        return key_from_jwk(cnf["jwk"])
    except ValueError as exc:
        raise _refuse("cnf_malformed", str(exc)) from exc


def verify_key_binding(presentation: Presentation, key: tuple[str, Any],
                       algorithms: frozenset[str] = ALGORITHMS) -> KeyBinding:
    """The KB-JWT checks of RFC 9901 section 7.3 step 5 that need no verifier state; the caller compares the rest."""
    kb = presentation.kb_jwt
    if kb is None:
        raise _refuse("key_binding_missing", "an SD-JWT+KB is required")
    if kb.header.get("typ") != "kb+jwt":
        raise _refuse("kb_jwt_typ", "typ is kb+jwt")
    if not verify_jws(kb, [key], algorithms):
        raise _refuse("kb_jwt_signature", "not signed by the key cnf names")
    claims = kb.payload
    iat = whole_seconds(claims.get("iat"))
    aud, nonce, bound = claims.get("aud"), claims.get("nonce"), claims.get("sd_hash")
    if iat is None or not isinstance(aud, str) or not isinstance(nonce, str) or not isinstance(bound, str):
        raise _refuse("kb_jwt_malformed", "iat an integer; aud, nonce and sd_hash strings")
    if bound != sd_hash(presentation):
        raise _refuse("kb_jwt_sd_hash", "sd_hash is not over the presented bytes")
    return KeyBinding(iat, aud, nonce)
