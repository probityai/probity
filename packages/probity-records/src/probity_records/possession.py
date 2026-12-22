"""Proof of possession: verify that the party presenting a grant holds the key its ``cnf`` names.

Every grant names a confirmation key (RFC 7800 section 3.1) in ``cnf``, by exactly one method:

- ``jkt``: the RFC 7638 SHA-256 thumbprint of the holder's public JWK (RFC 9449 section 6.1). The holder proves
  possession on each request with a DPoP proof (RFC 9449 section 4) signed by that key.
- ``x5t#S256``: the SHA-256 thumbprint of the holder's client certificate (RFC 8705 section 3.1). The holder
  proves possession by completing mutual TLS with that certificate at the endpoint that checks the grant.

A ``jkt`` key can also prove possession with an RFC 9421 HTTP message signature labelled ``pop``
(``check_message_signature``): it covers the method, the target URI, its authority, the RFC 9530 content digest of the
body and the ``Authorization`` field, so the body and the access token are bound to the request the way the DPoP content
digest claim and ``ath`` bind them. A request carries exactly one proof form.

Everything here is a stateless check: ``check_dpop``, ``check_message_signature`` and ``check_client_certificate``
verify one proof against an issuer-signed ``cnf``, and ``check_possession`` picks the check the ``cnf`` method names. None of them
remembers a proof. A DPoP proof is single-use, and the record of each use is what lets anyone check that offline:
``possession_record`` is the form a tool-call record carries, ``possession_record_problem`` verifies it against
the grant's ``cnf``, and ``duplicate_proofs`` finds a proof a journal shows spent by two permits. An offline reader
judges a proof's time only against ``checked``, the clock its online check read (``admit_window``); the journal's ``at``
orders the chain and dates nothing about a proof.
``proof_key`` is the single-use key, so a live store and the offline check count the same thing.

The DPoP checks follow RFC 9449 section 4.3 and the ANS SDK ``pop`` verifier (ans-sdk-go ``pop/``, Apache-2.0,
commit a36e0195b2dc): strict header, pinned algorithms, the content digest claim ``ans_content_digest`` so a hop
that terminates TLS cannot rewrite the body, and ``ath`` if and only if a token is presented. Two choices differ
from ANS: the accepted key is the one the issuer-signed ``cnf`` names (the header's ``jwk`` is trusted only after
its thumbprint matches), and both ES256 and EdDSA (Ed25519) are accepted.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from . import httpsig
from .certificate import CertificateRefused, certificate_facts, spki_key
from .core import (
    MAX_EXACT_INT,
    TOKEN_MAX_DEPTH,
    JsonRefused,
    Signer,
    admitted_loads,
    ascii_lower,
    decimal,
    exact_int,
    same_text,
    unb64,
)
from .grants import micros
from .identity import b64url, has_private_member, jwk_thumbprint, unb64url
from .identity import public_jwk as jwk_bytes
from .server_nonce import MAX_NONCE_LIFE_S, ReplicaNonce

CNF_METHODS = ("jkt", "x5t#S256")
DPOP_TYP = "dpop+jwt"
DPOP_ALGS = ("ES256", "EdDSA")
CONTENT_DIGEST_CLAIM = "ans_content_digest"
MAX_PROOF_BYTES = 8 << 10
MAX_JTI_BYTES = 128
DEFAULT_SKEW = 120
REPLAY_GRACE = 5
_HEADER_MEMBERS = {"typ", "alg", "jwk", "x5c"}
_JWK_MEMBERS = {"ES256": ("crv", "kty", "x", "y"), "EdDSA": ("crv", "kty", "x")}
_JWK_CURVE = {"ES256": ("EC", "P-256"), "EdDSA": ("OKP", "Ed25519")}


# ---------- binding profiles ----------

#: Each binding profile a possession record can name, and the proof method that carries it (None: no record).
BINDING_PROFILES: Final = {"dpop-content-digest": "dpop", "httpsig-content-digest": "httpsig", "mtls": "mtls",
                           "dpop": "dpop", "bearer": None}
#: The profiles that bind the request's arguments: a content digest the holder signed, or the TLS channel.
ARGUMENTS_BOUND: Final = frozenset({"dpop-content-digest", "httpsig-content-digest", "mtls"})
#: How a proof was made fresh: a server nonce this replica issued, or only the verifier's clock.
FRESHNESS: Final = ("server-nonce", "clock")
#: The printed label of each binding profile, word for word.
BINDING_LABELS: Final = {
    "dpop-content-digest": "holder-bound, arguments bound (DPoP and the content digest claim)",
    "httpsig-content-digest": "holder-bound, arguments bound (RFC 9421 signature over content-digest, RFC 9530)",
    "mtls": "holder-bound, arguments bound to the TLS channel (mutual TLS, RFC 8705); not bound past the TLS terminator",
    "dpop": "holder-bound, arguments not bound",
    "bearer": "not holder-bound",
}
FRESHNESS_LABELS: Final = {"server-nonce": f"fresh by server nonce, at most {MAX_NONCE_LIFE_S} s",
                           "clock": "no freshness challenge"}
#: The label of a record written before records named their profile: read, never counted as arguments bound.
UNRECORDED_LABEL: Final = "holder-bound, binding not recorded"


# ---------- confirmation (cnf) ----------

def _is_digest(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 43:
        return False
    try:
        return len(unb64url(value)) == 32 and b64url(unb64url(value)) == value
    except (ValueError, TypeError):
        return False


def cnf_problem(cnf: Any) -> str | None:
    """None when ``cnf`` names exactly one confirmation method with a well-formed SHA-256 thumbprint."""
    if cnf is None:
        return "cnf_missing"
    if not isinstance(cnf, dict) or len(cnf) != 1:
        return "cnf_invalid"
    (method, value), = cnf.items()
    if method not in CNF_METHODS or not _is_digest(value):
        return "cnf_invalid"
    return None


def public_jwk(key: Any) -> dict[str, str]:
    """The public JWK of an EC P-256 or Ed25519 key (private or public), with only the RFC 7638 members."""
    if isinstance(key, Signer):
        key = key.key
    if isinstance(key, Ed25519PrivateKey | ec.EllipticCurvePrivateKey):
        key = key.public_key()
    if isinstance(key, Ed25519PublicKey):
        return {"crv": "Ed25519", "kty": "OKP", "x": b64url(key.public_bytes(Encoding.Raw, PublicFormat.Raw))}
    if isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1):
        nums = key.public_numbers()
        return {"crv": "P-256", "kty": "EC", "x": b64url(nums.x.to_bytes(32, "big")),
                "y": b64url(nums.y.to_bytes(32, "big"))}
    raise ValueError("key_unsupported")


def cnf_for_jwk(jwk: Mapping[str, Any]) -> dict[str, str]:
    return {"jkt": jwk_thumbprint(jwk)}


def cnf_for_signer(signer: Signer) -> dict[str, str]:
    """The ``cnf`` that lets the grant's Ed25519 holder key also present the grant."""
    return cnf_for_jwk(public_jwk(signer))


def cnf_for_certificate(der: bytes) -> dict[str, str]:
    return {"x5t#S256": b64url(hashlib.sha256(der).digest())}


# ---------- DPoP ----------

@dataclass(frozen=True)
class DpopProof:
    """A DPoP proof that passed every RFC 9449 section 4.3 check. It stays single-use: ``proof_key`` names it,
    and ``replay_exp`` is the last second at which it could still pass the freshness check. ``checked`` is the whole
    second of the verifier's clock the check compared ``iat`` with: the one time an offline reader judges the proof
    against. ``nonce_issued`` is the second the server nonce it carried was issued, None when the verifier required no
    server nonce."""

    jkt: str
    jti: str
    iat: int
    replay_exp: int
    checked: int
    nonce_issued: int | None = None
    binding: str = "dpop-content-digest"
    freshness: str = "clock"


def _segment_json(segment: str) -> Any:
    """One DPoP segment as JSON, read by the package's strict reader; ``JsonRefused`` otherwise."""
    return admitted_loads(unb64url(segment), max_depth=TOKEN_MAX_DEPTH)  # unb64url reads only the canonical spelling


def _segment_refusal(exc: ValueError) -> str:
    """The registered code for a segment that did not read: a repeated member, or anything else malformed."""
    duplicate = isinstance(exc, JsonRefused) and exc.variant == "DuplicateMember"
    return "dpop_duplicate_member" if duplicate else "dpop_malformed"


#: RFC 3986 section 2: the only characters a URI is written with (unreserved, reserved, and ``%`` followed by two hex
#: digits). Anything else (a space, a control byte, a tab or line break, a non-ASCII character, a backslash) makes the
#: text something other than the request URI it is compared with (RFC 9449 section 4.3). Python's ``urlsplit`` strips
#: leading spaces and C0 controls and deletes tabs and line breaks, so the reader refuses them before it splits.
_URI_TEXT = re.compile(r"(?:[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=]|%[0-9A-Fa-f]{2})*")
#: scheme "://" authority path, then a query or fragment (RFC 3986 section 3).
_HTU_PARTS = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]*)://([^/?#]*)([^?#]*)([?#].*)?", re.DOTALL)
_IP_LITERAL = re.compile(r"\[([0-9A-Fa-f:.]+)\](?::([0-9]*))?")
_REG_NAME = re.compile(r"[A-Za-z0-9\-._~!$&'()*+,;=%]+")
#: ``grammar/target-uri.json``: any number of leading zeros, then at most five digits; never ``int`` on the whole run
#: (Python refuses a run of more than 4300 digits, JavaScript reads it).
PORT = re.compile(r"0*([0-9]{1,5})")
#: The default port of each scheme an http target URI may carry.
DEFAULT_PORTS: Final = {"http": 80, "https": 443}


def http_uri_parts(url: object) -> tuple[str, str, int | None, str, str]:
    """(scheme, host, port, path, rest) of an absolute http or https URI; ``rest`` is its query and fragment text.

    The one reader of a request target in this package (a DPoP ``htu`` and a stamp's ``@target-uri``), with the
    TypeScript twin ``httpUriParts``: the text is read only when it is written in the RFC 3986 alphabet, so a space, a
    control byte, a tab or line break, a non-ASCII character or a backslash is ``ValueError`` (Python's ``urlsplit``
    strips or deletes some of them and WHATWG URL parsing rewrites others, so two readers would see two URIs). Scheme
    and host come back in lower case, a bracketed IP literal keeps its brackets, and userinfo (RFC 9110 section 4.2.4),
    an empty host, and an empty, non-numeric or out-of-range port are ``ValueError``."""
    if not isinstance(url, str) or not _URI_TEXT.fullmatch(url):
        raise ValueError("uri_not_in_the_uri_alphabet")
    parts = _HTU_PARTS.fullmatch(url)
    if parts is None:
        raise ValueError("uri_not_absolute")
    scheme, authority, path, rest = ascii_lower(parts[1]), parts[2], parts[3], parts[4] or ""
    if scheme not in DEFAULT_PORTS or "@" in authority:
        raise ValueError("uri_not_absolute")
    literal = _IP_LITERAL.fullmatch(authority)
    if literal is not None:
        host, port_text = f"[{ascii_lower(literal[1])}]", literal[2]
    elif "[" in authority or "]" in authority:
        raise ValueError("uri_not_absolute")
    else:
        name, colon, after = authority.partition(":")
        host, port_text = ascii_lower(name), (after if colon else None)
        if not _REG_NAME.fullmatch(host):
            raise ValueError("uri_not_absolute")
    if port_text is None:
        return scheme, host, None, path, rest
    digits = PORT.fullmatch(port_text)
    if digits is None or decimal(digits[1]) > 65535:
        raise ValueError("uri_port_invalid")
    return scheme, host, decimal(digits[1]), path, rest


def uri_authority(scheme: str, host: str, port: int | None) -> str:
    """The host, with the port only when it is not the scheme's default (RFC 9421 ``@authority``, RFC 9449 htu)."""
    return host if port is None or port == DEFAULT_PORTS[scheme] else f"{host}:{port}"


def normalize_htu(url: str) -> str:
    """RFC 9449 section 4.3 target URI: scheme and host lower case, default port dropped, no query or fragment,
    an empty path as ``/``. The path is otherwise compared exactly; ``ValueError`` as ``http_uri_parts`` refuses."""
    scheme, host, port, path, _ = http_uri_parts(url)
    return f"{scheme}://{uri_authority(scheme, host, port)}{path or '/'}"


class _JwkRefused(ValueError):
    """A proof's header key that is refused; the message is the refusal code the proof check reports."""


def _load_jwk(alg: str, jwk: Any) -> Any:
    """The public key of a JWK of exactly the shape ``alg`` takes, or ``_JwkRefused`` naming the defect."""
    if not isinstance(jwk, dict):
        raise _JwkRefused("dpop_jwk_invalid")
    if has_private_member(jwk):
        raise _JwkRefused("dpop_jwk_private")
    kty, crv = _JWK_CURVE[alg]
    if set(jwk) != set(_JWK_MEMBERS[alg]) or jwk.get("kty") != kty or jwk.get("crv") != crv:
        raise _JwkRefused("dpop_jwk_invalid")
    try:
        raw = jwk_bytes(jwk)  # identity.public_jwk: canonical members, full-size coordinates, nothing private
        if alg == "EdDSA":
            return Ed25519PublicKey.from_public_bytes(raw["x"])
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + raw["x"] + raw["y"])
    except (ValueError, TypeError, KeyError) as exc:
        raise _JwkRefused("dpop_jwk_invalid") from exc


def _verify_sig(alg: str, key: Any, signing_input: bytes, sig: bytes) -> bool:
    try:
        if alg == "EdDSA":
            key.verify(sig, signing_input)
        else:
            if len(sig) != 64:
                return False
            der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
            key.verify(der, signing_input, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return False
    return True


def _x5c_problem(x5c: Any, jwk: Mapping[str, Any]) -> str | None:
    """An ``x5c`` is tolerated only as one certificate presenting the very key in ``jwk``."""
    if not isinstance(x5c, list) or len(x5c) != 1 or not isinstance(x5c[0], str):
        return "dpop_x5c_invalid"
    try:  # one DER certificate (certificate.py: no PEM, no byte after it, no second encoding); unb64: canonical only
        presented = spki_key(certificate_facts(unb64(x5c[0])).spki)
    except ValueError:
        return "dpop_x5c_invalid"
    if presented is None:  # neither an Ed25519 nor a P-256 key
        return "dpop_x5c_invalid"
    held = {m: unb64url(jwk[m]) for m in ("x", "y") if m in jwk}  # the proof key's coordinates; _load_jwk read it
    same = (presented["kty"], presented["crv"]) == (jwk["kty"], jwk["crv"]) and all(
        presented[m] == held[m] for m in held)
    return None if same else "dpop_x5c_key_mismatch"


def _header(segment: str, expected_jkt: str) -> tuple[str, Any, str | None]:
    """(alg, public key, None) for a header that passes, or ("", None, refusal)."""
    try:
        h = _segment_json(segment)
    except ValueError as exc:
        return "", None, _segment_refusal(exc)
    if not isinstance(h, dict):
        return "", None, "dpop_malformed"
    if set(h) - _HEADER_MEMBERS:
        return "", None, "dpop_header_member_unknown"
    if h.get("typ") != DPOP_TYP:
        return "", None, "dpop_typ_invalid"
    alg = h.get("alg")
    if alg not in DPOP_ALGS:
        return "", None, "dpop_alg_not_allowed"
    try:
        key = _load_jwk(alg, h.get("jwk"))
    except _JwkRefused as exc:
        return "", None, str(exc)
    if "x5c" in h:
        problem = _x5c_problem(h["x5c"], h["jwk"])
        if problem:
            return "", None, problem
    if not same_text(jwk_thumbprint(h["jwk"]), expected_jkt):
        return "", None, "dpop_key_not_confirmed"
    return alg, key, None


def _jti_ok(jti: Any) -> bool:
    """A non-empty string of at most ``MAX_JTI_BYTES`` UTF-8 bytes; a lone surrogate counts as its three bytes."""
    return isinstance(jti, str) and bool(jti) and len(jti.encode("utf-8", "surrogatepass")) <= MAX_JTI_BYTES


def _int_claim(value: Any) -> bool:
    return exact_int(value)


def _claims_problem(p: Any, method: str, url: str, now: int, skew: int, access_token: str | None,
                    content: bytes, admit: frozenset[str], nonce: ReplicaNonce | None = None) -> str | None:
    if not isinstance(p, dict):
        return "dpop_malformed"
    if p.get("htm") != method:
        return "dpop_htm_mismatch"
    try:
        if not isinstance(p.get("htu"), str) or normalize_htu(p["htu"]) != normalize_htu(url):
            return "dpop_htu_mismatch"
    except ValueError:
        return "dpop_htu_mismatch"
    if access_token is None:
        if "ath" in p:
            return "dpop_ath_unexpected"
    elif "ath" not in p:
        return "dpop_ath_missing"
    elif (not isinstance(access_token, str) or not access_token.isascii()
          or not same_text(p["ath"], b64url(hashlib.sha256(access_token.encode("ascii")).digest()))):
        return "dpop_ath_mismatch"  # a token that is not ASCII is none a proof can have hashed
    if not _int_claim(p.get("iat")):
        return "dpop_malformed"
    if p["iat"] < now - skew:
        return "dpop_iat_stale"
    if p["iat"] > now + skew:
        return "dpop_iat_future"
    if not _jti_ok(p.get("jti")):
        return "dpop_jti_invalid"
    if nonce is not None:  # RFC 9449 section 4.3 item 10: only when the server provided a nonce
        problem = nonce.problem(p.get("nonce"), now)
        if problem:
            return problem
    digest = p.get(CONTENT_DIGEST_CLAIM)
    if digest is None:  # plain DPoP: holder-bound, arguments not bound
        return None if "dpop" in admit else "dpop_content_unbound"
    if not same_text(digest, b64url(hashlib.sha256(content).digest())):
        return "dpop_content_mismatch"
    return None if "dpop-content-digest" in admit else "possession_binding_not_admitted"


def check_dpop(proof: str, method: str, url: str, at: str, *, expected_jkt: str, access_token: str | None,
               content: bytes = b"", skew: int = DEFAULT_SKEW, admit: frozenset[str] = ARGUMENTS_BOUND,
               nonce: ReplicaNonce | None = None) -> tuple[DpopProof | None, str]:
    """Every RFC 9449 section 4.3 check of one proof that needs no memory of earlier proofs.

    ``url`` is the verifier's own external URL for the request, never one built from the client's Host
    header. ``expected_jkt`` comes from issuer-signed content (the grant's ``cnf``, the token's ``cnf``),
    never from the proof. With a ``nonce`` checker the proof's ``nonce`` claim must be a server nonce this replica
    issued within its life (section 4.3 item 10, ``ReplicaNonce.problem``), and the proof is remembered only until
    that life ends; without one a ``nonce`` claim is not read, because the server provided none. The configuration
    decides which, never the request. ``admit`` is the binding profiles the caller accepts: a proof with no content
    digest claim is plain ``dpop`` (``dpop_content_unbound`` unless admitted), one with the claim is
    ``dpop-content-digest`` (``possession_binding_not_admitted`` unless admitted). Returns the proof or the refusal
    code; the proof names its ``binding`` and its ``freshness``."""
    skew_problem(skew)  # the online skew is held to the range the offline readers admit
    if not isinstance(proof, str) or not proof.isascii():  # a request header is ASCII; the signing input is built from it
        return None, "dpop_malformed"
    if len(proof) > MAX_PROOF_BYTES:
        return None, "dpop_too_large"
    parts = proof.split(".")
    if len(parts) != 3 or not all(parts):
        return None, "dpop_malformed"
    head, body, sig = parts
    alg, key, problem = _header(head, expected_jkt)
    if problem:
        return None, problem
    try:
        signature = unb64url(sig)
    except (ValueError, TypeError):
        return None, "dpop_malformed"
    if not _verify_sig(alg, key, f"{head}.{body}".encode("ascii"), signature):
        return None, "dpop_signature_unverified"
    try:
        claims = _segment_json(body)
    except ValueError as exc:
        return None, _segment_refusal(exc)
    now = micros(at) // 1_000_000  # whole seconds, by floor
    problem = _claims_problem(claims, method, url, now, skew, access_token, content, admit, nonce)
    if problem:
        return None, problem
    binding = "dpop" if claims.get(CONTENT_DIGEST_CLAIM) is None else "dpop-content-digest"
    if nonce is None:
        return DpopProof(jkt=expected_jkt, jti=claims["jti"], iat=claims["iat"],
                         replay_exp=claims["iat"] + skew + REPLAY_GRACE, checked=now, binding=binding), "ok"
    issued = nonce.issued_at(claims["nonce"])
    return DpopProof(jkt=expected_jkt, jti=claims["jti"], iat=claims["iat"],
                     replay_exp=min(claims["iat"] + skew, issued + nonce.life_s) + REPLAY_GRACE, checked=now,
                     nonce_issued=issued, binding=binding, freshness="server-nonce"), "ok"


def sign_dpop(key: Any, method: str, url: str, *, iat: int, jti: str, access_token: str | None = None,
              content: bytes | None = b"", nonce: str | None = None) -> str:
    """A DPoP proof by ``key`` (EC P-256 or Ed25519, or a ``Signer``) for one request. ``content`` None leaves
    the content digest claim out, which a verifier requiring content binding refuses; ``nonce`` is the server nonce
    the proof answers (RFC 9449 section 8), None for none."""
    if isinstance(key, Signer):
        key = key.key
    jwk = public_jwk(key)
    alg = "EdDSA" if jwk["kty"] == "OKP" else "ES256"
    claims: dict[str, Any] = {"htm": method, "htu": normalize_htu(url), "iat": iat, "jti": jti}
    if access_token is not None:
        claims["ath"] = b64url(hashlib.sha256(access_token.encode("ascii")).digest())
    if content is not None:
        claims[CONTENT_DIGEST_CLAIM] = b64url(hashlib.sha256(content).digest())
    if nonce is not None:
        claims["nonce"] = nonce
    head = b64url(json.dumps({"alg": alg, "jwk": jwk, "typ": DPOP_TYP}, separators=(",", ":")).encode())
    body = b64url(json.dumps(claims, separators=(",", ":")).encode())
    signing_input = f"{head}.{body}".encode("ascii")
    if alg == "EdDSA":
        sig = key.sign(signing_input)
    else:
        r, s = decode_dss_signature(key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{head}.{body}.{b64url(sig)}"


# ---------- mutual TLS ----------

def check_client_certificate(der: bytes | None, expected: str, at: str) -> str:
    """``ok`` when ``der`` (the certificate the TLS endpoint authenticated) has the confirmed thumbprint and is
    within its validity period at ``at``."""
    if der is None:
        return "mtls_certificate_missing"
    if not same_text(cnf_for_certificate(der)["x5t#S256"], expected):
        return "mtls_certificate_not_confirmed"
    try:
        facts = certificate_facts(der)
    except CertificateRefused:
        return "mtls_certificate_invalid"
    when = micros(at)
    if when < facts.not_before:
        return "mtls_certificate_not_yet_valid"
    if when > facts.not_after:
        return "mtls_certificate_expired"
    return "ok"


# ---------- RFC 9421 message signature (label pop) ----------

#: The possession signature: its label, tag, covered components (exactly these, in this order) and algorithms. The
#: label and tag differ from the agent stamp's, so neither stands in for the other (RFC 9421 sections 7.2.5, 7.2.7).
POP_LABEL: Final = "pop"
POP_TAG: Final = "probity-possession/v1"
AUTHORIZATION_HEADER: Final = "authorization"
POP_COVERED: Final = ("@method", "@target-uri", "@authority", httpsig.CONTENT_DIGEST_HEADER, AUTHORIZATION_HEADER)
#: Each algorithm (RFC 9421 sections 3.3.6 and 3.3.4) and the JWK shape it takes (section 7.3.6: no downgrade).
POP_ALGS: Final = {"ed25519": "EdDSA", "ecdsa-p256-sha256": "ES256"}
#: The longest a possession signature lives, in seconds, and how far ahead of the verifier's clock ``created`` may be.
POP_MAX_LIFETIME: Final = 15
POP_CREATED_AHEAD: Final = 5
#: The client part of a nonce that carries a server nonce: 16 to 43 base64url characters.
_CLIENT_PART = re.compile(r"[A-Za-z0-9_-]{16,43}")
#: A field value's characters (RFC 9110 section 5.5): visible ASCII, space and tab.
_FIELD_TEXT = re.compile(r"[\t\x20-\x7e]*")
_POP_FIELDS: Final = (httpsig.SIGNATURE_INPUT_HEADER, httpsig.SIGNATURE_HEADER, httpsig.CONTENT_DIGEST_HEADER,
                      AUTHORIZATION_HEADER)
#: An auth-scheme (RFC 9110 section 11.1, a token), then one space, then the credentials.
_AUTHORIZATION = re.compile(r"([!#$%&'*+\-.^_`|~0-9A-Za-z]+) (.+)", re.DOTALL)


@dataclass(frozen=True)
class MessageSignatureProof:
    """A ``pop`` message signature that passed every check. It stays single-use: ``proof_key(jkt, jti)`` names it, where
    ``jti`` is the signature's ``nonce``; ``iat`` is its ``created`` and ``replay_exp`` the last second a store must
    remember it. ``checked`` is the whole second of the verifier's clock the check compared ``created`` and ``expires``
    with. ``nonce_issued`` is the second the server nonce it carried was issued, None when the verifier required no
    server nonce."""

    jkt: str
    jti: str
    iat: int
    replay_exp: int
    checked: int
    nonce_issued: int | None = None
    binding: str = "httpsig-content-digest"
    freshness: str = "clock"


def carries_message_signature(headers: httpsig.Headers | None) -> bool:
    """Whether a request's header lines offer a ``pop`` signature: a ``Signature-Input`` or ``Signature`` line naming
    the label, or one that is not a structured dictionary (it cannot be shown not to). Another signer's members are not
    one."""
    if headers is None:
        return False
    for values in httpsig.field_lines(headers, (httpsig.SIGNATURE_INPUT_HEADER, httpsig.SIGNATURE_HEADER)).values():
        for value in values:
            try:
                if POP_LABEL in httpsig.sf.parse_dictionary(value):
                    return True
            except httpsig.sf.SFError:
                return True
    return False


def _pop_fields(headers: httpsig.Headers) -> tuple[dict[str, str] | None, str]:
    """The four fields of a ``pop`` signature, one line each, or None and the refusal."""
    found = httpsig.field_lines(headers, _POP_FIELDS)
    if httpsig.SIGNATURE_INPUT_HEADER not in found and httpsig.SIGNATURE_HEADER not in found:
        return None, "httpsig_missing"
    if any(len(values) > 1 for values in found.values()):
        return None, "httpsig_repeated"
    return {name: values[0] for name, values in found.items()}, "ok"


def _pop_key(alg: str, jwk: Any, keyid: str, jkt: str) -> tuple[Any, str]:
    """The public key a signature by ``alg`` is checked with: the caller's ``jwk`` once its thumbprint is the confirmed
    ``jkt`` and the signature's ``keyid`` names that thumbprint (compared, never used to find a key)."""
    shape = POP_ALGS[alg]
    if isinstance(jwk, Mapping) and (jwk.get("kty"), jwk.get("crv")) != _JWK_CURVE[shape]:
        return None, "httpsig_alg_key_mismatch"
    if not same_text(keyid, jkt) or not isinstance(jwk, Mapping):
        return None, "httpsig_key_not_confirmed"
    try:
        key = _load_jwk(shape, dict(jwk))
        confirmed = same_text(jwk_thumbprint(jwk), jkt)
    except ValueError:  # _JwkRefused is a ValueError
        return None, "httpsig_key_not_confirmed"
    return (key, "ok") if confirmed else (None, "httpsig_key_not_confirmed")


def _authorization_problem(value: str, access_token: str | None) -> str | None:
    """None when the signed ``Authorization`` value presents ``access_token`` (an auth-scheme, one space, then exactly
    the token), or when no token is checked."""
    if access_token is None:
        return None
    found = _AUTHORIZATION.fullmatch(value.strip(httpsig.OWS))
    if found is None or not same_text(found[2], access_token):
        return "httpsig_token_mismatch"
    return None


def _pop_nonce_problem(value: str, nonce: ReplicaNonce | None, now: int) -> tuple[int | None, str | None]:
    """(the server nonce's issued second, None) for a nonce the configuration admits, or (None, refusal). With a
    ``ReplicaNonce`` the value is ``<server nonce>.<client part>``; a value with no ``.`` is a client nonce alone."""
    if nonce is None:
        return None, None
    if "." not in value:
        return None, "possession_nonce_missing"
    server, _, client = value.rpartition(".")
    if not _CLIENT_PART.fullmatch(client):
        return None, "possession_nonce_malformed"
    problem = nonce.problem(server, now)
    if problem:
        return None, problem
    return nonce.issued_at(server), None


def check_message_signature(headers: httpsig.Headers, *, method: str, target_uri: str, body: bytes | None,
                            cnf: Mapping[str, str], jwk: Any, at: str, nonce: ReplicaNonce | None = None,
                            access_token: str | None = None,
                            admit: frozenset[str] = ARGUMENTS_BOUND) -> tuple[MessageSignatureProof | None, str]:
    """Every check of one ``pop`` RFC 9421 message signature that needs no memory of earlier signatures.

    ``method``, ``target_uri`` and ``body`` are the request the verifier received (its own external URL, never one built
    from the client's Host header; the body bytes as received, before any content coding is removed: RFC 9421 section
    7.2.8, RFC 9530 section 6.5). ``cnf`` is the issuer-signed ``{"jkt": ...}``; ``jwk`` is the holder's public JWK the
    caller holds (the agent's registered key, the leaf grant's holder key), with exactly its RFC 7638 members, used only
    once its thumbprint is ``cnf.jkt``. ``access_token``, when given, must be the credentials the signed
    ``Authorization`` field presents (RFC 9421 section 7.2.1). With a ``nonce`` checker the signature's ``nonce`` is
    ``<server nonce>.<16 to 43 base64url characters>`` and the server nonce must be one this replica issued
    (``ReplicaNonce.problem``); a client nonce alone is ``possession_nonce_missing``. Without one, the ``nonce`` is the
    client's value, unique per signature (RFC 9421 section 2.3), of 1 to 128 ASCII bytes.

    Refusal codes, in the order the checks run: ``httpsig_missing``, ``httpsig_repeated``, ``httpsig_malformed``,
    ``httpsig_header_invalid``, ``httpsig_alg_key_mismatch``, ``httpsig_key_not_confirmed``,
    ``httpsig_content_digest_invalid``, ``httpsig_content_mismatch``, ``httpsig_signature_unverified``,
    ``httpsig_token_mismatch``, ``httpsig_lifetime_too_long``, ``httpsig_not_yet_valid``, ``httpsig_expired``, then
    the ``possession_nonce_*`` codes, then ``possession_binding_not_admitted`` when ``admit`` leaves out
    ``httpsig-content-digest``. Returns the proof or the refusal code."""
    if not isinstance(cnf, Mapping) or not isinstance(cnf.get("jkt"), str):
        return None, "cnf_invalid"
    fields, problem = _pop_fields(headers)
    if fields is None:
        return None, problem
    try:
        inputs = httpsig.sf.parse_dictionary(fields[httpsig.SIGNATURE_INPUT_HEADER]) \
            if httpsig.SIGNATURE_INPUT_HEADER in fields else {}
        signatures = httpsig.sf.parse_dictionary(fields[httpsig.SIGNATURE_HEADER]) \
            if httpsig.SIGNATURE_HEADER in fields else {}
    except httpsig.sf.SFError:
        return None, "httpsig_malformed"
    if POP_LABEL not in inputs and POP_LABEL not in signatures:
        return None, "httpsig_missing"
    signature = signatures.get(POP_LABEL)
    if (POP_LABEL not in inputs or not isinstance(signature, httpsig.sf.Item) or signature.params
            or not isinstance(signature.value, bytes)
            or httpsig.CONTENT_DIGEST_HEADER not in fields or AUTHORIZATION_HEADER not in fields
            or not all(_FIELD_TEXT.fullmatch(fields[n]) for n in (httpsig.CONTENT_DIGEST_HEADER, AUTHORIZATION_HEADER))):
        return None, "httpsig_malformed"
    try:
        params = httpsig.covered_params(inputs[POP_LABEL], covered=POP_COVERED, algs=tuple(POP_ALGS), tag=POP_TAG)
    except httpsig.SignatureInputInvalid:
        return None, "httpsig_header_invalid"
    alg, created, expires = params["alg"], params["created"], params["expires"]
    key, problem = _pop_key(alg, jwk, params["keyid"], cnf["jkt"])
    if key is None:
        return None, problem
    digest = httpsig.sha256_member(fields[httpsig.CONTENT_DIGEST_HEADER])
    if digest is None:
        return None, "httpsig_content_digest_invalid"
    if digest != hashlib.sha256(body or b"").digest():
        return None, "httpsig_content_mismatch"
    try:
        base = httpsig.signature_base(method=method, target_uri=target_uri, params=inputs[POP_LABEL],
                                      fields=((httpsig.CONTENT_DIGEST_HEADER, fields[httpsig.CONTENT_DIGEST_HEADER]),
                                              (AUTHORIZATION_HEADER, fields[AUTHORIZATION_HEADER])))
    except ValueError:  # the verifier's own target URI is none a signature can cover
        return None, "httpsig_signature_unverified"
    if not _verify_sig(POP_ALGS[alg], key, base, signature.value):
        return None, "httpsig_signature_unverified"
    unpresented = _authorization_problem(fields[AUTHORIZATION_HEADER], access_token)
    if unpresented:
        return None, unpresented
    if expires <= created:
        return None, "httpsig_malformed"
    if expires - created > POP_MAX_LIFETIME:
        return None, "httpsig_lifetime_too_long"
    now = micros(at) // 1_000_000  # whole seconds, by floor
    if created > now + POP_CREATED_AHEAD:
        return None, "httpsig_not_yet_valid"
    if now >= expires:
        return None, "httpsig_expired"
    issued, stale = _pop_nonce_problem(params["nonce"], nonce, now)
    if stale:
        return None, stale
    if "httpsig-content-digest" not in admit:
        return None, "possession_binding_not_admitted"
    last = expires if issued is None or nonce is None else min(expires, issued + nonce.life_s)
    return MessageSignatureProof(jkt=cnf["jkt"], jti=params["nonce"], iat=created, replay_exp=last + REPLAY_GRACE,
                                 checked=now, nonce_issued=issued, freshness="clock" if nonce is None else "server-nonce"), "ok"


def sign_message_signature(key: Any, *, method: str, target_uri: str, body: bytes | None, authorization: str,
                           created: int, ttl_seconds: int, nonce: str, params: Mapping[str, Any] | None = None,
                           covered: Sequence[str] = POP_COVERED) -> dict[str, str]:
    """The four request fields of a ``pop`` signature by ``key`` (Ed25519 or EC P-256, or a ``Signer``) over one
    request: ``content-digest``, ``authorization``, ``signature-input`` and ``signature``. ECDSA is RFC 6979
    deterministic, so a signature regenerates byte for byte. ``params`` adds or replaces signature parameters (None
    drops one) and ``covered`` replaces the covered list; only tests of refusals need either."""
    if isinstance(key, Signer):
        key = key.key
    jwk = public_jwk(key)
    alg = "ed25519" if jwk["kty"] == "OKP" else "ecdsa-p256-sha256"
    members = {"created": created, "expires": created + ttl_seconds, "nonce": nonce, "keyid": jwk_thumbprint(jwk),
               "alg": alg, "tag": POP_TAG, **(params or {})}
    inner = httpsig.params_member(covered, {k: v for k, v in members.items() if v is not None})
    digest = httpsig.content_digest(body)
    base = httpsig.signature_base(method=method, target_uri=target_uri, params=inner,
                                  fields=((httpsig.CONTENT_DIGEST_HEADER, digest), (AUTHORIZATION_HEADER, authorization)))
    if alg == "ed25519":
        sig = key.sign(base)
    else:
        r, s = decode_dss_signature(key.sign(base, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return {httpsig.CONTENT_DIGEST_HEADER: digest, AUTHORIZATION_HEADER: authorization,
            httpsig.SIGNATURE_INPUT_HEADER: httpsig.sf.serialize_dictionary({POP_LABEL: inner}),
            httpsig.SIGNATURE_HEADER: httpsig.sf.serialize_dictionary({POP_LABEL: httpsig.sf.Item(sig)})}


# ---------- one cnf, one presentation ----------

@dataclass(frozen=True)
class CertificateProof:
    """A client certificate the TLS endpoint authenticated that has the confirmed thumbprint and is valid."""

    x5t: str
    binding: str = "mtls"


def check_possession(cnf: Mapping[str, str], *, method: str, url: str, at: str, access_token: str | None,
                     dpop: str | None = None, client_certificate: bytes | None = None, content: bytes = b"",
                     skew: int = DEFAULT_SKEW, admit: frozenset[str] = ARGUMENTS_BOUND,
                     nonce: ReplicaNonce | None = None, signature_headers: httpsig.Headers | None = None,
                     signature_jwk: Mapping[str, Any] | None = None,
                     ) -> tuple[DpopProof | MessageSignatureProof | CertificateProof | None, str]:
    """Verify that one request proves possession of the key ``cnf`` names, by the method ``cnf`` names.

    ``cnf`` comes from issuer-signed content (the leaf grant, the agent token), never from the request. A ``jkt``
    needs a DPoP proof or a ``pop`` message signature (``check_message_signature``, over ``signature_headers``, the
    request's header lines, checked with the holder's public ``signature_jwk``), exactly one of them: a request that
    carries both is ``possession_proof_ambiguous``. It ignores any client certificate; an ``x5t#S256`` needs the
    certificate and ignores any DPoP header or signature, so a proof by the other method never stands in. ``nonce`` is
    the server nonce checker either proof is held to, and ``admit`` the binding profiles the caller accepts (a
    proof of a profile left out is ``possession_binding_not_admitted``, plain DPoP ``dpop_content_unbound``). Returns
    the proof or the refusal code."""
    problem = cnf_problem(cnf)
    if problem:
        return None, problem
    if "jkt" in cnf:
        signed = carries_message_signature(signature_headers)
        if dpop is not None and signed:
            return None, "possession_proof_ambiguous"
        if signed:
            assert signature_headers is not None  # carries_message_signature is False for None
            return check_message_signature(signature_headers, method=method, target_uri=url, body=content, cnf=cnf,
                                           jwk=signature_jwk, at=at, nonce=nonce, access_token=access_token,
                                           admit=admit)
        if dpop is None:
            return None, "dpop_proof_missing"
        return check_dpop(dpop, method, url, at, expected_jkt=cnf["jkt"], access_token=access_token,
                          content=content, skew=skew, admit=admit, nonce=nonce)
    reason = check_client_certificate(client_certificate, cnf["x5t#S256"], at)
    if reason == "ok" and "mtls" not in admit:
        reason = "possession_binding_not_admitted"
    return (CertificateProof(cnf["x5t#S256"]), "ok") if reason == "ok" else (None, reason)


# ---------- the record of a use, and replay found offline ----------

def proof_key(jkt: str, jti: str) -> str:
    """The single-use key of a DPoP proof (its ``jti``) or a ``pop`` signature (its ``nonce``): SHA-256 over the
    confirmed key's thumbprint and that value, so a store's entries are bounded in bytes whatever the proof carried. A
    thumbprint never contains ``.``."""
    return b64url(hashlib.sha256(f"{jkt}.{jti}".encode()).digest())


def possession_record(proof: DpopProof | MessageSignatureProof | CertificateProof) -> dict[str, Any]:
    """What a tool-call record's grant evidence carries as ``possession`` for a verified proof. A ``pop`` signature's
    record names its ``nonce`` as ``jti`` and its ``created`` as ``iat``. Every record names its ``binding`` profile,
    and a DPoP or signature record its ``freshness`` and ``checked``, the whole second of the verifier's clock its online
    check compared the proof's time with (the only time an offline reader judges the proof against; the journal's
    ``at`` orders the chain and dates nothing about a proof)."""
    if isinstance(proof, DpopProof | MessageSignatureProof):
        return {"binding": proof.binding, "checked": proof.checked, "freshness": proof.freshness, "iat": proof.iat,
                "jkt": proof.jkt, "jti": proof.jti, "method": "dpop" if isinstance(proof, DpopProof) else "httpsig"}
    return {"binding": proof.binding, "method": "mtls", "x5t#S256": proof.x5t}


#: The members of each method's record, then those a record written before records named their profile carries
#: (read, labelled "binding not recorded"); an httpsig record has no earlier form. The earlier DPoP form carries no
#: ``checked``: its call-site check reads the journal's ``at`` as an upper bound of the check
#: (``authority._iat_problem``).
_RECORD_MEMBERS = {"dpop": {"binding", "checked", "freshness", "iat", "jkt", "jti", "method"},
                   "httpsig": {"binding", "checked", "freshness", "iat", "jkt", "jti", "method"},
                   "mtls": {"binding", "method", "x5t#S256"}}
_UNRECORDED_MEMBERS = {"dpop": {"iat", "jkt", "jti", "method"}, "mtls": {"method", "x5t#S256"}}
#: The methods whose record names a single-use proof by a ``jkt`` key; ``admit_window`` gives each its window.
SPENT_METHODS: Final = ("dpop", "httpsig")


def skew_problem(skew: Any) -> None:
    """``TypeError`` unless ``skew`` is a whole number of seconds both readers hold exactly, 0 to 2**53 - 1 (never a
    ``bool``): the one rule ``Trust``, ``admit_window`` and ``duplicate_proofs`` apply, as the TypeScript twin does."""
    if type(skew) is not int or not 0 <= skew <= MAX_EXACT_INT:
        raise TypeError("possession_skew_seconds is a whole number of seconds, 0 to 2**53 - 1")


def admit_window(method: str, iat: int, skew: int) -> tuple[int, int]:
    """The first and the last whole second of the verifier's clock at which the online check of a ``method`` proof
    whose own time is ``iat`` admits it: exactly the online comparison, on the same integers.

    - ``httpsig``: ``check_message_signature`` admits only while ``created <= now + POP_CREATED_AHEAD`` and
      ``now < expires <= created + POP_MAX_LIFETIME``, so ``(iat - POP_CREATED_AHEAD, iat + POP_MAX_LIFETIME - 1)``.
      The record carries no ``expires``, so this is the widest window any signature of that ``created`` has: a
      short-lived signature checked after its own ``expires`` is not refused offline (a named bound). The auditor's
      skew plays no part.
    - ``dpop``: ``check_dpop`` admits ``now - skew <= iat <= now + skew``, so ``(iat - skew, iat + skew)`` with the skew
      the auditor pins.

    The call-site check (``authority._iat_problem``) holds a record's ``checked`` to this window, and the replay memory
    (``duplicate_proofs``) remembers each spent proof over it plus ``REPLAY_GRACE``. A ``skew`` that is not a whole
    number of seconds from 0 to 2**53 - 1 is ``TypeError`` (``skew_problem``), for either method: a negative skew would
    invert every window and blind the memory, and a larger one has two readings in the TypeScript twin."""
    skew_problem(skew)
    if method == "httpsig":
        return iat - POP_CREATED_AHEAD, iat + POP_MAX_LIFETIME - 1
    return iat - skew, iat + skew


def possession_record_problem(record: Any, cnf: Any) -> str | None:
    """None when ``record`` is a well-formed possession record for the key the grant's ``cnf`` confirms."""
    if not isinstance(record, dict) or not isinstance(record.get("method"), str) \
            or record["method"] not in _RECORD_MEMBERS:  # a list or object method is unhashable: refuse, never raise
        return "possession_record_malformed"
    method = record["method"]
    if set(record) != _RECORD_MEMBERS[method] and set(record) != _UNRECORDED_MEMBERS.get(method):
        return "possession_record_malformed"
    if method in SPENT_METHODS and (not _int_claim(record["iat"]) or not _jti_ok(record["jti"])
                                    or ("checked" in record and not _int_claim(record["checked"]))):
        return "possession_record_malformed"
    if "binding" in record and (not isinstance(record["binding"], str)
                                or BINDING_PROFILES.get(record["binding"]) != method):
        return "possession_binding_invalid"
    if "freshness" in record and record["freshness"] not in FRESHNESS:
        return "possession_record_malformed"
    member, value = ("jkt", record["jkt"]) if method in SPENT_METHODS else ("x5t#S256", record["x5t#S256"])
    if not isinstance(cnf, dict) or member not in cnf or not isinstance(value, str) \
            or not same_text(value, cnf[member]):
        return "possession_not_the_grant_key"
    return None


def possession_label(record: Any) -> str:
    """The printed label of a possession record: its binding profile's label, then its freshness label. None (no
    record) is ``not holder-bound``; a record written before records named their profile is ``holder-bound, binding not
    recorded`` and never counts as arguments bound. A record no reader admits (``possession_record_problem`` short of
    the key comparison) is ValueError. A record proves which profile the presenter used, never by itself that the
    arguments were bound: that is proved where the body exists."""
    if record is None:
        return BINDING_LABELS["bearer"]
    if possession_record_problem(record, {"jkt": record.get("jkt"), "x5t#S256": record.get("x5t#S256")}
                                 if isinstance(record, dict) else None) is not None:
        raise ValueError("possession_record_malformed")
    if "binding" not in record:
        return UNRECORDED_LABEL
    label = BINDING_LABELS[record["binding"]]
    return f"{label}; {FRESHNESS_LABELS[record['freshness']]}" if "freshness" in record else label


def _spent_proof(body: Mapping[str, Any]) -> tuple[str, str, int] | None:
    """(method, proof key, iat) for an ``authorize`` record whose grant evidence carries a DPoP or ``pop`` signature
    use. No time of the record is read."""
    pred = body.get("predicate")
    if not isinstance(pred, Mapping) or pred.get("phase") != "authorize":
        return None
    evidence = pred.get("authority")
    record = evidence.get("possession") if isinstance(evidence, Mapping) else None
    if not isinstance(record, Mapping) or record.get("method") not in SPENT_METHODS:
        return None
    jkt, jti, iat = record.get("jkt"), record.get("jti"), record.get("iat")
    if not isinstance(jkt, str) or not isinstance(jti, str) or not isinstance(iat, int) or not exact_int(iat):
        return None
    return record["method"], proof_key(jkt, jti), iat


def duplicate_proofs(records: Iterable[tuple[int, Mapping[str, Any]]], *,
                     skew: int = DEFAULT_SKEW) -> list[tuple[int, str]]:
    """Each record that spends a DPoP proof or a ``pop`` signature an earlier record already spent: a replay. No clock
    is read, neither the journal's ``at`` nor the record's ``checked``, so no hold, second writer or clock step of the
    journal moves a finding.

    ``records`` are numbered verified statement bodies in journal order (``verify_journal`` passes its lines). Every
    ``authorize`` record whose grant evidence carries a ``dpop`` or ``httpsig`` possession record (of either form, on any
    reason or decision) spends that proof under ``proof_key(jkt, jti)``, as a live store spends it. Each spent record
    occupies the seconds ``[lo, hi + REPLAY_GRACE]`` of its own ``admit_window(method, iat, skew)``, read from the key
    holder's signed ``iat`` alone, with ``skew`` the one the auditor pins. Record ``n`` is a replay when the earliest
    earlier spend of the same proof (the same key, method and ``iat``) names another permit; when the proof was never
    spent before, when the earliest earlier record of the same key whose seconds meet its own names another permit.
    One permit's records spend a proof once, however often a retry re-records the permit; a later spend of one proof
    is never hidden by an older spend of the same nonce under another ``iat``. A ``permitId`` that is neither text nor
    absent (or null) has no comparison both readers make alike: that record is ``<method>_proof_permit_invalid`` and
    spends nothing. A ``skew`` ``skew_problem`` refuses is ``TypeError``. A replay of a captured proof carries the same
    ``iat``, so it always meets the first spend of that proof and is always found; an honest gateway never admits one
    proof twice, its store keeping the key past the proof's last admissible second.

    A named bound: a key holder that reuses one nonce or ``jti`` with a new ``iat`` whose seconds meet the first's is
    reported as a replay, even where the online store had already forgotten the first (RFC 9421 section 7.2.2 and RFC
    9449 section 11.1 make the value single-use). Returns ``(n, "<method>_proof_replayed:<m>")`` for record ``n``
    spending what record ``m`` spent, named by the method of record ``n``. The memory finds every second spend of one
    proof by itself; the call-site window (``authority._iat_problem``) audits each record's ``checked``."""
    skew_problem(skew)
    # proof key -> [(record, first second, last second, permit, method, iat)]
    spent_by: dict[str, list[tuple[int, int, int, str | None, str, int]]] = {}
    found: list[tuple[int, str]] = []
    for n, body in records:
        spent = _spent_proof(body)
        if spent is None:
            continue
        method, key, iat = spent
        permit = body["predicate"].get("permitId")
        if permit is not None and not isinstance(permit, str):  # no comparison both readers make alike: refused
            found.append((n, "dpop_proof_permit_invalid" if method == "dpop" else "httpsig_proof_permit_invalid"))
            continue
        lo, hi = admit_window(method, iat, skew)
        hi += REPLAY_GRACE
        earlier = spent_by.setdefault(key, [])
        match = next((e for e in earlier if e[4] == method and e[5] == iat), None)  # the same proof spent before
        if match is None:
            match = next((e for e in earlier if e[1] <= hi and lo <= e[2]), None)
        if match is not None and match[3] != permit:
            found.append((n, f"{method}_proof_replayed:{match[0]}"))
        earlier.append((n, lo, hi, permit, method, iat))
    return found
